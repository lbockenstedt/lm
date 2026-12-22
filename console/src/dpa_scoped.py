"""Durable, fail-closed authorization state for tenant-scoped DPA."""

import copy
import json
import os
import stat
import tempfile
from pathlib import Path

try:
    from dpa_ssh import hash_password, verify_password
except ImportError:
    from .dpa_ssh import hash_password, verify_password


_MAX_RETIRED_PASSWORDS = 256


class ScopedDpaError(RuntimeError):
    """The scoped DPA state is invalid or cannot be changed safely."""


def confirmed_hardware(ports, port_id):
    """Return a unique, stable hardware fingerprint and device, or None."""
    def fingerprint(port):
        """Use physical location for USB; never trust a renumberable tty name."""
        if port.get("kind") == "usb":
            keys = ("vid", "pid", "serial", "location")
            values = [str(port.get(key) or "") for key in keys]
            if not values[0] or not values[1] or not values[3]:
                return None
            return json.dumps(["usb", *values], separators=(",", ":"))
        if port.get("kind") == "uart" and port.get("device"):
            return json.dumps(["uart", port["device"]], separators=(",", ":"))
        return None

    if not isinstance(ports, list) or any(not isinstance(port, dict) for port in ports):
        return None
    matches = [port for port in ports if port.get("port_id") == port_id]
    if len(matches) != 1:
        return None
    port = matches[0]
    identity = fingerprint(port)
    if (not identity or not isinstance(port.get("device"), str) or not port["device"]
            or sum(fingerprint(other) == identity for other in ports) != 1):
        return None
    return identity, port["device"]


def confirmed_open_hardware(fd, device, identity, sys_root=Path("/sys")):
    """Verify the opened character device against its bound Linux sysfs identity."""
    try:
        expected = json.loads(identity)
        opened = os.fstat(fd)
        current = os.stat(device)
        if (not stat.S_ISCHR(opened.st_mode) or not stat.S_ISCHR(current.st_mode)
                or opened.st_rdev != current.st_rdev):
            return False
        node = (sys_root / "dev" / "char" /
                f"{os.major(opened.st_rdev)}:{os.minor(opened.st_rdev)}" / "device").resolve(strict=True)
        if isinstance(expected, list) and len(expected) == 2 and expected[0] == "uart":
            return expected[1] == device
        if not isinstance(expected, list) or len(expected) != 5 or expected[0] != "usb":
            return False
        _, vid, pid, serial, location = expected
        if not location or not any(parent.name == location for parent in (node, *node.parents)):
            return False
        for parent in (node, *node.parents):
            if (parent / "idVendor").is_file() and (parent / "idProduct").is_file():
                actual_serial = (parent / "serial").read_text().strip() if (parent / "serial").exists() else ""
                return ((parent / "idVendor").read_text().strip().lower() == vid.lower()
                        and (parent / "idProduct").read_text().strip().lower() == pid.lower()
                        and actual_serial == serial)
    except (OSError, ValueError, TypeError, AttributeError):
        return False
    return False


class _DurableStore:
    """Atomically persist validated JSON and publish replaced state."""

    def _write(self, state):
        """Sync the replacement and its directory before reporting success."""
        self._validate(state)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".dpa-scoped-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w") as stream:
                json.dump(state, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, self.path)
            self._state = state
            directory = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


class ScopedDpaStore(_DurableStore):
    """Persist tenant credentials and explicitly confirmed port bindings."""

    @staticmethod
    def _valid_return_ports(tenant, pool, ports):
        """Validate all recorded owner transitions without trusting persisted input."""
        return (isinstance(ports, dict)
                and all(isinstance(port, str) and port
                        and isinstance(item, dict)
                        and set(item) == {"hardware", "before", "after", "owner", "device_ip"}
                        and isinstance(item["hardware"], str) and item["hardware"]
                        and isinstance(item["before"], str)
                        and isinstance(item["after"], str) and item["after"]
                        and isinstance(item["owner"], str)
                        and item["owner"] in ("", tenant, pool)
                        and isinstance(item["device_ip"], str)
                        and (item["owner"] == tenant or item["device_ip"])
                        and item["after"] != item["before"]
                        for port, item in ports.items())
                and len({item["hardware"] for item in ports.values()}) == len(ports))

    def __init__(self, path: Path):
        """Load existing scoped state, rejecting a missing or malformed document."""
        self.path = path
        self._state = None
        try:
            raw = path.read_text()
        except FileNotFoundError:
            return
        try:
            state = json.loads(raw)
            self._validate(state)
        except (ValueError, TypeError, KeyError) as exc:
            raise ScopedDpaError("Scoped DPA state is invalid") from exc
        self._state = state

    @staticmethod
    def _validate(state):
        """Reject unknown formats and incomplete bindings rather than guessing."""
        fields = {"version", "generation", "phase", "credentials", "bindings", "retired"}
        if not isinstance(state, dict) or (
                state.get("version") == 1 and set(state) != fields) or (
                state.get("version") == 2 and set(state) != fields | {"pool_tenant"}) or (
                state.get("version") == 3 and set(state) != fields | {"pool_tenant", "pending_return"}) or (
                state.get("version") == 4 and set(state) != fields | {
                    "pool_tenant", "pending_return", "completed_returns"}):
            raise ValueError("invalid scoped DPA document")
        if (state.get("version") not in (1, 2, 3, 4) or type(state["generation"]) is not int
                or state["generation"] < 1 or state["phase"] not in ("quarantined", "active")
                or not isinstance(state["credentials"], dict) or not isinstance(state["bindings"], dict)
                or not isinstance(state["retired"], list)
                or (state["version"] >= 2 and not isinstance(state["pool_tenant"], str))
                or any(not isinstance(value, str) or not value for value in state["retired"])):
            raise ValueError("invalid scoped DPA metadata")
        for tenant, cred in state["credentials"].items():
            if (not isinstance(tenant, str) or not tenant.strip() or not isinstance(cred, dict)
                    or set(cred) != {"password_hash", "vault_credential"}
                    or not isinstance(cred["password_hash"], str) or not cred["password_hash"]
                    or not ScopedDpaStore._valid_ref(cred["vault_credential"])):
                raise ValueError("invalid scoped DPA credential")
        for port, binding in state["bindings"].items():
            if (not isinstance(port, str) or not port.strip() or not isinstance(binding, dict)
                    or set(binding) != {"tenant", "hardware"}
                    or binding["tenant"] not in state["credentials"]
                    or not isinstance(binding["hardware"], str) or not binding["hardware"]):
                raise ValueError("invalid scoped DPA binding")
        if state["version"] >= 2 and state["pool_tenant"] and state["pool_tenant"] not in state["credentials"]:
            raise ValueError("missing shared pool credential")
        if state["version"] == 4 and (
                not isinstance(state["completed_returns"], dict)
                or any(not isinstance(operation, str) or not operation
                       or not isinstance(receipt, dict) or set(receipt) != {"tenant", "pool_tenant", "ports"}
                       or not isinstance(receipt["tenant"], str) or not receipt["tenant"].strip()
                       or not isinstance(receipt["pool_tenant"], str) or not receipt["pool_tenant"].strip()
                       or receipt["tenant"] == receipt["pool_tenant"]
                       or not ScopedDpaStore._valid_return_ports(
                           receipt["tenant"], receipt["pool_tenant"], receipt["ports"])
                       for operation, receipt in state["completed_returns"].items())):
            raise ValueError("invalid completed tenant return")
        if state["version"] >= 3 and state["pending_return"] is not None:
            pending = state["pending_return"]
            if (not isinstance(pending, dict) or set(pending) != {"tenant", "operation", "ports"}
                    or not isinstance(pending["tenant"], str) or not pending["tenant"].strip()
                    or not state["pool_tenant"]
                    or pending["tenant"] == state["pool_tenant"]
                    or not isinstance(pending["operation"], str) or not pending["operation"]
                    or not ScopedDpaStore._valid_return_ports(
                        pending["tenant"], state["pool_tenant"], pending["ports"])
                    or state["phase"] != "quarantined"
                    ):
                raise ValueError("invalid pending pool return")
            if (any(binding["tenant"] == pending["tenant"] and
                           (port not in pending["ports"] or
                            pending["ports"][port]["hardware"] != binding["hardware"])
                           for port, binding in state["bindings"].items())
                    or any(port in state["bindings"]
                           and state["bindings"][port]["tenant"] != item["owner"]
                           for port, item in pending["ports"].items())):
                raise ValueError("inconsistent pending pool return")

    @staticmethod
    def _valid_ref(ref):
        """Accept only a complete non-secret vault reference."""
        return (isinstance(ref, dict) and set(ref) == {"bucket", "name"}
                and all(isinstance(ref[key], str) and ref[key].strip() for key in ("bucket", "name")))

    def snapshot(self):
        """Return a detached state snapshot, or None before scoped mode is enabled."""
        return copy.deepcopy(self._state)

    def quarantine(self, expected_generation, legacy_hash=""):
        """Durably suspend scoped access before applying a versioned change."""
        current = self._state
        generation = current["generation"] if current else None
        if expected_generation != generation:
            raise ScopedDpaError("Scoped DPA state changed; retry")
        state = copy.deepcopy(current) if current else {
            "version": 2, "generation": 0, "phase": "quarantined",
            "credentials": {}, "bindings": {}, "retired": [legacy_hash] if legacy_hash else [],
            "pool_tenant": "",
        }
        state["version"] = max(state["version"], 3)
        state.setdefault("pool_tenant", "")
        state.setdefault("pending_return", None)
        if state["pending_return"] is not None:
            raise ScopedDpaError("A tenant return is pending")
        state["generation"] += 1
        state["phase"] = "quarantined"
        self._write(state)
        return state["generation"]

    def validate_binding(self, port, hardware, tenant, ref, password, legacy_hash=""):
        """Check a candidate before suspending any existing tenant sessions."""
        current = self._state or {"credentials": {}, "retired": [legacy_hash] if legacy_hash else []}
        if (not all(isinstance(value, str) and value.strip() for value in (port, hardware, tenant))
                or not self._valid_ref(ref) or not isinstance(password, str) or len(password) < 8):
            raise ScopedDpaError("Invalid scoped DPA binding or Vault password")
        for other, cred in current["credentials"].items():
            if other != tenant and verify_password(password, cred["password_hash"]):
                raise ScopedDpaError("DPA passwords must differ between tenants")
        if any(verify_password(password, old) for old in current["retired"]):
            raise ScopedDpaError("Select a new DPA password that was not previously used on this console")
        previous = current["credentials"].get(tenant)
        unchanged = previous and verify_password(password, previous["password_hash"])
        if len(current["retired"]) >= _MAX_RETIRED_PASSWORDS and not unchanged:
            raise ScopedDpaError("DPA password history is full; contact an administrator")
        return previous, unchanged

    def bind(self, expected_generation, port, hardware, tenant, ref, password):
        """Activate an explicitly confirmed port with a tenant's Vault password."""
        current = self._state
        if (not current or current["phase"] != "quarantined"
                or current["generation"] != expected_generation or current.get("pending_return")):
            raise ScopedDpaError("Scoped DPA state changed; retry")
        previous, unchanged = self.validate_binding(port, hardware, tenant, ref, password)
        state = copy.deepcopy(current)
        if previous and not unchanged:
            state["retired"].append(previous["password_hash"])
        state["credentials"][tenant] = {
            "password_hash": previous["password_hash"] if unchanged else hash_password(password),
            "vault_credential": copy.deepcopy(ref),
        }
        state["bindings"][port] = {"tenant": tenant, "hardware": hardware}
        state["generation"] += 1
        state["phase"] = "active"
        self._write(state)
        return state["generation"]

    def configure_pool(self, expected_generation, tenant, ref, password):
        """Retain the shared pool's distinct Vault credential even without bound ports."""
        current = self._state
        if (not current or current["phase"] != "quarantined"
                or current["generation"] != expected_generation or current.get("pending_return")):
            raise ScopedDpaError("Scoped DPA state changed; retry")
        old_pool = current.get("pool_tenant", "")
        if old_pool and old_pool != tenant:
            raise ScopedDpaError("Shared pool tenant changed; revoke the existing configuration first")
        previous, unchanged = self.validate_binding("shared-pool", "shared-pool", tenant, ref, password)
        state = copy.deepcopy(current)
        if previous and not unchanged:
            state["retired"].append(previous["password_hash"])
        state["credentials"][tenant] = {
            "password_hash": previous["password_hash"] if unchanged else hash_password(password),
            "vault_credential": copy.deepcopy(ref),
        }
        state["pool_tenant"] = tenant
        state["generation"] += 1
        self._write(state)
        return state["generation"]

    def prepare_return(self, expected_generation, tenant, operation, ports):
        """Persist the complete return plan and quarantine before touching ports."""
        current = self._state
        if (not current or current["phase"] != "active"
                or current["generation"] != expected_generation or current.get("pending_return")):
            raise ScopedDpaError("Scoped DPA state changed; retry")
        if not isinstance(operation, str) or not operation or operation in current.get("completed_returns", {}):
            raise ScopedDpaError("Tenant return operation is invalid or already completed")
        pool = current.get("pool_tenant")
        if not pool or tenant == pool or not isinstance(tenant, str) or not tenant.strip():
            raise ScopedDpaError("A distinct shared pool credential is required")
        if not isinstance(ports, dict) or any(
                binding["tenant"] == tenant
                and (port not in ports or not isinstance(ports[port], dict)
                     or ports[port].get("hardware") != binding["hardware"])
                for port, binding in current["bindings"].items()):
            raise ScopedDpaError("The return plan does not cover every tenant binding")
        state = copy.deepcopy(current)
        state["version"] = max(state["version"], 3)
        state["pending_return"] = {"tenant": tenant, "operation": operation, "ports": copy.deepcopy(ports)}
        state["phase"] = "quarantined"
        state["generation"] += 1
        try:
            self._write(state)
        except (ValueError, KeyError, TypeError) as exc:
            raise ScopedDpaError("Invalid tenant return plan") from exc
        return state["generation"]

    def finish_return(self, expected_generation, operation):
        """Commit a verified return and resume only its new pool bindings."""
        current = self._state
        pending = current.get("pending_return") if current else None
        if (not pending or current["phase"] != "quarantined"
                or current["generation"] != expected_generation or pending["operation"] != operation):
            raise ScopedDpaError("Tenant return changed; retry")
        tenant = pending["tenant"]
        pool = current["pool_tenant"]
        state = copy.deepcopy(current)
        state["version"] = 4
        state.setdefault("completed_returns", {})[operation] = {
            "tenant": tenant, "pool_tenant": pool, "ports": copy.deepcopy(pending["ports"]),
        }
        for port, item in pending["ports"].items():
            state["bindings"][port] = {"tenant": pool, "hardware": item["hardware"]}
        credential = state["credentials"].pop(tenant, None)
        if credential:
            state["retired"].append(credential["password_hash"])
        state["pending_return"] = None
        state["generation"] += 1
        state["phase"] = "active"
        self._write(state)
        return state["generation"]

    def confirm_return(self, operation, tenant, pool, ports):
        """Durably confirm an exact completed return after a reply was lost."""
        state = self._state
        receipt = (state.get("completed_returns") or {}).get(operation) if state else None
        if receipt != {"tenant": tenant, "pool_tenant": pool, "ports": ports}:
            raise ScopedDpaError("Tenant return receipt does not match")
        self._write(copy.deepcopy(state))

    def activate_pool(self, expected_generation):
        """Resume scoped access only after a pool credential is configured."""
        current = self._state
        if (not current or current["phase"] != "quarantined"
                or current["generation"] != expected_generation or not current.get("pool_tenant")
                or current.get("pending_return")):
            raise ScopedDpaError("Scoped DPA state changed or shared pool is missing")
        state = copy.deepcopy(current)
        state["generation"] += 1
        state["phase"] = "active"
        self._write(state)
        return state["generation"]

    def clear_pool(self, expected_generation):
        """Retire the pool credential only once every port binding is gone."""
        current = self._state
        if (not current or current["phase"] != "quarantined"
                or current["generation"] != expected_generation or current.get("pending_return")):
            raise ScopedDpaError("Scoped DPA state changed; retry")
        pool = current.get("pool_tenant")
        if current["bindings"] or any(tenant != pool for tenant in current["credentials"]):
            raise ScopedDpaError("Remove all scoped DPA bindings before clearing the pool")
        state = copy.deepcopy(current)
        if pool:
            state["retired"].append(state["credentials"].pop(pool)["password_hash"])
        state["pool_tenant"] = ""
        state["generation"] += 1
        self._write(state)
        return state["generation"]

    def unbind(self, expected_generation, port):
        """Remove a port and discard a tenant credential no longer in use."""
        current = self._state
        if (not current or current["phase"] != "quarantined"
                or current["generation"] != expected_generation or current.get("pending_return")):
            raise ScopedDpaError("Scoped DPA state changed; retry")
        if port not in current["bindings"]:
            raise ScopedDpaError("Port is not bound")
        state = copy.deepcopy(current)
        tenant = state["bindings"].pop(port)["tenant"]
        if (tenant != state.get("pool_tenant") and not any(
                binding["tenant"] == tenant for binding in state["bindings"].values())):
            state["retired"].append(state["credentials"].pop(tenant)["password_hash"])
        state["generation"] += 1
        state["phase"] = "active"
        self._write(state)
        return state["generation"]

    def revoke(self, expected_generation, tenants, *, resume):
        """Fence stale commands and remove all bindings for the named tenants."""
        current = self._state
        if (not current or current["phase"] != "quarantined"
                or current["generation"] != expected_generation or current.get("pending_return")):
            raise ScopedDpaError("Scoped DPA state changed; retry")
        if not isinstance(tenants, list) or not tenants or any(
                not isinstance(tenant, str) or not tenant.strip() for tenant in tenants):
            raise ScopedDpaError("Invalid tenant list")
        state = copy.deepcopy(current)
        for port, binding in list(state["bindings"].items()):
            if binding["tenant"] in tenants:
                del state["bindings"][port]
        for tenant in tenants:
            if tenant == state.get("pool_tenant"):
                raise ScopedDpaError("The shared pool credential cannot be revoked as a tenant binding")
            if tenant in state["credentials"] and not any(
                    binding["tenant"] == tenant for binding in state["bindings"].values()):
                state["retired"].append(state["credentials"].pop(tenant)["password_hash"])
        state["generation"] += 1
        state["phase"] = "active" if resume else "quarantined"
        self._write(state)
        return state["generation"]


class PortReturnJournal(_DurableStore):
    """Durably fence port returns when scoped DPA has not been configured."""

    def __init__(self, path):
        """Load a return journal without treating corrupt state as empty."""
        self.path = path
        self._state = None
        try:
            raw = path.read_text()
        except FileNotFoundError:
            return
        try:
            state = json.loads(raw)
            self._validate(state)
        except (ValueError, TypeError, KeyError) as exc:
            raise ScopedDpaError("Console return journal is invalid") from exc
        self._state = state

    @staticmethod
    def _validate(state):
        """Reject incomplete return plans and receipts."""
        if (not isinstance(state, dict) or set(state) != {"version", "pending", "completed"}
                or state["version"] != 1 or not isinstance(state["completed"], dict)):
            raise ValueError("invalid console return journal")
        records = list(state["completed"].items())
        pending = state["pending"]
        if pending is not None:
            if not isinstance(pending, dict) or set(pending) != {"operation", "tenant", "pool_tenant", "ports"}:
                raise ValueError("invalid pending return")
            records.append((pending["operation"], {key: pending[key] for key in ("tenant", "pool_tenant", "ports")}))
        for operation, record in records:
            if (not isinstance(operation, str) or not operation or not isinstance(record, dict)
                    or set(record) != {"tenant", "pool_tenant", "ports"}
                    or not isinstance(record["tenant"], str) or not record["tenant"].strip()
                    or not isinstance(record["pool_tenant"], str) or not record["pool_tenant"].strip()
                    or record["tenant"] == record["pool_tenant"]
                    or not ScopedDpaStore._valid_return_ports(
                        record["tenant"], record["pool_tenant"], record["ports"])):
                raise ValueError("invalid console return")
        if pending is not None and pending["operation"] in state["completed"]:
            raise ValueError("return operation is already completed")

    def snapshot(self):
        """Return a detached snapshot, or None before the first return."""
        return copy.deepcopy(self._state)

    def prepare(self, tenant, pool, operation, ports):
        """Persist the complete fence before changing any port."""
        state = copy.deepcopy(self._state) if self._state else {"version": 1, "pending": None, "completed": {}}
        if state["pending"] or not isinstance(operation, str) or not operation or operation in state["completed"]:
            raise ScopedDpaError("Another console return is pending or completed")
        state["pending"] = {"operation": operation, "tenant": tenant,
                            "pool_tenant": pool, "ports": copy.deepcopy(ports)}
        try:
            self._write(state)
        except (ValueError, TypeError, KeyError) as exc:
            raise ScopedDpaError("Invalid console return plan") from exc

    def finish(self, operation):
        """Commit a finished return and retain an idempotency receipt."""
        state = copy.deepcopy(self._state)
        pending = state.get("pending") if state else None
        if not pending or pending["operation"] != operation:
            raise ScopedDpaError("Console return changed; retry")
        state["completed"][operation] = {key: pending[key] for key in ("tenant", "pool_tenant", "ports")}
        state["pending"] = None
        self._write(state)

    def confirm(self, operation, tenant, pool, ports):
        """Confirm an exact receipt durably when a reply was lost."""
        receipt = (self._state.get("completed") or {}).get(operation) if self._state else None
        if receipt != {"tenant": tenant, "pool_tenant": pool, "ports": ports}:
            raise ScopedDpaError("Console return receipt does not match")
        self._write(copy.deepcopy(self._state))
