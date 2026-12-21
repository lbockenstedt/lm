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


class ScopedDpaStore:
    """Persist tenant credentials and explicitly confirmed port bindings."""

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
                state.get("version") == 2 and set(state) != fields | {"pool_tenant"}):
            raise ValueError("invalid scoped DPA document")
        if (state.get("version") not in (1, 2) or type(state["generation"]) is not int
                or state["generation"] < 1 or state["phase"] not in ("quarantined", "active")
                or not isinstance(state["credentials"], dict) or not isinstance(state["bindings"], dict)
                or not isinstance(state["retired"], list)
                or (state["version"] == 2 and not isinstance(state["pool_tenant"], str))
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
        if state["version"] == 2 and state["pool_tenant"] and state["pool_tenant"] not in state["credentials"]:
            raise ValueError("missing shared pool credential")

    @staticmethod
    def _valid_ref(ref):
        """Accept only a complete non-secret vault reference."""
        return (isinstance(ref, dict) and set(ref) == {"bucket", "name"}
                and all(isinstance(ref[key], str) and ref[key].strip() for key in ("bucket", "name")))

    def snapshot(self):
        """Return a detached state snapshot, or None before scoped mode is enabled."""
        return copy.deepcopy(self._state)

    def _write(self, state):
        """Durably replace the document before publishing it in memory."""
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
        state["version"] = 2
        state.setdefault("pool_tenant", "")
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
                or current["generation"] != expected_generation):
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
                or current["generation"] != expected_generation):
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

    def return_to_pool(self, expected_generation, tenant):
        """Retire a tenant's credential and rebind its ports while quarantined."""
        current = self._state
        if (not current or current["phase"] != "quarantined"
                or current["generation"] != expected_generation):
            raise ScopedDpaError("Scoped DPA state changed; retry")
        pool = current.get("pool_tenant")
        if not pool or tenant == pool or not isinstance(tenant, str) or not tenant.strip():
            raise ScopedDpaError("A distinct shared pool credential is required")
        state = copy.deepcopy(current)
        for binding in state["bindings"].values():
            if binding["tenant"] == tenant:
                binding["tenant"] = pool
        credential = state["credentials"].pop(tenant, None)
        if credential:
            state["retired"].append(credential["password_hash"])
        state["generation"] += 1
        self._write(state)
        return state["generation"]

    def activate_pool(self, expected_generation):
        """Resume scoped access only after a pool credential is configured."""
        current = self._state
        if (not current or current["phase"] != "quarantined"
                or current["generation"] != expected_generation or not current.get("pool_tenant")):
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
                or current["generation"] != expected_generation):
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
                or current["generation"] != expected_generation):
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
                or current["generation"] != expected_generation):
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
