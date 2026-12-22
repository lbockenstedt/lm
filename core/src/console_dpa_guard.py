"""Durable hub-side ownership guard for shared-console DPA."""

import asyncio
import copy
import ipaddress
import json
import os
import tempfile
import uuid
from pathlib import Path


class ConsoleDpaGuardError(RuntimeError):
    """The shared DPA ownership registry cannot be read or changed safely."""


def plan_return_ports(tenant, pool, ports, prefixes):
    """Build a conservative ownership plan from a complete, validated snapshot."""
    if (not isinstance(tenant, str) or not tenant.strip()
            or not isinstance(pool, str) or not pool.strip() or tenant == pool
            or not isinstance(ports, list) or not isinstance(prefixes, dict)
            or tenant not in prefixes):
        raise ConsoleDpaGuardError("Incomplete console return context")
    try:
        networks = {
            key: [ipaddress.ip_network(prefix, strict=False) for prefix in values]
            for key, values in prefixes.items()
            if isinstance(key, str) and key and isinstance(values, list)
        }
    except (ValueError, TypeError) as exc:
        raise ConsoleDpaGuardError("Invalid tenant prefix snapshot") from exc
    if len(networks) != len(prefixes):
        raise ConsoleDpaGuardError("Invalid tenant prefix snapshot")
    plan = {}
    seen = set()
    for port in ports:
        if (not isinstance(port, dict) or set(port) != {
                "port_id", "tenant_id", "owner_revision", "device_ip",
                "hardware", "present", "transitioning"}
                or not all(isinstance(port[key], str) for key in
                           ("port_id", "tenant_id", "owner_revision", "device_ip", "hardware"))
                or not port["port_id"] or type(port["present"]) is not bool
                or type(port["transitioning"]) is not bool or port["port_id"] in seen):
            raise ConsoleDpaGuardError("Invalid console return inventory")
        pid, owner, address = port["port_id"], port["tenant_id"], port["device_ip"]
        seen.add(pid)
        if (owner and owner not in (tenant, pool)
                and owner.strip().casefold() in (tenant.strip().casefold(), pool.strip().casefold())):
            raise ConsoleDpaGuardError("Ambiguous console tenant ownership")
        target = owner == tenant
        if not target and owner in ("", pool) and address:
            try:
                ip = ipaddress.ip_address(address.split("/")[0].strip())
            except ValueError as exc:
                raise ConsoleDpaGuardError("Invalid console device address") from exc
            matches = [name for name, nets in networks.items()
                       if any(ip.version == net.version and ip in net for net in nets)]
            target = tenant in matches
            if target and any(name not in (tenant, pool) for name in matches):
                raise ConsoleDpaGuardError("Console device has overlapping tenant prefixes")
        if not target:
            continue
        if not port["present"] or not port["hardware"] or port["transitioning"]:
            raise ConsoleDpaGuardError("Console port is missing or ownership is changing")
        plan[pid] = {"hardware": port["hardware"], "before": port["owner_revision"],
                     "after": uuid.uuid4().hex, "owner": owner, "device_ip": address}
    if len({item["hardware"] for item in plan.values()}) != len(plan):
        raise ConsoleDpaGuardError("Console port hardware is ambiguous")
    return plan


def _validate_return_plan(tenant, pool, ports):
    """Reject malformed or inconsistent persisted ownership transitions."""
    if not isinstance(pool, str) or not pool.strip() or not isinstance(ports, dict):
        raise ConsoleDpaGuardError("Invalid console return plan")
    hardware = set()
    for pid, item in ports.items():
        if (not isinstance(pid, str) or not pid or not isinstance(item, dict)
                or set(item) != {"hardware", "before", "after", "owner", "device_ip"}
                or not all(isinstance(item[key], str) for key in item)
                or not item["hardware"] or not item["after"] or item["after"] == item["before"]
                or item["owner"] not in ("", tenant, pool)
                or (item["owner"] != tenant and not item["device_ip"])
                or item["hardware"] in hardware):
            raise ConsoleDpaGuardError("Invalid console return plan")
        hardware.add(item["hardware"])


class ConsoleDpaGuard:
    """Track every tenant which may have a scoped DPA binding on a console."""

    def __init__(self, path):
        """Load the registry without treating corrupt data as an empty registry."""
        self.path = Path(path)
        self.marker = self.path.with_name(self.path.name + ".initialized")
        self.lock = asyncio.Lock()
        self._pending = set()
        self._pending_deletions = set()
        self._pending_delete_consoles = {}
        self._failed = False
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            if self.marker.exists():
                raise ConsoleDpaGuardError("Shared DPA ownership registry is missing")
            data = {"version": 4, "revision": None, "owners": {}, "deletions": {}}
        except (OSError, ValueError) as exc:
            raise ConsoleDpaGuardError("Shared DPA ownership registry is unreadable") from exc
        else:
            try:
                marker = self.marker.read_text().strip()
            except OSError as exc:
                raise ConsoleDpaGuardError("Shared DPA ownership marker is unreadable") from exc
            if not isinstance(data, dict) or not marker or data.get("revision") != marker:
                raise ConsoleDpaGuardError("Shared DPA ownership registry was restored or changed")
        if (isinstance(data, dict) and data.get("version") == 2
                and set(data) == {"version", "revision", "owners"}):
            data = {**data, "version": 3, "deletions": {}}
        if (isinstance(data, dict) and data.get("version") == 3
                and set(data) == {"version", "revision", "owners", "deletions"}
                and isinstance(data["deletions"], dict)):
            data = {**data, "version": 4, "deletions": {
                tenant: {**entry, "prefixes": {}, "pools": {}, "plans": {}}
                if isinstance(entry, dict) else entry
                for tenant, entry in data["deletions"].items()}}
        if (not isinstance(data, dict) or set(data) != {"version", "revision", "owners", "deletions"}
                or data["version"] != 4 or not isinstance(data["owners"], dict)
                or not isinstance(data["deletions"], dict)
                or (data["revision"] is not None
                    and (not isinstance(data["revision"], str) or not data["revision"]))
                or any(not isinstance(sid, str) or not sid
                       or not isinstance(tenants, list)
                       or any(not isinstance(tenant, str) or not tenant for tenant in tenants)
                       or len(tenants) != len(set(tenants))
                       for sid, tenants in data["owners"].items())
                or any(not isinstance(tenant, str) or not tenant.strip()
                       or not isinstance(entry, dict)
                       or set(entry) != {"deleted", "consoles", "prefixes", "pools", "plans"}
                       or type(entry["deleted"]) is not bool
                       or not isinstance(entry["consoles"], list)
                       or any(not isinstance(sid, str) or not sid for sid in entry["consoles"])
                       or len(entry["consoles"]) != len(set(entry["consoles"]))
                       or not isinstance(entry["prefixes"], dict)
                       or any(not isinstance(key, str) or not key or not isinstance(value, list)
                              or any(not isinstance(prefix, str) for prefix in value)
                              for key, value in entry["prefixes"].items())
                       or not isinstance(entry["pools"], dict)
                       or any(not isinstance(sid, str) or not sid or not isinstance(pool, str) or not pool.strip()
                              for sid, pool in entry["pools"].items())
                       or not isinstance(entry["plans"], dict)
                       or any(sid not in entry["pools"] or not isinstance(plan, dict)
                              or set(plan) != {"operation", "ports"}
                              or not isinstance(plan["operation"], str) or not plan["operation"]
                              or not isinstance(plan["ports"], dict)
                              for sid, plan in entry["plans"].items())
                       for tenant, entry in data["deletions"].items())):
            raise ConsoleDpaGuardError("Shared DPA ownership registry is invalid")
        for tenant, entry in data["deletions"].items():
            for sid, plan in entry["plans"].items():
                _validate_return_plan(tenant, entry["pools"].get(sid), plan["ports"])
        self._data = data

    def _check(self):
        """Stop all guarded operations after an uncertain persistence failure."""
        if self._failed:
            raise ConsoleDpaGuardError("Shared DPA ownership persistence failed; restart and inspect the registry")

    def tenants(self, console):
        """Return the tenants which may still have access to this console."""
        self._check()
        return list(dict.fromkeys([*self._data["owners"].get(console, []),
                                   *(tenant for sid, tenant in self._pending if sid == console)]))

    def consoles(self, tenant):
        """Return consoles that may still grant DPA access to the tenant."""
        self._check()
        return list(dict.fromkeys([*(sid for sid, tenants in self._data["owners"].items() if tenant in tenants),
                                   *(sid for sid, name in self._pending if name == tenant)]))

    def reserve(self, console, tenant):
        """Block a parent move before the durable registry write starts."""
        self._check()
        self._pending.add((console, tenant))

    def release(self, console, tenant):
        """Release the in-memory reservation after persistence finishes."""
        self._pending.discard((console, tenant))

    def _write(self, data):
        """Persist the non-backup marker before the matching ownership record."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data["revision"] = uuid.uuid4().hex

        def replace(path, text):
            """Replace and sync one registry component."""
            fd, tmp = tempfile.mkstemp(prefix=".console-dpa-guard-", dir=self.path.parent)
            try:
                with os.fdopen(fd, "w") as stream:
                    stream.write(text)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(tmp, path)
                directory = os.open(self.path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)

        # A partial update intentionally leaves a mismatch and fails closed.
        replace(self.marker, data["revision"])
        replace(self.path, json.dumps(data, sort_keys=True))
        self._data = data

    def remember(self, console, tenant):
        """Persist a conservative owner before a spoke can receive a bind."""
        self._check()
        data = copy.deepcopy(self._data)
        tenants = data["owners"].setdefault(console, [])
        if tenant not in tenants:
            tenants.append(tenant)
            try:
                self._write(data)
            except OSError:
                self._failed = True
                raise

    def forget(self, console, tenant):
        """Forget an owner only after its spoke has durably fenced stale binds."""
        self._check()
        data = copy.deepcopy(self._data)
        tenants = data["owners"].get(console, [])
        if tenant in tenants:
            tenants.remove(tenant)
            if not tenants:
                data["owners"].pop(console, None)
            try:
                self._write(data)
            except OSError:
                self._failed = True
                raise

    def deleting(self, tenant):
        """Return whether a deleted tenant name is still awaiting reconciliation."""
        self._check()
        name = str(tenant).strip().casefold()
        return any(key.strip().casefold() == name
                   for key in (*self._data["deletions"], *self._pending_deletions))

    def reserve_deletion(self, tenant, consoles=()):
        """Reserve the tenant and console identities until the journal is durable."""
        self._check()
        if not isinstance(tenant, str) or not tenant.strip() or self.deleting(tenant):
            raise ConsoleDpaGuardError("Invalid or already pending tenant deletion")
        if any(not isinstance(sid, str) or not sid for sid in consoles):
            raise ConsoleDpaGuardError("Invalid console identity")
        self._pending_deletions.add(tenant)
        self._pending_delete_consoles[tenant] = set(consoles)

    def release_deletion(self, tenant):
        """Release an in-memory reservation after the journal write completes."""
        self._pending_deletions.discard(tenant)
        self._pending_delete_consoles.pop(tenant, None)

    def pending_deletions(self, console):
        """Return deletions that this console must reconcile before finalization."""
        self._check()
        return [tenant for tenant, entry in self._data["deletions"].items()
                if console in entry["consoles"]]

    def has_pending_console(self, console):
        """Keep a console's identity and parent stable throughout a return."""
        self._check()
        return (any(console in consoles for consoles in self._pending_delete_consoles.values())
                or any(console in entry["consoles"] or console in entry["pools"]
                       for entry in self._data["deletions"].values()))

    def prepared_deletions(self):
        """Return deletion intents whose tenant-state write was not confirmed."""
        self._check()
        return [tenant for tenant, entry in self._data["deletions"].items() if not entry["deleted"]]

    def ready_deletions(self):
        """Return deletions whose consoles have all confirmed the return."""
        self._check()
        return [tenant for tenant, entry in self._data["deletions"].items()
                if not entry["deleted"] and not entry["consoles"]]

    def deletion_pools(self, tenant):
        """Return the complete set of console parents captured for a deletion."""
        self._check()
        entry = self._data["deletions"].get(tenant)
        if entry is None:
            raise ConsoleDpaGuardError("Tenant deletion was not prepared")
        return dict(entry["pools"])

    def begin_deletion(self, tenant, consoles, prefixes=None, pools=None):
        """Durably record every possibly affected console before deleting a tenant."""
        self._check()
        if not isinstance(tenant, str) or not tenant.strip() or any(
                not isinstance(sid, str) or not sid for sid in consoles):
            raise ConsoleDpaGuardError("Invalid tenant deletion")
        prefixes = {} if prefixes is None else prefixes
        pools = {} if pools is None else pools
        if (not isinstance(prefixes, dict) or not isinstance(pools, dict)
                or any(not isinstance(key, str) or not key or not isinstance(values, list)
                       or any(not isinstance(value, str) for value in values)
                       for key, values in prefixes.items())
                or any(sid not in consoles or not isinstance(pool, str) or not pool.strip()
                       for sid, pool in pools.items())
                or (pools and (set(pools) != set(consoles) or tenant not in prefixes))):
            raise ConsoleDpaGuardError("Invalid console return context")
        try:
            for values in prefixes.values():
                for value in values:
                    ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ConsoleDpaGuardError("Invalid tenant prefix snapshot") from exc
        name = tenant.strip().casefold()
        if any(key.strip().casefold() == name for key in self._data["deletions"]):
            raise ConsoleDpaGuardError("Tenant deletion is already pending")
        data = copy.deepcopy(self._data)
        data["deletions"][tenant] = {"deleted": False, "consoles": sorted(set(consoles)),
                                     "prefixes": copy.deepcopy(prefixes),
                                     "pools": copy.deepcopy(pools), "plans": {}}
        self._persist(data)

    def deletion_context(self, console, tenant):
        """Return persisted planning evidence for one console, detached from state."""
        self._check()
        entry = self._data["deletions"].get(tenant)
        if not entry or console not in entry["consoles"]:
            raise ConsoleDpaGuardError("Tenant deletion is not pending for this console")
        return copy.deepcopy({"prefixes": entry["prefixes"], "pool": entry["pools"].get(console),
                              "plan": entry["plans"].get(console)})

    def record_return_plan(self, console, tenant, operation, ports):
        """Persist the exact operation before sending it to the console."""
        context = self.deletion_context(console, tenant)
        candidate = {"operation": operation, "ports": copy.deepcopy(ports)}
        if context["plan"] is not None:
            if context["plan"] != candidate:
                raise ConsoleDpaGuardError("Console return plan already exists")
            return
        if not context["pool"] or not isinstance(operation, str) or not operation or not isinstance(ports, dict):
            raise ConsoleDpaGuardError("Incomplete console return plan")
        _validate_return_plan(tenant, context["pool"], ports)
        data = copy.deepcopy(self._data)
        data["deletions"][tenant]["plans"][console] = candidate
        self._persist(data)

    def commit_deletion(self, tenant):
        """Finish a deletion only after all returns and tenant state are durable."""
        self._check()
        data = copy.deepcopy(self._data)
        entry = data["deletions"].get(tenant)
        if entry is None:
            raise ConsoleDpaGuardError("Tenant deletion was not prepared")
        if entry["consoles"]:
            raise ConsoleDpaGuardError("Console returns are still pending")
        del data["deletions"][tenant]
        self._persist(data)

    def acknowledge_deletion(self, console, tenant):
        """Forget a console only after it confirms the deleted tenant was fenced."""
        self._check()
        data = copy.deepcopy(self._data)
        entry = data["deletions"].get(tenant)
        if not entry or console not in entry["consoles"]:
            raise ConsoleDpaGuardError("Tenant deletion is not pending for this console")
        entry["consoles"].remove(console)
        owners = data["owners"].get(console, [])
        if tenant in owners:
            owners.remove(tenant)
            if not owners:
                data["owners"].pop(console, None)
        if not entry["consoles"] and entry["deleted"]:
            del data["deletions"][tenant]
        self._persist(data)

    def _persist(self, data):
        """Fail closed if a deletion journal write has an uncertain outcome."""
        try:
            self._write(data)
        except OSError:
            self._failed = True
            raise


def guard_for(hub):
    """Get the hub's one registry and serialization lock."""
    guard = getattr(hub, "_console_dpa_guard", None)
    if guard is None:
        guard = guard_for_state(hub.state)
        hub._console_dpa_guard = guard
    elif getattr(hub.state, "_console_dpa_guard", None) is None:
        hub.state._console_dpa_guard = guard
    return guard


def guard_for_state(state):
    """Share the same registry with tenant creation and hub operations."""
    guard = getattr(state, "_console_dpa_guard", None)
    if guard is None:
        guard = ConsoleDpaGuard(Path(state.system_path).parent / "console-dpa-owners.json")
        state._console_dpa_guard = guard
    return guard


def check_tenant_creation(state, tenant):
    """Keep a deleted name reserved until its consoles have reconciled."""
    if state.tenant_key(tenant) is None and guard_for_state(state).deleting(tenant):
        raise ValueError("Tenant name is awaiting console reconciliation")
