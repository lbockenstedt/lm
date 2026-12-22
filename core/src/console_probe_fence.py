"""Durable uncertainty tracking for Console-origin NetBox writes."""

import asyncio
import copy
import json
import uuid
from pathlib import Path

from api_token_store import _write_atomic


class ConsoleProbeFenceError(RuntimeError):
    """A Console-origin write cannot be proven complete."""


class ConsoleProbeFence:
    """Retain unresolved sends and require an explicit pre-upgrade drain."""

    def __init__(self, path):
        """Load the marker and outbox without treating a damaged copy as empty."""
        self.path = Path(path)
        self.marker = self.path.with_name(self.path.name + ".initialized")
        self._failed = False
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            if self.marker.exists():
                raise ConsoleProbeFenceError("Console probe outbox is missing")
            data = {"version": 1, "revision": None, "drained": False, "inflight": {}}
        except (OSError, ValueError) as exc:
            raise ConsoleProbeFenceError("Console probe outbox is unreadable") from exc
        else:
            try:
                marker = self.marker.read_text().strip()
            except OSError as exc:
                raise ConsoleProbeFenceError("Console probe outbox marker is unreadable") from exc
            if not isinstance(data, dict) or not marker or data.get("revision") != marker:
                raise ConsoleProbeFenceError("Console probe outbox was restored or changed")
        if (not isinstance(data, dict) or set(data) != {"version", "revision", "drained", "inflight"}
                or data["version"] != 1 or type(data["drained"]) is not bool
                or not isinstance(data["inflight"], dict)
                or (data["revision"] is not None
                    and (not isinstance(data["revision"], str) or not data["revision"]))
                or any(not isinstance(op, str) or not op or not isinstance(item, dict)
                       or set(item) != {"console", "port", "owner_revision", "tenant", "destination"}
                       or any(not isinstance(value, str) or (key != "owner_revision" and not value)
                              for key, value in item.items())
                       for op, item in data["inflight"].items())):
            raise ConsoleProbeFenceError("Console probe outbox is invalid")
        self._data = data

    def _check(self):
        """Fail closed after an uncertain outbox persistence failure."""
        if self._failed:
            raise ConsoleProbeFenceError("Console probe outbox persistence failed; restart and inspect")

    def _persist(self, data):
        """Persist the non-backup marker and matching snapshot before returning."""
        data["revision"] = uuid.uuid4().hex
        try:
            _write_atomic(str(self.marker), data["revision"])
            _write_atomic(str(self.path), json.dumps(data, sort_keys=True, ensure_ascii=True))
        except OSError as exc:
            self._failed = True
            raise ConsoleProbeFenceError("Console probe outbox persistence failed") from exc
        self._data = data

    def begin(self, console, port, owner_revision, tenant, destination):
        """Record a write before it is sent, including its original destination."""
        self._check()
        item = {"console": console, "port": port, "owner_revision": owner_revision,
                "tenant": tenant, "destination": destination}
        if any(not isinstance(value, str) or (key != "owner_revision" and not value)
               for key, value in item.items()):
            raise ConsoleProbeFenceError("Console probe identity is incomplete")
        if any(existing["console"] == console and existing["port"] == port
               for existing in self._data["inflight"].values()):
            raise ConsoleProbeFenceError("A previous Console probe for this port is unresolved")
        operation = uuid.uuid4().hex
        data = copy.deepcopy(self._data)
        data["inflight"][operation] = item
        self._persist(data)
        return operation

    def settled(self, operation):
        """Remove an outbox entry only after a conclusive successful reply."""
        self._check()
        data = copy.deepcopy(self._data)
        if operation not in data["inflight"]:
            raise ConsoleProbeFenceError("Console probe operation is unknown")
        del data["inflight"][operation]
        self._persist(data)

    def require_drained(self):
        """Block ownership changes if pre-upgrade or in-flight writes are uncertain."""
        self._check()
        if not self._data["drained"] or self._data["inflight"]:
            raise ConsoleProbeFenceError("Console probe writes require an administrator-confirmed drain")

    def confirm_drain(self, expected):
        """Record a verified end-to-end drain of exactly the listed unresolved sends."""
        self._check()
        if not isinstance(expected, dict) or expected != self._data["inflight"]:
            raise ConsoleProbeFenceError("Console probe outbox changed; inspect it again")
        data = copy.deepcopy(self._data)
        data["inflight"] = {}
        data["drained"] = True
        self._persist(data)

    def status(self):
        """Return a detached view for an administrator to inspect before a drain."""
        self._check()
        return copy.deepcopy({"drained": self._data["drained"], "inflight": self._data["inflight"]})


def fence_for(hub):
    """Share one outbox with all Console ownership operations on this hub."""
    import console_dpa_guard

    fence = getattr(hub, "_console_probe_fence", None)
    if fence is None:
        guard = console_dpa_guard.guard_for(hub)
        fence = ConsoleProbeFence(guard.path.with_name("console-probe-outbox.json"))
        hub._console_probe_fence = fence
    return fence


async def _durable_call(fn, *args):
    """Wait for an already-started disk write even when its caller is cancelled."""
    task = asyncio.create_task(asyncio.to_thread(fn, *args))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue
        task.result()
        raise


async def begin_probe(hub, spoke, port, revision, claimed, ip, tenant, destination):
    """Validate current port ownership and journal a send before it can start."""
    import access
    import console_dpa_guard
    from console_return import _reply

    if not all(isinstance(value, str) for value in (spoke, port, revision, claimed, ip, tenant, destination)):
        raise ConsoleProbeFenceError("Console probe identity is invalid")
    if not spoke or not port or not tenant or not destination:
        raise ConsoleProbeFenceError("Console probe identity is incomplete")
    guard = console_dpa_guard.guard_for(hub)
    primary = getattr(hub, "_primary_key", None)
    canonical = primary(spoke) if callable(primary) else spoke
    async with guard.lock:
        if guard.has_pending_console(canonical) or guard.deleting(tenant):
            raise ConsoleProbeFenceError("Console tenant return is pending")
        parent = hub.state.get_spoke_tenant(spoke)
        inventory = _reply(await hub.request_response(spoke, "CONSOLE_RETURN_INVENTORY", {}, timeout=60.0))
        ports = inventory.get("ports")
        matches = [row for row in ports if isinstance(row, dict) and row.get("port_id") == port] \
            if isinstance(ports, list) else []
        if (len(matches) != 1 or not isinstance(matches[0].get("tenant_id"), str)
                or matches[0].get("owner_revision") != revision
                or not access.same_tenant(matches[0].get("tenant_id"), claimed)
                or matches[0].get("device_ip") != ip
                or matches[0].get("present") is not True
                or matches[0].get("transitioning") is not False
                or not access.same_tenant(parent, hub.state.get_spoke_tenant(spoke))):
            raise ConsoleProbeFenceError("Console probe ownership is stale or unavailable")
        authorized = await hub._authorized_probe_tenant(spoke, claimed, ip)
        if (not access.same_tenant(authorized, tenant)
                or not access.same_tenant(parent, hub.state.get_spoke_tenant(spoke))
                or guard.has_pending_console(canonical) or guard.deleting(tenant)):
            raise ConsoleProbeFenceError("Console probe ownership changed")
        fence = await _durable_call(fence_for, hub)
        operation = await _durable_call(fence.begin, canonical, port, revision, tenant, destination)
        if (not access.same_tenant(parent, hub.state.get_spoke_tenant(spoke))
                or guard.has_pending_console(canonical) or guard.deleting(tenant)):
            await _durable_call(fence.settled, operation)
            raise ConsoleProbeFenceError("Console probe ownership changed")
        return operation


async def settle_probe(hub, operation):
    """Settle a conclusively completed send under the ownership lock."""
    import console_dpa_guard

    guard = console_dpa_guard.guard_for(hub)
    async with guard.lock:
        fence = await _durable_call(fence_for, hub)
        await _durable_call(fence.settled, operation)


async def probe_status(hub):
    """Report unresolved sends without exposing them to non-administrators."""
    import console_dpa_guard

    guard = console_dpa_guard.guard_for(hub)
    async with guard.lock:
        fence = await _durable_call(fence_for, hub)
        status = fence.status()
        return {"drained": status["drained"], "pending": len(status["inflight"])}
