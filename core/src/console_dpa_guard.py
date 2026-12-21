"""Durable hub-side ownership guard for shared-console DPA."""

import asyncio
import copy
import json
import os
import tempfile
import uuid
from pathlib import Path


class ConsoleDpaGuardError(RuntimeError):
    """The shared DPA ownership registry cannot be read or changed safely."""


class ConsoleDpaGuard:
    """Track every tenant which may have a scoped DPA binding on a console."""

    def __init__(self, path):
        """Load the registry without treating corrupt data as an empty registry."""
        self.path = Path(path)
        self.marker = self.path.with_name(self.path.name + ".initialized")
        self.lock = asyncio.Lock()
        self._pending = set()
        self._failed = False
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            if self.marker.exists():
                raise ConsoleDpaGuardError("Shared DPA ownership registry is missing")
            data = {"version": 2, "revision": None, "owners": {}}
        except (OSError, ValueError) as exc:
            raise ConsoleDpaGuardError("Shared DPA ownership registry is unreadable") from exc
        else:
            try:
                marker = self.marker.read_text().strip()
            except OSError as exc:
                raise ConsoleDpaGuardError("Shared DPA ownership marker is unreadable") from exc
            if not isinstance(data, dict) or not marker or data.get("revision") != marker:
                raise ConsoleDpaGuardError("Shared DPA ownership registry was restored or changed")
        if (not isinstance(data, dict) or set(data) != {"version", "revision", "owners"}
                or data["version"] != 2 or not isinstance(data["owners"], dict)
                or (data["revision"] is not None
                    and (not isinstance(data["revision"], str) or not data["revision"]))
                or any(not isinstance(sid, str) or not sid
                       or not isinstance(tenants, list)
                       or any(not isinstance(tenant, str) or not tenant for tenant in tenants)
                       or len(tenants) != len(set(tenants))
                       for sid, tenants in data["owners"].items())):
            raise ConsoleDpaGuardError("Shared DPA ownership registry is invalid")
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


def guard_for(hub):
    """Get the hub's one registry and serialization lock."""
    guard = getattr(hub, "_console_dpa_guard", None)
    if guard is None:
        guard = ConsoleDpaGuard(Path(hub.state.system_path).parent / "console-dpa-owners.json")
        hub._console_dpa_guard = guard
    return guard
