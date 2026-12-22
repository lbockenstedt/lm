"""Reconciliation of journaled shared-console tenant returns."""

import asyncio
import threading
from types import SimpleNamespace

import pytest

import console_dpa_guard
import console_probe_fence
import console_return


@pytest.fixture(autouse=True)
def drained_probe_fence(tmp_path, monkeypatch):
    """Keep these reconciliation tests focused on console return behavior."""
    fence = console_probe_fence.ConsoleProbeFence(tmp_path / "outbox.json")
    fence.confirm_drain({})
    monkeypatch.setattr(console_probe_fence, "fence_for", lambda _hub: fence)


@pytest.mark.asyncio
async def test_prepare_reserves_console_during_prefix_lookup(tmp_path, monkeypatch):
    """Parent and identity changes are fenced before the first awaited lookup."""
    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    entered, resume = asyncio.Event(), asyncio.Event()

    async def networks(_hub, require_complete):
        assert require_complete
        entered.set()
        await resume.wait()
        return {"tenant-a": [], "shared": []}

    monkeypatch.setattr(console_return.access, "_tenant_networks", networks)
    state = SimpleNamespace(
        system_state={"module_metadata": {"alias": {"module_type": "console"}}},
        get_spoke_tenant=lambda _sid: "shared",
    )
    hub = SimpleNamespace(state=state, _primary_key=lambda _sid: "canonical")
    task = asyncio.create_task(console_return.prepare_deletion(hub, "tenant-a", guard))
    await entered.wait()
    assert guard.has_pending_console("alias")
    assert guard.has_pending_console("canonical")
    resume.set()
    await task
    assert guard.has_pending_console("canonical")
    assert not guard.has_pending_console("alias")


@pytest.mark.asyncio
async def test_cancelled_prepare_keeps_reservation_until_journal_write_finishes(tmp_path, monkeypatch):
    """Cancellation cannot release the identity while the journal thread is writing."""
    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    started, resume = threading.Event(), threading.Event()
    original = guard.begin_deletion

    def blocked_write(*args):
        started.set()
        assert resume.wait(5)
        original(*args)

    async def networks(_hub, require_complete):
        return {"tenant-a": [], "shared": []}

    monkeypatch.setattr(guard, "begin_deletion", blocked_write)
    monkeypatch.setattr(console_return.access, "_tenant_networks", networks)
    state = SimpleNamespace(
        system_state={"module_metadata": {"con": {"module_type": "console"}}},
        get_spoke_tenant=lambda _sid: "shared",
    )
    task = asyncio.create_task(console_return.prepare_deletion(SimpleNamespace(state=state), "tenant-a", guard))
    assert await asyncio.to_thread(started.wait, 5)
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()
    await asyncio.sleep(0)
    try:
        assert guard.has_pending_console("con")
    finally:
        resume.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert guard.has_pending_console("con")


@pytest.mark.asyncio
async def test_prepare_rejects_console_added_during_prefix_lookup(tmp_path, monkeypatch):
    """A newly registered console cannot be omitted from an accepted intent."""
    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    state = SimpleNamespace(
        system_state={"module_metadata": {"con": {"module_type": "console"}}},
        get_spoke_tenant=lambda _sid: "shared",
    )

    async def networks(_hub, require_complete):
        state.system_state["module_metadata"]["new"] = {"module_type": "console"}
        return {"tenant-a": [], "shared": []}

    monkeypatch.setattr(console_return.access, "_tenant_networks", networks)
    with pytest.raises(console_dpa_guard.ConsoleDpaGuardError, match="inventory"):
        await console_return.prepare_deletion(SimpleNamespace(state=state), "tenant-a", guard)
    assert not guard.deleting("tenant-a")


def test_reconcile_reuses_plan_after_lost_reply(tmp_path, monkeypatch):
    """A lost spoke reply must not create a new operation or forget the tenant."""
    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    guard.begin_deletion("tenant-a", ["con"], {"tenant-a": ["192.0.2.0/24"]}, {"con": "shared"})
    async def networks(_hub, require_complete):
        return {"tenant-a": ["192.0.2.0/24"]}
    monkeypatch.setattr(console_return.access, "_tenant_networks", networks)
    port = {"port_id": "p1", "tenant_id": "tenant-a", "owner_revision": "old",
            "device_ip": "192.0.2.1", "hardware": "usb-1", "present": True, "transitioning": False}
    commands = []

    class Hub:
        """Return one inventory and simulate a lost response after completion."""
        state = SimpleNamespace(get_spoke_tenant=lambda _sid: "shared")
        _console_dpa_guard = guard

        async def request_response(self, sid, command, payload, timeout):
            commands.append((command, payload))
            if command == "CONSOLE_RETURN_INVENTORY":
                return {"status": "SUCCESS", "ports": [port]}
            if command == "CONSOLE_GET_DPA":
                return {"status": "SUCCESS", "scoped": {"generation": 1, "pool_tenant": "shared"}}
            if sum(cmd == "CONSOLE_RETURN_TENANT_TO_POOL" for cmd, _ in commands) == 1:
                raise TimeoutError("response lost")
            return {"status": "SUCCESS", "scoped": {
                "pending_return": False, "phase": "active", "pool_tenant": "shared", "bindings": {}}}

    hub = Hub()
    with pytest.raises(TimeoutError):
        asyncio.run(console_return.reconcile_console(hub, "con"))
    assert guard.pending_deletions("con") == ["tenant-a"]
    saved = guard.deletion_context("con", "tenant-a")["plan"]
    asyncio.run(console_return.reconcile_console(hub, "con"))
    calls = [payload for command, payload in commands if command == "CONSOLE_RETURN_TENANT_TO_POOL"]
    assert len(calls) == 2 and calls[0]["operation"] == calls[1]["operation"] == saved["operation"]
    assert calls[0]["ports"] == calls[1]["ports"] == saved["ports"]
    assert sum(command == "CONSOLE_RETURN_INVENTORY" for command, _ in commands) == 1
    assert guard.ready_deletions() == ["tenant-a"]


def test_reconcile_does_not_acknowledge_unconfirmed_return(tmp_path, monkeypatch):
    """An incomplete spoke result leaves the tenant and its operation pending."""
    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    guard.begin_deletion("tenant-a", ["con"], {"tenant-a": []}, {"con": "shared"})
    async def networks(_hub, require_complete):
        return {"tenant-a": []}
    monkeypatch.setattr(console_return.access, "_tenant_networks", networks)

    class Hub:
        """Return a success envelope without confirming the return."""
        state = SimpleNamespace(get_spoke_tenant=lambda _sid: "shared")
        _console_dpa_guard = guard

        async def request_response(self, sid, command, payload, timeout):
            if command == "CONSOLE_RETURN_INVENTORY":
                return {"status": "SUCCESS", "ports": []}
            if command == "CONSOLE_GET_DPA":
                return {"status": "SUCCESS", "scoped": {"generation": 1, "pool_tenant": "shared"}}
            return {"status": "SUCCESS", "scoped": {"pending_return": True}}

    with pytest.raises(console_dpa_guard.ConsoleDpaGuardError, match="did not confirm"):
        asyncio.run(console_return.reconcile_console(Hub(), "con"))
    assert guard.pending_deletions("con") == ["tenant-a"]


def test_legacy_console_cannot_confirm_return(tmp_path, monkeypatch):
    """An old console stays pending until it supports the return protocol."""
    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    guard.begin_deletion("tenant-a", ["con"], {"tenant-a": []}, {"con": "shared"})
    async def networks(_hub, require_complete):
        return {"tenant-a": []}
    monkeypatch.setattr(console_return.access, "_tenant_networks", networks)

    class Hub:
        """A console predating the return commands."""
        state = SimpleNamespace(get_spoke_tenant=lambda _sid: "shared")
        _console_dpa_guard = guard

        async def request_response(self, sid, command, payload, timeout):
            return {"status": "ERROR", "message": "Unknown command"}

    with pytest.raises(console_dpa_guard.ConsoleDpaGuardError, match="failed"):
        asyncio.run(console_return.reconcile_console(Hub(), "con"))
    assert guard.pending_deletions("con") == ["tenant-a"]
    assert guard.ready_deletions() == []


def test_changed_prefixes_stop_return_before_contacting_console(tmp_path, monkeypatch):
    """A stale subnet snapshot must not reassign an inferred device."""
    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    guard.begin_deletion("tenant-a", ["con"], {"tenant-a": ["192.0.2.0/24"]}, {"con": "shared"})

    async def networks(_hub, require_complete):
        return {"tenant-a": ["198.51.100.0/24"]}

    class Hub:
        """A console that must not receive the stale plan."""
        state = SimpleNamespace(get_spoke_tenant=lambda _sid: "shared")
        _console_dpa_guard = guard

        async def request_response(self, sid, command, payload, timeout):
            pytest.fail("stale subnet evidence reached the console")

    monkeypatch.setattr(console_return.access, "_tenant_networks", networks)
    with pytest.raises(console_dpa_guard.ConsoleDpaGuardError, match="prefixes changed"):
        asyncio.run(console_return.reconcile_console(Hub(), "con"))
    assert guard.pending_deletions("con") == ["tenant-a"]


def test_reconcile_unscoped_console_only_after_legacy_dpa_is_disabled(tmp_path, monkeypatch):
    """Unscoped consoles can return ownership without enabling legacy DPA."""
    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    guard.begin_deletion("tenant-a", ["con"], {"tenant-a": []}, {"con": "shared"})
    async def networks(_hub, require_complete):
        return {"tenant-a": []}
    monkeypatch.setattr(console_return.access, "_tenant_networks", networks)
    calls = []

    class Hub:
        """Report an unscoped console and an explicit disabled-DPA completion."""
        state = SimpleNamespace(get_spoke_tenant=lambda _sid: "shared")
        _console_dpa_guard = guard

        async def request_response(self, sid, command, payload, timeout):
            calls.append((command, payload))
            if command == "CONSOLE_RETURN_INVENTORY":
                return {"status": "SUCCESS", "ports": []}
            if command == "CONSOLE_GET_DPA":
                return {"status": "SUCCESS", "scoped": None}
            return {"status": "SUCCESS", "scoped": None,
                    "return_complete": True, "config": {"enabled": False}}

    asyncio.run(console_return.reconcile_console(Hub(), "con"))
    assert calls[-1][1]["expected_generation"] is None
    assert guard.ready_deletions() == ["tenant-a"]


@pytest.mark.parametrize("tenant_still_exists", [True, False])
def test_recover_prepared_deletion(tmp_path, tenant_still_exists):
    """Keep accepted deletion intents across restart, even if the tenant is absent."""
    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    guard.begin_deletion("tenant-a", ["con"], {"tenant-a": []}, {"con": "shared"})
    saves = []

    class State:
        """Minimal tenant state for recovery."""
        tenant_state = {"tenants": {"tenant-a": {}} if tenant_still_exists else {}}

        async def save_state_now(self):
            saves.append(True)

    hub = SimpleNamespace(state=State(), _console_dpa_guard=guard)
    asyncio.run(console_return.recover_prepared(hub))
    assert saves == []
    assert guard.pending_deletions("con") == ["tenant-a"]
    assert guard.deleting("tenant-a")
