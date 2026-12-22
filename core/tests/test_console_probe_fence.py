"""Durable fencing for Console-origin NetBox operations."""

import asyncio
import json
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from console_probe_fence import ConsoleProbeFence, ConsoleProbeFenceError


def _probe_fixture(tmp_path, monkeypatch):
    """Create a hub with a validated current port and isolated durable state."""
    import console_dpa_guard
    import console_probe_fence

    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    fence = ConsoleProbeFence(tmp_path / "outbox.json")
    fence.confirm_drain({})
    monkeypatch.setattr(console_probe_fence, "fence_for", lambda hub: fence)
    state = SimpleNamespace(get_spoke_tenant=lambda spoke: "shared")
    hub = SimpleNamespace(
        state=state, _console_dpa_guard=guard,
        _authorized_probe_tenant=AsyncMock(return_value="tenant"),
        request_response=AsyncMock(return_value={"status": "SUCCESS", "ports": [{
            "port_id": "port", "owner_revision": "r1", "tenant_id": "tenant",
            "device_ip": "10.0.0.1", "present": True, "transitioning": False}]}))
    return hub, guard, fence


@pytest.mark.asyncio
async def test_probe_journals_before_send_and_settles_after_success(tmp_path, monkeypatch):
    import console_probe_fence

    hub, _, fence = _probe_fixture(tmp_path, monkeypatch)
    op = await console_probe_fence.begin_probe(
        hub, "console", "port", "r1", "tenant", "10.0.0.1", "tenant", "netbox")
    assert fence.status()["inflight"][op]["port"] == "port"
    with pytest.raises(ConsoleProbeFenceError, match="drain"):
        fence.require_drained()
    await console_probe_fence.settle_probe(hub, op)
    fence.require_drained()


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [
    {"owner_revision": "old"}, {"tenant_id": "other"}, {"device_ip": "10.0.0.2"},
    {"present": False}, {"transitioning": True},
])
async def test_stale_probe_never_gets_a_write_marker(tmp_path, monkeypatch, change):
    import console_probe_fence

    hub, _, fence = _probe_fixture(tmp_path, monkeypatch)
    hub.request_response.return_value["ports"][0].update(change)
    with pytest.raises(ConsoleProbeFenceError, match="stale"):
        await console_probe_fence.begin_probe(
            hub, "console", "port", "r1", "tenant", "10.0.0.1", "tenant", "netbox")
    assert fence.status()["inflight"] == {}


@pytest.mark.asyncio
async def test_missing_inventory_tenant_cannot_match_empty_claim(tmp_path, monkeypatch):
    import console_probe_fence

    hub, _, fence = _probe_fixture(tmp_path, monkeypatch)
    hub.request_response.return_value["ports"][0].pop("tenant_id")
    with pytest.raises(ConsoleProbeFenceError, match="stale"):
        await console_probe_fence.begin_probe(
            hub, "console", "port", "r1", "", "10.0.0.1", "tenant", "netbox")
    assert fence.status()["inflight"] == {}


@pytest.mark.asyncio
async def test_cancelled_marker_write_finishes_before_releasing_guard(tmp_path, monkeypatch):
    import console_probe_fence

    hub, guard, fence = _probe_fixture(tmp_path, monkeypatch)
    started, release = threading.Event(), threading.Event()
    original = fence.begin

    def blocked_begin(*args):
        started.set()
        assert release.wait(5)
        return original(*args)

    monkeypatch.setattr(fence, "begin", blocked_begin)
    task = asyncio.create_task(console_probe_fence.begin_probe(
        hub, "console", "port", "r1", "tenant", "10.0.0.1", "tenant", "netbox"))
    assert await asyncio.to_thread(started.wait, 5)
    task.cancel()
    await asyncio.sleep(0)
    assert guard.lock.locked()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(fence.status()["inflight"]) == 1
    assert not guard.lock.locked()


@pytest.mark.asyncio
async def test_parent_change_during_journal_write_prevents_probe(tmp_path, monkeypatch):
    import console_probe_fence

    hub, _, fence = _probe_fixture(tmp_path, monkeypatch)
    owner = ["shared"]
    hub.state.get_spoke_tenant = lambda spoke: owner[0]
    started, release = threading.Event(), threading.Event()
    original = fence.begin

    def blocked_begin(*args):
        started.set()
        assert release.wait(5)
        return original(*args)

    monkeypatch.setattr(fence, "begin", blocked_begin)
    task = asyncio.create_task(console_probe_fence.begin_probe(
        hub, "console", "port", "r1", "tenant", "10.0.0.1", "tenant", "netbox"))
    assert await asyncio.to_thread(started.wait, 5)
    owner[0] = "other"
    release.set()
    with pytest.raises(ConsoleProbeFenceError, match="ownership changed"):
        await task
    assert fence.status()["inflight"] == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["success", "failure", "cancelled", "draining"])
async def test_probe_send_keeps_uncertain_writes_pending(tmp_path, monkeypatch, outcome):
    from hub_vnc_console import HubVncConsoleMixin

    hub, _, fence = _probe_fixture(tmp_path, monkeypatch)
    inventory = hub.request_response.return_value
    hub.state.get_tenant = lambda tenant: {"name": "Tenant", "netbox_tenant_slug": "tenant"}
    hub.get_spoke_by_type = lambda kind: "netbox"
    hub.is_draining = lambda spoke: outcome == "draining"
    hub._console_netbox_sync_enabled = lambda: True
    hub._console_netbox_sync_cfg = lambda: {}
    hub._record_console_sync_status = lambda *args: None

    async def request(spoke, command, payload, timeout):
        if command == "CONSOLE_RETURN_INVENTORY":
            return inventory
        assert command == "NETBOX_SYNC_DEVICES"
        assert len(fence.status()["inflight"]) == 1
        if outcome == "cancelled":
            raise asyncio.CancelledError
        if outcome == "failure":
            return {"status": "ERROR", "message": "reply lost"}
        return {"status": "SUCCESS", "pushed": 1, "errors": 0}

    hub.request_response = request
    probe = {"port_id": "port", "owner_revision": "r1", "tenant_id": "tenant",
             "vendor": "vendor", "identity": {"ip": "10.0.0.1", "hostname": "device"}}
    if outcome == "cancelled":
        with pytest.raises(asyncio.CancelledError):
            await HubVncConsoleMixin._handle_console_probe(hub, "console", probe)
    else:
        await HubVncConsoleMixin._handle_console_probe(hub, "console", probe)
    assert len(fence.status()["inflight"]) == (0 if outcome in ("success", "draining") else 1)


def test_new_outbox_requires_drain_and_survives_restart(tmp_path):
    """Pre-upgrade work and an unresolved send both prevent ownership changes."""
    path = tmp_path / "outbox.json"
    fence = ConsoleProbeFence(path)
    with pytest.raises(ConsoleProbeFenceError, match="drain"):
        fence.require_drained()
    fence.confirm_drain({})
    operation = fence.begin("console", "port", "", "tenant", "netbox")
    fence = ConsoleProbeFence(path)
    with pytest.raises(ConsoleProbeFenceError, match="drain"):
        fence.require_drained()
    assert fence.status()["inflight"][operation]["destination"] == "netbox"
    fence.settled(operation)
    ConsoleProbeFence(path).require_drained()


def test_confirmation_rejects_changed_outbox(tmp_path):
    """An operator cannot confirm a drain against an outdated snapshot."""
    fence = ConsoleProbeFence(tmp_path / "outbox.json")
    snapshot = fence.status()["inflight"]
    operation = fence.begin("console", "port", "revision", "tenant", "netbox")
    with pytest.raises(ConsoleProbeFenceError, match="changed"):
        fence.confirm_drain(snapshot)
    fence.confirm_drain(fence.status()["inflight"])
    fence.require_drained()
    with pytest.raises(ConsoleProbeFenceError, match="unknown"):
        fence.settled(operation)


def test_unresolved_probe_blocks_only_the_same_port(tmp_path):
    fence = ConsoleProbeFence(tmp_path / "outbox.json")
    first = fence.begin("console", "port", "r1", "tenant", "netbox")
    with pytest.raises(ConsoleProbeFenceError, match="unresolved"):
        fence.begin("console", "port", "r2", "other", "netbox")
    second = fence.begin("console", "other-port", "r1", "tenant", "netbox")
    fence.settled(first)
    third = fence.begin("console", "port", "r2", "other", "netbox")
    assert set(fence.status()["inflight"]) == {second, third}


def test_missing_or_restored_outbox_fails_closed(tmp_path):
    """A marker without a matching snapshot is never treated as a fresh outbox."""
    path = tmp_path / "outbox.json"
    fence = ConsoleProbeFence(path)
    fence.confirm_drain({})
    old = path.read_text()
    fence.begin("console", "port", "revision", "tenant", "netbox")
    path.write_text(old)
    with pytest.raises(ConsoleProbeFenceError, match="restored"):
        ConsoleProbeFence(path)
    path.unlink()
    with pytest.raises(ConsoleProbeFenceError, match="missing"):
        ConsoleProbeFence(path)


def test_invalid_outbox_fails_closed(tmp_path):
    """Malformed persisted operation details cannot be ignored."""
    path = tmp_path / "outbox.json"
    path.write_text(json.dumps({"version": 1, "revision": "r", "drained": True,
                                "inflight": {"op": {"console": "con"}}}))
    path.with_name(path.name + ".initialized").write_text("r")
    with pytest.raises(ConsoleProbeFenceError, match="invalid"):
        ConsoleProbeFence(path)


def test_outbox_write_failure_fails_closed(tmp_path, monkeypatch):
    """Uncertain persistence cannot be mistaken for a settled send."""
    import console_probe_fence

    fence = ConsoleProbeFence(tmp_path / "outbox.json")
    fence.confirm_drain({})

    def fail(_path, _blob):
        raise OSError("disk unavailable")

    monkeypatch.setattr(console_probe_fence, "_write_atomic", fail)
    with pytest.raises(ConsoleProbeFenceError, match="persistence"):
        fence.begin("console", "port", "revision", "tenant", "netbox")
    with pytest.raises(ConsoleProbeFenceError, match="persistence"):
        fence.require_drained()


@pytest.mark.asyncio
async def test_return_does_not_run_before_drain(tmp_path):
    """Unverified pre-upgrade work blocks the port return without contacting the spoke."""
    from types import SimpleNamespace
    import console_dpa_guard
    import console_return

    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    guard.begin_deletion("tenant", ["con"], {"tenant": []}, {"con": "shared"})
    hub = SimpleNamespace(_console_dpa_guard=guard, state=SimpleNamespace())
    with pytest.raises(ConsoleProbeFenceError, match="drain"):
        await console_return.reconcile_console(hub, "con")
    assert guard.pending_deletions("con") == ["tenant"]


@pytest.mark.asyncio
async def test_finalization_without_consoles_requires_drain(tmp_path):
    """Recovery must not delete a tenant just because no console is recorded."""
    from types import SimpleNamespace
    import console_dpa_guard
    import console_return

    guard = console_dpa_guard.ConsoleDpaGuard(tmp_path / "guard.json")
    guard.begin_deletion("tenant", [])
    state = SimpleNamespace(get_tenant=lambda _tenant: {"name": "Tenant"})
    hub = SimpleNamespace(_console_dpa_guard=guard, state=state)

    with pytest.raises(ConsoleProbeFenceError, match="drain"):
        await console_return.finalize_ready(hub)
    assert guard.ready_deletions() == ["tenant"]
