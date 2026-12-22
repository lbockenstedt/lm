"""Durable fencing for Console-origin NetBox operations."""

import json

import pytest

from console_probe_fence import ConsoleProbeFence, ConsoleProbeFenceError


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
