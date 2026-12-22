"""Durable conservative ownership records for shared-console DPA."""

import json

import pytest

from console_dpa_guard import ConsoleDpaGuard, ConsoleDpaGuardError, plan_return_ports


def _port(pid, owner="", ip="", hardware="hw", present=True):
    """Build a console inventory entry for ownership planning."""
    return {"port_id": pid, "tenant_id": owner, "owner_revision": "old-" + pid,
            "device_ip": ip, "hardware": hardware, "present": present, "transitioning": False}


def test_return_plan_covers_explicit_and_subnet_ports():
    """Move the deleted tenant's explicit and unique subnet-visible ports only."""
    ports = [_port("explicit", "a", hardware="hw1"),
             _port("inferred", "shared", "192.0.2.10", "hw2"),
             _port("other", "b", "192.0.2.11", "hw3"),
             _port("unrelated", "", "198.51.100.10", "hw4")]
    prefixes = {"a": ["192.0.2.0/24"], "b": ["203.0.113.0/24"]}
    plan = plan_return_ports("a", "shared", ports, prefixes)
    assert set(plan) == {"explicit", "inferred"}
    assert plan["explicit"]["owner"] == "a"
    assert plan["inferred"]["owner"] == "shared"
    assert plan["inferred"]["device_ip"] == "192.0.2.10"


def test_return_plan_rejects_overlap_and_missing_assigned_hardware():
    """Do not guess a subnet owner or silently omit an offline assigned port."""
    with pytest.raises(ConsoleDpaGuardError, match="overlapping"):
        plan_return_ports("a", "shared", [_port("p", "", "192.0.2.1")],
                          {"a": ["192.0.2.0/24"], "b": ["192.0.2.0/25"]})
    with pytest.raises(ConsoleDpaGuardError, match="missing"):
        plan_return_ports("a", "shared", [_port("p", "a", present=False)], {"a": []})


def test_guard_keeps_possible_owners_until_fenced(tmp_path):
    """Pending and confirmed owners survive hub restart until explicitly removed."""
    path = tmp_path / "owners.json"
    guard = ConsoleDpaGuard(path)
    guard.remember("console-1", "tenant-a")
    guard.remember("console-1", "tenant-b")
    guard.remember("console-1", "tenant-a")
    guard.remember("console-2", "tenant-a")
    restarted = ConsoleDpaGuard(path)
    assert restarted.consoles("tenant-a") == ["console-1", "console-2"]
    restarted.forget("console-1", "tenant-a")
    assert ConsoleDpaGuard(path).tenants("console-1") == ["tenant-b"]
    assert ConsoleDpaGuard(path).consoles("tenant-a") == ["console-2"]


def test_deletion_journal_survives_restart_until_every_console_confirms(tmp_path):
    """Keep the deleted name reserved until the last console has fenced it."""
    path = tmp_path / "owners.json"
    guard = ConsoleDpaGuard(path)
    guard.remember("console-1", "tenant-a")
    guard.begin_deletion("tenant-a", ["console-2", "console-1", "console-1"])
    guard = ConsoleDpaGuard(path)
    assert guard.deleting(" TENANT-A ")
    assert guard.pending_deletions("console-1") == ["tenant-a"]
    with pytest.raises(ConsoleDpaGuardError):
        guard.commit_deletion("tenant-a")
    guard.acknowledge_deletion("console-1", "tenant-a")
    guard = ConsoleDpaGuard(path)
    assert guard.consoles("tenant-a") == []
    assert guard.pending_deletions("console-2") == ["tenant-a"]
    assert guard.deleting("tenant-a")
    guard.acknowledge_deletion("console-2", "tenant-a")
    guard = ConsoleDpaGuard(path)
    assert guard.ready_deletions() == ["tenant-a"]
    guard.commit_deletion("tenant-a")
    assert not ConsoleDpaGuard(path).deleting("tenant-a")


def test_deletion_journal_preserves_return_evidence_and_plan(tmp_path):
    """Keep subnet context and the exact operation across a lost reply and restart."""
    path = tmp_path / "owners.json"
    guard = ConsoleDpaGuard(path)
    prefixes = {"tenant-a": ["192.0.2.0/24"], "tenant-b": ["198.51.100.0/24"]}
    guard.begin_deletion("tenant-a", ["con"], prefixes, {"con": "shared"})
    ports = plan_return_ports("tenant-a", "shared", [_port("p", "tenant-a")], prefixes)
    guard.record_return_plan("con", "tenant-a", "operation-1", ports)
    guard = ConsoleDpaGuard(path)
    context = guard.deletion_context("con", "tenant-a")
    assert context == {"prefixes": prefixes, "pool": "shared",
                       "plan": {"operation": "operation-1", "ports": ports}}
    guard.record_return_plan("con", "tenant-a", "operation-1", ports)
    with pytest.raises(ConsoleDpaGuardError, match="already exists"):
        guard.record_return_plan("con", "tenant-a", "operation-2", ports)
    guard.acknowledge_deletion("con", "tenant-a")
    guard = ConsoleDpaGuard(path)
    assert guard.ready_deletions() == ["tenant-a"]
    assert guard.has_pending_console("con")
    guard.commit_deletion("tenant-a")


def test_deletion_journal_rejects_bad_snapshot_before_writing(tmp_path):
    """Do not persist invalid evidence that could misattribute a device."""
    path = tmp_path / "owners.json"
    guard = ConsoleDpaGuard(path)
    with pytest.raises(ConsoleDpaGuardError):
        guard.begin_deletion("tenant-a", ["con"], {"tenant-a": ["bad"]}, {"con": "shared"})
    assert not path.exists()


def test_guard_loads_previous_registry_format(tmp_path):
    """An existing version-2 registry gains a journal without losing owners."""
    path = tmp_path / "owners.json"
    path.write_text(json.dumps({"version": 2, "revision": "old", "owners": {"con": ["a"]}}))
    path.with_name(path.name + ".initialized").write_text("old")
    guard = ConsoleDpaGuard(path)
    guard.begin_deletion("a", ["con"])
    assert ConsoleDpaGuard(path).pending_deletions("con") == ["a"]


def test_deletion_journal_failure_blocks_further_operations(monkeypatch, tmp_path):
    """An uncertain journal write never permits a tenant name to be reused."""
    guard = ConsoleDpaGuard(tmp_path / "owners.json")

    def fail(_data):
        raise OSError("disk unavailable")

    monkeypatch.setattr(guard, "_write", fail)
    with pytest.raises(OSError):
        guard.begin_deletion("tenant-a", ["con"])
    with pytest.raises(ConsoleDpaGuardError):
        guard.deleting("tenant-a")
    with pytest.raises(ConsoleDpaGuardError):
        guard.pending_deletions("con")


def test_deletion_reservation_covers_the_journal_write(tmp_path):
    """A concurrent creator cannot reuse the name while persistence is in flight."""
    guard = ConsoleDpaGuard(tmp_path / "owners.json")
    guard.reserve_deletion("tenant-a")
    assert guard.deleting(" TENANT-A ")
    with pytest.raises(ConsoleDpaGuardError):
        guard.reserve_deletion("TENANT-A")
    guard.begin_deletion("tenant-a", ["con"])
    guard.release_deletion("tenant-a")
    assert guard.deleting("tenant-a")


@pytest.mark.parametrize("entry", [
    {"deleted": "yes", "consoles": ["con"]},
    {"deleted": True, "consoles": ["con", "con"]},
    {"deleted": True, "consoles": [None]},
    {"deleted": True},
])
def test_invalid_deletion_journal_fails_closed(tmp_path, entry):
    """Malformed pending work cannot be mistaken for an empty journal."""
    path = tmp_path / "owners.json"
    path.write_text(json.dumps({"version": 3, "revision": "r", "owners": {},
                                "deletions": {"tenant-a": entry}}))
    path.with_name(path.name + ".initialized").write_text("r")
    with pytest.raises(ConsoleDpaGuardError):
        ConsoleDpaGuard(path)


@pytest.mark.parametrize("data", ["invalid", "{}", json.dumps({"version": 1, "owners": {"x": [None]}})])
def test_guard_rejects_corruption_instead_of_forgetting_owners(tmp_path, data):
    path = tmp_path / "owners.json"
    path.write_text(data)
    with pytest.raises(ConsoleDpaGuardError):
        ConsoleDpaGuard(path)


def test_guard_blocks_all_operations_after_a_write_failure(monkeypatch, tmp_path):
    guard = ConsoleDpaGuard(tmp_path / "owners.json")

    def fail(_data):
        raise OSError("disk unavailable")

    monkeypatch.setattr(guard, "_write", fail)
    with pytest.raises(OSError):
        guard.remember("console-1", "tenant-a")
    with pytest.raises(ConsoleDpaGuardError):
        guard.tenants("console-1")
    with pytest.raises(ConsoleDpaGuardError):
        guard.consoles("tenant-a")
    with pytest.raises(ConsoleDpaGuardError):
        guard.remember("console-1", "tenant-a")


def test_missing_registry_after_initialization_fails_closed(tmp_path):
    path = tmp_path / "owners.json"
    guard = ConsoleDpaGuard(path)
    guard.remember("console-1", "tenant-a")
    path.unlink()
    with pytest.raises(ConsoleDpaGuardError, match="missing"):
        ConsoleDpaGuard(path)


def test_restoring_an_older_registry_cannot_forget_a_binding(tmp_path):
    """A backup copy cannot override a newer marker on the same hub."""
    path = tmp_path / "owners.json"
    guard = ConsoleDpaGuard(path)
    guard.remember("console-1", "tenant-a")
    old_backup = path.read_bytes()
    guard.remember("console-1", "tenant-b")
    path.write_bytes(old_backup)
    with pytest.raises(ConsoleDpaGuardError, match="restored"):
        ConsoleDpaGuard(path)


def test_partial_marker_update_rejects_the_previous_registry(monkeypatch, tmp_path):
    """An interrupted update never turns an older file into an authoritative one."""
    import console_dpa_guard
    path = tmp_path / "owners.json"
    guard = ConsoleDpaGuard(path)
    guard.remember("console-1", "tenant-a")
    real_replace = console_dpa_guard.os.replace

    def fail_registry(source, destination):
        if destination == path:
            raise OSError("registry replace failed")
        real_replace(source, destination)

    monkeypatch.setattr(console_dpa_guard.os, "replace", fail_registry)
    with pytest.raises(OSError):
        guard.remember("console-1", "tenant-b")
    with pytest.raises(ConsoleDpaGuardError, match="restored"):
        ConsoleDpaGuard(path)


def test_post_replace_sync_failure_cannot_enable_unrecorded_bind(monkeypatch, tmp_path):
    import console_dpa_guard
    path = tmp_path / "owners.json"
    guard = ConsoleDpaGuard(path)
    real_fsync = console_dpa_guard.os.fsync
    calls = 0

    def fail_last_sync(fd):
        nonlocal calls
        calls += 1
        if calls == 4:
            raise OSError("directory sync failed")
        real_fsync(fd)

    monkeypatch.setattr(console_dpa_guard.os, "fsync", fail_last_sync)
    with pytest.raises(OSError):
        guard.remember("console-1", "tenant-a")
    with pytest.raises(ConsoleDpaGuardError):
        guard.remember("console-1", "tenant-a")
    with pytest.raises(ConsoleDpaGuardError):
        guard.consoles("tenant-a")
    assert ConsoleDpaGuard(path).consoles("tenant-a") == ["console-1"]
