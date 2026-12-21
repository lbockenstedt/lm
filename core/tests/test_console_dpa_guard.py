"""Durable conservative ownership records for shared-console DPA."""

import json

import pytest

from console_dpa_guard import ConsoleDpaGuard, ConsoleDpaGuardError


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
