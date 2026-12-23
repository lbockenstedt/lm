"""Fence preparation tests; no runtime or publication authorization is implied."""

import copy
import multiprocessing

import pytest

from dev_environment_store import DevelopmentEnvironmentStore
from developer.offline_fence_migration import (
    FenceMigrationError,
    FenceMigrationUncertain,
    OfflineFenceMigration,
)


def _migrate_in_process(directory, start, results):
    """Run a separate cooperative writer against the same private store."""
    store = DevelopmentEnvironmentStore(directory)
    if not start.wait(10):
        results.put((False, "start timeout", None))
        return
    try:
        changed = OfflineFenceMigration(store, enabled=True).prepare()
        results.put((True, changed, store.list()))
    except Exception as exc:
        results.put((False, type(exc).__name__, None))


def _create_stopped(store, actor, key):
    """Create a terminal record without asserting external containment."""
    record, _ = store.create(actor, key, "existing", "dev")
    store.set_desired(record["id"], "stopped", actor)
    store.record_observed(record["id"], 2, 0, "stopped")
    return record


@pytest.mark.parametrize("enabled", [False, None, 1, "true"])
def test_default_disabled_before_store_access(enabled):
    with pytest.raises(FenceMigrationError, match="disabled"):
        OfflineFenceMigration(None, enabled=enabled)


def test_preparation_preserves_fields_and_is_idempotent(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    first = _create_stopped(store, "alice", "one")
    second = _create_stopped(store, "bob", "two")
    with store._locked():
        original = store._read()
        original["environments"][first["id"]]["future_field"] = {"keep": [1, 2]}
        store._write(original)
    migration = OfflineFenceMigration(store, enabled=True)
    assert migration.prepare() == 2
    with store._locked():
        migrated = store._read()
    for identifier in (first["id"], second["id"]):
        record = migrated["environments"][identifier]
        assert len(record["incarnation"]) == len(record["policy_revision"]) == 32
        without_fence = copy.deepcopy(record)
        without_fence.pop("incarnation")
        without_fence.pop("policy_revision")
        assert without_fence == original["environments"][identifier]
    assert migrated["environments"][first["id"]]["incarnation"] != (
        migrated["environments"][second["id"]]["incarnation"]
    )
    assert migration.prepare() == 0
    with store._locked():
        assert store._read() == migrated


@pytest.mark.parametrize("damage", ["partial", "invalid", "generation", "id", "version", "request"])
def test_any_invalid_record_rejects_all_without_write(tmp_path, damage):
    store = DevelopmentEnvironmentStore(tmp_path)
    first = _create_stopped(store, "alice", "one")
    second = _create_stopped(store, "bob", "two")
    with store._locked():
        data = store._read()
        record = data["environments"][second["id"]]
        if damage == "partial":
            record["incarnation"] = "a" * 32
        elif damage == "invalid":
            record.update(incarnation="a" * 32, policy_revision="bad space")
        elif damage == "generation":
            record["generation"] = True
        elif damage == "id":
            record["id"] = first["id"]
        elif damage == "version":
            del record["observation_version"]
        else:
            record["request"] = None
        store._write(data)
    before = (tmp_path / "environments.json").read_bytes()
    with pytest.raises(FenceMigrationError):
        OfflineFenceMigration(store, enabled=True).prepare()
    assert (tmp_path / "environments.json").read_bytes() == before


def test_uncertain_write_poisoned_for_instance(tmp_path, monkeypatch):
    store = DevelopmentEnvironmentStore(tmp_path)
    _create_stopped(store, "alice", "one")
    write = store._write

    def ambiguous(data):
        write(data)
        raise OSError("simulated failure after replace")

    monkeypatch.setattr(store, "_write", ambiguous)
    migration = OfflineFenceMigration(store, enabled=True)
    with pytest.raises(FenceMigrationUncertain):
        migration.prepare()
    with pytest.raises(FenceMigrationUncertain):
        migration.prepare()


@pytest.mark.skipif("fork" not in multiprocessing.get_all_start_methods(), reason="Unix flock required")
def test_cooperating_processes_preserve_one_fence(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    _create_stopped(store, "alice", "one")
    context = multiprocessing.get_context("fork")
    start, results = context.Event(), context.Queue()
    processes = [
        context.Process(target=_migrate_in_process, args=(str(tmp_path), start, results))
        for _ in range(2)
    ]
    for process in processes:
        process.start()
    start.set()
    try:
        values = [results.get(timeout=10) for _ in processes]
        for process in processes:
            process.join(10)
            assert process.exitcode == 0
        assert all(ok for ok, _, _ in values), values
        assert sorted(changed for _, changed, _ in values) == [0, 1]
        assert values[0][2] == values[1][2]
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join()
        results.close()


@pytest.mark.parametrize("observed", ["queued", "ready"])
def test_running_records_are_not_assigned_a_new_incarnation(tmp_path, observed):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "one", "existing", "dev")
    if observed == "ready":
        store.record_observed(
            record["id"], 1, 0, "ready", requested_sha="a" * 40, running_sha="a" * 40,
        )
    before = (tmp_path / "environments.json").read_bytes()
    with pytest.raises(FenceMigrationError):
        OfflineFenceMigration(store, enabled=True).prepare()
    assert (tmp_path / "environments.json").read_bytes() == before


@pytest.mark.parametrize("state", ["started", "dispatching"])
def test_inflight_branch_creation_prevents_migration(tmp_path, state):
    store = DevelopmentEnvironmentStore(tmp_path)
    record = _create_stopped(store, "alice", "one")
    with store._locked():
        data = store._read()
        data["environments"][record["id"]]["branch_creation"] = {"state": state}
        store._write(data)
    before = (tmp_path / "environments.json").read_bytes()
    with pytest.raises(FenceMigrationError):
        OfflineFenceMigration(store, enabled=True).prepare()
    assert (tmp_path / "environments.json").read_bytes() == before


@pytest.mark.parametrize("raw", [
    b'{"version":1,"version":1,"environments":{}}',
    b'{"version":1,"environments":{},"unknown":NaN}',
    b'{"version":1,"environments":{},"unknown":1e1000}',
    b'{"version":2,"environments":{}}',
    b"{",
])
def test_malformed_json_is_preserved_without_rewrite(tmp_path, raw):
    store = DevelopmentEnvironmentStore(tmp_path)
    (tmp_path / "environments.json").write_bytes(raw)
    with pytest.raises(FenceMigrationError):
        OfflineFenceMigration(store, enabled=True).prepare()
    assert (tmp_path / "environments.json").read_bytes() == raw
