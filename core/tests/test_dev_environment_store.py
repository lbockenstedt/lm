"""Tests for development-environment request persistence."""

import json
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from dev_environment_store import (
    BranchCreationConflict,
    DevelopmentEnvironmentStore,
    ObservationConflict,
    RequestConflict,
    validate_branch,
)

AB_OWNER = "10000000-0000-0000-0000-000000000001:20000000-0000-0000-0000-000000000002"


def _claim_ab(store, record):
    attempt = record["branch_creation"]
    return store.claim_ab_branch_dispatch(
        record["id"], str(uuid.UUID(hex=attempt["id"])), AB_OWNER, attempt["intent"],
        record["generation"], record["observation_version"])


def test_ab_branch_intent_is_durable_actor_bound_and_cannot_use_legacy_finish(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create(AB_OWNER, "create", "new", "lrb", "dev")
    record = store.begin_ab_branch_creation(record["id"], 1, 0, "owner/repo", "a" * 40)
    attempt = record["branch_creation"]
    operation = str(uuid.UUID(hex=attempt["id"]))
    expected = {"action": "create_branch", "repository": "owner/repo", "branch": "lrb",
                "base": "dev", "base_sha": "a" * 40,
                "tenant": AB_OWNER.split(":")[0], "actor": AB_OWNER.split(":")[1]}
    assert attempt["intent"] == expected
    assert DevelopmentEnvironmentStore(tmp_path).get(record["id"])["branch_creation"] == attempt
    with pytest.raises(BranchCreationConflict):
        store.finish_branch_creation(record["id"], attempt["id"], "created", created_sha="a" * 40)
    with pytest.raises(BranchCreationConflict):
        store.finish_ab_branch_creation(record["id"], operation, expected | {"actor": "other"}, "created")
    with pytest.raises(BranchCreationConflict):
        store.finish_ab_branch_creation(record["id"], operation, expected, "created")
    _claim_ab(store, record)
    result = store.finish_ab_branch_creation(record["id"], operation, expected, "created")
    assert result["branch_creation"]["state"] == "created"
    assert store.finish_ab_branch_creation(record["id"], operation, expected, "created") == result


@pytest.mark.parametrize("status", ["pending", "writing", "unknown", "conflict", "failed"])
def test_ab_non_success_never_becomes_created_or_retries(tmp_path, status):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create(AB_OWNER, "create", "new", "lrb", "dev")
    record = store.begin_ab_branch_creation(record["id"], 1, 0, "owner/repo", "a" * 40)
    attempt = record["branch_creation"]
    record = _claim_ab(store, record)
    result = store.finish_ab_branch_creation(
        record["id"], str(uuid.UUID(hex=attempt["id"])), attempt["intent"], status)
    assert result["branch_creation"]["state"] == {
        "pending": "dispatching", "writing": "dispatching", "unknown": "unknown",
        "conflict": "rejected", "failed": "rejected",
    }[status]
    with pytest.raises(BranchCreationConflict):
        store.begin_ab_branch_creation(record["id"], 1, result["observation_version"], "owner/repo", "a" * 40)
    if status == "unknown":
        with pytest.raises(BranchCreationConflict):
            store.finish_ab_branch_creation(
                record["id"], str(uuid.UUID(hex=attempt["id"])), attempt["intent"], "created")


@pytest.mark.parametrize("field", ["action", "repository", "branch", "base", "base_sha", "tenant", "actor"])
def test_ab_result_must_match_each_immutable_intent_field(tmp_path, field):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create(AB_OWNER, "create", "new", "lrb", "dev")
    record = store.begin_ab_branch_creation(record["id"], 1, 0, "owner/repo", "a" * 40)
    attempt = record["branch_creation"]
    _claim_ab(store, record)
    with pytest.raises(BranchCreationConflict):
        store.finish_ab_branch_creation(
            record["id"], str(uuid.UUID(hex=attempt["id"])), attempt["intent"] | {field: "wrong"}, "created")
    assert store.get(record["id"])["branch_creation"]["state"] == "dispatching"


def test_ab_result_does_not_reverse_a_concurrent_stop(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create(AB_OWNER, "create", "new", "lrb", "dev")
    record = store.begin_ab_branch_creation(record["id"], 1, 0, "owner/repo", "a" * 40)
    attempt = record["branch_creation"]
    _claim_ab(store, record)
    store.set_desired(record["id"], "stopped", AB_OWNER)
    result = store.finish_ab_branch_creation(
        record["id"], str(uuid.UUID(hex=attempt["id"])), attempt["intent"], "created")
    assert result["desired"] == "stopped"
    assert result["generation"] == 2
    with pytest.raises(ObservationConflict):
        store.record_observed(record["id"], 1, result["observation_version"], "ready", running_sha="a" * 40)


def test_concurrent_ab_attempts_leave_one_durable_intent(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create(AB_OWNER, "create", "new", "lrb", "dev")

    def begin(_):
        try:
            return DevelopmentEnvironmentStore(tmp_path).begin_ab_branch_creation(
                record["id"], 1, 0, "owner/repo", "a" * 40)
        except (BranchCreationConflict, ObservationConflict):
            return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(begin, range(4)))
    assert sum(result is not None for result in results) == 1
    assert store.get(record["id"])["branch_creation"]["state"] == "started"


@pytest.mark.parametrize("claimed", [False, True])
def test_restart_recovery_holds_unconfirmed_ab_attempt_without_replay(tmp_path, claimed):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create(AB_OWNER, "create", "new", "lrb", "dev")
    record = store.begin_ab_branch_creation(record["id"], 1, 0, "owner/repo", "a" * 40)
    attempt = record["branch_creation"]
    if claimed:
        record = _claim_ab(store, record)
    recovered = DevelopmentEnvironmentStore(tmp_path)
    assert recovered.recover_ab_branch_creations() == 1
    result = recovered.get(record["id"])
    assert result["branch_creation"]["state"] == "unknown"
    assert result["observation_version"] == record["observation_version"] + 1
    assert recovered.recover_ab_branch_creations() == 0
    with pytest.raises(BranchCreationConflict):
        recovered.finish_ab_branch_creation(
            record["id"], str(uuid.UUID(hex=attempt["id"])), attempt["intent"], "created")
    with pytest.raises(BranchCreationConflict):
        recovered.begin_ab_branch_creation(
            record["id"], 1, result["observation_version"], "owner/repo", "a" * 40)


def test_only_one_concurrent_dispatch_can_claim_the_intent(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create(AB_OWNER, "create", "new", "lrb", "dev")
    record = store.begin_ab_branch_creation(record["id"], 1, 0, "owner/repo", "a" * 40)

    def claim(_):
        try:
            return _claim_ab(DevelopmentEnvironmentStore(tmp_path), record)
        except (BranchCreationConflict, ObservationConflict):
            return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(claim, range(4)))
    assert sum(result is not None for result in results) == 1
    assert store.get(record["id"])["branch_creation"]["state"] == "dispatching"


def test_dispatch_claim_rejects_wrong_actor_and_stale_stop(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create(AB_OWNER, "create", "new", "lrb", "dev")
    record = store.begin_ab_branch_creation(record["id"], 1, 0, "owner/repo", "a" * 40)
    attempt = record["branch_creation"]
    with pytest.raises(BranchCreationConflict):
        store.claim_ab_branch_dispatch(
            record["id"], str(uuid.UUID(hex=attempt["id"])), "wrong", attempt["intent"],
            record["generation"], record["observation_version"])
    store.set_desired(record["id"], "stopped", AB_OWNER)
    with pytest.raises(ObservationConflict):
        _claim_ab(store, record)


def test_ab_intent_rejects_stale_request_wrong_base_and_noncanonical_owner(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create(AB_OWNER, "one", "new", "lrb", "dev")
    with pytest.raises(ObservationConflict):
        store.begin_ab_branch_creation(record["id"], 2, 0, "owner/repo", "a" * 40)
    with pytest.raises(ValueError):
        store.begin_ab_branch_creation(record["id"], 1, 0, "Owner/Repo", "a" * 40)
    wrong_base, _ = store.create(AB_OWNER, "two", "new", "lrb", "main")
    with pytest.raises(ValueError):
        store.begin_ab_branch_creation(wrong_base["id"], 1, 0, "owner/repo", "a" * 40)
    wrong_owner, _ = store.create("alice", "three", "new", "lrb", "dev")
    with pytest.raises(ValueError):
        store.begin_ab_branch_creation(wrong_owner["id"], 1, 0, "owner/repo", "a" * 40)


def test_idempotent_requests_persist_and_conflicts_are_rejected(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    first, created = store.create("alice", "request-1", "new", "feature/a", "dev")
    again, created_again = DevelopmentEnvironmentStore(tmp_path).create(
        "alice", "request-1", "new", "feature/a", "dev"
    )
    assert created and not created_again and first == again
    assert "idempotency_key" not in first
    assert "idempotency_key" not in store.list()[0]
    with pytest.raises(RequestConflict):
        store.create("alice", "request-1", "existing", "feature/b")
    second, _ = store.create("bob", "request-1", "existing", "feature/b")
    assert first["id"] != second["id"]


def test_concurrent_retries_create_one_record(tmp_path):
    def submit(_):
        return DevelopmentEnvironmentStore(tmp_path).create("alice", "same", "existing", "dev")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(submit, range(16)))
    assert len({record["id"] for record, _ in results}) == 1
    assert sum(created for _, created in results) == 1


@pytest.mark.parametrize("name", ["-x", "../main", "a; touch /tmp/x", "a\nb", "@{-1}", "a..b", "", "\ud800"])
def test_invalid_or_shell_injection_branch_is_rejected(name):
    with pytest.raises(ValueError):
        validate_branch(name)


def test_shell_metacharacters_are_passed_as_one_git_argument(monkeypatch):
    seen = []

    def run(args, **kwargs):
        seen.append((args, kwargs))
        return type("Result", (), {"returncode": 0, "stdout": "feature;touch\n"})()

    monkeypatch.setattr("dev_environment_store.subprocess.run", run)
    assert validate_branch("feature;touch") == "feature;touch"
    assert seen[0][0] == ["git", "check-ref-format", "--branch", "feature;touch"]
    assert not seen[0][1].get("shell", False)


def test_stop_and_delete_record_intent_without_false_completion(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "stop", "existing", "feature/a")
    with pytest.raises(PermissionError):
        store.set_desired(record["id"], "deleted", "bob")
    stopped = store.set_desired(record["id"], "stopped", "alice")
    assert stopped["desired"] == "stopped" and stopped["observed"] == "queued"
    assert store.set_desired(record["id"], "stopped", "alice")["generation"] == 2
    deleted = store.set_desired(record["id"], "deleted", "bob", admin=True)
    assert deleted["generation"] == 3
    with pytest.raises(ValueError):
        store.set_desired(record["id"], "stopped", "alice")


def test_corrupt_storage_fails_closed(tmp_path):
    (tmp_path / "environments.json").write_text(json.dumps({"version": 2}))
    with pytest.raises(ValueError):
        DevelopmentEnvironmentStore(tmp_path).list()


def test_insecure_store_directory_is_rejected(tmp_path):
    tmp_path.chmod(0o755)
    with pytest.raises(PermissionError):
        DevelopmentEnvironmentStore(tmp_path)


def test_failed_replace_preserves_previous_state(tmp_path, monkeypatch):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "request", "existing", "feature/a")

    def fail(*args):
        raise OSError("disk failure")

    monkeypatch.setattr("dev_environment_store.os.replace", fail)
    with pytest.raises(OSError):
        store.set_desired(record["id"], "deleted", "alice")
    assert store.list()[0]["desired"] == "running"
    assert not list(tmp_path.glob(".environments-*"))


def test_observations_are_durable_and_fenced_by_version_and_generation(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "observe", "existing", "feature/a")
    identifier = record["id"]
    sha = "a" * 40
    result = store.record_observed(identifier, 1, 0, "building", requested_sha=sha)
    assert result["observation_version"] == 1
    assert DevelopmentEnvironmentStore(tmp_path).list()[0] == result
    with pytest.raises(ObservationConflict):
        store.record_observed(identifier, 1, 0, "failed")
    store.set_desired(identifier, "stopped", "alice")
    with pytest.raises(ObservationConflict):
        store.record_observed(identifier, 1, 1, "ready", running_sha=sha)
    assert store.record_observed(identifier, 2, 1, "stopping")["observation_version"] == 2
    assert store.list()[0]["observed"] == "stopping"


def test_observation_validation_and_ready_require_exact_running_commit(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "observe", "existing", "feature/a")
    identifier = record["id"]
    sha = "a" * 40
    with pytest.raises(ValueError):
        store.record_observed(identifier, True, 0, "building")
    with pytest.raises(ValueError):
        store.record_observed(identifier, 1, False, "building")
    with pytest.raises(ValueError):
        store.record_observed(identifier, 1, 0, "deleted")
    with pytest.raises(ValueError):
        store.record_observed(identifier, 1, 0, "building", requested_sha="invalid")
    with pytest.raises(ValueError):
        store.record_observed(identifier, 1, 0, "ready", requested_sha=sha, running_sha="b" * 40)
    with pytest.raises(ValueError):
        store.record_observed(identifier, 1, 0, "ready", requested_sha=sha)
    ready = store.record_observed(identifier, 1, 0, "ready", requested_sha=sha, running_sha=sha)
    assert ready["requested_sha"] == ready["running_sha"] == sha
    store.set_desired(identifier, "deleted", "alice")
    with pytest.raises(ValueError):
        store.record_observed(identifier, 2, 1, "ready")
    with pytest.raises(ValueError):
        store.record_observed(identifier, 2, 1, "deleted")
    deleted = store.record_observed(identifier, 2, 1, "deleted", running_sha=None)
    assert deleted["observed"] == "deleted" and deleted["running_sha"] is None


def test_concurrent_observations_cannot_both_claim_same_version(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "concurrent", "existing", "feature/a")

    def update(_):
        try:
            store.record_observed(record["id"], 1, 0, "resolving")
            return True
        except ObservationConflict:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(update, range(16)))
    assert sum(results) == 1
    assert store.list()[0]["observation_version"] == 1


def test_failed_observation_write_keeps_previous_record(tmp_path, monkeypatch):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "disk-error", "existing", "feature/a")

    def fail(*args):
        raise OSError("disk failure")

    monkeypatch.setattr("dev_environment_store.os.replace", fail)
    with pytest.raises(OSError):
        store.record_observed(record["id"], 1, 0, "resolving")
    assert store.list() == [record]
    assert not list(tmp_path.glob(".environments-*"))


def test_new_branch_creation_is_recorded_once_across_restart_and_stop(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "new", "new", "feature/a", "dev")
    identifier = record["id"]
    sha = "a" * 40
    started = store.begin_branch_creation(identifier, 1, 0, sha)
    attempt = started["branch_creation"]
    assert attempt["state"] == "started" and attempt["base_sha"] == sha
    assert DevelopmentEnvironmentStore(tmp_path).list()[0] == started
    with pytest.raises(ObservationConflict):
        store.begin_branch_creation(identifier, 1, 0, sha)
    with pytest.raises(BranchCreationConflict):
        store.begin_branch_creation(identifier, 1, 1, sha)
    store.set_desired(identifier, "stopped", "alice")
    finished = store.finish_branch_creation(identifier, attempt["id"], "created", created_sha=sha)
    assert finished["desired"] == "stopped"
    assert finished["branch_creation"]["state"] == "created"
    assert store.finish_branch_creation(identifier, attempt["id"], "created", created_sha=sha) == finished
    with pytest.raises(BranchCreationConflict):
        store.finish_branch_creation(identifier, attempt["id"], "unknown")


@pytest.mark.parametrize("outcome", ["unknown", "rejected"])
def test_unconfirmed_creation_is_never_retried_or_shown_ready(tmp_path, outcome):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "new", "new", "feature/a", "dev")
    identifier = record["id"]
    sha = "a" * 40
    started = store.begin_branch_creation(identifier, 1, 0, sha)
    finished = store.finish_branch_creation(identifier, started["branch_creation"]["id"], outcome)
    with pytest.raises(BranchCreationConflict):
        store.begin_branch_creation(identifier, 1, finished["observation_version"], sha)
    with pytest.raises(ValueError, match="confirmed branch creation"):
        store.record_observed(identifier, 1, finished["observation_version"], "ready",
                              requested_sha=sha, running_sha=sha)


def test_branch_creation_requires_new_request_and_valid_completion(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    existing, _ = store.create("alice", "existing", "existing", "feature/a")
    with pytest.raises(ValueError):
        store.begin_branch_creation(existing["id"], 1, 0, "a" * 40)
    record, _ = store.create("alice", "new", "new", "feature/b", "dev")
    identifier = record["id"]
    with pytest.raises(ValueError):
        store.begin_branch_creation(identifier, 1, 0, "bad")
    started = store.begin_branch_creation(identifier, 1, 0, "a" * 40)
    attempt_id = started["branch_creation"]["id"]
    with pytest.raises(BranchCreationConflict):
        store.finish_branch_creation(identifier, "b" * 32, "created", created_sha="a" * 40)
    with pytest.raises(ValueError):
        store.finish_branch_creation(identifier, attempt_id, "created", created_sha="b" * 40)
    with pytest.raises(ValueError):
        store.finish_branch_creation(identifier, attempt_id, "unknown", created_sha="a" * 40)
    assert store.list()[1]["branch_creation"]["state"] == "started"


def test_concurrent_branch_creation_intents_have_one_winner(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "new", "new", "feature/a", "dev")

    def begin(_):
        try:
            store.begin_branch_creation(record["id"], 1, 0, "a" * 40)
            return True
        except ObservationConflict:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(begin, range(16)))
    assert sum(results) == 1
    assert store.list()[0]["branch_creation"]["state"] == "started"


def test_new_branch_can_be_ready_only_after_confirmed_creation(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "new", "new", "feature/a", "dev")
    identifier = record["id"]
    sha = "a" * 40
    with pytest.raises(ValueError, match="confirmed branch creation"):
        store.record_observed(identifier, 1, 0, "ready", requested_sha=sha, running_sha=sha)
    started = store.begin_branch_creation(identifier, 1, 0, sha)
    completed = store.finish_branch_creation(identifier, started["branch_creation"]["id"],
                                               "created", created_sha=sha)
    ready = store.record_observed(identifier, 1, completed["observation_version"], "ready",
                                  requested_sha=sha, running_sha=sha)
    assert ready["observed"] == "ready"


def test_observation_accepts_legacy_records_and_rejects_bad_stored_version(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create("alice", "legacy", "existing", "feature/a")
    path = Path(store.path)
    data = json.loads(path.read_text())
    del data["environments"][record["id"]]["observation_version"]
    path.write_text(json.dumps(data))
    result = store.record_observed(record["id"], 1, 0, "resolving")
    assert result["observation_version"] == 1
    data = json.loads(path.read_text())
    data["environments"][record["id"]]["observation_version"] = True
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="stored observation version"):
        store.record_observed(record["id"], 1, 1, "building")
