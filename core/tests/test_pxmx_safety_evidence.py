"""Validate the read-only Proxmox agent safety evidence contract."""

import copy

import pytest

from pxmx_safety_evidence import (
    assess_pxmx_evac_observations, assess_pxmx_safety, validate_pxmx_evac_observation,
    validate_pxmx_safety_evidence,
)


def evidence():
    """A complete clustered response containing both supported blocker types."""
    return {
        "status": "SUCCESS", "schema": "pxmx-safety-evidence-v1", "node": "pve1",
        "clustered": True, "cluster_members": ["pve1", "pve2"],
        "ha_states": {"pve1": "online", "pve2": "pending"},
        "maintenance_intent_pending": False, "startup_recovery_verified": True,
        "maintenance_busy": False, "draining": False, "drain_failed": False,
        "shutdown_pending": False, "shutdown_unresolved": False, "preflight_active": False,
        "running_guests": ["lxc:201", "qemu:100"],
        "blockers": [{"type": "lock", "node": "pve1", "kind": "qemu", "vmid": 100, "lock": "backup"},
                     {"type": "task", "node": "pve1", "task": "vzdump"}],
        "sampled_at": 1797950000.5, "elapsed_seconds": 0.72,
    }


def observation():
    return {
        "status": "SUCCESS", "schema": "pxmx-evac-observation-v1", "node": "pve1",
        "sampled_at": 1797950000.5, "elapsed_seconds": 0.72,
        "running_guest_count": 1, "observed_migration_count": 1, "task_binding": "unbound",
        "progress": "unknown", "terminal": "unknown", "reboot_authorized": False,
        "drain_failure_detail": {"state": "failed", "code": "inventory_config_unreadable",
                                 "provenance": "historical", "observed_at": 1797950000,
                                 "guest_kind": "qemu", "owner_scope": "remote"},
    }


def test_evacuation_observation_is_redacted_and_advisory():
    sample = observation()
    sample["upid"] = "sensitive"
    sample["drain_failure_detail"]["guest_id"] = "sensitive"
    result = validate_pxmx_evac_observation(sample, "pve1")
    assert result["progress"] == result["terminal"] == "unknown"
    assert "upid" not in result and "guest_id" not in result["drain_failure_detail"]
    assert result["drain_failure_detail"]["owner_scope"] == "remote"


def test_observed_external_migration_or_failed_drain_blocks_peers():
    sample = validate_pxmx_evac_observation(observation(), "pve1")
    result = assess_pxmx_evac_observations({"pve2": None, "pve1": sample})
    assert result["state"] == "not_ready" and "previous drain on PVE1" in result["reason"]
    sample["drain_failure_detail"] = {"state": "unknown"}
    assert assess_pxmx_evac_observations({"pve1": sample})["state"] == "not_ready"
    sample["observed_migration_count"] = 0
    assert assess_pxmx_evac_observations({"pve1": sample}) is None


@pytest.mark.parametrize("changes", [
    {"status": "ERROR"}, {"node": "pve2"}, {"running_guest_count": True},
    {"observed_migration_count": 1000}, {"task_binding": "bound"}, {"progress": "moving"},
    {"terminal": "success"}, {"reboot_authorized": True}, {"elapsed_seconds": 16},
    {"sampled_at": float("nan")}, {"sampled_at": 10 ** 1000},
    {"drain_failure_detail": {"state": "failed", "code": "inventory_config_unreadable",
                              "provenance": "historical", "observed_at": True,
                              "guest_kind": "qemu", "owner_scope": "remote"}},
])
def test_invalid_evacuation_observation_is_rejected(changes):
    with pytest.raises(ValueError):
        validate_pxmx_evac_observation({**observation(), **changes}, "pve1")


def test_accepts_complete_cluster_and_standalone_evidence():
    clustered = evidence()
    assert validate_pxmx_safety_evidence(clustered, "pve1") is clustered
    standalone = {**clustered, "clustered": False, "cluster_members": ["pve1"],
                  "ha_states": None, "startup_recovery_verified": None}
    assert validate_pxmx_safety_evidence(standalone, "pve1") is standalone


@pytest.mark.parametrize("changes", [
    {"status": "ERROR"},
    {"schema": "old"},
    {"node": "pve2"},
    {"maintenance_busy": 0},
    {"startup_recovery_verified": None},
    {"cluster_members": ["pve2", "pve1"]},
    {"cluster_members": ["pve1", "pve1"]},
    {"ha_states": {"pve1": "online"}},
    {"ha_states": {"pve1": "online", "pve2": "bad"}},
    {"running_guests": ["qemu:2", "lxc:1"]},
    {"running_guests": ["qemu:-1"]},
    {"blockers": [{"type": "task", "node": "pve2", "task": "vzdump"}]},
    {"blockers": [{"type": "lock", "node": "pve1", "kind": "qemu", "vmid": True, "lock": "backup"}]},
    {"blockers": [{"type": "task", "node": "pve1", "task": "unknown"}]},
    {"blockers": [{"type": "task", "node": "pve1", "task": {}}]},
    {"sampled_at": True},
    {"elapsed_seconds": float("nan")},
    {"elapsed_seconds": 16},
])
def test_invalid_or_incomplete_evidence_is_rejected(changes):
    row = copy.deepcopy(evidence())
    row.update(changes)
    with pytest.raises(ValueError):
        validate_pxmx_safety_evidence(row, "pve1")


def test_missing_flag_and_inconsistent_standalone_are_rejected():
    row = evidence()
    del row["preflight_active"]
    with pytest.raises(ValueError):
        validate_pxmx_safety_evidence(row, "pve1")
    row = {**evidence(), "clustered": False}
    with pytest.raises(ValueError):
        validate_pxmx_safety_evidence(row, "pve1")


def _cluster(**states):
    """Clean, matching samples from both members of an idle cluster."""
    states = {"pve1": "online", "pve2": "online", **states}
    return {node: {**evidence(), "node": node, "ha_states": dict(states), "blockers": [],
                   "running_guests": []} for node in ("pve1", "pve2")}


def _assess(samples, mode="drain", target="pve1"):
    return assess_pxmx_safety(samples, ["pve1", "pve2"], target, mode)


def test_idle_cluster_is_ready_to_drain_with_guests_running():
    samples = _cluster()
    samples["pve1"]["running_guests"] = ["qemu:100"]
    assert _assess(samples) == {"state": "ready", "reason": "Safety checks passed."}


@pytest.mark.parametrize("mode", ["drain", "reboot"])
def test_missing_mismatched_or_unverified_samples_are_never_ready(mode):
    states = {"pve1": "maintenance"} if mode == "reboot" else {}
    assert _assess(_cluster(**states), mode)["state"] == "ready"
    missing = _cluster(**states)
    del missing["pve2"]
    assert _assess(missing, mode)["state"] == "unknown"
    empty = {**_cluster(**states), "pve2": None}
    assert _assess(empty, mode)["state"] == "unknown"
    mismatch = _cluster(**states)
    mismatch["pve2"]["ha_states"] = {**mismatch["pve2"]["ha_states"], "pve2": "maintenance"}
    assert _assess(mismatch, mode)["state"] == "unknown"
    recovering = _cluster(**states)
    recovering["pve2"]["startup_recovery_verified"] = False
    assert _assess(recovering, mode) == {
        "state": "unknown", "reason": "PVE2 has not confirmed its recovery since it started."}
    assert _assess(_cluster(**{**states, "pve2": "unknown"}), mode)["state"] == "unknown"


@pytest.mark.parametrize("mode", ["drain", "reboot"])
@pytest.mark.parametrize(("flag", "reason"), [
    ("shutdown_pending", "Guests shut down for maintenance on PVE2 are not restored yet."),
    ("draining", "PVE2 is still moving its guests off."),
    ("drain_failed", "A drain on PVE2 failed; reconcile its guests before retrying."),
    ("preflight_active", "A maintenance check is running on PVE2."),
    ("maintenance_busy", "A maintenance operation is running on PVE2."),
    ("maintenance_intent_pending", "PVE2 has a maintenance change pending."),
])
def test_a_busy_peer_blocks_and_is_named(flag, reason, mode):
    samples = _cluster(**({"pve1": "maintenance"} if mode == "reboot" else {}))
    samples["pve2"][flag] = True
    assert _assess(samples, mode) == {"state": "not_ready", "reason": reason}


@pytest.mark.parametrize(("state", "reason"), [
    ("maintenance", "PVE2 is in maintenance mode."),
    ("pending", "PVE2 is changing its HA state."),
])
def test_a_peer_out_of_service_blocks_both_operations(state, reason):
    assert _assess(_cluster(pve2=state)) == {"state": "not_ready", "reason": reason}
    assert _assess(_cluster(pve1="maintenance", pve2=state), "reboot") == {
        "state": "not_ready", "reason": reason}


def test_cluster_assessment_does_not_expose_agent_lock_contents():
    samples = _cluster()
    samples["pve1"]["blockers"] = [{"type": "lock", "node": "pve1", "kind": "qemu", "vmid": 100,
                                    "lock": "untrusted sensitive text"}]
    assert _assess(samples) == {
        "state": "not_ready", "reason": "A VM lock on PVE1 is blocking maintenance."}
    samples["pve1"]["blockers"].append({"type": "task", "node": "pve1", "task": "vzdump"})
    assert _assess(samples)["reason"] == \
        "A VM lock and backup or snapshot task on PVE1 is blocking maintenance."


def test_a_node_in_maintenance_may_reboot_despite_its_own_maintenance_records():
    """Its own intent, stopped guests and boot recovery are what entering maintenance leaves."""
    samples = _cluster(pve1="maintenance")
    samples["pve1"].update(maintenance_intent_pending=True, shutdown_pending=True,
                           startup_recovery_verified=False)
    assert _assess(samples, "reboot")["state"] == "ready"
    assert _assess(samples, "drain")["state"] == "not_ready"
    for unresolved in (True, None):
        samples["pve1"]["shutdown_unresolved"] = unresolved
        assert "not confirmed" in _assess(samples, "reboot")["reason"]
    del samples["pve1"]["shutdown_unresolved"]
    assert _assess(samples, "reboot")["state"] == "not_ready"


def test_immediate_reboot_requires_target_maintenance_and_no_running_guests():
    assert _assess(_cluster(), "reboot")["reason"] == "PVE1 is not in maintenance mode."
    samples = _cluster(pve1="maintenance")
    samples["pve1"]["running_guests"] = ["qemu:100"]
    assert _assess(samples, "reboot")["reason"] == "1 guest(s) are still running on PVE1."
    samples["pve1"].update(running_guests=[], drain_failed=True)
    assert "drain on PVE1 failed" in _assess(samples, "reboot")["reason"]
