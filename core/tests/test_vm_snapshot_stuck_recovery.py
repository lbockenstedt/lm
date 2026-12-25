"""vm_snapshots — stuck-delete recovery: a snapshot delete that did not remove
the snapshot (a locked guest, a half-finished task) is recorded, and once it has
been stuck for 30 minutes the sweep unlocks the guest and force-deletes it on
its node. Covers the prune-loop recording (failure AND the false-success shape
where the delete exits 0 but the snapshot survives), the 30-minute window, the
recovery itself, dropping entries whose snapshot is already gone, and giving up
after the attempt cap."""
import asyncio
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import vm_snapshots  # noqa: E402

_VM = {"unique_id": "C/pve1/101094", "name": "pxmx01", "vmid": 101094, "node": "pve1",
       "type": "qemu", "ips": [], "tags": [], "pool": ""}
_SNAP = "lms-4f87f6-20261128002013"


class _State:
    def __init__(self):
        self.system_state = {"global_config": {}}

    def _mark_dirty(self):
        pass


class _Hub:
    """Minimal spoke-backed hub: snapshots live in a list; ``fail`` actions error
    out; ``no_delete`` actions report SUCCESS but leave the snapshot in place
    (the false-success shape the spoke's re-list now catches)."""

    def __init__(self, snapshots=None, fail=(), no_delete=()):
        self.state = _State()
        self.agent_info = {"g1": {"spoke_id": "px", "agent_id": "agent-pve1",
                                  "hostname": "pve1"}}
        self.snapshots = list(snapshots or [])
        self.fail = set(fail)
        self.no_delete = set(no_delete)
        self.calls = []

    def warm_get(self, ns, key):
        return {"vms": [_VM]}

    def get_hypervisor_spoke(self):
        return "px"

    async def request_response(self, spoke, cmd, data, timeout=None):
        self.calls.append((data["action"], data.get("snapshot_name")))
        if data["action"] in self.fail:
            return {"payload": {"data": {"status": "ERROR", "message": "boom"}}}
        if data["action"] == "snapshot":
            self.snapshots.append({"name": data["snapshot_name"], "snaptime": 9_999_999_999})
        if data["action"] == "list_snapshots":
            return {"payload": {"data": {"status": "SUCCESS", "snapshots": self.snapshots}}}
        if data["action"] == "delete_snapshot":
            if data["snapshot_name"] in self.no_delete:
                # Exits 0, snapshot survives: the spoke re-lists and says so.
                return {"payload": {"data": {"status": "SUCCESS", "deleted": False}}}
            self.snapshots = [s for s in self.snapshots if s["name"] != data["snapshot_name"]]
            return {"payload": {"data": {"status": "SUCCESS", "deleted": True}}}
        if data["action"] == "recover_snapshot":
            self.snapshots = [s for s in self.snapshots if s["name"] != data["snapshot_name"]]
            return {"payload": {"data": {"status": "SUCCESS", "deleted": True}}}
        return {"payload": {"data": {"status": "SUCCESS"}}}


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def _stuck(hub, first_at, attempts=0, name=_SNAP):
    """Seed one stuck-delete entry and return its key."""
    store = hub.state.system_state["global_config"].setdefault(
        vm_snapshots._STUCK_KEY, {})
    key = f"{_VM['unique_id']}|{name}"
    store[key] = {"first_at": first_at, "attempts": attempts, "name": name,
                  "vmid": _VM["vmid"], "vm": vm_snapshots.vm_ref(_VM)}
    return key


# ── prune-loop recording ──────────────────────────────────────────────────────
def test_prune_failure_records_stuck_delete():
    hub = _Hub(snapshots=[{"name": _SNAP, "snaptime": 1}], fail={"delete_snapshot"})
    res = _run(vm_snapshots.take_snapshot(hub, _VM, "lms-4f87f6-", keep=0))
    # keep=0 skips pruning entirely — nothing recorded.
    assert res["status"] == "SUCCESS" and res["pruned"] == []
    assert vm_snapshots._STUCK_KEY not in hub.state.system_state["global_config"]

    hub = _Hub(snapshots=[{"name": _SNAP, "snaptime": 1}], fail={"delete_snapshot"})
    res = _run(vm_snapshots.take_snapshot(hub, _VM, "lms-4f87f6-", keep=1))
    # keep=1 with the new snapshot present: the old one is pruned — and fails.
    assert res["pruned"] == []
    assert "could not delete" in res["message"]
    store = hub.state.system_state["global_config"][vm_snapshots._STUCK_KEY]
    assert len(store) == 1
    (entry,) = store.values()
    assert entry["name"] == _SNAP and entry["vmid"] == 101094
    assert entry["first_at"] <= time.time()
    assert entry["vm"]["node"] == "pve1"


def test_prune_false_success_records_stuck_delete():
    # The delete exits 0 but the snapshot survives (locked guest): the spoke's
    # re-list reports deleted=False, and the hub must record it, not prune it.
    hub = _Hub(snapshots=[{"name": _SNAP, "snaptime": 1}], no_delete={_SNAP})
    res = _run(vm_snapshots.take_snapshot(hub, _VM, "lms-4f87f6-", keep=1))
    assert res["pruned"] == []
    assert "still present" in res["message"]
    store = hub.state.system_state["global_config"][vm_snapshots._STUCK_KEY]
    assert len(store) == 1


def test_prune_success_clears_nothing_to_record():
    hub = _Hub(snapshots=[{"name": _SNAP, "snaptime": 1}])
    res = _run(vm_snapshots.take_snapshot(hub, _VM, "lms-4f87f6-", keep=1))
    assert res["pruned"] == [_SNAP]
    assert vm_snapshots._STUCK_KEY not in hub.state.system_state["global_config"]


# ── the sweep ──────────────────────────────────────────────────────────────────
def test_sweep_waits_the_thirty_minutes():
    hub = _Hub(snapshots=[{"name": _SNAP, "snaptime": 1}])
    key = _stuck(hub, first_at=time.time() - 60)
    n = _run(vm_snapshots.recover_stuck_deletions(hub))
    assert n == 0
    assert not any(a == "recover_snapshot" for a, _ in hub.calls)
    assert key in hub.state.system_state["global_config"][vm_snapshots._STUCK_KEY]


def test_sweep_recovers_after_thirty_minutes():
    hub = _Hub(snapshots=[{"name": _SNAP, "snaptime": 1}])
    key = _stuck(hub, first_at=time.time() - (vm_snapshots._STUCK_AFTER_S + 1))
    n = _run(vm_snapshots.recover_stuck_deletions(hub))
    assert n == 1
    assert ("recover_snapshot", _SNAP) in hub.calls
    assert key not in hub.state.system_state["global_config"][vm_snapshots._STUCK_KEY]
    # The snapshot itself is gone.
    assert all(s["name"] != _SNAP for s in hub.snapshots)


def test_sweep_drops_entry_whose_snapshot_is_gone():
    # Deleted by hand since the delete stuck: the sweep drops the entry without
    # forcing anything.
    hub = _Hub(snapshots=[])
    key = _stuck(hub, first_at=time.time() - 7200)
    n = _run(vm_snapshots.recover_stuck_deletions(hub))
    assert n == 0
    assert not any(a == "recover_snapshot" for a, _ in hub.calls)
    assert key not in hub.state.system_state["global_config"][vm_snapshots._STUCK_KEY]


def test_sweep_gives_up_after_max_attempts():
    hub = _Hub(snapshots=[{"name": _SNAP, "snaptime": 1}])
    key = _stuck(hub, first_at=time.time() - 7200,
                 attempts=vm_snapshots._STUCK_MAX_ATTEMPTS)
    n = _run(vm_snapshots.recover_stuck_deletions(hub))
    assert n == 0
    assert not any(a == "recover_snapshot" for a, _ in hub.calls)
    assert key not in hub.state.system_state["global_config"][vm_snapshots._STUCK_KEY]


def test_sweep_counts_a_failed_recovery_and_keeps_retrying():
    # Recovery fails this round (guest still locked): the entry stays, the
    # attempt count goes up, and the next sweep tries again.
    hub = _Hub(snapshots=[{"name": _SNAP, "snaptime": 1}], fail={"recover_snapshot"})
    key = _stuck(hub, first_at=time.time() - 7200)
    n = _run(vm_snapshots.recover_stuck_deletions(hub))
    assert n == 0
    store = hub.state.system_state["global_config"][vm_snapshots._STUCK_KEY]
    assert store[key]["attempts"] == 1