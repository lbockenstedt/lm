"""Mixed-deployment aggregation for the Hypervisors module (``routes/pxmx.py``).

A Proxmox host can be hosted by a hypervisor (pxmx) spoke OR a simulation (cs)
spoke: once the CS flag is set on a box, its unified agent dials the cs spoke's
``/ws/agent`` yet the box must STILL appear in the Hypervisors module (it can run
a MIX of infra + sim-client VMs), in addition to the Simulation module.

Pre-fix, both the VM list (``/api/pxmx/vms``) and the Overview
(``/api/pxmx/nodes``) resolved a SINGLE ``get_hypervisor_spoke()`` — which
prefers a real pxmx spoke — so in a mixed deployment (a dedicated pxmx host
AND a cs-hosted host) every cs-hosted host silently vanished from the
Hypervisors page. The route now fans the query across EVERY agent-hosting
spoke (hypervisor + simulation) and merges, mirroring the Agents tile.

These lock in:

* the VM list merges VMs from a pxmx spoke AND a cs spoke (no host is hidden);
* the Overview merges nodes from both spoke types;
* node aggregation stays tenant-scoped (only the tenant's BOUND spokes), so a
  merge never leaks another tenant's hosts;
* a single dead spoke never drops the reachable spoke's data.
"""

from types import SimpleNamespace

import pytest

from routes import pxmx


class _Hub:
    """Fan-out fake: maps a spoke id → its canned per-command reply, records
    which spokes were queried, and can make selected spokes raise."""

    def __init__(self, replies, fail=None):
        self._replies = replies            # {sid: {"vms": [...], "nodes": [...]}}
        self._fail = set(fail or [])
        self.queried = []

    async def request_response(self, sid, cmd, payload, timeout=30.0,
                               signing_secret=None):
        self.queried.append(sid)
        if sid in self._fail:
            raise RuntimeError(f"{sid} timeout")
        data = self._replies.get(sid, {})
        return {"payload": {"data": dict(data, spoke_connected=True)}}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
@pytest.mark.parametrize("stale_first", [False, True])
@pytest.mark.parametrize("same_timestamp", [False, True])
async def test_cached_duplicate_does_not_mark_live_inventory_stale(kind, stale_first, same_timestamp):
    """A cached duplicate must not label a selected live copy as offline."""
    row = {"node": "host", "unique_id": "cluster/host/100", "telemetry_ts": 100}
    live = {kind: [{**row, "telemetry_ts": 100 if same_timestamp else 200}]}
    cached = {kind: [row], "stale": True}
    hub = _Hub({"live": live, "cached": cached})
    spokes = ["cached", "live"] if stale_first else ["live", "cached"]

    if kind == "nodes":
        out = await pxmx._aggregate_pxmx_nodes(hub, spokes)
    else:
        out = await pxmx._aggregate_pxmx_vms(hub, spokes, {})

    assert len(out[kind]) == 1
    assert out[kind][0]["spoke_id"] == "live"
    assert out.get("stale") is not True
    assert out["spoke_connected"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
@pytest.mark.parametrize("include_live", [False, True])
async def test_retained_cached_inventory_remains_stale(kind, include_live):
    """Keep the warning when a cached-only host or VM is actually displayed."""
    cached = {"node": "cached-host", "unique_id": "cluster/cached-host/100", "telemetry_ts": 100}
    live = {"node": "live-host", "unique_id": "cluster/live-host/101", "telemetry_ts": 200}
    hub = _Hub({"cached": {kind: [cached], "stale": True}, "live": {kind: [live]}})
    spokes = ["cached", "live"] if include_live else ["cached"]

    if kind == "nodes":
        out = await pxmx._aggregate_pxmx_nodes(hub, spokes)
    else:
        out = await pxmx._aggregate_pxmx_vms(hub, spokes, {})

    assert any(row["spoke_id"] == "cached" for row in out[kind])
    assert out["stale"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
async def test_empty_cached_spoke_does_not_mark_other_inventory_stale(kind):
    """A stale spoke contributing no rows must not badge another spoke's data."""
    row = {"node": "host", "unique_id": "cluster/host/100", "telemetry_ts": 200}
    hub = _Hub({"cached": {kind: [], "stale": True}, "live": {kind: [row]}})

    if kind == "nodes":
        out = await pxmx._aggregate_pxmx_nodes(hub, ["cached", "live"])
    else:
        out = await pxmx._aggregate_pxmx_vms(hub, ["cached", "live"], {})

    assert len(out[kind]) == 1
    assert out.get("stale") is not True


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
@pytest.mark.parametrize("tenant,hidden,moved,expected", [
    ("tenant-a", set(), False, True),
    ("tenant-b", set(), False, False),
    ("tenant-a", {"host-a"}, False, False),
    ("tenant-a", set(), True, False),
])
async def test_empty_cache_warning_respects_current_owner_and_hidden_hosts(
        kind, tenant, hidden, moved, expected):
    """Empty cached inventory is visible only to its current, unhidden owner."""
    hub = _Hub({"cached": {kind: [], "stale": True, "_pxmx_empty_cache_agents": [
        {"agent_id": "agent-a", "node": "host-a"}]}})
    hub.state = SimpleNamespace(system_state={
        "agent_config": {"agent-a": {"client_simulation": {
            "tenant_pinned": True, "tenant_id": "tenant-a"}}},
        "module_metadata": {},
    })
    hub.get_spoke_for_agent = lambda agent, fallback_hypervisor=False: (
        "other" if moved else "cached")
    if kind == "nodes":
        out = await pxmx._aggregate_pxmx_nodes(hub, ["cached"], tenant=tenant)
    else:
        out = await pxmx._aggregate_pxmx_vms(hub, ["cached"], {}, tenant=tenant)
    out = pxmx._filter_pxmx_inventory(hub, out, tenant, ["cached"])
    out = pxmx._pxmx_hide_empty_cache_agents(out, hidden)
    out = pxmx._pxmx_visible_stale(out, (kind,))
    assert (out.get("stale") is True) is expected
    assert "_pxmx_empty_cache_agents" not in out
    assert "_pxmx_stale_spokes" not in out


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,offline", [
    ("nodes", False), ("nodes", True), ("vms", False), ("vms", True),
])
async def test_empty_cached_owner_does_not_badge_live_rows(kind, offline):
    """An empty stale snapshot cannot make other visible live data look offline."""
    hub = _Hub({
        "cached": {kind: [], "stale": True, "_pxmx_empty_cache_agents": [
            {"agent_id": "old", "node": "old-host"}]},
        "live": {kind: [{"node": "live-host", "unique_id": "live-host/1",
                          "offline": offline}]},
    })
    if kind == "nodes":
        out = await pxmx._aggregate_pxmx_nodes(hub, ["cached", "live"])
    else:
        out = await pxmx._aggregate_pxmx_vms(hub, ["cached", "live"], {})
    out = pxmx._pxmx_visible_stale(out, (kind,))
    assert out.get("stale") is not True
    assert "_pxmx_empty_cache_agents" not in out


def test_offline_roster_row_does_not_hide_empty_cache_warning():
    """A synthetic offline host is not evidence that inventory is live."""
    data = {"nodes": [{"node": "host", "offline": True}], "stale": True,
            "_pxmx_stale_spokes": ["cached"],
            "_pxmx_empty_cache_agents": [{"agent_id": "old", "spoke_id": "cached"}]}
    assert pxmx._pxmx_visible_stale(data, ("nodes",))["stale"] is True


@pytest.mark.parametrize("hostname", ["HOST-A", "agent-a", ""])
def test_hidden_host_warning_excludes_unverifiable_cache_names(hostname):
    """Case variants and agent-id hostname fallbacks cannot bypass hiding."""
    data = {"_pxmx_empty_cache_agents": [{"agent_id": "agent-a", "node": hostname}]}
    assert pxmx._pxmx_hide_empty_cache_agents(data, {"host-a"})["_pxmx_empty_cache_agents"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
async def test_empty_cached_agent_moved_to_another_spoke_is_not_stale_for_admin(kind):
    """Even an unscoped reader must not inherit an old parent's empty snapshot."""
    hub = _Hub({"cached": {kind: [], "stale": True, "_pxmx_empty_cache_agents": [
        {"agent_id": "agent-a", "node": "host-a"}]}})
    hub.state = SimpleNamespace(system_state={})
    hub.get_spoke_for_agent = lambda agent, fallback_hypervisor=False: "current"
    if kind == "nodes":
        out = await pxmx._aggregate_pxmx_nodes(hub, ["cached"])
    else:
        out = await pxmx._aggregate_pxmx_vms(hub, ["cached"], {})
    out = pxmx._pxmx_visible_stale(out, (kind,))
    assert out.get("stale") is not True
    assert "_pxmx_empty_cache_agents" not in out


# ── _aggregate_pxmx_vms ──────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_vms_merge_across_hypervisor_and_simulation_spokes():
    hub = _Hub({
        "pxmx-1": {"vms": [{"unique_id": "PXMX/PXMX/100", "name": "infra-vm"}]},
        "cs-06":  {"vms": [{"unique_id": "CS/CS/200", "name": "sim-host-vm"}]},
    })
    out = await pxmx._aggregate_pxmx_vms(hub, ["pxmx-1", "cs-06"], {})
    names = sorted(v["name"] for v in out["vms"])
    assert names == ["infra-vm", "sim-host-vm"]
    assert out["spoke_connected"] is True
    assert set(hub.queried) == {"pxmx-1", "cs-06"}


@pytest.mark.asyncio
async def test_vms_one_dead_spoke_does_not_drop_the_other():
    hub = _Hub({
        "pxmx-1": {"vms": [{"unique_id": "PXMX/PXMX/100", "name": "infra-vm"}]},
        "cs-06":  {"vms": [{"unique_id": "CS/CS/200", "name": "sim-host-vm"}]},
    }, fail=["pxmx-1"])
    out = await pxmx._aggregate_pxmx_vms(hub, ["pxmx-1", "cs-06"], {})
    assert [v["name"] for v in out["vms"]] == ["sim-host-vm"]
    assert out["spoke_connected"] is True


@pytest.mark.asyncio
async def test_vms_all_spokes_fail_raises_for_warm_fallback():
    hub = _Hub({"pxmx-1": {}, "cs-06": {}}, fail=["pxmx-1", "cs-06"])
    with pytest.raises(Exception):
        await pxmx._aggregate_pxmx_vms(hub, ["pxmx-1", "cs-06"], {})


# ── _aggregate_pxmx_nodes ────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_nodes_merge_across_hypervisor_and_simulation_spokes():
    hub = _Hub({
        "pxmx-1": {"nodes": [{"node": "PXMX", "status": "online"}]},
        "cs-06":  {"nodes": [{"node": "pxmx-cs-svr-06", "status": "online"}]},
    })
    out = await pxmx._aggregate_pxmx_nodes(hub, ["pxmx-1", "cs-06"])
    assert sorted(n["node"] for n in out["nodes"]) == ["PXMX", "pxmx-cs-svr-06"]
    assert out["spoke_connected"] is True


@pytest.mark.asyncio
async def test_nodes_one_dead_spoke_does_not_drop_the_other():
    hub = _Hub({
        "pxmx-1": {"nodes": [{"node": "PXMX", "status": "online"}]},
        "cs-06":  {"nodes": [{"node": "pxmx-cs-svr-06", "status": "online"}]},
    }, fail=["cs-06"])
    out = await pxmx._aggregate_pxmx_nodes(hub, ["pxmx-1", "cs-06"])
    assert [n["node"] for n in out["nodes"]] == ["PXMX"]


@pytest.mark.asyncio
async def test_nodes_all_spokes_fail_raises_for_warm_fallback():
    hub = _Hub({"pxmx-1": {}, "cs-06": {}}, fail=["pxmx-1", "cs-06"])
    with pytest.raises(Exception):
        await pxmx._aggregate_pxmx_nodes(hub, ["pxmx-1", "cs-06"])


@pytest.mark.asyncio
async def test_nodes_dedupes_a_cluster_split_across_dedicated_spokes():
    """The reported bug: a real 4-node PVE cluster where each node is hosted
    by its OWN dedicated/cs spoke (split-topology), not one spoke with 4
    connected agents. Each spoke's single agent still self-reports the FULL
    cluster (pvesh get /cluster/resources is cluster-wide), so 4 spokes x 4
    nodes must collapse to 4 rows, not 16 — the same fan-out duplication
    already fixed one layer down (within one spoke's connected_agents), now
    fixed at the cross-SPOKE layer too."""
    cluster_nodes = [
        {"node": "pxmx-cs-svr-01", "status": "online"},
        {"node": "pxmx-cs-svr-02", "status": "online"},
        {"node": "pxmx-cs-svr-03", "status": "online"},
        {"node": "pxmx-cs-svr-04", "status": "online"},
    ]
    hub = _Hub({
        f"cs-svr-{i:02d}": {"nodes": [dict(n) for n in cluster_nodes],
                            "telemetry_ts": 100.0 + i}
        for i in range(1, 5)
    })
    spokes = [f"cs-svr-{i:02d}" for i in range(1, 5)]
    out = await pxmx._aggregate_pxmx_nodes(hub, spokes)
    assert sorted(n["node"] for n in out["nodes"]) == [
        "pxmx-cs-svr-01", "pxmx-cs-svr-02", "pxmx-cs-svr-03", "pxmx-cs-svr-04"]


@pytest.mark.asyncio
async def test_vms_dedupes_a_cluster_split_across_dedicated_spokes_by_unique_id():
    """Same split-topology duplication for the VM list — must dedup by
    unique_id, not a bare (node, vmid) tuple that collides distinct VMs
    missing both fields (regression: a first cut of this fix used (node,
    vmid) here and silently dropped a real VM in the mixed-hosting test)."""
    vms = [{"unique_id": "lab/pxmx-cs-svr-01/101", "node": "pxmx-cs-svr-01", "vmid": 101},
           {"unique_id": "lab/pxmx-cs-svr-02/102", "node": "pxmx-cs-svr-02", "vmid": 102}]
    hub = _Hub({
        f"cs-svr-{i:02d}": {"vms": [dict(v) for v in vms], "telemetry_ts": 100.0 + i}
        for i in range(1, 5)
    })
    spokes = [f"cs-svr-{i:02d}" for i in range(1, 5)]
    out = await pxmx._aggregate_pxmx_vms(hub, spokes, {})
    assert sorted(v["unique_id"] for v in out["vms"]) == [
        "lab/pxmx-cs-svr-01/101", "lab/pxmx-cs-svr-02/102"]


# ── FAILED / FAILURE replies are errors, not empty inventory ─────────────────

@pytest.mark.parametrize("envelope", ["outer", "data"])
@pytest.mark.parametrize("field", ["status", "result"])
@pytest.mark.parametrize("value", ["FAILED", "failed", "FAILURE", "Failure"])
def test_spoke_data_or_raise_treats_failed_indicators_as_errors(envelope, field, value):
    """FAILED / FAILURE in status or result raises whether it sits on the outer
    envelope or in the unwrapped data; status=ERROR still raises the same way."""
    def reply(fields):
        """Put the fields on the outer envelope or inside the unwrapped data."""
        if envelope == "outer":
            return dict(fields, message="boom", payload={"data": {"vms": []}})
        return {"payload": {"data": dict(fields, message="boom", vms=[])}}

    with pytest.raises(RuntimeError, match="boom"):
        pxmx._spoke_data_or_raise("cs-06", "PXMX_LIST_VMS", reply({field: value}))
    with pytest.raises(RuntimeError, match="boom"):
        pxmx._spoke_data_or_raise("cs-06", "PXMX_LIST_VMS", reply({"status": "ERROR"}))


_QUERY_ERROR_INVENTORY = {
    "vms": [{"unique_id": "lab/host-a/100", "name": "vm-100", "node": "host-a"}],
    "cluster": "lab",
}


def _reply_at(level, fields):
    """Place ``fields`` on the outer envelope or inside the unwrapped data."""
    if level == "outer":
        return dict(fields, payload={"data": dict(_QUERY_ERROR_INVENTORY)})
    return {"payload": {"data": dict(_QUERY_ERROR_INVENTORY, **fields)}}


@pytest.mark.parametrize("level", ["outer", "data"])
@pytest.mark.parametrize("value", ["ERROR", "error", "Error"])
def test_result_error_is_an_error_at_either_envelope_level(level, value):
    """``result: ERROR`` raises (case-insensitive) even with plausible rows."""
    with pytest.raises(RuntimeError, match="boom"):
        pxmx._spoke_data_or_raise("cs-06", "PXMX_LIST_VMS",
                                  _reply_at(level, {"result": value, "message": "boom"}))


@pytest.mark.parametrize("level", ["outer", "data"])
def test_nonempty_error_is_an_error_at_either_envelope_level(level):
    """The Agent's ``{vms: [], cluster, error}`` failure shape raises, with no status."""
    with pytest.raises(RuntimeError, match="boom"):
        pxmx._spoke_data_or_raise("cs-06", "PXMX_LIST_VMS",
                                  _reply_at(level, {"error": "boom"}))


@pytest.mark.parametrize("level", ["outer", "data"])
@pytest.mark.parametrize("extra", [
    {}, {"error": ""}, {"error": None}, {"status": "SUCCESS", "error": ""},
])
def test_absent_or_empty_error_is_a_good_answer(level, extra):
    """An absent or empty ``error`` is still a successful inventory reply."""
    out = pxmx._spoke_data_or_raise("cs-06", "PXMX_LIST_VMS", _reply_at(level, extra))
    assert out["vms"] == _QUERY_ERROR_INVENTORY["vms"]


_FAILED_ROWS = {
    "nodes": [{"node": "failed-host", "status": "online"}],
    "vms": [{"unique_id": "lab/failed-host/100", "name": "failed-vm", "node": "failed-host"}],
}
_HEALTHY_ROWS = {
    "nodes": [{"node": "healthy-host", "status": "online"}],
    "vms": [{"unique_id": "lab/healthy-host/200", "name": "healthy-vm", "node": "healthy-host"}],
}


def _failed_spoke(kind, field, value):
    """A reply that still carries plausible rows but reports failure."""
    return {kind: [dict(r) for r in _FAILED_ROWS[kind]], field: value}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
@pytest.mark.parametrize("field,value", [("status", "failed"), ("result", "FAILURE")])
async def test_failed_spoke_is_omitted_when_another_spoke_succeeds(kind, field, value):
    """A failed reply's rows are dropped; the healthy spoke still answers."""
    hub = _Hub({
        "failed": _failed_spoke(kind, field, value),
        "healthy": {kind: [dict(r) for r in _HEALTHY_ROWS[kind]]},
    })
    if kind == "nodes":
        out = await pxmx._aggregate_pxmx_nodes(hub, ["failed", "healthy"])
    else:
        out = await pxmx._aggregate_pxmx_vms(hub, ["failed", "healthy"], {})
    assert [row["spoke_id"] for row in out[kind]] == ["healthy"]
    assert out["spoke_connected"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
@pytest.mark.parametrize("field,value", [("status", "FAILED"), ("result", "failure")])
async def test_all_failed_spokes_raise_for_warm_cache_fallback(kind, field, value):
    """When every spoke reports FAILED/FAILURE, aggregation raises so the
    caller keeps the warm cache instead of publishing empty inventory."""
    hub = _Hub({
        "failed-a": _failed_spoke(kind, field, value),
        "failed-b": _failed_spoke(kind, field, value),
    })
    with pytest.raises(RuntimeError):
        if kind == "nodes":
            await pxmx._aggregate_pxmx_nodes(hub, ["failed-a", "failed-b"])
        else:
            await pxmx._aggregate_pxmx_vms(hub, ["failed-a", "failed-b"], {})


@pytest.mark.asyncio
async def test_query_error_spoke_rows_are_not_merged_into_mixed_vm_sync():
    """A spoke that returns rows with a nonempty ``error`` contributes none of
    them, is recorded as failed, and a healthy spoke's VMs still come through."""
    hub = _Hub({
        "failing": {"vms": [dict(r) for r in _FAILED_ROWS["vms"]],
                    "cluster": "lab", "error": "query failed"},
        "healthy": {"vms": [dict(r) for r in _HEALTHY_ROWS["vms"]]},
    })
    failed = []
    out = await pxmx._aggregate_pxmx_vms(hub, ["failing", "healthy"], {}, failed=failed)
    assert [v["name"] for v in out["vms"]] == ["healthy-vm"]
    assert failed == ["failing"]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
async def test_healthy_empty_success_still_aggregates_without_raising(kind):
    """A healthy spoke with no rows is a good answer, not a failure."""
    hub = _Hub({"healthy": {kind: [], "status": "SUCCESS", "result": "SUCCESS"}})
    if kind == "nodes":
        out = await pxmx._aggregate_pxmx_nodes(hub, ["healthy"])
    else:
        out = await pxmx._aggregate_pxmx_vms(hub, ["healthy"], {})
    assert out[kind] == []
    assert out["spoke_connected"] is True
