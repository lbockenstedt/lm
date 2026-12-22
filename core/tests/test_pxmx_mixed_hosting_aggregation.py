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
@pytest.mark.parametrize("kind", ["nodes", "vms"])
async def test_partial_agent_inventory_stays_live_and_visible(kind):
    """The hub keeps healthy rows without conflating partial with cached data."""
    row = {"node": "pve1", "unique_id": "cluster/pve1/101", "name": "healthy-vm"}
    hub = _Hub({"partial": {kind: [row], "partial": True}})
    if kind == "nodes":
        out = await pxmx._aggregate_pxmx_nodes(hub, ["partial"])
    else:
        out = await pxmx._aggregate_pxmx_vms(hub, ["partial"], {})
    assert len(out[kind]) == 1
    assert out[kind][0]["spoke_id"] == "partial"
    assert out["partial"] is True
    assert out.get("stale") is not True


@pytest.mark.asyncio
async def test_partial_vm_reply_keeps_rows_and_blocks_missing_vm_deletes():
    """A partial live reply still upserts healthy rows and marks the spoke incomplete."""
    hub = _Hub({
        "partial": {"vms": [
            {"unique_id": "cluster/pve1/101", "name": "healthy-vm"},
        ], "partial": True},
    })
    failed = []
    out = await pxmx._aggregate_pxmx_vms(hub, ["partial"], {}, failed=failed)
    assert [vm["name"] for vm in out["vms"]] == ["healthy-vm"]
    assert failed == ["partial"]


@pytest.mark.asyncio
async def test_empty_partial_vm_reply_is_still_marked_incomplete():
    """An empty partial live reply is still incomplete, so missing VMs are not deleted."""
    hub = _Hub({"partial": {"vms": [], "partial": True}})
    failed = []
    out = await pxmx._aggregate_pxmx_vms(hub, ["partial"], {}, failed=failed)
    assert out["vms"] == []
    assert failed == ["partial"]


@pytest.mark.asyncio
async def test_empty_successful_vm_inventory_is_not_marked_failed():
    """A healthy empty inventory is complete and must not enter the failed list."""
    hub = _Hub({"empty": {"vms": []}})
    failed = []
    out = await pxmx._aggregate_pxmx_vms(hub, ["empty"], {}, failed=failed)
    assert out["vms"] == []
    assert failed == []
    assert "partial" not in out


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


@pytest.mark.asyncio
async def test_nodes_mixed_failure_marks_partial_not_stale():
    """A failed sibling spoke keeps the healthy rows but marks the result partial, not stale."""
    hub = _Hub({
        "pxmx-1": {"nodes": [{"node": "PXMX", "status": "online"}]},
        "cs-06":  {"nodes": [{"node": "pxmx-cs-svr-06", "status": "online"}]},
    }, fail=["cs-06"])
    out = await pxmx._aggregate_pxmx_nodes(hub, ["pxmx-1", "cs-06"])
    assert [n["node"] for n in out["nodes"]] == ["PXMX"]
    assert out["partial"] is True
    assert out.get("stale") is not True
    assert out["spoke_connected"] is True


@pytest.mark.asyncio
async def test_vms_mixed_failure_marks_partial_and_records_failed():
    """A failed sibling spoke keeps the healthy VMs, marks partial, and still records the failed id."""
    hub = _Hub({
        "pxmx-1": {"vms": [{"unique_id": "PXMX/PXMX/100", "name": "infra-vm"}]},
        "cs-06":  {"vms": [{"unique_id": "CS/CS/200", "name": "sim-host-vm"}]},
    }, fail=["pxmx-1"])
    failed = []
    out = await pxmx._aggregate_pxmx_vms(hub, ["pxmx-1", "cs-06"], {}, failed=failed)
    assert [v["name"] for v in out["vms"]] == ["sim-host-vm"]
    assert out["partial"] is True
    assert out.get("stale") is not True
    assert failed == ["pxmx-1"]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
async def test_healthy_only_aggregate_is_not_partial(kind):
    """When every spoke answers, the merged envelope carries no partial flag."""
    row = {"node": "pve1", "unique_id": "cluster/pve1/101", "name": "vm"}
    hub = _Hub({"a": {kind: [dict(row)]}, "b": {kind: [{**row, "node": "pve2", "unique_id": "cluster/pve2/102"}]}})
    if kind == "nodes":
        out = await pxmx._aggregate_pxmx_nodes(hub, ["a", "b"])
    else:
        out = await pxmx._aggregate_pxmx_vms(hub, ["a", "b"], {})
    assert len(out[kind]) == 2
    assert "partial" not in out


# ── second-round state matrix: stale / failed / partial siblings ─────────────

async def _aggregate(kind, hub, spokes, failed=None):
    """Run the nodes or VMs aggregator for the given spokes."""
    if kind == "nodes":
        return await pxmx._aggregate_pxmx_nodes(hub, spokes)
    return await pxmx._aggregate_pxmx_vms(hub, spokes, {}, failed=failed)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
@pytest.mark.parametrize("stale_rows", [False, True])
async def test_stale_reply_with_live_sibling_marks_partial(kind, stale_rows):
    """A stale sibling (empty or not) makes the merge partial without staling live rows."""
    cached = {"node": "old", "unique_id": "c/old/1", "telemetry_ts": 1}
    live = {"node": "new", "unique_id": "c/new/2", "telemetry_ts": 2}
    hub = _Hub({"cached": {kind: [cached] if stale_rows else [], "stale": True},
                "live": {kind: [live]}})
    out = await _aggregate(kind, hub, ["cached", "live"])
    assert out["partial"] is True
    by_spoke = {row["spoke_id"] for row in out[kind]}
    assert "live" in by_spoke
    assert ("cached" in by_spoke) is stale_rows
    assert not any(row.get("stale") for row in out[kind] if row["spoke_id"] == "live")


@pytest.mark.asyncio
async def test_stale_vm_reply_with_failed_collector_is_skipped_but_partial():
    """With a failed collector a stale reply is not trusted inventory, and the merge is partial."""
    hub = _Hub({"cached": {"vms": [{"unique_id": "c/old/1"}], "stale": True},
                "live": {"vms": [{"unique_id": "c/new/2"}]}})
    failed = []
    out = await pxmx._aggregate_pxmx_vms(hub, ["cached", "live"], {}, failed=failed)
    assert [vm["unique_id"] for vm in out["vms"]] == ["c/new/2"]
    assert out["partial"] is True
    assert failed == ["cached"]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
@pytest.mark.parametrize("field,value", [
    ("status", "FAILED"), ("status", "failure"), ("result", "failed"), ("status", "ERROR"),
])
async def test_failed_reply_with_live_sibling_is_partial_not_empty_success(kind, field, value):
    """An explicit failure reply is skipped (and recorded), the live sibling is kept, partial set."""
    live = {"node": "new", "unique_id": "c/new/2"}
    hub = _Hub({"bad": {kind: [], field: value}, "live": {kind: [live]}})
    failed = []
    out = await _aggregate(kind, hub, ["bad", "live"], failed=failed)
    assert [row["spoke_id"] for row in out[kind]] == ["live"]
    assert out["partial"] is True
    if kind == "vms":
        assert failed == ["bad"]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
async def test_all_failed_replies_raise_for_warm_fallback(kind):
    """If every spoke explicitly reports failure the warm-cache fallback still triggers."""
    hub = _Hub({"a": {kind: [], "status": "FAILED"}, "b": {kind: [], "result": "failure"}})
    with pytest.raises(RuntimeError):
        await _aggregate(kind, hub, ["a", "b"])


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["nodes", "vms"])
async def test_partial_reply_with_live_sibling_keeps_rows_and_is_partial(kind):
    """A partial sibling keeps its live rows, marks partial, and is recorded when asked."""
    part = {"node": "p", "unique_id": "c/p/1"}
    live = {"node": "l", "unique_id": "c/l/2"}
    hub = _Hub({"part": {kind: [part], "partial": True}, "live": {kind: [live]}})
    failed = []
    out = await _aggregate(kind, hub, ["part", "live"], failed=failed)
    assert {row["spoke_id"] for row in out[kind]} == {"part", "live"}
    assert out["partial"] is True
    assert out.get("stale") is not True
    if kind == "vms":
        assert "part" in failed
