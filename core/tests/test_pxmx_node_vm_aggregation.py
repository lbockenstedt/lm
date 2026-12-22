"""Unit tests for ``pxmx_node_vm_aggregation`` — the shared GET_NODE_STATS /
PXMX_LIST_VMS logic used by EVERY agent-hosting control plane (a dedicated
pxmx hypervisor spoke AND a cs/simulation spoke hosting its own Proxmox agent
listener). Ported out of pxmx's ``ProxmoxSpoke`` so a cs-hosted host answers
these two commands identically instead of falling through to "not supported
by <module>" (the Hypervisors-page bug this fixes — see
``messaging/control_plane.py``'s ``handle_system_command``).
"""
import asyncio
import json
import os
import sys

_LM_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _LM_ROOT not in sys.path:
    sys.path.insert(0, _LM_ROOT)

from core.src.messaging import pxmx_node_vm_aggregation as agg  # noqa: E402
from core.src.messaging.control_plane import BaseControlPlane   # noqa: E402


def _run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


class _FakeCP:
    """Minimal stand-in for an ``AgentHostingControlPlane`` — only the
    ``connected_agents``/``send_to_agent``/``disk_cache`` surface these
    functions actually use."""

    def __init__(self, connected_agents=None, disk_cache=None):
        self.connected_agents = connected_agents or {}
        self.disk_cache = disk_cache if disk_cache is not None else {}
        self.calls = []

    async def send_to_agent(self, cmd, data, agent_id=None, timeout=None):
        self.calls.append((cmd, data, agent_id))
        return {"ok": True, "rc": 0, "stdout": "[]"}


class _ScriptedCP(_FakeCP):
    """Fake control plane returning configured RUN_COMMAND replies per agent."""

    def __init__(self, replies, connected_agents, disk_cache=None):
        """Keep per-agent reply queues for live inventory queries."""
        super().__init__(connected_agents, disk_cache)
        self.replies = {agent_id: list(queue) for agent_id, queue in replies.items()}

    async def send_to_agent(self, cmd, data, agent_id=None, timeout=None):
        """Return the next scripted response, then a valid empty command result."""
        self.calls.append((cmd, data, agent_id))
        queue = self.replies.setdefault(agent_id, [])
        if queue:
            return queue.pop(0)
        return {"ok": True, "rc": 0, "stdout": "[]"}


def _runner_response(rows):
    """Build a successful RUN_COMMAND response containing JSON rows."""
    return {"ok": True, "rc": 0, "stdout": json.dumps(rows)}


def _runner_failure(stderr="command failed"):
    """Build a failed RUN_COMMAND process-result shape (ok=False, nonzero rc)."""
    return {"ok": False, "rc": 1, "stderr": stderr}


# ── _agent_response_error ─────────────────────────────────────────────────

def test_agent_response_error_detects_direct_runner_failure():
    """A direct RUN_COMMAND failure envelope (ok=False, rc, stderr) is an error."""
    err = agg._agent_response_error(_runner_failure("boom"))
    assert err == "boom"


def test_agent_response_error_detects_nested_runner_failure():
    """A runner failure under ``payload.data`` is an error, not an empty result."""
    err = agg._agent_response_error({"payload": {"data": _runner_failure("boom")}})
    assert err == "boom"


def test_agent_response_error_ignores_plain_data_dict_without_runner_fields():
    """An arbitrary data dict without runner fields is not a runner error."""
    assert agg._agent_response_error({"data": {"nodes": []}}) is None


# ── get_node_stats ────────────────────────────────────────────────────────

def test_get_node_stats_telemetry_cache_hit_no_run_command():
    cp = _FakeCP({"agent-1": {"cluster_name": "clusterA",
                              "nodes": [{"node": "pve1", "status": "online"}]}})
    r = _run(agg.get_node_stats(cp, {}))
    assert r["status"] == "SUCCESS"
    assert r["nodes"] == [{"node": "pve1", "status": "online", "agent_id": "agent-1",
                           "cluster": "clusterA", "telemetry_ts": 0}]
    assert cp.calls == []  # telemetry cache hit — no RUN_COMMAND round-trip


def test_get_node_stats_no_agents_no_cache_returns_empty():
    cp = _FakeCP({})
    r = _run(agg.get_node_stats(cp, {}))
    assert r == {"status": "SUCCESS", "nodes": []}


def test_get_node_stats_no_control_plane():
    r = _run(agg.get_node_stats(None, {}))
    assert r == {"status": "ERROR", "error": "Control plane not initialised"}


def test_get_node_stats_falls_back_to_disk_cache_when_no_agents():
    cp = _FakeCP({}, disk_cache={"agent-1": {"cluster_name": "clusterA",
                                             "nodes": [{"node": "pve9"}]}})
    r = _run(agg.get_node_stats(cp, {}))
    assert r["status"] == "SUCCESS"
    assert r["stale"] is True
    assert r["nodes"][0]["node"] == "pve9"


def test_get_node_stats_marks_empty_offline_cache_stale():
    """An offline agent's empty cached inventory is not a fresh answer."""
    cp = _FakeCP({}, disk_cache={"agent-1": {"nodes": []}})
    result = _run(agg.get_node_stats(cp, {}))
    assert result["nodes"] == []
    assert result["stale"] is True
    assert "_pxmx_empty_cache_agents" not in result
    requested = _run(agg.get_node_stats(cp, {"include_empty_cache_owners": True}))
    assert requested["_pxmx_empty_cache_agents"] == [{"agent_id": "agent-1", "node": ""}]


def test_get_node_stats_fresh_empty_inventory_is_not_stale():
    """A connected agent's empty inventory is not an offline snapshot."""
    cp = _FakeCP({"agent-1": {"nodes": []}}, {"agent-1": {"nodes": []}})
    result = _run(agg.get_node_stats(cp, {"include_empty_cache_owners": True}))
    assert result["nodes"] == []
    assert result.get("stale") is not True
    assert "_pxmx_empty_cache_agents" not in result


def test_get_node_stats_dedupes_cluster_mates_by_node_hostname():
    """4 cluster-mate agents each self-report the FULL cluster's node
    membership (real pvesh /cluster/resources behavior) — must collapse to
    one row per physical node, not one row per (agent, node) pair."""
    peers = [{"node": "pve1", "status": "online"},
             {"node": "pve2", "status": "online"},
             {"node": "pve3", "status": "online"},
             {"node": "pve4", "status": "online"}]
    cp = _FakeCP({
        f"agent-{i}": {"cluster_name": f"agent-{i}",  # stale per-agent name
                       "telemetry_ts": 100.0 + i, "nodes": list(peers)}
        for i in range(4)
    })
    r = _run(agg.get_node_stats(cp, {}))
    assert r["status"] == "SUCCESS"
    assert sorted(n["node"] for n in r["nodes"]) == ["pve1", "pve2", "pve3", "pve4"]


def test_get_node_stats_freshest_cluster_mate_wins_on_conflict():
    """When cluster-mates disagree on a node's status (telemetry timing skew),
    the agent with the newer ``telemetry_ts`` wins — not whichever happened
    to be first in dict-iteration order."""
    cp = _FakeCP({
        "agent-old": {"cluster_name": "lab", "telemetry_ts": 100.0,
                      "nodes": [{"node": "pve1", "status": "offline"}]},
        "agent-new": {"cluster_name": "lab", "telemetry_ts": 200.0,
                      "nodes": [{"node": "pve1", "status": "online"}]},
    })
    r = _run(agg.get_node_stats(cp, {}))
    assert len(r["nodes"]) == 1
    assert r["nodes"][0]["status"] == "online"
    assert r["nodes"][0]["agent_id"] == "agent-new"


# ── list_vms ──────────────────────────────────────────────────────────────

def test_list_vms_telemetry_cache_hit():
    cp = _FakeCP({"agent-1": {"cluster_name": "clusterA",
                              "vms": [{"vmid": 101, "node": "pve1",
                                       "status": "running", "tags": ["prod"]}]}})
    r = _run(agg.list_vms(cp, {}))
    assert r["status"] == "SUCCESS"
    assert r["source"] == "telemetry_cache"
    assert r["vms"][0]["unique_id"] == "clusterA/pve1/101"
    assert cp.calls == []


def test_list_vms_tag_filter_excludes_non_matching():
    cp = _FakeCP({"agent-1": {"cluster_name": "c",
                              "vms": [{"vmid": 1, "node": "n", "tags": ["prod"]},
                                      {"vmid": 2, "node": "n", "tags": ["dev"]}]}})
    r = _run(agg.list_vms(cp, {"tag_filter": "dev"}))
    assert [v["vmid"] for v in r["vms"]] == [2]


def test_list_vms_dedupes_cluster_mates_by_node_and_vmid():
    """4 cluster-mate agents each self-report the FULL cluster's VM list —
    must collapse to one row per (node, vmid), not one row per agent."""
    vms = [{"vmid": 101, "node": "pve1"}, {"vmid": 102, "node": "pve2"}]
    cp = _FakeCP({
        f"agent-{i}": {"cluster_name": "lab", "telemetry_ts": 100.0 + i,
                       "vms": list(vms)}
        for i in range(4)
    })
    r = _run(agg.list_vms(cp, {}))
    assert sorted((v["node"], v["vmid"]) for v in r["vms"]) == [
        ("pve1", 101), ("pve2", 102)]


def test_list_vms_freshest_cluster_mate_wins_on_conflict():
    cp = _FakeCP({
        "agent-old": {"cluster_name": "lab", "telemetry_ts": 100.0,
                      "vms": [{"vmid": 101, "node": "pve1", "status": "stopped"}]},
        "agent-new": {"cluster_name": "lab", "telemetry_ts": 200.0,
                      "vms": [{"vmid": 101, "node": "pve1", "status": "running"}]},
    })
    r = _run(agg.list_vms(cp, {}))
    assert len(r["vms"]) == 1
    assert r["vms"][0]["status"] == "running"
    assert r["vms"][0]["agent_id"] == "agent-new"


def test_list_vms_no_control_plane():
    r = _run(agg.list_vms(None, {}))
    assert r == {"status": "ERROR", "error": "Control plane not initialised"}


def test_list_vms_marks_empty_offline_cache_stale():
    """An offline agent's empty cached VM list is not a live query."""
    cp = _FakeCP({}, disk_cache={"agent-1": {"vms": []}})
    result = _run(agg.list_vms(cp, {}))
    assert result["vms"] == []
    assert result["stale"] is True
    assert result["source"] == "disk_cache"
    assert "_pxmx_empty_cache_agents" not in result
    requested = _run(agg.list_vms(cp, {"include_empty_cache_owners": True}))
    assert requested["_pxmx_empty_cache_agents"] == [{"agent_id": "agent-1", "node": ""}]


def test_list_vms_fresh_empty_inventory_is_not_stale():
    """A connected agent's empty VM list is not an offline snapshot."""
    cp = _FakeCP({"agent-1": {"vms": []}}, {"agent-1": {"vms": []}})
    result = _run(agg.list_vms(cp, {"include_empty_cache_owners": True}))
    assert result["vms"] == []
    assert result.get("stale") is not True
    assert "_pxmx_empty_cache_agents" not in result


def test_list_vms_pinned_agent_unreachable_surfaces_error():
    async def _fake_send(cmd, data, agent_id=None, timeout=None):
        return {"status": "ERROR", "message": "agent unreachable"}
    cp = _FakeCP({})
    cp.send_to_agent = _fake_send
    r = _run(agg.list_vms(cp, {"agent_id": "dead-agent"}))
    assert r["status"] == "ERROR"


def test_get_node_stats_reports_total_agent_query_failure():
    """A RUN_COMMAND ERROR cannot be converted into a successful empty list."""
    cp = _ScriptedCP(
        {"agent-1": [{"status": "ERROR", "message": "agent unavailable"}]},
        {"agent-1": {"cluster_name": "clusterA"}},
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result["status"] == "ERROR"
    assert "incomplete" in result["message"]


def test_get_node_stats_payload_error_with_data_is_not_empty_success():
    """A payload-level ERROR beside an empty ``data`` dict is still a failure,
    not a successful empty node roster."""
    cp = _ScriptedCP(
        {"agent-1": [{"payload": {"status": "ERROR", "message": "agent unavailable",
                                   "data": {}}}]},
        {"agent-1": {"cluster_name": "clusterA"}},
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result["status"] == "ERROR"
    assert "incomplete" in result["message"]


def test_get_node_stats_reports_total_runner_failure():
    """A total RUN_COMMAND failure (ok=False) is not a healthy empty node roster."""
    cp = _ScriptedCP(
        {"agent-1": [_runner_failure("pvesh error")]},
        {"agent-1": {"cluster_name": "clusterA"}},
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result["status"] == "ERROR"
    assert "incomplete" in result["message"]


def test_get_node_stats_uses_saved_rows_when_live_agent_fails():
    """A failed live query may serve its saved inventory, but only as stale."""
    cp = _ScriptedCP(
        {"agent-1": [{"status": "ERROR", "message": "agent unavailable"}]},
        {"agent-1": {"cluster_name": "clusterA"}},
        {"agent-1": {"cluster_name": "clusterA",
                      "nodes": [{"node": "saved-node"}]}},
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["nodes"][0]["node"] == "saved-node"
    assert result["stale"] is True


def test_get_node_stats_keeps_healthy_nodes_and_marks_mixed_reply_partial():
    """Healthy rows stay live while a sibling agent failure marks the reply partial."""
    cp = _ScriptedCP(
        {
            "failed": [{"status": "ERROR", "message": "agent unavailable"}],
            "healthy": [_runner_response([
                {"type": "node", "node": "pve1", "status": "online"},
            ])],
        },
        {
            "failed": {"cluster_name": "failed-cluster"},
            "healthy": {"cluster_name": "healthy-cluster"},
        },
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result["status"] == "SUCCESS"
    assert [node["node"] for node in result["nodes"]] == ["pve1"]
    assert result["partial"] is True
    assert "stale" not in result


def test_get_node_stats_preserves_successful_empty_over_disk_cache():
    """A complete live empty inventory is not replaced by older cached nodes."""
    cp = _ScriptedCP(
        {"agent-1": [_runner_response([]), _runner_response([])]},
        {"agent-1": {"cluster_name": "clusterA"}},
        {"agent-1": {"nodes": [{"node": "old-node"}]}},
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result == {"status": "SUCCESS", "nodes": []}


def test_get_node_stats_uses_only_failed_agents_saved_rows():
    """A successful empty agent is not repopulated from its older disk snapshot."""
    cp = _ScriptedCP(
        {
            "failed": [{"status": "ERROR", "message": "agent unavailable"}],
            "empty": [_runner_response([]), _runner_response([])],
        },
        {"failed": {"cluster_name": "failed-cluster"},
         "empty": {"cluster_name": "empty-cluster"}},
        {
            "failed": {"cluster_name": "failed-cluster",
                       "nodes": [{"node": "failed-saved"}]},
            "empty": {"cluster_name": "empty-cluster",
                      "nodes": [{"node": "old-empty-node"}]},
        },
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["stale"] is True
    assert [node["node"] for node in result["nodes"]] == ["failed-saved"]


def test_get_node_stats_keeps_node_row_when_status_query_fails():
    """The successful node roster stays visible when a detail query fails."""
    cp = _ScriptedCP(
        {
            "agent-1": [
                _runner_response([]),
                _runner_response([{"node": "pve1", "status": "online", "maxcpu": 4}]),
                {"status": "ERROR", "message": "agent unavailable"},
            ],
        },
        {"agent-1": {"cluster_name": "clusterA"}},
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["nodes"][0]["node"] == "pve1"
    assert result["nodes"][0]["cpu_cores"] == 4
    assert result["partial"] is True


def test_list_vms_reports_total_agent_query_failure():
    """Failed agent replies are not counted as successful zero-VM inventories."""
    cp = _ScriptedCP(
        {"agent-1": [{"status": "ERROR", "message": "agent unavailable"}]},
        {"agent-1": {"cluster_name": "clusterA"}},
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "ERROR"
    assert "incomplete" in result["message"]


def test_list_vms_payload_error_with_data_is_not_empty_success():
    """A payload-level ERROR beside an empty ``data`` dict is still a failure,
    not a successful zero-VM inventory."""
    cp = _ScriptedCP(
        {"agent-1": [{"payload": {"status": "ERROR", "message": "agent unavailable",
                                   "data": {}}}]},
        {"agent-1": {"cluster_name": "clusterA"}},
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "ERROR"
    assert "incomplete" in result["message"]


def test_list_vms_reports_total_runner_failure():
    """A total RUN_COMMAND failure (ok=False) is not a healthy empty VM list."""
    cp = _ScriptedCP(
        {"agent-1": [_runner_failure("pvesh error")]},
        {"agent-1": {"cluster_name": "clusterA"}},
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "ERROR"
    assert "incomplete" in result["message"]


def test_list_vms_uses_saved_rows_when_live_agent_fails():
    """A failed live query may serve its saved VMs, but only as stale."""
    cp = _ScriptedCP(
        {"agent-1": [{"status": "ERROR", "message": "agent unavailable"}]},
        {"agent-1": {"cluster_name": "clusterA"}},
        {"agent-1": {"cluster_name": "clusterA",
                      "vms": [{"vmid": 101, "node": "pve1"}]}},
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["vms"][0]["vmid"] == 101
    assert result["stale"] is True


def test_list_vms_keeps_healthy_vms_and_marks_mixed_reply_partial():
    """Healthy VMs stay live while a sibling agent failure marks the reply partial."""
    cp = _ScriptedCP(
        {
            "failed": [{"status": "ERROR", "message": "agent unavailable"}],
            "healthy": [
                _runner_response([]),
                _runner_response([
                    {"type": "qemu", "node": "pve1", "vmid": 101,
                     "name": "healthy-vm", "status": "running"},
                ]),
            ],
        },
        {
            "failed": {"cluster_name": "failed-cluster"},
            "healthy": {"cluster_name": "healthy-cluster"},
        },
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "SUCCESS"
    assert [vm["name"] for vm in result["vms"]] == ["healthy-vm"]
    assert result["partial"] is True
    assert "stale" not in result


def test_list_vms_preserves_successful_empty_over_disk_cache():
    """A complete live empty VM list is not replaced by older cached VMs."""
    cp = _ScriptedCP(
        {
            "agent-1": [
                _runner_response([]),
                _runner_response([]),
                _runner_response([]),
            ],
        },
        {"agent-1": {"cluster_name": "clusterA"}},
        {"agent-1": {"vms": [{"vmid": 101, "node": "pve1"}]}},
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["vms"] == []
    assert result["source"] == "live_query"
    assert "stale" not in result


def test_list_vms_uses_only_failed_agents_saved_rows():
    """A successful empty agent is not repopulated from its older disk snapshot."""
    cp = _ScriptedCP(
        {
            "failed": [{"status": "ERROR", "message": "agent unavailable"}],
            "empty": [_runner_response([]), _runner_response([]), _runner_response([])],
        },
        {"failed": {"cluster_name": "failed-cluster"},
         "empty": {"cluster_name": "empty-cluster"}},
        {
            "failed": {"cluster_name": "failed-cluster",
                       "vms": [{"vmid": 101, "node": "pve1"}]},
            "empty": {"cluster_name": "empty-cluster",
                      "vms": [{"vmid": 202, "node": "pve2"}]},
        },
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["stale"] is True
    assert [vm["vmid"] for vm in result["vms"]] == [101]


def test_get_node_stats_mixed_empty_success_and_failure_is_partial_not_error():
    """A healthy empty inventory plus a failed agent is a partial live answer.

    The successful-empty agent's older disk snapshot must not be substituted."""
    cp = _ScriptedCP(
        {
            "failed": [{"status": "ERROR", "message": "agent unavailable"}],
            "empty": [_runner_response([]), _runner_response([])],
        },
        {"failed": {"cluster_name": "failed-cluster"},
         "empty": {"cluster_name": "empty-cluster"}},
        {"empty": {"cluster_name": "empty-cluster",
                   "nodes": [{"node": "old-empty-node"}]}},
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["nodes"] == []
    assert result["partial"] is True
    assert "stale" not in result


def test_get_node_stats_mixed_empty_success_and_runner_failure_is_partial():
    """A healthy empty agent beside a RUN_COMMAND runner failure is partial,
    not ERROR — the runner failure must be counted as a failed agent."""
    cp = _ScriptedCP(
        {
            "failed": [_runner_failure("pvesh error")],
            "empty": [_runner_response([]), _runner_response([])],
        },
        {"failed": {"cluster_name": "failed-cluster"},
         "empty": {"cluster_name": "empty-cluster"}},
        {"empty": {"cluster_name": "empty-cluster",
                   "nodes": [{"node": "old-empty-node"}]}},
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["nodes"] == []
    assert result["partial"] is True
    assert "stale" not in result


def test_get_node_stats_mixed_empty_success_and_failed_cache_is_stale_partial():
    """Cached rows from a failed agent beside a healthy-empty reply are stale and partial."""
    cp = _ScriptedCP(
        {
            "failed": [_runner_failure("pvesh error")],
            "empty": [_runner_response([]), _runner_response([])],
        },
        {"failed": {"cluster_name": "failed-cluster"},
         "empty": {"cluster_name": "empty-cluster"}},
        {"failed": {"cluster_name": "failed-cluster",
                    "nodes": [{"node": "cached-failed-node"}]},
         "empty": {"cluster_name": "empty-cluster",
                   "nodes": [{"node": "cached-empty-node"}]}},
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result["status"] == "SUCCESS"
    assert [node["node"] for node in result["nodes"]] == ["cached-failed-node"]
    assert result["stale"] is True
    assert result["partial"] is True


def test_get_node_stats_mixed_empty_success_and_nested_runner_failure_is_partial():
    """A runner failure under ``payload.data`` is also a failed agent: partial,
    not ERROR and not a healthy empty inventory."""
    cp = _ScriptedCP(
        {
            "failed": [{"payload": {"data": _runner_failure("pvesh error")}}],
            "empty": [_runner_response([]), _runner_response([])],
        },
        {"failed": {"cluster_name": "failed-cluster"},
         "empty": {"cluster_name": "empty-cluster"}},
        {"empty": {"cluster_name": "empty-cluster",
                   "nodes": [{"node": "old-empty-node"}]}},
    )
    result = _run(agg.get_node_stats(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["nodes"] == []
    assert result["partial"] is True
    assert "stale" not in result


def test_list_vms_mixed_empty_success_and_failure_is_partial_not_error():
    """A healthy empty VM list plus a failed agent is a partial live answer.

    The successful-empty agent's older disk snapshot must not be substituted."""
    cp = _ScriptedCP(
        {
            "failed": [{"status": "ERROR", "message": "agent unavailable"}],
            "empty": [_runner_response([]), _runner_response([]), _runner_response([])],
        },
        {"failed": {"cluster_name": "failed-cluster"},
         "empty": {"cluster_name": "empty-cluster"}},
        {"empty": {"cluster_name": "empty-cluster",
                   "vms": [{"vmid": 202, "node": "pve2"}]}},
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["vms"] == []
    assert result["partial"] is True
    assert "stale" not in result


def test_list_vms_mixed_empty_success_and_failed_cache_is_stale_partial():
    """Cached VMs from a failed agent beside a healthy-empty reply are stale and partial."""
    cp = _ScriptedCP(
        {
            "failed": [_runner_failure("pvesh error")],
            "empty": [_runner_response([]), _runner_response([]), _runner_response([])],
        },
        {"failed": {"cluster_name": "failed-cluster"},
         "empty": {"cluster_name": "empty-cluster"}},
        {"failed": {"cluster_name": "failed-cluster",
                    "vms": [{"vmid": 101, "node": "pve1"}]},
         "empty": {"cluster_name": "empty-cluster",
                   "vms": [{"vmid": 202, "node": "pve2"}]}},
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "SUCCESS"
    assert [vm["vmid"] for vm in result["vms"]] == [101]
    assert result["stale"] is True
    assert result["partial"] is True


def test_list_vms_mixed_empty_success_and_runner_failure_is_partial():
    """A healthy empty VM list beside a RUN_COMMAND runner failure is partial,
    not ERROR — the runner failure must be counted as a failed agent."""
    cp = _ScriptedCP(
        {
            "failed": [_runner_failure("pvesh error")],
            "empty": [_runner_response([]), _runner_response([]), _runner_response([])],
        },
        {"failed": {"cluster_name": "failed-cluster"},
         "empty": {"cluster_name": "empty-cluster"}},
        {"empty": {"cluster_name": "empty-cluster",
                   "vms": [{"vmid": 202, "node": "pve2"}]}},
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["vms"] == []
    assert result["partial"] is True
    assert "stale" not in result


def test_list_vms_mixed_empty_success_and_nested_runner_failure_is_partial():
    """A runner failure under ``payload.data`` is also a failed agent: partial,
    not ERROR and not a healthy empty VM inventory."""
    cp = _ScriptedCP(
        {
            "failed": [{"payload": {"data": _runner_failure("pvesh error")}}],
            "empty": [_runner_response([]), _runner_response([]), _runner_response([])],
        },
        {"failed": {"cluster_name": "failed-cluster"},
         "empty": {"cluster_name": "empty-cluster"}},
        {"empty": {"cluster_name": "empty-cluster",
                   "vms": [{"vmid": 202, "node": "pve2"}]}},
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "SUCCESS"
    assert result["vms"] == []
    assert result["partial"] is True
    assert "stale" not in result


def _node_scripted_queue(node_replies):
    """Scripted RUN_COMMAND replies for one agent: pools, cluster resources
    (empty, so the /nodes fallback runs), the /nodes list, then per-node
    qemu/lxc replies in the order given by ``node_replies``."""
    nodes = [node for node, _, _ in node_replies]
    queue = [_runner_response([]), _runner_response([]),
             _runner_response([{"node": n} for n in nodes])]
    for _, qemu, lxc in node_replies:
        queue += [qemu, lxc]
    return queue


def test_vms_from_agent_qemu_failure_keeps_earlier_node_vms_as_partial():
    """A qemu runner failure on a later node keeps the VMs from an earlier node
    and marks the list partial instead of discarding it as ERROR."""
    cp = _ScriptedCP(
        {"agent-1": _node_scripted_queue([
            ("pve1", _runner_response([{"vmid": 101, "name": "vm-101", "status": "running"}]),
             _runner_response([])),
            ("pve2", _runner_failure("qemu error"), _runner_response([])),
        ])},
        {"agent-1": {"cluster_name": "clusterA"}},
    )
    result = _run(agg._vms_from_agent(cp, "agent-1"))
    assert result.get("status") != "ERROR"
    assert [vm["vmid"] for vm in result["vms"]] == [101]
    assert result["partial"] is True


def test_list_vms_pinned_lxc_failure_keeps_earlier_node_vms_as_partial():
    """An lxc exception on a later node (raised, not a runner envelope) keeps the
    earlier node's VMs, and the pinned list_vms answer stays partial."""
    class _RaisingLxcCP(_ScriptedCP):
        """Raise on the second node's lxc query, as a transport timeout would."""

        async def send_to_agent(self, cmd, data, agent_id=None, timeout=None):
            """Raise for the pve2 lxc query; otherwise answer as the script says."""
            if "/nodes/pve2/lxc" in data.get("command", ""):
                self.calls.append((cmd, data, agent_id))
                raise TimeoutError("lxc timed out")
            return await super().send_to_agent(cmd, data, agent_id=agent_id, timeout=timeout)

    cp = _RaisingLxcCP(
        {"agent-1": _node_scripted_queue([
            ("pve1", _runner_response([]),
             _runner_response([{"vmid": 201, "name": "ct-201", "status": "running"}])),
            ("pve2", _runner_response([]), _runner_response([])),
        ])},
        {"agent-1": {"cluster_name": "clusterA"}},
    )
    result = _run(agg.list_vms(cp, {"agent_id": "agent-1"}))
    assert result["status"] == "SUCCESS"
    assert [vm["vmid"] for vm in result["vms"]] == [201]
    assert result["partial"] is True


def test_vms_from_agent_all_per_node_queries_failing_returns_error():
    """When every per-node qemu/lxc query fails, the result is ERROR, never a
    complete empty list."""
    cp = _ScriptedCP(
        {"agent-1": _node_scripted_queue([
            ("pve1", _runner_failure("qemu error"), _runner_failure("lxc error")),
        ])},
        {"agent-1": {"cluster_name": "clusterA"}},
    )
    result = _run(agg._vms_from_agent(cp, "agent-1"))
    assert result["status"] == "ERROR"
    assert "partial" not in result


def test_list_vms_aggregate_preserves_partial_from_one_agent():
    """In aggregate mode, a partial agent's VMs are kept and the reply stays
    partial even though no agent failed outright."""
    cp = _ScriptedCP(
        {
            "agent-1": _node_scripted_queue([
                ("pve1", _runner_response([{"vmid": 101, "name": "vm-101", "status": "running"}]),
                 _runner_response([])),
                ("pve2", _runner_failure("qemu error"), _runner_response([])),
            ]),
            "agent-2": _node_scripted_queue([
                ("pve3", _runner_response([{"vmid": 202, "name": "vm-202", "status": "running"}]),
                 _runner_response([])),
            ]),
        },
        {"agent-1": {"cluster_name": "clusterA"},
         "agent-2": {"cluster_name": "clusterB"}},
    )
    result = _run(agg.list_vms(cp, {}))
    assert result["status"] == "SUCCESS"
    assert sorted(vm["vmid"] for vm in result["vms"]) == [101, 202]
    assert result["partial"] is True
    assert "stale" not in result


# ── handle_system_command wiring (mirrors GET_AGENTS) ────────────────────

class _CPWithDispatch(BaseControlPlane):
    """Bypass BaseControlPlane.__init__ (heavy: websockets/threads) — only
    set what handle_system_command's GET_NODE_STATS/PXMX_LIST_VMS branches
    touch, mirroring the cs/pxmx control planes' actual attribute surface."""

    def __init__(self, connected_agents):
        self.connected_agents = connected_agents

    async def send_to_agent(self, cmd, data, agent_id=None, timeout=None):
        return {"ok": True, "rc": 0, "stdout": "[]"}


class _NonAgentHostingCP(BaseControlPlane):
    """A dns/dhcp/nw-style spoke: no connected_agents at all."""

    def __init__(self):
        pass


def test_handle_system_command_answers_get_node_stats_for_agent_hosting_spoke():
    cp = _CPWithDispatch({"a1": {"cluster_name": "c", "nodes": [{"node": "pve1"}]}})
    r = _run(cp.handle_system_command("GET_NODE_STATS", {}))
    assert r["status"] == "SUCCESS"
    assert r["nodes"][0]["node"] == "pve1"


def test_handle_system_command_answers_pxmx_list_vms_for_agent_hosting_spoke():
    cp = _CPWithDispatch({"a1": {"cluster_name": "c", "vms": [{"vmid": 5, "node": "n"}]}})
    r = _run(cp.handle_system_command("PXMX_LIST_VMS", {}))
    assert r["status"] == "SUCCESS"
    assert r["vms"][0]["vmid"] == 5


def test_handle_system_command_ignores_node_stats_for_non_agent_hosting_spoke():
    cp = _NonAgentHostingCP()
    r = _run(cp.handle_system_command("GET_NODE_STATS", {}))
    assert r is None  # falls through to module dispatch, unchanged from before
