"""``sync_all_vms`` across several hypervisor spokes.

Each pxmx spoke fronts a different Proxmox cluster. The sync must list ALL of
them before a replace-delete, otherwise each run deletes the other clusters'
VMs from NetBox (seen live: 213 <-> 25 VMs flapping every run).
"""
import asyncio
import logging

import pytest

from vm_sync import VmSyncMixin, _dedupe_by_cluster_vmid


class _Store:
    async def set_vm_sync_status(self, tid, st):
        pass


class _State:
    system_state = {"global_config": {}}
    tenant_state = {"tenants": {}}


class _Hub(VmSyncMixin):
    def __init__(self, lists, agent_id=""):
        self.state = _State()
        self.simulations_store = _Store()
        self._lists = lists  # spoke id -> list of VMs, or Exception
        self._agent_id = agent_id
        self.pushed = None

    def _vm_sync_cfg(self):
        """Return the requested test scope."""
        return {"agent_id": self._agent_id}

    def get_spoke_by_type(self, t):
        if t == "hypervisor":
            return next(iter(self._lists))
        return "netbox-1"

    def refresh_module_cache(self, name):
        pass

    def get_all_spokes_by_type(self, t):
        return list(self._lists)

    def get_spoke_for_agent(self, agent_id):
        """Route the configured agent to its test spoke."""
        return next(iter(self._lists))

    async def request_response(self, sid, cmd, payload, timeout=30.0):
        if cmd == "PXMX_LIST_VMS":
            r = self._lists[sid]
            if isinstance(r, Exception):
                raise r
            data = r if isinstance(r, dict) else {"status": "SUCCESS", "vms": r}
            return {"payload": {"data": data}}
        self.pushed = payload
        return {"payload": {"data": {"status": "SUCCESS",
                                     "pushed": len(payload["vms"])}}}


def _vm(cluster, node, vmid, name, ts=0):
    return {"unique_id": f"{cluster}/{node}/{vmid}", "cluster": cluster,
            "node": node, "vmid": vmid, "name": name, "telemetry_ts": ts}


def _run(hub):
    return asyncio.new_event_loop().run_until_complete(hub.sync_all_vms())


def _completeness_records(caplog):
    """Return the Hub log records about inventory completeness."""
    return [r for r in caplog.records
            if r.name == "Hub" and "completeness" in r.getMessage()]


def test_lists_every_hypervisor_spoke_without_unverified_deletion():
    hub = _Hub({"pxmx-a": [_vm("A", "n1", 100, "a1")],
                "pxmx-b": [_vm("B", "n1", 200, "b1"), _vm("B", "n2", 201, "b2")]})
    _run(hub)
    assert sorted(v["name"] for v in hub.pushed["vms"]) == ["a1", "b1", "b2"]
    assert hub.pushed["replace"] is False


def test_nonempty_reply_cannot_prove_disconnected_agents_are_included():
    """A live agent's rows cannot authorize deletion of an unreported agent's VMs."""
    hub = _Hub({"pxmx-a": {"status": "SUCCESS", "agent_count": 1,
                            "vms": [_vm("A", "n1", 100, "live")]}})
    _run(hub)
    assert [vm["name"] for vm in hub.pushed["vms"]] == ["live"]
    assert hub.pushed["replace"] is False


def test_complete_inventory_logs_completeness_at_info(caplog):
    """A poll without reported failures logs the upsert-only state at INFO."""
    hub = _Hub({"pxmx-a": [_vm("A", "n1", 100, "a1")],
                "pxmx-b": [_vm("B", "n1", 200, "b1")]})
    with caplog.at_level(logging.INFO, logger="Hub"):
        _run(hub)
    assert [r.levelno for r in _completeness_records(caplog)] == [logging.INFO]


def test_failed_inventory_logs_completeness_at_warning(caplog):
    """One failed spoke warns and prevents treating the aggregate as complete."""
    bad = RuntimeError("timed out")
    hub = _Hub({"pxmx-a": [_vm("A", "n1", 100, "a1")], "pxmx-b": bad})
    with caplog.at_level(logging.INFO, logger="Hub"):
        _run(hub)
    assert [r.levelno for r in _completeness_records(caplog)] == [logging.WARNING]
    assert hub.pushed["replace"] is False


def test_successful_empty_spoke_is_not_counted_incomplete(caplog):
    """An empty success beside a live spoke is complete and logs at INFO."""
    hub = _Hub({"pxmx-a": [_vm("A", "n1", 100, "a1")],
                "pxmx-b": {"status": "SUCCESS", "vms": []}})
    with caplog.at_level(logging.INFO, logger="Hub"):
        _run(hub)
    assert [r.levelno for r in _completeness_records(caplog)] == [logging.INFO]


def test_failed_spoke_disables_replace_delete():
    hub = _Hub({"pxmx-a": [_vm("A", "n1", 100, "a1")],
                "pxmx-b": RuntimeError("timed out")})
    _run(hub)
    assert [v["name"] for v in hub.pushed["vms"]] == ["a1"]
    assert hub.pushed["replace"] is False


@pytest.mark.parametrize("reply", [
    [],
    {"status": "SUCCESS", "vms": [_vm("B", "n", 200, "cached")], "stale": True},
    {"status": "SUCCESS"},
    {"status": "FAILED", "vms": [_vm("B", "n", 200, "failed")]},
    {"result": "failed", "vms": [_vm("B", "n", 200, "failed")]},
    {"status": "SUCCESS", "vms": [{"name": "missing-id"}]},
    {"status": "SUCCESS", "vms": ["invalid"]},
])
def test_incomplete_spoke_disables_replace_delete(reply):
    """Stale, failed or malformed replies must not establish complete inventory."""
    hub = _Hub({"pxmx-a": [_vm("A", "n", 100, "live")], "pxmx-b": reply})
    _run(hub)
    assert any(vm["name"] == "live" for vm in hub.pushed["vms"])
    assert all(vm["name"] != "failed" for vm in hub.pushed["vms"])
    assert all(vm["name"] != "cached" for vm in hub.pushed["vms"])
    assert hub.pushed["replace"] is False


def test_empty_inventory_disables_replace_delete():
    """An empty poll must not delete NetBox VM records."""
    hub = _Hub({"pxmx-a": []})
    _run(hub)
    assert hub.pushed["vms"] == []
    assert hub.pushed["replace"] is False


def test_stale_duplicate_disables_replace_even_when_live_row_wins():
    """Discarding a stale duplicate must not make its spoke complete."""
    hub = _Hub({"pxmx-a": [_vm("A", "n", 100, "live", ts=2)],
                "pxmx-b": {"vms": [_vm("A", "n", 100, "cached", ts=1)],
                           "stale": True}})
    _run(hub)
    assert [vm["name"] for vm in hub.pushed["vms"]] == ["live"]
    assert hub.pushed["replace"] is False


def test_only_stale_inventory_is_not_pushed():
    """Cached inventory must not overwrite live NetBox records."""
    hub = _Hub({"pxmx-a": {"vms": [_vm("A", "n", 100, "cached")], "stale": True}})
    assert _run(hub)["status"] == "error"
    assert hub.pushed is None


def test_single_agent_scope_disables_cluster_wide_replace():
    """A single agent's inventory cannot authorize cluster-wide deletion."""
    hub = _Hub({"pxmx-a": [_vm("A", "n", 100, "live")]}, agent_id="agent-a")
    _run(hub)
    assert hub.pushed["replace"] is False


def test_every_spoke_failing_pushes_nothing():
    hub = _Hub({"pxmx-a": RuntimeError("down")})
    out = _run(hub)
    assert out["status"] == "error"
    assert hub.pushed is None


def test_migrated_vm_reported_on_two_nodes_is_sent_once():
    hub = _Hub({"pxmx-a": [_vm("A", "old", 100, "web", ts=10)],
                "pxmx-b": [_vm("A", "new", 100, "web", ts=20)]})
    _run(hub)
    assert [v["node"] for v in hub.pushed["vms"]] == ["new"]


def test_dedupe_keeps_rows_without_cluster_or_vmid():
    rows = [{"unique_id": "x", "name": "x"}, _vm("A", "n", 1, "a"), _vm("A", "m", 1, "a", ts=5)]
    out = _dedupe_by_cluster_vmid(rows)
    assert len(out) == 2
    assert {"unique_id": "x", "name": "x"} in out
    assert any(v.get("node") == "m" for v in out)


def test_memory_is_the_configured_size_not_live_usage():
    # mem_bytes is live usage on a running VM; sending it made NetBox's memory
    # field change on every sync (seen live: ~2.6k VM updates a day).
    vm = dict(_vm("A", "n1", 100, "a1"), mem_bytes=3_000_000_000,
              maxmem_bytes=4 * 1024 ** 3)
    hub = _Hub({"pxmx-a": [vm]})
    _run(hub)
    assert hub.pushed["vms"][0]["mem_mb"] == 4096
