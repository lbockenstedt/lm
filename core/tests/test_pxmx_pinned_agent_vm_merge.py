"""Regression tests for ``routes.pxmx._merge_pinned_agent_vms`` — the
Hypervisors VM-list page's whole-host ownership merge.

``get_pxmx_vms`` fans PXMX_LIST_VMS across every spoke visible to a tenant and
then subnet/tag-filters the merged list (``_filter_tenant`` /
``filter_hypervisor_vms``). That correctly SPLITS a genuinely shared host's
VMs among tenants by IP/Proxmox-tag, but a host explicitly PINNED to one
tenant (per-agent Tenant button -> ``agent_config[agent].client_simulation.
tenant_id``) is WHOLLY that tenant's: every VM on it belongs regardless of
subnet/tag. Before this fix ``get_pxmx_vms`` had no such merge at all (unlike
the Dashboard's ``_compute_tenant_counts``, which already unions pinned-agent
VMs in for every tenant except "default") — an untagged/off-subnet VM on a
pinned-but-shared-spoke host silently dropped off the Hypervisors page for
ANY tenant, including the admin/default tenant the user reported.
"""
import asyncio
import os
import sys

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from routes.pxmx import _merge_pinned_agent_vms, _pxmx_visible_stale  # noqa: E402


def _run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


def _vm(vmid, node="n1", cluster="c1"):
    return {"unique_id": f"{cluster}/{node}/{vmid}", "vmid": vmid, "node": node}


class _FakeHub:
    def __init__(self, agent_config, agent_spokes, responses, relay_names=None):
        self.state = type("S", (), {"system_state": {"agent_config": agent_config}})()
        self._agent_spokes = agent_spokes
        self._responses = responses
        self._relay_names = relay_names or {}

    def _agent_relay_name(self, agent_id):
        return self._relay_names.get(agent_id, agent_id)

    def get_spoke_for_agent(self, agent_id, fallback_hypervisor=True):
        return self._agent_spokes.get(agent_id)

    async def request_response(self, spoke, cmd, payload=None, timeout=None):
        payload = payload or {}
        return self._responses.get((spoke, cmd, payload.get("agent_id")), {})


def test_no_tid_returns_data_unchanged():
    hub = _FakeHub({}, {}, {})
    data = {"vms": [_vm(1)]}
    out = _run(_merge_pinned_agent_vms(hub, data, None, None))
    assert out is data


def test_no_pinned_agents_for_tenant_returns_data_unchanged():
    hub = _FakeHub(
        agent_config={"agent-ra-1": {"client_simulation": {"tenant_id": "ra", "tenant_pinned": True}}},
        agent_spokes={"agent-ra-1": "shared-pxmx"},
        responses={},
    )
    data = {"vms": [_vm(1)]}
    out = _run(_merge_pinned_agent_vms(hub, data, "default", None))
    assert out is data


def test_pinned_host_vms_unioned_in_unconditionally():
    """VM 2 and 3 are off-subnet/untagged (would be dropped by the subnet/tag
    filter upstream) but live on a host PINNED to "default" — they must be
    added back unconditionally."""
    filtered = {"vms": [_vm(1)]}  # only the on-subnet VM survived _filter_tenant
    hub = _FakeHub(
        agent_config={"agent-default-1": {"client_simulation": {"tenant_id": "default", "tenant_pinned": True}},
                      "agent-ra-1": {"client_simulation": {"tenant_id": "ra", "tenant_pinned": True}}},
        agent_spokes={"agent-default-1": "shared-pxmx", "agent-ra-1": "shared-pxmx"},
        responses={("shared-pxmx", "PXMX_LIST_VMS", "agent-default-1"):
                   {"vms": [_vm(1), _vm(2), _vm(3)]}},
    )
    out = _run(_merge_pinned_agent_vms(hub, filtered, "default", {"shared-pxmx"}))
    ids = sorted(v["vmid"] for v in out["vms"])
    assert ids == [1, 2, 3]


def test_restricted_to_visible_spokes():
    """A pinned agent on a spoke NOT in ``visible_spokes`` is skipped — the
    merge must never widen spoke-level tenant visibility."""
    filtered = {"vms": []}
    hub = _FakeHub(
        agent_config={"agent-default-1": {"client_simulation": {"tenant_id": "default", "tenant_pinned": True}}},
        agent_spokes={"agent-default-1": "other-pxmx"},
        responses={("other-pxmx", "PXMX_LIST_VMS", "agent-default-1"): {"vms": [_vm(9)]}},
    )
    out = _run(_merge_pinned_agent_vms(hub, filtered, "default", {"shared-pxmx"}))
    assert out["vms"] == []


def test_visible_spokes_none_means_no_restriction():
    filtered = {"vms": []}
    hub = _FakeHub(
        agent_config={"agent-default-1": {"client_simulation": {"tenant_id": "default", "tenant_pinned": True}}},
        agent_spokes={"agent-default-1": "any-pxmx"},
        responses={("any-pxmx", "PXMX_LIST_VMS", "agent-default-1"): {"vms": [_vm(9)]}},
    )
    out = _run(_merge_pinned_agent_vms(hub, filtered, "default", None))
    assert [v["vmid"] for v in out["vms"]] == [9]


def test_dedupe_by_unique_id_against_already_filtered_vm():
    """A VM already kept by the subnet/tag filter AND reported again by the
    pinned-agent query must not be duplicated."""
    filtered = {"vms": [_vm(1)]}
    hub = _FakeHub(
        agent_config={"agent-default-1": {"client_simulation": {"tenant_id": "default", "tenant_pinned": True}}},
        agent_spokes={"agent-default-1": "shared-pxmx"},
        responses={("shared-pxmx", "PXMX_LIST_VMS", "agent-default-1"): {"vms": [_vm(1), _vm(2)]}},
    )
    out = _run(_merge_pinned_agent_vms(hub, filtered, "default", {"shared-pxmx"}))
    assert sorted(v["vmid"] for v in out["vms"]) == [1, 2]


def test_pinned_agent_queried_by_wire_name_not_guid():
    """agent_config is keyed by the hub-side install guid, but the spoke
    indexes connected agents by the agent's raw name. The merge must send the
    raw name, or the spoke answers "not connected" and the pinned host's
    off-subnet/IP-less VMs vanish (the reported Admin/Default gap)."""
    guid = "c3b11aff-5f63-4ed2-ac98-9bca95bf78d5"
    filtered = {"vms": [_vm(1)]}
    hub = _FakeHub(
        agent_config={guid: {"client_simulation": {"tenant_id": "default", "tenant_pinned": True}}},
        agent_spokes={guid: "shared-pxmx"},
        responses={("shared-pxmx", "PXMX_LIST_VMS", "mipbe-ssplm-pxmx01"):
                   {"payload": {"data": {"vms": [_vm(1), _vm(2), _vm(3)]}}},
                   ("shared-pxmx", "PXMX_LIST_VMS", guid):
                   {"payload": {"data": {"status": "ERROR",
                                         "message": "not connected"}}}},
        relay_names={guid: "mipbe-ssplm-pxmx01"},
    )
    out = _run(_merge_pinned_agent_vms(hub, filtered, "default", {"shared-pxmx"}))
    assert sorted(v["vmid"] for v in out["vms"]) == [1, 2, 3]


def test_pinned_agent_request_prefers_telemetry_cache():
    """Every Hypervisors page read runs this merge, so it must ask the spoke
    for the agent's cached telemetry rather than a live 10-15s PVE query."""
    sent = []
    hub = _FakeHub(
        agent_config={"ag1": {"client_simulation": {"tenant_id": "central", "tenant_pinned": True}}},
        agent_spokes={"ag1": "cs-spoke"},
        responses={},
    )

    async def _record(spoke, cmd, payload=None, timeout=None):
        sent.append(payload)
        return {"vms": [_vm(1)]}

    hub.request_response = _record
    _run(_merge_pinned_agent_vms(hub, {"vms": []}, "central", {"cs-spoke"}))
    assert sent == [{"agent_id": "ag1", "prefer_cache": True}]


def test_pinned_agents_on_one_spoke_keep_independent_freshness():
    """One fresh pinned response must not clear a different stale response."""
    config = {agent: {"client_simulation": {"tenant_id": "tenant", "tenant_pinned": True}}
              for agent in ("fresh-agent", "stale-agent")}
    hub = _FakeHub(
        agent_config=config,
        agent_spokes={"fresh-agent": "shared", "stale-agent": "shared"},
        responses={
            ("shared", "PXMX_LIST_VMS", "fresh-agent"): {"vms": [_vm(1)]},
            ("shared", "PXMX_LIST_VMS", "stale-agent"): {"vms": [_vm(2)], "stale": True},
        },
    )
    statuses = {}
    data = _run(_merge_pinned_agent_vms(hub, {"vms": []}, "tenant", {"shared"},
                                       pinned_stale=statuses))
    assert _pxmx_visible_stale(data, ("vms",), statuses)["stale"] is True
    data["vms"] = [vm for vm in data["vms"] if vm["vmid"] == 1]
    assert _pxmx_visible_stale(data, ("vms",), statuses).get("stale") is not True


def test_a_blank_scope_merges_no_unpinned_host():
    """A scope of only spaces names no tenant. It must not match every agent
    with no pin (whose tenant also reads as blank) and pull in its VMs."""
    hub = _FakeHub(
        agent_config={"loose": {"client_simulation": {}}, "loose2": {}},
        agent_spokes={"loose": "shared-pxmx", "loose2": "shared-pxmx"},
        responses={("shared-pxmx", "PXMX_LIST_VMS", "loose"): {"vms": [_vm(7)]},
                   ("shared-pxmx", "PXMX_LIST_VMS", "loose2"): {"vms": [_vm(8)]}},
    )
    assert _run(_merge_pinned_agent_vms(hub, {"vms": []}, " ", None))["vms"] == []


def test_hosts_pinned_to_legacy_twin_tenants_stay_apart(monkeypatch):
    """With "ACME" and "acme" both stored, access compares them by exact
    spelling, so a host pinned to one is not merged into the other's list,
    while a pin in another case still matches a tenant with no twin."""
    import access
    monkeypatch.setattr(access, "_AMBIGUOUS_TENANT_IDS", frozenset({"acme"}))
    hub = _FakeHub(
        agent_config={"a1": {"client_simulation": {"tenant_id": "ACME", "tenant_pinned": True}},
                      "b1": {"client_simulation": {"tenant_id": "BETA", "tenant_pinned": True}}},
        agent_spokes={"a1": "shared-pxmx", "b1": "shared-pxmx"},
        responses={("shared-pxmx", "PXMX_LIST_VMS", "a1"): {"vms": [_vm(1)]},
                   ("shared-pxmx", "PXMX_LIST_VMS", "b1"): {"vms": [_vm(2)]}},
    )

    def _ids(tid):
        """VM ids merged for scope ``tid``."""
        return [v["vmid"] for v in _run(_merge_pinned_agent_vms(hub, {"vms": []}, tid, None))["vms"]]
    assert _ids("acme") == []
    assert _ids("ACME") == [1]
    assert _ids("beta") == [2]
