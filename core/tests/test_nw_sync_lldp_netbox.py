"""LLDP -> NetBox write-back: the topology graph's LLDP-confirmed links are
sent to the NetBox spoke as ONE ``NETBOX_SYNC_LLDP`` request carrying every
identity of each end (name, MACs, IPs, fleet id), so the spoke can match
MAC-first and create LLDP-only neighbours, instead of the old per-edge
exact-name ``NETBOX_SYNC_CABLE`` that silently skipped any name mismatch."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from nw_discovery_sync import NwDiscoverySyncMixin  # noqa: E402
from nw_topology import build_topology, netbox_lldp_links  # noqa: E402
from routes.nw import _nw_sync_lldp_netbox  # noqa: E402


class _FakeHub:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    async def request_response(self, spoke_id, cmd, data, timeout=30.0):
        self.calls.append((spoke_id, cmd, data))
        if self.fail:
            raise Exception("NetBox 503")
        return {"payload": {"data": {"status": "SUCCESS", "message": "1 cabled"}}}


def _graph():
    fleet = [{"id": "crsw1", "name": "MIPBE-SSPLM-N31-CRSW1", "address": "172.21.0.2",
              "object_type": "switch"}]
    lldp = {"crsw1": [
        {"local_port": "1/1/40", "remote_chassis": "98:f2:b3:b8:a8:00",
         "remote_port": "28", "remote_name": "MIPBE-SSPLM-N31-TOR"},
        {"local_port": "1/1/2", "remote_chassis": "b0:26:28:2d:52:90",
         "remote_port": "b0:26:28:2d:52:91", "remote_descr": "nic1",
         "remote_name": "mipbe-ssplm-pxmx02.orange-tme.com"},
    ]}
    return build_topology(fleet=fleet, lldp_by_device=lldp, infer_from_macs=False)


def _by_remote(links):
    return {(l["b"] if l["a"]["nw_device_id"] else l["a"])["name"]: l for l in links}


def test_links_carry_identities_and_readable_nic_port():
    links = netbox_lldp_links(_graph())
    assert len(links) == 2
    got = _by_remote(links)
    tor = got["MIPBE-SSPLM-N31-TOR"]
    me, other = ((tor["a"], tor["b"]) if tor["a"]["nw_device_id"] else (tor["b"], tor["a"]))
    assert me["nw_device_id"] == "crsw1" and "172.21.0.2" in me["addresses"]
    assert "98:f2:b3:b8:a8:00" in other["macs"] and other["nw_device_id"] == ""
    srv = got["mipbe-ssplm-pxmx02.orange-tme.com"]
    ports = {srv["a_port"], srv["b_port"]}
    assert ports == {"1/1/2", "nic1"}  # MAC port id -> the NIC's description


def test_non_lldp_or_half_known_edges_are_not_sent():
    graph = {"nodes": [{"id": "a", "name": "A", "sources": ["fleet"], "device_id": "a"},
                       {"id": "b", "name": "B", "sources": ["lldp"]}],
             "edges": [{"source": "mac", "a": "a", "a_port": "1", "b": "b", "b_port": "2"},
                       {"source": "lldp", "a": "a", "a_port": "1", "b": "b", "b_port": ""},
                       {"source": "lldp", "a": "a", "a_port": "1", "b": "ghost", "b_port": "2"}]}
    assert netbox_lldp_links(graph) == []


def test_route_sends_one_request_and_swallows_errors():
    hub = _FakeHub()
    asyncio.run(_nw_sync_lldp_netbox(hub, "ipam", [{"a": {}, "a_port": "1"}], "default"))
    assert hub.calls == [("ipam", "NETBOX_SYNC_LLDP",
                          {"links": [{"a": {}, "a_port": "1"}], "tenant_slug": "default"})]
    asyncio.run(_nw_sync_lldp_netbox(_FakeHub(fail=True), "ipam", [{}]))  # no raise


class _State:
    def __init__(self, devices):
        self.system_state = {"global_config": {"nw_devices": devices}}

    def get_tenant(self, tid):
        return {"default": {"netbox_tenant_slug": "default"},
                "acme": {"netbox_tenant_slug": "acme-nb"}}.get(tid)


class _Hub(NwDiscoverySyncMixin, _FakeHub):
    def __init__(self, devices, lldp):
        _FakeHub.__init__(self)
        self.state = _State(devices)
        self._lldp = lldp

    def get_spoke_by_type(self, t):
        return "ipam" if t == "ipam" else None

    def get_all_spokes_by_type(self, t):
        return ["nw1"]

    def nw_cache_get_device(self, did, endpoint):
        return {"data": self._lldp.get(did, [])}

    def nw_cache_device_fetched_at(self, did):
        return 9e18  # fresh: no live refresh


def test_hub_push_groups_by_tenant_with_its_netbox_slug():
    devices = [{"id": "sw1", "name": "SW1", "tenant_id": ""},
               {"id": "sw2", "name": "SW2", "tenant_id": "acme"}]
    row = {"local_port": "1", "remote_chassis": "aa:bb:cc:00:00:01",
           "remote_port": "2", "remote_name": "NEIGH"}
    hub = _Hub(devices, {"sw1": [row], "sw2": [dict(row, remote_chassis="aa:bb:cc:00:00:02")]})
    res = asyncio.run(hub.push_lldp_links_to_netbox())
    assert res["status"] == "SUCCESS"
    sent = {c[2]["tenant_slug"]: c[2]["links"] for c in hub.calls if c[1] == "NETBOX_SYNC_LLDP"}
    assert set(sent) == {"default", "acme-nb"}
    assert all(len(v) == 1 for v in sent.values())
    hub.calls.clear()
    asyncio.run(hub.push_lldp_links_to_netbox("acme"))
    assert [c[2]["tenant_slug"] for c in hub.calls] == ["acme-nb"]


def test_hub_push_builds_the_graph_off_the_event_loop(monkeypatch):
    """Building each tenant's map is CPU work; it must not stall the loop."""
    import nw_topology
    seen, real = [], nw_topology.build_topology

    def spy(**kw):
        # A worker thread has no running loop; the loop's own thread does.
        try:
            asyncio.get_running_loop()
            seen.append("loop")
        except RuntimeError:
            seen.append("worker")
        return real(**kw)
    monkeypatch.setattr(nw_topology, "build_topology", spy)
    hub = _Hub([{"id": "sw1", "name": "SW1", "tenant_id": ""}], {})
    asyncio.run(hub.push_lldp_links_to_netbox())
    assert seen == ["worker"]


def test_hub_push_keeps_legacy_tenants_spelt_only_by_case_apart(monkeypatch):
    # With "acme" and "ACME" both stored, tenant ids compare by exact spelling
    # (access._AMBIGUOUS_TENANT_IDS): each tenant's links go under its own
    # NetBox slug, never merged under whichever spelling came first.
    import access
    monkeypatch.setattr(access, "_AMBIGUOUS_TENANT_IDS",
                        access._case_collisions({"acme": {}, "ACME": {}}))
    devices = [{"id": "sw1", "name": "SW1", "tenant_id": "acme"},
               {"id": "sw2", "name": "SW2", "tenant_id": "ACME"}]
    row = {"local_port": "1", "remote_chassis": "aa:bb:cc:00:00:01",
           "remote_port": "2", "remote_name": "NEIGH"}
    hub = _Hub(devices, {"sw1": [row], "sw2": [dict(row, remote_chassis="aa:bb:cc:00:00:02")]})
    slugs = {"acme": {"netbox_tenant_slug": "acme-nb"}, "ACME": {"netbox_tenant_slug": "acme-upper"}}
    hub.state.get_tenant = slugs.get
    asyncio.run(hub.push_lldp_links_to_netbox())
    sent = {c[2]["tenant_slug"]: len(c[2]["links"]) for c in hub.calls if c[1] == "NETBOX_SYNC_LLDP"}
    assert sent == {"acme-nb": 1, "acme-upper": 1}
    hub.calls.clear()
    asyncio.run(hub.push_lldp_links_to_netbox("ACME"))
    assert [c[2]["tenant_slug"] for c in hub.calls] == ["acme-upper"]


async def test_a_failing_background_refresh_is_not_resent_on_every_page_poll():
    # nw#233: a failed fetch never stamps the cache, so each poll re-sent it.
    from routes import nw as nw_routes
    calls = []

    async def failing_arp():
        calls.append(1)
        raise Exception("NW_GET_ARP timed out")

    key = "dev-233:arp"
    for _ in range(5):
        nw_routes._nw_spawn_refresh(key, failing_arp, min_gap_s=nw_routes._NW_SERVE_MAX_AGE_S)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
    assert calls == [1]
    # After the refresh gap alone it is still held back: the last attempt failed.
    nw_routes._NW_BG_LAST_START[key] -= nw_routes._NW_SERVE_MAX_AGE_S
    nw_routes._nw_spawn_refresh(key, failing_arp, min_gap_s=nw_routes._NW_SERVE_MAX_AGE_S)
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert calls == [1]
    # Once the failure floor has passed too it is retried.
    nw_routes._NW_BG_LAST_FAIL[key] -= nw_routes._NW_BG_FAIL_FLOOR_S
    nw_routes._nw_spawn_refresh(key, failing_arp, min_gap_s=nw_routes._NW_SERVE_MAX_AGE_S)
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert calls == [1, 1]


async def test_a_queue_drain_is_never_held_back_by_the_refresh_floor():
    # seen-push / discovery-poll drains must run again as soon as the last one ends.
    from routes import nw as nw_routes
    calls = []

    async def drain():
        calls.append(1)

    for _ in range(3):
        nw_routes._nw_spawn_refresh("seen-push:t233", drain)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
    assert calls == [1, 1, 1]


async def test_an_error_envelope_from_the_spoke_counts_as_a_failed_refresh():
    # The spoke answers "ERROR" without raising; the cache ignores it, so the
    # 15 min failure floor (not the 5 min refresh gap) must apply.
    from nw_cache import NwCacheMixin
    from routes import nw as nw_routes
    calls = []

    class _Hub:
        _nw_failed_envelope = staticmethod(NwCacheMixin._nw_failed_envelope)

        async def request_response(self, spoke_id, cmd, data, timeout=30.0):
            calls.append(cmd)
            return {"payload": {"data": {"status": "ERROR", "message": "ssh timeout"}}}

        async def nw_cache_set_device(self, *a):
            raise AssertionError("an error envelope must not be cached")

    hub = _Hub()
    key = "dev-294:info"
    factory = lambda: nw_routes._nw_bg_refresh_device(  # noqa: E731
        hub, "dev-294", "info", "sp", "NW_GET_DEVICE_INFO", {}, 20.0)
    for _ in range(2):
        nw_routes._nw_spawn_refresh(key, factory, min_gap_s=nw_routes._NW_SERVE_MAX_AGE_S)
        for _ in range(5):
            await asyncio.sleep(0)
        nw_routes._NW_BG_LAST_START[key] -= nw_routes._NW_SERVE_MAX_AGE_S
    assert calls == ["NW_GET_DEVICE_INFO"]


async def test_a_fleet_refresh_no_spoke_answers_waits_for_the_failure_floor():
    from routes import nw as nw_routes
    calls = []

    class _Hub:
        active_connections = {"nw-1": object()}
        approved_modules = {"nw-1": True}

        def get_all_spokes_by_type(self, t):
            return ["nw-1"]

        async def request_response(self, sid, cmd, data, timeout=30.0):
            calls.append(cmd)
            raise TimeoutError("NW_LIST_DEVICES")

    hub = _Hub()
    for _ in range(2):
        nw_routes._nw_spawn_refresh("__fleet__", lambda: nw_routes._nw_bg_refresh_fleet(hub),
                                    min_gap_s=nw_routes._NW_SERVE_MAX_AGE_S)
        for _ in range(5):
            await asyncio.sleep(0)
        nw_routes._NW_BG_LAST_START["__fleet__"] -= nw_routes._NW_SERVE_MAX_AGE_S
    assert calls == ["NW_LIST_DEVICES"]
    nw_routes._NW_BG_LAST_FAIL.pop("__fleet__", None)
