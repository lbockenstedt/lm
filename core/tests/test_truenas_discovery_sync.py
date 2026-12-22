"""TrueNAS → NetBox inventory-discovery sync — ``TruenasDiscoverySyncMixin``.

Mirrors test_nw_cache.py's minimal-stand-in style. Verifies the one cycle:
pull the appliance fleet + a light pool summary from every connected storage
spoke, map each appliance to a NETBOX_SYNC_DEVICES record (tenant-tagged by the
appliance's own tenant_id, no prefix attribution), group by tenant, drop
unattributed appliances, and push per-tenant to the netbox (IPAM) spoke with
``source="TrueNAS"`` + ``replace=True``. Best-effort: a spoke/appliance that
fails is skipped (errors list), never raised.
"""

import asyncio

import pytest

from truenas_discovery_sync import TruenasDiscoverySyncMixin


def _env(appliance):
    """Canned ``TRUENAS_LIST_APPLIANCES`` response for one spoke."""
    return {"status": "SUCCESS", "data": appliance}


def _pools(pools):
    return {"status": "SUCCESS", "data": pools}


class _Store:
    def __init__(self):
        self.saved = {}

    async def set_truenas_discovery_sync_status(self, tenant_id, status):
        self.saved[tenant_id] = status

    def get_all_truenas_discovery_sync_status(self):
        return {tid: dict(s) for tid, s in self.saved.items()}


class _Tenant:
    def __init__(self, tid, name, slug):
        self.tid, self.name, self.slug = tid, name, slug


class _State:
    def __init__(self, gc):
        self.system_state = {"global_config": gc}
        self._tenants = {}

    def get_tenant(self, tid):
        """As StateManager.get_tenant: the exact id, else without surrounding spaces."""
        return self._tenants.get(tid) or self._tenants.get(str(tid).strip())

    def tenant_key(self, tid):
        """As StateManager.tenant_key names a stored tenant."""
        from access import match_tenant_id
        return match_tenant_id(tid, set(self._tenants) | {"default"})


class _Hub(TruenasDiscoverySyncMixin):
    """Minimal stand-in: records request_response round-trips and serves canned
    appliance + pool payloads. Only the methods the mixin touches are wired."""

    def __init__(self, gc, appliances_by_spoke, pools_by_appliance,
                 netbox_spoke="netbox-1", storage_spokes=("truenas-1",)):
        if "truenas_appliances" not in gc:
            gc = {**gc, "truenas_appliances": [
                {**app, "spoke_id": sid}
                for sid, apps in appliances_by_spoke.items() for app in apps
                if isinstance(app, dict) and app.get("id")
            ]}
        self.state = _State(gc)
        self.simulations_store = _Store()
        self._appliances_by_spoke = appliances_by_spoke
        self._pools_by_appliance = pools_by_appliance
        self._netbox = netbox_spoke
        self._storage_spokes = list(storage_spokes)
        self.pushed = []  # (spoke_id, command, payload)

    # registry helpers
    def get_all_spokes_by_type(self, t):
        return self._storage_spokes if t == "storage" else ([self._netbox] if t == "ipam" else [])

    def get_spoke_by_type(self, t):
        if t == "ipam" and self._netbox:
            return self._netbox
        return None

    async def request_response(self, sid, cmd, body, timeout=30.0):
        if cmd == "TRUENAS_LIST_APPLIANCES":
            return _env(self._appliances_by_spoke.get(sid, []))
        if cmd == "TRUENAS_GET_POOLS":
            aid = (body or {}).get("appliance_id")
            return _pools(self._pools_by_appliance.get(aid, []))
        if cmd == "NETBOX_SYNC_DEVICES":
            self.pushed.append((sid, cmd, body))
            return {"status": "SUCCESS", "pushed": len(body.get("devices", [])),
                    "errors": 0, "skipped": 0, "deleted": 0}
        return {"status": "ERROR", "message": f"unhandled {cmd}"}


async def _restore_loop():
    """Py3.9 asyncio.run poisoning: each test's autouse fixture leaves a
    current open loop; close it so the next asyncio.run is clean."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            return
        loop.close()
    except Exception:
        pass


@pytest.mark.parametrize("single_tenant", [False, True])
async def test_incomplete_appliance_pull_never_replaces_netbox_inventory(single_tenant):
    hub = _Hub(gc={}, appliances_by_spoke={}, pools_by_appliance={})
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}

    async def incomplete_pull():
        return ([{"id": "nas1", "name": "nas-01", "tenant_id": "acme"}],
                ["storage spoke offline"])

    hub._truenas_pull_appliances = incomplete_pull
    result = (await hub.sync_tenant_truenas_devices("acme") if single_tenant
              else await hub.run_truenas_discovery_sync_all())
    assert result["status"] == "error"
    assert hub.pushed == []
    if single_tenant:
        assert hub.simulations_store.saved["acme"]["status"] == "error"
    else:
        assert result["pull_errors"] == ["storage spoke offline"]


async def test_empty_tenant_pull_does_not_replace_netbox_inventory():
    hub = _Hub(gc={}, appliances_by_spoke={}, pools_by_appliance={})
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    result = await hub.sync_tenant_truenas_devices("acme")
    assert result["status"] == "skipped"
    assert hub.pushed == []


async def test_appliance_owner_and_address_come_from_hub_config():
    hub = _Hub(
        gc={"truenas_appliances": [{"id": "nas1", "spoke_id": "truenas-1",
                                     "tenant_id": "acme", "name": "nas-01",
                                     "host": "10.0.0.50"}]},
        appliances_by_spoke={"truenas-1": [{"id": "nas1", "tenant_id": "globex",
                                             "name": "wrong", "host": "10.0.0.99"}]},
        pools_by_appliance={},
    )
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"},
                          "globex": {"name": "Globex", "netbox_tenant_slug": "globex"}}
    await hub.run_truenas_discovery_sync_all()
    assert len(hub.pushed) == 1
    payload = hub.pushed[0][2]
    assert payload["tenant_slug"] == "acme"
    assert payload["devices"][0]["hostname"] == "nas-01"
    assert payload["devices"][0]["ip"] == "10.0.0.50"


@pytest.mark.parametrize("configured,reported", [
    ([], [{"id": "nas1", "tenant_id": "acme"}]),
    ([{"id": "nas1", "spoke_id": "another"}], [{"id": "nas1", "tenant_id": "acme"}]),
    ([{"id": "nas1"}, {"id": "nas1"}], [{"id": "nas1", "tenant_id": "acme"}]),
    ([{"id": "nas1"}], [{"id": "nas1"}, {"id": "nas1"}]),
])
async def test_untrusted_or_ambiguous_appliance_inventory_never_pushes(configured, reported):
    hub = _Hub(gc={"truenas_appliances": configured},
               appliances_by_spoke={"truenas-1": reported}, pools_by_appliance={})
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    result = await hub.run_truenas_discovery_sync_all()
    assert result["status"] == "error"
    assert hub.pushed == []


async def test_unbound_appliance_reported_by_multiple_spokes_is_synced_once():
    hub = _Hub(gc={"truenas_appliances": [{"id": "nas1", "tenant_id": "acme",
                                            "name": "nas1", "host": "10.0.0.1"}]},
               appliances_by_spoke={"storage-1": [{"id": "nas1"}],
                                     "storage-2": [{"id": "nas1"}]},
               pools_by_appliance={}, storage_spokes=("storage-1", "storage-2"))
    hub.state._tenants = {"acme": {"netbox_tenant_slug": "acme"}}
    result = await hub.run_truenas_discovery_sync_all()
    assert result["discovered_total"] == 1
    assert len(hub.pushed) == 1
    assert len(hub.pushed[0][2]["devices"]) == 1


async def test_conflicting_unbound_appliance_reports_never_push():
    hub = _Hub(gc={"truenas_appliances": [{"id": "nas1", "tenant_id": "acme",
                                            "name": "nas1", "host": "10.0.0.1"}]},
               appliances_by_spoke={
                   "storage-1": [{"id": "nas1", "info": {"serial": "A"}}],
                   "storage-2": [{"id": "nas1", "info": {"serial": "B"}}]},
               pools_by_appliance={}, storage_spokes=("storage-1", "storage-2"))
    hub.state._tenants = {"acme": {"netbox_tenant_slug": "acme"}}
    result = await hub.run_truenas_discovery_sync_all()
    assert result["status"] == "error"
    assert hub.pushed == []


async def test_configured_appliance_without_host_never_pushes():
    hub = _Hub(gc={"truenas_appliances": [{"id": "nas1", "tenant_id": "acme", "name": "nas1"}]},
               appliances_by_spoke={"truenas-1": [{"id": "nas1", "host": "10.0.0.1"}]},
               pools_by_appliance={})
    hub.state._tenants = {"acme": {"netbox_tenant_slug": "acme"}}
    result = await hub.run_truenas_discovery_sync_all()
    assert result["status"] == "error"
    assert hub.pushed == []


async def test_appliance_owner_change_during_pull_never_pushes():
    hub = _Hub(gc={"truenas_appliances": [{"id": "nas1", "spoke_id": "truenas-1",
                                            "tenant_id": "acme", "name": "nas1",
                                            "host": "10.0.0.1"}]},
               appliances_by_spoke={"truenas-1": [{"id": "nas1"}]}, pools_by_appliance={})
    hub.state._tenants = {"acme": {"netbox_tenant_slug": "acme"}}
    request = hub.request_response

    async def change_owner(sid, cmd, body, timeout=30.0):
        if cmd == "TRUENAS_GET_POOLS":
            hub.state.system_state["global_config"]["truenas_appliances"][0]["tenant_id"] = "other"
        return await request(sid, cmd, body, timeout=timeout)

    hub.request_response = change_owner
    result = await hub.run_truenas_discovery_sync_all()
    assert result["status"] == "error"
    assert hub.pushed == []


@pytest.mark.parametrize("reply", [
    None, {"status": "ERROR", "message": "offline"},
    {"status": "SUCCESS"},
    {"status": "SUCCESS", "pushed": 0, "errors": 0, "skipped": 0, "deleted": 0},
    {"status": "SUCCESS", "pushed": 1, "errors": 1, "skipped": 0, "deleted": 0},
    {"status": "SUCCESS", "pushed": 1, "errors": 0, "skipped": 1, "deleted": 0},
    {"status": "SUCCESS", "pushed": True, "errors": 0, "skipped": 0, "deleted": 0},
    {"status": "ERROR", "payload": {"data": {"status": "SUCCESS", "pushed": 1,
                                                "errors": 0, "skipped": 0, "deleted": 0}}},
])
async def test_truenas_sync_never_reports_unconfirmed_netbox_success(reply):
    hub = _Hub(gc={}, appliances_by_spoke={}, pools_by_appliance={})
    hub.state._tenants = {"acme": {"netbox_tenant_slug": "acme"}}
    async def request(*args, **kwargs):
        return reply
    hub.request_response = request
    result = await hub._truenas_push_tenant("acme", [{"hostname": "nas1"}])
    assert result["status"] == "error"
    assert hub.simulations_store.saved["acme"]["status"] == "error"


async def test_empty_bound_spoke_does_not_replace_partial_inventory():
    hub = _Hub(
        gc={"truenas_appliances": [
            {"id": "nas1", "spoke_id": "storage-1"},
            {"id": "nas2", "spoke_id": "storage-2"},
        ]},
        appliances_by_spoke={
            "storage-1": [],
            "storage-2": [{"id": "nas2", "name": "nas-02", "tenant_id": "acme"}],
        },
        pools_by_appliance={},
        storage_spokes=("storage-1", "storage-2"),
    )
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    result = await hub.run_truenas_discovery_sync_all()
    assert result["status"] == "error"
    assert result["pull_errors"]
    assert hub.pushed == []


async def test_empty_spoke_with_unbound_appliance_does_not_replace_inventory():
    hub = _Hub(
        gc={"truenas_appliances": [{"id": "nas1"}]},
        appliances_by_spoke={
            "storage-1": [],
            "storage-2": [{"id": "nas1", "name": "nas-01", "tenant_id": "acme"}],
        },
        pools_by_appliance={},
        storage_spokes=("storage-1", "storage-2"),
    )
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    result = await hub.run_truenas_discovery_sync_all()
    assert result["status"] == "error"
    assert result["pull_errors"]
    assert hub.pushed == []


@pytest.mark.parametrize("reply", [None, {"status": "SUCCESS", "data": {}},
                                  {"status": "ERROR", "message": "offline"},
                                  {"status": "ERROR", "payload": {"data": {
                                      "status": "SUCCESS", "data": []}}}])
async def test_invalid_appliance_reply_does_not_replace_inventory(reply):
    hub = _Hub(gc={}, appliances_by_spoke={}, pools_by_appliance={})

    async def request(sid, cmd, body, timeout=30.0):
        return reply

    hub.request_response = request
    result = await hub.run_truenas_discovery_sync_all()
    assert result["status"] == "error"
    assert result["pull_errors"]
    assert hub.pushed == []


async def test_pool_error_does_not_replace_inventory():
    hub = _Hub(
        gc={}, appliances_by_spoke={
            "truenas-1": [{"id": "nas1", "name": "nas-01", "host": "10.0.0.50",
                           "tenant_id": "acme"}]},
        pools_by_appliance={},
    )
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    original_request = hub.request_response

    async def request(sid, cmd, body, timeout=30.0):
        if cmd == "TRUENAS_GET_POOLS":
            return {"status": "ERROR", "message": "pool request timed out"}
        return await original_request(sid, cmd, body, timeout=timeout)

    hub.request_response = request
    result = await hub.run_truenas_discovery_sync_all()
    assert result["status"] == "error"
    assert any("pool request timed out" in error for error in result["pull_errors"])
    assert hub.pushed == []


async def test_offline_bound_spoke_does_not_replace_partial_inventory():
    hub = _Hub(
        gc={"truenas_appliances": [
            {"id": "nas1", "spoke_id": "storage-1"},
            {"id": "nas2", "spoke_id": "storage-2"},
        ]},
        appliances_by_spoke={
            "storage-2": [{"id": "nas2", "name": "nas-02", "tenant_id": "acme"}]},
        pools_by_appliance={},
        storage_spokes=("storage-2",),
    )
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    result = await hub.run_truenas_discovery_sync_all()
    assert result["status"] == "error"
    assert result["pull_errors"]
    assert hub.pushed == []


def test_sync_all_route_reports_pull_errors(monkeypatch):
    import importlib.util
    import logging
    import sys
    import types
    import uuid
    from pathlib import Path

    import access
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.testclient import TestClient

    api = types.ModuleType("api")
    api.HTTPException, api.Request, api.access, api.uuid = HTTPException, Request, access, uuid
    api.logger = logging.getLogger("test")
    api._hub_msg = lambda *args, **kwargs: None
    api._unwrap_spoke = access.unwrap_spoke
    monkeypatch.setitem(sys.modules, "api", api)
    spec = importlib.util.spec_from_file_location(
        "test_truenas_routes_isolated", Path(__file__).parents[1] / "src/routes/truenas.py")
    routes = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(routes)

    class Hub:
        async def run_truenas_discovery_sync_all(self):
            return {"per_tenant": {"acme": {"status": "error", "errors": 0}},
                    "pull_errors": ["storage spoke offline"]}

    hub = Hub()
    app = FastAPI()
    app.state.hub = hub
    ctx = types.SimpleNamespace(_session_user=lambda request: {"username": "admin"},
                                _is_admin=lambda session: True,
                                _is_tenant_admin=lambda session: False)
    routes.register(app, hub, ctx)
    response = TestClient(app).post("/setup/truenas-discovery-sync/run", json={})
    assert response.status_code == 200
    assert response.json()["summary"]["errors"] == 2
    assert response.json()["pull_errors"] == ["storage spoke offline"]


async def test_pull_maps_appliances_to_device_records_and_groups_by_tenant():
    hub = _Hub(
        gc={"truenas_discovery_sync": {"enabled": True}},
        appliances_by_spoke={
            "truenas-1": [
                {"id": "nas1", "name": "nas-01", "host": "10.0.0.50",
                 "tenant_id": "acme"},
                {"id": "nas2", "name": "nas-02", "host": "10.0.0.51",
                 "tenant_id": "globex"},
                {"id": "nas3", "name": "no-tenant", "host": "10.0.0.52",
                 "tenant_id": ""},  # dropped — NetBox stays tenant-authoritative
            ],
        },
        pools_by_appliance={
            "nas1": [{"name": "tank", "status": "ONLINE"}],
            "nas2": [{"name": "tank", "status": "DEGRADED"}],
            "nas3": [],
        },
    )
    hub.state._tenants = {
        "acme": {"name": "Acme", "netbox_tenant_slug": "acme"},
        "globex": {"name": "Globex", "netbox_tenant_slug": "globex"},
    }
    agg = await hub.run_truenas_discovery_sync_all()
    assert set(agg["tenants"]) == {"acme", "globex"}
    assert agg["discovered_total"] == 3
    assert agg["pushed_tenants"] == 2
    assert agg["pull_errors"] == []
    # Two tenant pushes (acme + globex), each to the netbox spoke.
    assert len(hub.pushed) == 2
    cmds = {(sid, cmd) for sid, cmd, _ in hub.pushed}
    assert ("netbox-1", "NETBOX_SYNC_DEVICES") in cmds
    for _sid, _cmd, payload in hub.pushed:
        assert payload["source"] == "TrueNAS"
        assert payload["replace"] is True
        assert payload["tenant_slug"] in ("acme", "globex")
        for dev in payload["devices"]:
            assert dev["role"] == "storage"
            assert dev["manufacturer"] == "TrueNAS"
            assert dev["custom_fields"]["discovered_from"] == "TrueNAS"


async def test_device_record_carries_product_version_health_pool_count():
    hub = _Hub(
        gc={"truenas_discovery_sync": {"enabled": True}},
        appliances_by_spoke={"truenas-1": [
            {"id": "nas1", "name": "nas-01", "host": "10.0.0.50",
             "tenant_id": "acme", "info": {"product_name": "TrueNAS SCALE",
                                            "version": "25.04"}}]},
        pools_by_appliance={"nas1": [
            {"name": "tank", "status": "ONLINE"},
            {"name": "ssd", "status": "ONLINE"}]},
    )
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    await hub.run_truenas_discovery_sync_all()
    _sid, _cmd, payload = hub.pushed[0]
    dev = payload["devices"][0]
    assert dev["hostname"] == "nas-01"
    assert dev["ip"] == "10.0.0.50"
    assert dev["custom_fields"]["product"] == "TrueNAS SCALE"
    assert dev["custom_fields"]["version"] == "25.04"
    assert dev["custom_fields"]["healthy"] == "true"
    assert dev["custom_fields"]["pool_count"] == "2"


async def test_degraded_pool_marks_appliance_unhealthy():
    hub = _Hub(
        gc={"truenas_discovery_sync": {"enabled": True}},
        appliances_by_spoke={"truenas-1": [
            {"id": "nas1", "name": "nas-01", "host": "10.0.0.50",
             "tenant_id": "acme"}]},
        pools_by_appliance={"nas1": [{"name": "tank", "status": "DEGRADED"}]},
    )
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    await hub.run_truenas_discovery_sync_all()
    dev = hub.pushed[0][2]["devices"][0]
    assert dev["custom_fields"]["healthy"] == "false"


async def test_tenant_without_netbox_slug_is_skipped_not_pushed():
    hub = _Hub(
        gc={"truenas_discovery_sync": {"enabled": True}},
        appliances_by_spoke={"truenas-1": [
            {"id": "nas1", "name": "nas-01", "host": "10.0.0.50",
             "tenant_id": "acme"}]},
        pools_by_appliance={"nas1": []},
    )
    # tenant exists but has NO netbox_tenant_slug → skipped
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": ""}}
    agg = await hub.run_truenas_discovery_sync_all()
    assert hub.pushed == []  # no NETBOX_SYNC_DEVICES sent
    assert agg["per_tenant"]["acme"]["status"] == "skipped"
    assert "netbox_tenant_slug" in agg["per_tenant"]["acme"]["message"]


async def test_netbox_down_records_error_status_no_push():
    hub = _Hub(
        gc={"truenas_discovery_sync": {"enabled": True}},
        appliances_by_spoke={"truenas-1": [
            {"id": "nas1", "name": "nas-01", "host": "10.0.0.50",
             "tenant_id": "acme"}]},
        pools_by_appliance={"nas1": []},
        netbox_spoke=None,  # no IPAM sink connected
    )
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    agg = await hub.run_truenas_discovery_sync_all()
    assert hub.pushed == []
    assert agg["per_tenant"]["acme"]["status"] == "error"
    assert "not connected" in agg["per_tenant"]["acme"]["message"]


async def test_sync_one_tenant_only_pushes_that_tenant():
    hub = _Hub(
        gc={"truenas_discovery_sync": {"enabled": True}},
        appliances_by_spoke={"truenas-1": [
            {"id": "nas1", "name": "nas-01", "host": "10.0.0.50", "tenant_id": "acme"},
            {"id": "nas2", "name": "nas-02", "host": "10.0.0.51", "tenant_id": "globex"},
        ]},
        pools_by_appliance={"nas1": [], "nas2": []},
    )
    hub.state._tenants = {
        "acme": {"name": "Acme", "netbox_tenant_slug": "acme"},
        "globex": {"name": "Globex", "netbox_tenant_slug": "globex"},
    }
    res = await hub.sync_tenant_truenas_devices("acme")
    assert res["status"] == "success"
    assert len(hub.pushed) == 1
    assert hub.pushed[0][2]["tenant_slug"] == "acme"
    assert len(hub.pushed[0][2]["devices"]) == 1


async def test_status_persisted_to_store():
    hub = _Hub(
        gc={"truenas_discovery_sync": {"enabled": True}},
        appliances_by_spoke={"truenas-1": [
            {"id": "nas1", "name": "nas-01", "host": "10.0.0.50", "tenant_id": "acme"}]},
        pools_by_appliance={"nas1": []},
    )
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    await hub.run_truenas_discovery_sync_all()
    saved = hub.simulations_store.get_all_truenas_discovery_sync_status()
    assert "acme" in saved
    assert saved["acme"]["status"] == "success"
    assert saved["acme"]["pushed"] == 1


async def test_guard_disabled_when_no_storage_spokes():
    hub = _Hub(
        gc={"truenas_discovery_sync": {"enabled": True}},
        appliances_by_spoke={}, pools_by_appliance={},
        storage_spokes=(), netbox_spoke="netbox-1",
    )
    # The loop guard checks storage spokes exist; the pull itself short-circuits.
    records, errors = await hub._truenas_pull_appliances()
    assert records == []
    assert errors == []

async def test_device_record_carries_serial_and_model_for_netbox_matching():
    # P2: TrueNAS system serial + hardware model ride the record so the sink can
    # match/place the appliance by serial (hardware truth) and real device_type.
    hub = _Hub(
        gc={"truenas_discovery_sync": {"enabled": True}},
        appliances_by_spoke={"truenas-1": [
            {"id": "nas1", "name": "nas-01", "host": "10.0.0.50",
             "tenant_id": "acme", "info": {"product_name": "TrueNAS SCALE",
                                           "version": "25.04",
                                           "system_serial": "TN-SER-42",
                                           "system_product": "TrueNAS Mini X+"}}]},
        pools_by_appliance={"nas1": [{"name": "tank", "status": "ONLINE"}]},
    )
    hub.state._tenants = {"acme": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    await hub.run_truenas_discovery_sync_all()
    _sid, _cmd, payload = hub.pushed[0]
    dev = payload["devices"][0]
    assert dev["serial"] == "TN-SER-42"
    assert dev["model"] == "TrueNAS Mini X+"
    assert dev["manufacturer"] == "TrueNAS"


def _nas(*tags):
    """One appliance per tenant tag, ids nas0, nas1, ..."""
    return [{"id": f"nas{i}", "name": f"nas-{i:02d}", "host": f"10.0.0.{50 + i}",
             "tenant_id": tag} for i, tag in enumerate(tags)]


def _pushes(hub):
    """(NetBox slug, device count) of every push, sorted; a list, so two
    pushes into one slug both show."""
    return sorted((p["tenant_slug"], len(p["devices"])) for _sid, _cmd, p in hub.pushed)


async def test_spellings_of_one_tenant_share_its_one_push():
    """Tags naming one stored tenant in another case or with spaces go into
    that tenant's single replace=True push, not one push per spelling, which
    would delete each other's devices (or a skipped "acme" bucket)."""
    hub = _Hub(gc={"truenas_discovery_sync": {"enabled": True}},
               appliances_by_spoke={"truenas-1": _nas("acme", "ACME", " ACME ")},
               pools_by_appliance={})
    hub.state._tenants = {"ACME": {"name": "Acme", "netbox_tenant_slug": "acme"}}
    agg = await hub.run_truenas_discovery_sync_all()
    assert _pushes(hub) == [("acme", 3)]
    assert set(agg["per_tenant"]) == {"ACME"}


def _twins_hub(monkeypatch, *tags):
    """A hub storing the legacy twins "ACME" and " ACME " (each its own
    NetBox tenant), with one appliance per tag."""
    import access
    monkeypatch.setattr(access, "_AMBIGUOUS_TENANT_IDS", frozenset({"acme"}))
    hub = _Hub(gc={"truenas_discovery_sync": {"enabled": True}},
               appliances_by_spoke={"truenas-1": _nas(*tags)}, pools_by_appliance={})
    hub.state._tenants = {"ACME": {"name": "Acme", "netbox_tenant_slug": "acme"},
                          " ACME ": {"name": "Acme legacy", "netbox_tenant_slug": "acme-old"}}
    return hub


async def test_padded_twin_appliance_is_pushed_to_its_own_tenant(monkeypatch):
    """A legacy " ACME " beside "ACME" is another tenant: its appliance must
    not be stripped into "ACME" and pushed into that tenant's NetBox. A tag
    naming neither twin ("Acme", " ACME") is synced nowhere: pushed under its
    own spelling, get_tenant would find "ACME" for " ACME", and the two
    replace=True pushes into one slug would delete each other's devices."""
    hub = _twins_hub(monkeypatch, "ACME", " ACME ", "Acme", " ACME")
    agg = await hub.run_truenas_discovery_sync_all()
    assert _pushes(hub) == [("acme", 1), ("acme-old", 1)]
    assert set(agg["per_tenant"]) == {"ACME", " ACME "}


@pytest.mark.parametrize("target", [" ACME", "Acme", "   "])
async def test_sync_now_for_a_tag_naming_no_single_tenant_pushes_nothing(monkeypatch, target):
    """"Sync now" for an id that names several twins (or is blank) pushes
    nothing: a replace=True push of no devices under " ACME" would land on
    "ACME" and delete all of that tenant's TrueNAS devices."""
    hub = _twins_hub(monkeypatch, "ACME", " ACME ")
    res = await hub.sync_tenant_truenas_devices(target)
    assert hub.pushed == []
    assert res["status"] == "skipped" and res["pushed"] == 0


async def test_sync_one_tenant_pushes_what_the_full_cycle_pushes():
    """"Sync now" for one tenant pushes the same set as the full cycle, so
    its replace=True push doesn't delete the tenant's other spellings."""
    hub = _Hub(gc={"truenas_discovery_sync": {"enabled": True}},
               appliances_by_spoke={"truenas-1": _nas("ACME", "acme", " ACME ", "globex")},
               pools_by_appliance={})
    hub.state._tenants = {"ACME": {"name": "Acme", "netbox_tenant_slug": "acme"},
                          "globex": {"name": "Globex", "netbox_tenant_slug": "globex"}}
    res = await hub.sync_tenant_truenas_devices("acme")
    assert res["tenant_id"] == "ACME"
    assert _pushes(hub) == [("acme", 3)]
