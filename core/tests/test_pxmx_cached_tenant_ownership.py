"""Cached hypervisor inventory must follow current ownership, not its old cache key."""

import copy
import time
from types import SimpleNamespace

import access
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from routes import pxmx
from messaging import pxmx_node_vm_aggregation
from simulations.tenant_filter import _find_list_slot
from warm_cache import WarmCacheMixin


class _Hub(WarmCacheMixin):
    """Keep poisoned warm entries readable while exposing current ownership."""

    def __init__(self, tmp_path):
        """Model a shared bridge and a host that has moved to a dedicated spoke."""
        self.state = SimpleNamespace(system_state={
            "module_metadata": {
                "bridge": {"tenant_id": "shared", "module_type": "hypervisor"},
                "dedicated": {"tenant_id": "owner", "module_type": "simulation"},
            },
            "agent_config": {
                "host-guid": {
                    "agent_id": "owner-host",
                    "client_simulation": {"tenant_id": "owner", "tenant_pinned": True},
                },
                "shared-guid": {"agent_id": "shared-host"},
            },
        }, tenant_state={"tenants": {"shared": {"shared": True}}})
        self.state._mark_dirty = lambda: None
        self.agent_id_alias = {"owner-host": "host-guid", "shared-host": "shared-guid"}
        self.agent_info = {
            "host-guid": {"spoke_id": "dedicated"},
            "shared-guid": {"spoke_id": "bridge"},
        }
        self.heartbeat = SimpleNamespace(last_seen={})
        self.simulations_store = SimpleNamespace(get_all_protected_vms=lambda: set())
        self.cache_dir = str(tmp_path)
        self.warm_cache_init()
        self.calls = []

    def _primary_key(self, value):
        """Keep spoke ids stable in this fixture."""
        return value

    def _agent_primary_key(self, value):
        """Resolve the current wire name to its stable install identity."""
        return self.agent_id_alias.get(value, value)

    def get_spoke_for_agent(self, value, fallback_hypervisor=False):
        """Resolve only indexed agents, never guess the shared bridge."""
        return self.agent_info.get(self._agent_primary_key(value), {}).get("spoke_id")

    def _agent_relay_name(self, value):
        """Recover the current wire name for pinned-host requests."""
        return (self.state.system_state["agent_config"].get(value) or {}).get("agent_id", value)

    def get_hypervisor_spoke(self):
        """The shared bridge remains available to the non-owning tenant."""
        return "bridge"

    def get_hypervisor_spokes_for_tenant(self, tenant):
        """Keep the request's shared-spoke path open, as in the live incident."""
        return ["bridge", "dedicated"] if tenant == "owner" else ["bridge"]

    def get_all_spokes_by_type(self, module):
        """Expose both kinds of agent-hosting spokes."""
        return ["bridge"] if module == "hypervisor" else ["dedicated"]

    async def request_response(self, sid, command, payload, **kwargs):
        """Record unexpected RPCs; seeded entries should need none."""
        self.calls.append((sid, command))
        return {"payload": {"data": {"vms": [], "nodes": []}}}


@pytest.fixture
def hub(tmp_path, monkeypatch):
    """Use a shared tenant without inheriting another test's access caches."""
    monkeypatch.setattr(access, "_SHARED_TENANT_ID", "shared")
    monkeypatch.setattr(access, "_GROUP_MEMBERS", {})
    monkeypatch.setattr(pxmx, "_offline_relay_agents", lambda *_: [])
    return _Hub(tmp_path)


def _client(hub, tenant="reader", admin=False, vm_filter=None):
    """Build the real routes with a restricted session and no subnet attribution."""
    tenants = ["owner"] if tenant == "owner" else ["reader", "other"]
    session = {"user": {"tenants": tenants, "tenant_id": tenants[0],
                        "permissions": {"pxmx": True}}}

    async def filter_tenant(request, data, *args, **kwargs):
        """Turn off display attribution so ownership must enforce isolation."""
        return await vm_filter(data) if vm_filter else data

    app = FastAPI()
    app.state.hub = hub
    pxmx.register(app, hub, SimpleNamespace(
        _session_user=lambda request: session,
        _is_admin=lambda _: admin,
        _resolve_tenant=lambda request, explicit=None: tenant,
        _filter_tenant=filter_tenant,
    ))
    return TestClient(app)


def _seed(hub, tenant, row, kind):
    """Persist the same raw row under a tenant's once-valid cache key."""
    ns = "pxmx_nodes" if kind == "nodes" else "pxmx_vms"
    key = tenant if kind == "nodes" else f"{tenant}|agent="
    data = {kind: [row], "spoke_connected": True}
    hub.warm_cache.setdefault(ns, {})[key] = {
        "data": data, "fetched_at": time.time(), "tenants": [tenant],
    }
    return data


@pytest.mark.parametrize("kind", ["nodes", "vms"])
@pytest.mark.parametrize("tenant,hidden,moved,expected", [
    ("owner", False, False, True),
    ("reader", False, False, False),
    ("owner", True, False, False),
    ("owner", False, True, False),
])
def test_empty_cache_warning_is_scoped_on_real_routes(hub, kind, tenant, hidden, moved, expected):
    """Current ownership and hidden hosts govern empty-cache warnings too."""
    hub.agent_info["host-guid"]["spoke_id"] = "dedicated" if moved else "bridge"
    if hidden:
        hub.state.system_state["pxmx_hidden_nodes"] = ["host"]
    ns = "pxmx_nodes" if kind == "nodes" else "pxmx_vms"
    key = tenant if kind == "nodes" else f"{tenant}|agent="
    hub.warm_cache.setdefault(ns, {})[key] = {
        "data": {kind: [], "stale": True, "_pxmx_stale_spokes": ["bridge"],
                 "_pxmx_empty_cache_agents": [
                     {"agent_id": "owner-host", "node": "host", "spoke_id": "bridge"}]},
        "fetched_at": time.time(), "tenants": [tenant],
    }

    response = _client(hub, tenant=tenant).get(f"/api/pxmx/{kind}?tenant={tenant}")
    body = response.json()
    assert response.status_code == 200
    assert (body.get("stale") is True) is expected
    assert "_pxmx_empty_cache_agents" not in body
    assert "_pxmx_stale_spokes" not in body


@pytest.mark.parametrize("kind", ["nodes", "vms"])
@pytest.mark.parametrize("tenant,expected", [("owner", True), ("reader", False)])
def test_empty_disk_snapshot_through_spoke_and_route(hub, kind, tenant, expected):
    """The opted-in spoke metadata is scoped and stripped before the HTTP response."""
    hub.agent_info["host-guid"]["spoke_id"] = "bridge"
    cp = SimpleNamespace(connected_agents={}, disk_cache={
        "owner-host": {"hostname": "host", "nodes": [], "vms": []},
    })

    async def request(sid, command, payload, **kwargs):
        """Run the actual empty-cache command against the shared spoke."""
        if sid != "bridge" or payload.get("agent_id"):
            return {"status": "ERROR", "message": "agent not connected"}
        if command == "GET_NODE_STATS":
            return await pxmx_node_vm_aggregation.get_node_stats(cp, payload)
        return await pxmx_node_vm_aggregation.list_vms(cp, payload)

    hub.request_response = request
    response = _client(hub, tenant=tenant).get(f"/api/pxmx/{kind}?tenant={tenant}")
    body = response.json()
    assert response.status_code == 200
    assert body[kind] == []
    assert (body.get("stale") is True) is expected
    assert "_pxmx_empty_cache_agents" not in body
    assert "_pxmx_stale_spokes" not in body


def test_vm_tenant_filter_never_treats_empty_cache_owners_as_inventory(hub):
    """Subnet filtering must not select the owner metadata as a VM list."""
    hub.agent_info["host-guid"]["spoke_id"] = "bridge"
    hub.warm_cache.setdefault("pxmx_vms", {})["owner|agent="] = {
        "data": {"vms": [], "stale": True, "_pxmx_stale_spokes": ["bridge"],
                 "_pxmx_empty_cache_agents": [
                     {"agent_id": "owner-host", "node": "host", "spoke_id": "bridge"}]},
        "fetched_at": time.time(), "tenants": ["owner"],
    }

    async def vm_filter(data):
        """Apply the tenant filter's normal first-list discovery."""
        container, key = _find_list_slot(data)
        return {**data, key: []} if container is not None else data

    body = _client(hub, tenant="owner", vm_filter=vm_filter).get(
        "/api/pxmx/vms?tenant=owner").json()
    assert body["vms"] == []
    assert body["stale"] is True
    assert "_pxmx_empty_cache_agents" not in body


@pytest.mark.parametrize("kind", ["nodes", "vms"])
@pytest.mark.parametrize("agent_id", ["legacy-host", "owner-host", "host-guid"])
@pytest.mark.parametrize("parent", ["bridge", "dedicated"])
def test_nonowner_cannot_read_old_alias_or_current_owner_from_warm_cache(
        hub, kind, agent_id, parent):
    """A usable shared spoke cannot make a poisoned tenant entry trustworthy."""
    hub.agent_info["host-guid"]["spoke_id"] = parent
    raw = _seed(hub, "reader", {
        "node": "host", "agent_id": agent_id, "spoke_id": "bridge", "vmid": 100,
    }, kind)
    original = copy.deepcopy(raw)

    response = _client(hub).get(f"/api/pxmx/{kind}?tenant=reader")

    assert response.status_code == 200
    assert response.json()[kind] == []
    assert raw == original
    assert hub.calls == []


@pytest.mark.parametrize("kind", ["nodes", "vms"])
def test_current_owner_keeps_its_cache_when_spoke_is_offline(hub, kind):
    """Removing a transport connection must not discard correctly owned cached data."""
    _seed(hub, "owner", {"node": "host", "agent_id": "owner-host", "vmid": 100}, kind)
    hub.agent_info.clear()
    hub.heartbeat.last_seen = {"dedicated:host-guid": time.time()}

    response = _client(hub, tenant="owner").get(f"/api/pxmx/{kind}?tenant=owner")

    assert response.status_code == 200
    assert [row["agent_id"] for row in response.json()[kind]] == ["owner-host"]


@pytest.mark.parametrize("kind", ["nodes", "vms"])
def test_same_hostname_does_not_merge_distinct_installations(hub, kind):
    """A shared installation stays visible even when another tenant reuses its name."""
    _seed(hub, "reader", {
        "node": "host", "agent_id": "shared-host", "spoke_id": "bridge", "vmid": 100,
    }, kind)

    response = _client(hub).get(f"/api/pxmx/{kind}?tenant=reader")

    assert [row["agent_id"] for row in response.json()[kind]] == ["shared-host"]


@pytest.mark.parametrize("kind", ["nodes", "vms"])
@pytest.mark.parametrize("marker", [False, None, "true", 1])
def test_parent_reassignment_overrides_old_inherited_tenant(hub, kind, marker):
    """An unpinned inherited value is not a permanent grant to the previous tenant."""
    cfg = hub.state.system_state["agent_config"]["host-guid"]["client_simulation"]
    cfg.update(tenant_id="reader", tenant_pinned=marker)
    if marker is None:
        cfg.pop("tenant_pinned")
    _seed(hub, "reader", {
        "node": "host", "agent_id": "owner-host", "spoke_id": "bridge", "vmid": 100,
    }, kind)

    response = _client(hub).get(f"/api/pxmx/{kind}?tenant=reader")

    assert response.json()[kind] == []
    assert hub.calls == []


@pytest.mark.parametrize("kind", ["nodes", "vms"])
def test_admin_selected_tenant_has_no_ownership_bypass(hub, kind):
    """Switching tenants as admin has the same row isolation as impersonation."""
    _seed(hub, "reader", {"node": "host", "agent_id": "owner-host", "vmid": 100}, kind)

    response = _client(hub, admin=True).get(f"/api/pxmx/{kind}?tenant=reader")

    assert response.json()[kind] == []


@pytest.mark.parametrize("kind", ["nodes", "vms"])
def test_cache_follows_parent_move_without_a_cache_refresh(hub, kind):
    """A second read must revoke the old tenant immediately after reassignment."""
    cfg = hub.state.system_state["agent_config"]["host-guid"]["client_simulation"]
    cfg.update(tenant_id="reader", tenant_pinned=False)
    metadata = hub.state.system_state["module_metadata"]["dedicated"]
    metadata["tenant_id"] = "reader"
    raw = _seed(hub, "reader", {"node": "host", "agent_id": "owner-host", "vmid": 100}, kind)
    client = _client(hub)
    assert len(client.get(f"/api/pxmx/{kind}?tenant=reader").json()[kind]) == 1

    metadata["tenant_id"] = "owner"

    assert client.get(f"/api/pxmx/{kind}?tenant=reader").json()[kind] == []
    assert len(raw[kind]) == 1
    assert hub.calls == []


@pytest.mark.parametrize("kind", ["nodes", "vms"])
def test_shared_access_change_applies_to_warm_entries(hub, kind):
    """A cached shared row cannot bypass the caller's current shared-access mode."""
    hub.state.tenant_state["tenants"]["reader"] = {"shared_access": "deny"}
    _seed(hub, "reader", {"node": "host", "agent_id": "shared-host", "vmid": 100}, kind)

    assert _client(hub).get(f"/api/pxmx/{kind}?tenant=reader").json()[kind] == []


@pytest.mark.parametrize("kind", ["nodes", "vms"])
def test_unscoped_admin_retains_diagnostic_inventory(hub, kind):
    """The intentional all-tenant admin endpoint is not a tenant view."""
    _seed(hub, "_all_", {"node": "host", "agent_id": "legacy-host", "vmid": 100}, kind)

    response = _client(hub, tenant=None, admin=True).get(f"/api/pxmx/{kind}")

    assert [row["agent_id"] for row in response.json()[kind]] == ["legacy-host"]


@pytest.mark.parametrize("kind", ["nodes", "vms"])
def test_fresh_shared_answer_filters_foreign_rows_before_hostname_dedup(hub, kind):
    """A fresher foreign namesake must neither leak nor suppress the allowed host."""
    async def reply(sid, command, payload, **kwargs):
        """Supply a mixed shared response with colliding node/VM identities."""
        return {"payload": {"data": {kind: [
            {"node": "host", "agent_id": "owner-host", "vmid": 100, "telemetry_ts": 200},
            {"node": "host", "agent_id": "legacy-host", "vmid": 101, "telemetry_ts": 300},
            {"node": "host", "agent_id": "shared-host", "vmid": 100, "telemetry_ts": 100},
        ]}}}

    hub.request_response = reply

    response = _client(hub).get(f"/api/pxmx/{kind}?tenant=reader")

    assert response.status_code == 200
    assert [row["agent_id"] for row in response.json()[kind]] == ["shared-host"]


@pytest.mark.parametrize("field,value", [("agent_id", ["bad"]), ("spoke_id", {"bad": "id"})])
def test_malformed_vendor_identity_fails_closed(hub, field, value):
    """A malformed identity field must not crash or widen a tenant's response."""
    raw = _seed(hub, "reader", {
        "node": "host", "agent_id": "shared-host", "spoke_id": "bridge", field: value,
    }, "nodes")

    response = _client(hub).get("/api/pxmx/nodes?tenant=reader")

    assert response.status_code == 200
    assert response.json()["nodes"] == []
    assert raw["nodes"][0][field] == value
