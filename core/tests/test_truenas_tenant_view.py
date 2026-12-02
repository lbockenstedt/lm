"""The TrueNAS fleet list follows the tenant the viewer is acting as.

A tenant that owns an appliance record stops seeing shared storage, and a
global admin who switched into the tenant sees exactly what the tenant sees.
"""
import types

from fastapi import FastAPI
from fastapi.testclient import TestClient

import access
from routes import truenas

APPS = [
    {"id": "sh", "name": "SHARED-NAS", "tenant_id": "shared"},
    {"id": "lrb", "name": "LRB-NAS", "tenant_id": "lrb"},
    {"id": "oth", "name": "OTHER-NAS", "tenant_id": "other"},
]


def _client(monkeypatch, admin, tenants=None, shared_access=None):
    monkeypatch.setattr(access, "_SHARED_TENANT_ID", "shared", raising=False)
    sess = {"user": {"permissions": {"admin": True} if admin else {},
                     "tenants": tenants or [], "tenant_id": (tenants or [""])[0]}}
    tenant_state = {"tenants": {"lrb": {"shared_access": shared_access}} if shared_access else {}}
    hub = types.SimpleNamespace(
        state=types.SimpleNamespace(
            system_state={"global_config": {"truenas_appliances": APPS}, "module_metadata": {}},
            tenant_state=tenant_state),
        truenas_appliance_cache={}, active_connections={}, spoke_module_types={})
    app = FastAPI()
    app.state.hub = hub
    truenas.register(app, hub, types.SimpleNamespace(
        _session_user=lambda r: sess, _is_admin=lambda s: admin,
        _is_tenant_admin=lambda s: False))
    return TestClient(app)


def _names(c, qs=""):
    return sorted(a["name"] for a in c.get(f"/api/truenas/appliances{qs}").json()["data"])


def test_admin_without_tenant_sees_the_fleet(monkeypatch):
    assert _names(_client(monkeypatch, True)) == ["LRB-NAS", "OTHER-NAS", "SHARED-NAS"]


def test_admin_in_a_tenant_with_own_appliance_sees_only_that_tenant(monkeypatch):
    assert _names(_client(monkeypatch, True), "?tenant=lrb") == ["LRB-NAS"]


def test_admin_in_a_tenant_without_own_storage_sees_shared(monkeypatch):
    assert _names(_client(monkeypatch, True), "?tenant=empty") == ["SHARED-NAS"]


def test_allow_mode_keeps_shared_visible(monkeypatch):
    c = _client(monkeypatch, True, shared_access="allow")
    assert _names(c, "?tenant=lrb") == ["LRB-NAS", "SHARED-NAS"]


def test_tenant_user_with_own_appliance_does_not_see_shared(monkeypatch):
    assert _names(_client(monkeypatch, False, tenants=["lrb"])) == ["LRB-NAS"]


def test_multi_tenant_user_sees_only_the_selected_tenant(monkeypatch):
    c = _client(monkeypatch, False, tenants=["lrb", "other"])
    assert _names(c, "?tenant=other") == ["OTHER-NAS"]
    assert _names(c, "?tenant=lrb") == ["LRB-NAS"]


def test_switched_in_admin_cannot_reach_another_tenants_appliance_by_id(monkeypatch):
    c = _client(monkeypatch, True)
    assert c.get("/api/truenas/oth/pools?tenant=lrb").status_code == 403
    # Its own appliance passes the gate (the stub hub has no spoke to relay to).
    hub = c.app.state.hub
    hub.get_truenas_spoke_for_tenant = lambda tid: ""
    hub.get_truenas_spoke_for_shared = lambda: ""
    hub._primary_key = lambda s: s
    hub.truenas_cache_get_appliance = lambda *a: None
    assert c.get("/api/truenas/lrb/pools?tenant=lrb").status_code != 403


def test_admin_default_tenant_is_the_unselected_fleet_view(monkeypatch):
    assert _names(_client(monkeypatch, True), "?tenant=default") == ["LRB-NAS", "OTHER-NAS", "SHARED-NAS"]
