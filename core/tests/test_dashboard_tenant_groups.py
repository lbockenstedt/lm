"""Infrastructure Status includes group-member spokes without widening ownership."""
from copy import deepcopy

import pytest

from routes import dashboard
from test_dashboard_agent_tenant import dashboard_client as dashboard_client


@pytest.fixture
def group_dashboard(dashboard_client, monkeypatch):
    """Provide direct spokes across a parent group, nested group and unrelated tenant."""
    client, hub = dashboard_client
    tenants = {
        "group:parent": {"is_tenant_group": True, "netbox_tenant_group_slug": "parent"},
        "group:child": {
            "is_tenant_group": True, "netbox_tenant_group_slug": "child",
            "parent_group_slug": "parent"},
        "group:tenant-one": {"tenant_group_slug": "parent"},
        "group:tenant-two": {"tenant_group_slug": "child"},
        "group:other": {},
    }
    monkeypatch.setattr(
        dashboard.access, "_GROUP_MEMBERS", dashboard.access._compute_group_members(tenants))
    metadata = hub.state.system_state["module_metadata"]
    for sid, tenant in (
            ("member-spoke", "group:tenant-one"), ("nested-spoke", "group:tenant-two"),
            ("group-spoke", "group:parent"), ("other-spoke", "group:other"),
            ("unassigned-spoke", "")):
        metadata[sid] = {"tenant_id": tenant, "module_type": "nw", "install_uuid": sid}
    hub.active_connections["member-spoke"] = object()
    return client, hub


def _group_items(client, tenant):
    """Select a tenant in both the query and the synthetic resolved request scope."""
    response = client.get(
        "/api/dashboard/infra-status", params={"tenant": tenant},
        headers={"X-Test-Tenant": tenant})
    assert response.status_code == 200
    return {row["id"]: row for row in response.json()["items"]}


@pytest.mark.parametrize("admin", [False, True])
@pytest.mark.parametrize("selection", ["group:parent", "GROUP:PARENT"])
def test_group_selection_includes_direct_and_nested_member_spokes(group_dashboard, admin, selection):
    """A selected admin and tenant see the same member spokes, offline ones included."""
    client, hub = group_dashboard
    hub._test_admin = admin
    before = deepcopy(hub.state.system_state)
    rows = _group_items(client, selection)
    assert set(rows) == {
        "host-one", "member-spoke", "nested-spoke", "group-spoke", "unassigned-spoke"}
    assert rows["member-spoke"]["online"] is True
    assert rows["nested-spoke"]["online"] is False
    assert rows["host-one"]["tenant"] == "group:tenant-one"
    assert hub.state.system_state == before


@pytest.mark.parametrize("admin", [False, True])
def test_child_group_cannot_see_parent_or_sibling_spokes(group_dashboard, admin):
    """Membership is directional; a child selection cannot inherit its parent's resources."""
    client, hub = group_dashboard
    hub._test_admin = admin
    rows = _group_items(client, "group:child")
    assert set(rows) == {"nested-spoke", "unassigned-spoke"}


@pytest.mark.parametrize("selection,expected", [
    ("group:tenant-one", {"host-one", "member-spoke", "unassigned-spoke"}),
    ("group:other", {"other-spoke", "unassigned-spoke"}),
    ("group:unknown", {"unassigned-spoke"}),
    ("default", {"unassigned-spoke"}),
    ("shared", {"bridge", "unassigned-spoke"}),
])
def test_non_group_scope_and_existing_shared_visibility_are_preserved(
        group_dashboard, selection, expected):
    """The group fix must not broaden unrelated, Default or existing shared selections."""
    client, _ = group_dashboard
    assert set(_group_items(client, selection)) == expected


def test_unscoped_admin_still_sees_all_spokes(group_dashboard):
    """Only an unscoped global admin can view unrelated tenant spokes together."""
    client, hub = group_dashboard
    hub._test_admin = True
    response = client.get("/api/dashboard/infra-status")
    assert response.status_code == 200
    assert {row["id"] for row in response.json()["items"]} == set(
        hub.state.system_state["module_metadata"])
