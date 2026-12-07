"""Dashboard legacy agent rows use current ownership, not leaked spoke metadata."""
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from routes import dashboard


@pytest.fixture
def dashboard_client(monkeypatch):
    """Create a dashboard with a GUID agent and a stale hostname metadata row."""
    monkeypatch.setattr(dashboard.time, "time", lambda: 1000.0)
    state = {
        "module_metadata": {
            "host-one": {"tenant_id": "default", "display_name": "Host One"},
            "bridge": {"tenant_id": "shared", "module_type": "hypervisor"},
        },
        "agent_config": {
            "guid-one": {
                "hostname": "host-one",
                "client_simulation": {"tenant_id": "group:tenant-one"},
            },
        },
    }
    hub = SimpleNamespace(
        state=SimpleNamespace(system_state=state),
        active_connections={"bridge": object()},
        spoke_module_types={"bridge": "hypervisor"},
        agent_info={},
        heartbeat=SimpleNamespace(last_seen={"bridge:guid-one": 990.0}),
        _primary_key=lambda value: value,
        _agent_primary_key=lambda value: value,
        get_active_spoke_alerts=lambda: [],
    )
    ctx = SimpleNamespace(
        _session_user=lambda request: {},
        _is_admin=lambda session: getattr(hub, "_test_admin", False),
        _resolve_tenant=lambda request, tenant: request.headers.get("X-Test-Tenant"),
        _resolve_prefixes_for_tenant=lambda *args: [],
        _filter_enabled=lambda *args: False,
    )
    app = FastAPI()
    app.state.hub = hub
    dashboard.register(app, hub, ctx)
    return TestClient(app), hub


def _items(client, tenant):
    """Request the dashboard using an already-resolved synthetic tenant."""
    response = client.get(
        "/api/dashboard/infra-status", headers={"X-Test-Tenant": tenant})
    assert response.status_code == 200
    return {row["id"]: row for row in response.json()["items"]}


def test_legacy_row_uses_current_agent_tenant_and_guid_heartbeat(dashboard_client):
    """A restarted hub still shows its GUID-migrated host in the correct tenant."""
    client, _ = dashboard_client
    row = _items(client, "group:tenant-one")["host-one"]
    assert row["tenant"] == "group:tenant-one"
    assert (row["online"], row["status"]) == (True, "green")


@pytest.mark.parametrize("tenant", ["group:tenant-two", "default"])
def test_agent_not_visible_to_other_or_stale_tenant(dashboard_client, tenant):
    """Old default ownership must not expose a tenant's agent to another view."""
    client, _ = dashboard_client
    assert "host-one" not in _items(client, tenant)


def test_direct_spoke_name_collision_keeps_spoke_ownership(dashboard_client):
    """A real installed spoke is not reassigned by an agent's matching hostname."""
    client, hub = dashboard_client
    hub.state.system_state["module_metadata"]["host-one"]["install_uuid"] = "install-one"
    hub.active_connections["host-one"] = object()
    assert "host-one" not in _items(client, "group:tenant-one")
    row = _items(client, "default")["host-one"]
    assert row["tenant"] == "default"
    assert row["online"] is True


def test_ambiguous_name_does_not_infer_agent_ownership(dashboard_client):
    """Two agents claiming a name cannot pull its metadata into either tenant."""
    client, hub = dashboard_client
    hub.state.system_state["agent_config"]["guid-two"] = {
        "hostname": "host-one",
        "client_simulation": {"tenant_id": "group:tenant-two"},
    }
    assert "host-one" not in _items(client, "group:tenant-one")
    assert "host-one" not in _items(client, "group:tenant-two")


def test_agent_error_alert_uses_canonical_agent_identity(dashboard_client):
    """A live legacy row must still show an error reported against its GUID."""
    client, hub = dashboard_client
    hub.get_active_spoke_alerts = lambda: [
        {"spoke_id": "agent:guid-one", "tier": "error"}]
    row = _items(client, "group:tenant-one")["host-one"]
    assert (row["online"], row["status"], row["tier"]) == (True, "red", "error")


@pytest.mark.parametrize(
    "canonical,legacy,expected_tier,expected_status",
    [
        ("warning", "error", "warning", "yellow"),
        ("none", "error", "none", "green"),
        ("error", "warning", "error", "red"),
    ],
    ids=["canonical_warning_legacy_error",
         "canonical_none_legacy_error", "canonical_error_legacy_warning"],
)
def test_issue2359_spoke_alert_tier_merging(
        dashboard_client, canonical, legacy, expected_tier, expected_status):
    """issue2359: hub.get_active_spoke_alerts returns both legacy and canonical IDs."""
    client, hub = dashboard_client
    alerts = []
    if canonical is not None:
        alerts.append({"spoke_id": "agent:guid-one", "tier": canonical})
    if legacy is not None:
        alerts.append({"spoke_id": "host-one", "tier": legacy})
    hub.get_active_spoke_alerts = lambda: alerts
    row = _items(client, "group:tenant-one")["host-one"]
    assert row["online"] is True
    assert row["tier"] == expected_tier
    assert row["status"] == expected_status


def test_issue2359_fallback_legacy_only_warning(dashboard_client):
    """issue2359: a single legacy spoke warning still yields warning/yellow."""
    client, hub = dashboard_client
    hub.get_active_spoke_alerts = lambda: [
        {"spoke_id": "host-one", "tier": "warning"}]
    row = _items(client, "group:tenant-one")["host-one"]
    assert row["online"] is True
    assert row["tier"] == "warning"
    assert row["status"] == "yellow"
