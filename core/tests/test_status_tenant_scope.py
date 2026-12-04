"""Tenant scoping for the authenticated ``/status`` snapshot."""

import time

from fastapi import FastAPI
from fastapi.testclient import TestClient

import access
from routes import setup


class _State:
    def __init__(self):
        self.system_state = {
            "agent_config": {
                "agent-acme": {"client_simulation": {"tenant_id": "acme"}},
                "agent-other": {"client_simulation": {"tenant_id": "other"}},
            }
        }
        self.tenants = {
            "fw-acme": "acme",
            "fw-other": "other",
            "fw-shared": "shared",
            "net-shared": "shared",
            "hv-shared-pinned": "shared",
            "hv-shared-unpinned": "shared",
            "cs-shared-unpinned": "shared",
            "pending": "acme",
            "unassigned": "",
        }

    def get_spoke_tenant(self, spoke_id):
        """Return the spoke's test tenant binding."""
        return self.tenants.get(spoke_id, "")


class _Hub:
    def __init__(self):
        self.state = _State()
        self.is_ready = True
        self.active_connections = {
            "fw-acme", "fw-other", "fw-shared", "net-shared", "hv-shared-pinned",
            "hv-shared-unpinned", "cs-shared-unpinned",
        }
        self.spoke_module_types = {
            "fw-acme": "firewall",
            "fw-other": "firewall",
            "fw-shared": "firewall",
            "net-shared": "netbox",
            "hv-shared-pinned": "hypervisor",
            "hv-shared-unpinned": "hypervisor",
            "cs-shared-unpinned": "simulation",
        }
        self.spoke_telemetry = {"fw-acme": {"error": "probe failed"}}
        self.agent_info = {
            "agent-acme": {"spoke_id": "fw-other"},
            "agent-other": {"spoke_id": "fw-acme"},
            "agent-shared": {"spoke_id": "net-shared"},
        }
        self.heartbeat = type("Heartbeat", (), {"last_seen": {}})()

    def _primary_key(self, spoke_id):
        """Use the supplied id as its canonical key in this test."""
        return spoke_id

    def _spoke_effective_tenants(self, spoke_id):
        """Model tenant-pinned and shared-only agent-hosting spokes."""
        if spoke_id == "hv-shared-pinned":
            return {"acme"}
        if spoke_id in {"hv-shared-unpinned", "cs-shared-unpinned"}:
            return {"shared"}
        return set()


def _session(tenant_id=None, *, admin=False):
    """Build a session for a global admin or a tenant-scoped caller."""
    permissions = {"admin": True} if admin else {"role": "tenant_admin"}
    return {"user": {
        "tenant_id": tenant_id,
        "tenants": [tenant_id] if tenant_id else [],
        "permissions": permissions,
    }}


def _status_payload():
    """Return one cached fleet snapshot containing several tenant states."""
    spoke_ids = [
        "fw-acme", "fw-other", "fw-shared", "net-shared",
        "hv-shared-pinned", "hv-shared-unpinned", "cs-shared-unpinned",
        "unassigned",
    ]
    alerts = [
        {"source": "spoke_out_of_contact", "spoke_id": "fw-acme", "tier": "warning"},
        {"source": "spoke_out_of_contact", "spoke_id": "fw-other", "tier": "error"},
        {"source": "spoke_out_of_contact", "spoke_id": "fw-shared", "tier": "warning"},
        {"source": "spoke_out_of_contact", "spoke_id": "net-shared", "tier": "warning"},
        {"source": "spoke_out_of_contact", "spoke_id": "hv-shared-pinned",
         "tier": "warning"},
        {"source": "spoke_out_of_contact", "spoke_id": "hv-shared-unpinned",
         "tier": "warning"},
        {"source": "spoke_out_of_contact", "spoke_id": "cs-shared-unpinned",
         "tier": "warning"},
        {"source": "fleet_availability", "spoke_id": "fleet:acme", "tier": "warning"},
        {"source": "fleet_availability", "spoke_id": "fleet:other", "tier": "error"},
        {"source": "agent_out_of_contact", "spoke_id": "agent:agent-acme", "tier": "error"},
        {"source": "agent_out_of_contact", "spoke_id": "agent:agent-other", "tier": "error"},
        {"source": "agent_out_of_contact", "spoke_id": "agent:agent-shared", "tier": "warning"},
        {"source": "agent_out_of_contact", "spoke_id": "agent:unknown", "tier": "error"},
    ]
    return {
        "ready": True,
        "active_connections": spoke_ids,
        "in_contact": spoke_ids,
        "spoke_module_types": {sid: "module" for sid in spoke_ids},
        "heartbeats": {sid: "GREEN" for sid in spoke_ids},
        "active_alert_count": len(alerts),
        "active_alerts": alerts,
        "metrics": {
            "cpu_util": 12,
            "version": "1.02",
            "spoke_mps": {sid: 1.0 for sid in spoke_ids},
            "rate_limit_drops": {sid: 1 for sid in spoke_ids},
            "probe_counts": {sid: 2 for sid in spoke_ids},
            "probe_gaps": {sid: 1 for sid in spoke_ids},
            "backlog_stats": {"by_spoke": {sid: 3 for sid in spoke_ids}},
            "backpressure": {
                "spokes_throttled": spoke_ids,
                "quarantined": spoke_ids,
                "spoke_levels": {sid: 1 for sid in spoke_ids},
            },
        },
        "future_private_field": "must not appear in tenant projections",
    }


def _build_client(monkeypatch, hub, rows, payload):
    """Register the real status handler with a controlled session and cache."""
    holder = type("Holder", (), {"current": None})()
    ctx = type("Context", (), {
        "_session_user": lambda self, request: holder.current,
        "_is_admin": staticmethod(access.is_admin),
    })()
    app = FastAPI()
    app.state.hub = hub
    setup.register(app, hub, ctx)
    monkeypatch.setattr(setup, "_STATUS_CACHE", {
        "data": payload, "ts": time.time(), "refreshing": False,
    })

    async def _cached_spokes(_hub):
        """Serve the trusted, cached spoke ownership rows for the route."""
        return {"spokes": rows}

    monkeypatch.setattr(setup, "_maybe_refresh_spokes", _cached_spokes)
    return TestClient(app), holder


def _rows():
    """Build approved, pending, shared, and unassigned spoke rows."""
    return [
        {"spoke_id": "fw-acme", "approved": True, "module_type": "firewall",
         "tenant_id": "acme", "display_name": "Acme firewall"},
        {"spoke_id": "fw-other", "approved": True, "module_type": "firewall",
         "tenant_id": "other", "display_name": "Other firewall"},
        {"spoke_id": "fw-shared", "approved": True, "module_type": "firewall",
         "tenant_id": "shared", "display_name": "Shared firewall"},
        {"spoke_id": "net-shared", "approved": True, "module_type": "netbox",
         "tenant_id": "shared", "display_name": "Shared NetBox"},
        {"spoke_id": "hv-shared-pinned", "approved": True,
         "module_type": "hypervisor", "tenant_id": "shared",
         "display_name": "Pinned Acme hypervisor"},
        {"spoke_id": "hv-shared-unpinned", "approved": True,
         "module_type": "hypervisor", "tenant_id": "shared",
         "display_name": "Shared hypervisor"},
        {"spoke_id": "cs-shared-unpinned", "approved": True,
         "module_type": "simulation", "tenant_id": "shared",
         "display_name": "Shared simulation"},
        {"spoke_id": "pending", "approved": False, "module_type": "firewall",
         "tenant_id": "acme"},
        {"spoke_id": "unassigned", "approved": True, "module_type": "firewall",
         "tenant_id": ""},
    ]


def test_status_isolated_per_selected_tenant_even_with_shared_cache(monkeypatch):
    """Tenant and global-admin selections get only their authorized status data."""
    monkeypatch.setattr(access, "_SHARED_TENANT_ID", "shared")
    monkeypatch.setattr(
        setup, "_tenant_left_shared",
        lambda _hub, tenant, module: (
            tenant == "acme" and module in {"firewall", "hypervisor", "simulation"}
        ),
    )
    hub = _Hub()
    payload = _status_payload()
    client, holder = _build_client(monkeypatch, hub, _rows(), payload)

    holder.current = _session("acme")
    acme = client.get("/status?tenant=acme").json()
    assert set(acme["spoke_health"]) == {
        "fw-acme", "net-shared", "hv-shared-pinned",
    }
    assert acme["spoke_health"]["fw-acme"]["error"] is True
    assert set(acme["active_connections"]) == {
        "fw-acme", "net-shared", "hv-shared-pinned",
    }
    assert {alert["spoke_id"] for alert in acme["active_alerts"]} == {
        "fw-acme", "net-shared", "hv-shared-pinned", "fleet:acme", "agent:agent-acme",
        "agent:agent-shared",
    }
    assert acme["active_alert_count"] == len(acme["active_alerts"])
    assert set(acme["metrics"]["spoke_mps"]) == {
        "fw-acme", "net-shared", "hv-shared-pinned",
    }
    assert set(acme["metrics"]["backlog_stats"]["by_spoke"]) == {
        "fw-acme", "net-shared", "hv-shared-pinned",
    }
    assert "future_private_field" not in acme

    holder.current = _session("other", admin=True)
    other = client.get("/status?tenant=other").json()
    assert set(other["spoke_health"]) == {
        "fw-other", "fw-shared", "net-shared",
        "hv-shared-unpinned", "cs-shared-unpinned",
    }
    assert {alert["spoke_id"] for alert in other["active_alerts"]} == {
        "fw-other", "fw-shared", "net-shared", "fleet:other",
        "agent:agent-other", "agent:agent-shared",
        "hv-shared-unpinned", "cs-shared-unpinned",
    }
    assert set(other["metrics"]["backpressure"]["spokes_throttled"]) == {
        "fw-other", "fw-shared", "net-shared",
        "hv-shared-unpinned", "cs-shared-unpinned",
    }
    assert other["active_alert_count"] == len(other["active_alerts"])

    # A tenant caller cannot use a forged selection to read another tenant.
    holder.current = _session("acme")
    forged = client.get("/status?tenant=other").json()
    assert set(forged["spoke_health"]) == set(acme["spoke_health"])
    assert {alert["spoke_id"] for alert in forged["active_alerts"]} == {
        alert["spoke_id"] for alert in acme["active_alerts"]
    }

    # An unselected global admin retains the full operational snapshot.
    holder.current = _session(admin=True)
    full = client.get("/status").json()
    assert full["future_private_field"] == payload["future_private_field"]
    # Per-request filtering must never mutate the process-wide cache.
    assert payload["active_alert_count"] == 13
    assert len(payload["active_alerts"]) == 13
