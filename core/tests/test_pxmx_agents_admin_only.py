"""Tenant-scoping guard for the Hypervisor SERVER + per-agent CONFIG routes
(``routes/pxmx.py``).

A server/agent is a cross-tenant object; its per-agent config even sets the
agent's OWNING tenant, so managing it is inherently a Global-Admin operation
(the documented "/api/pxmx/agents/* stay Global-Admin-only" rule, mirroring the
already-gated decommission/restore/delete_server siblings). A tenant-scoped
``pxmx``-right user must NOT be able to revoke / rename / reconfigure / delete /
fast-command an agent, read its config, reveal the add-a-server install command,
or delete a hypervisor host.

These lock the in-handler ``_is_admin`` gate on every such endpoint: a non-admin
gets 403 and never reaches the hub relay; an admin passes the gate.
"""

from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from routes import pxmx


class _State:
    def __init__(self):
        self.system_state = {
            "active_tenant": "acme",
            "agent_config": {},
            "agent_display_names": {},
        }

    def _mark_dirty(self):
        pass


class _Hub:
    """Minimal hub: records any relay so a leaked call past the gate is visible."""

    def __init__(self):
        self.state = _State()
        self.relayed = []

    def get_hypervisor_spoke(self):
        return "pxmx-1"

    def get_spoke_for_agent(self, agent_id, fallback_hypervisor=False):
        return "pxmx-1"

    def _agent_primary_key(self, agent_id):
        return agent_id

    def _agent_relay_name(self, agent_id):
        return agent_id

    async def request_response(self, sid, cmd, payload, timeout=8.0):
        self.relayed.append((cmd, payload))
        return {"payload": {"data": {"status": "SUCCESS"}}}


def _ctx(admin):
    return SimpleNamespace(
        _session_user=lambda request: {"user": {"tenant_id": "acme"},
                                       "tenant_id": "acme"},
        _is_admin=lambda sess: admin,
        _resolve_tenant=lambda request, explicit=None: explicit or "acme",
        _filter_tenant=lambda *a, **k: None,
        _trigger_vm_sync_after_pxmx_edit=lambda hub, request, body: None,
    )


def _build(admin):
    app = FastAPI()
    hub = _Hub()
    app.state.hub = hub
    pxmx.register(app, hub, _ctx(admin=admin))
    # raise_server_exceptions=False: the admin path passes the gate and then
    # exercises real relay/purge logic our minimal fake hub can't fully satisfy
    # (a downstream 500 is fine — these tests assert only the AUTH gate, i.e.
    # 403-or-not, not the handler's full success path).
    return TestClient(app, raise_server_exceptions=False), hub


# Each entry: (http_method, path, json_body_or_None)
_MANAGEMENT_ROUTES = [
    ("post", "/api/pxmx/agents/a1/revoke", None),
    ("post", "/api/pxmx/agents/a1/ack-change", None),
    ("post", "/api/pxmx/agents/a1/rename", {"display_name": "x"}),
    ("get", "/api/pxmx/agents/a1/config", None),
    ("post", "/api/pxmx/agents/a1/config", {"client_simulation": {"tenant_id": "victim"}}),
    ("post", "/api/pxmx/agents/a1/cs-command", {"action": "start_vms"}),
    ("get", "/api/pxmx/remote-usb?tenant_id=acme", None),
    ("post", "/api/pxmx/remote-usb/pair", {
        "tenant_id": "acme", "exporter_agent_id": "a1",
        "importer_agent_id": "a2", "exporter_address": "10.0.0.1",
        "importer_address": "10.0.0.2",
    }),
    ("post", "/api/pxmx/remote-usb/unpair", {
        "tenant_id": "acme", "exporter_agent_id": "a1",
        "importer_agent_id": "a2",
    }),
    ("delete", "/api/pxmx/agents/a1", None),
    ("get", "/api/pxmx/agent-install-cmd", None),
]


def _call(client, method, path, body):
    fn = getattr(client, method)
    return fn(path, json=body) if body is not None else fn(path)


def test_non_admin_blocked_from_every_server_and_config_route():
    client, hub = _build(admin=False)
    for method, path, body in _MANAGEMENT_ROUTES:
        r = _call(client, method, path, body)
        assert r.status_code == 403, f"{method.upper()} {path} should be 403 for non-admin, got {r.status_code}"
    # A denied request must never reach the hub relay (fail-closed, no side effect).
    assert hub.relayed == []
    # A denied config write must never persist a tenant reassignment.
    assert hub.state.system_state["agent_config"] == {}


def test_admin_passes_the_gate_on_every_route():
    client, hub = _build(admin=True)
    for method, path, body in _MANAGEMENT_ROUTES:
        r = _call(client, method, path, body)
        assert r.status_code != 403, f"{method.upper()} {path} should pass the admin gate, got 403"


@pytest.mark.parametrize(
    ("name_fields", "expected_name", "expected_source"),
    [
        ({"display_name": "node-a1", "display_name_edited": False}, "node-a1", "auto"),
        ({"display_name": "node-a1", "display_name_edited": True}, "node-a1", "operator"),
        ({"display_name": "", "display_name_edited": True}, "a1", "operator"),
        ({}, "node-a1", "auto"),
    ],
)
def test_agent_config_only_pins_explicit_display_name_edits(
        monkeypatch, name_fields, expected_name, expected_source):
    """Client-Sim and crontab saves preserve an untouched auto-derived name."""
    async def _push(_hub, _agent_id, _push_cfg):
        return True, False

    monkeypatch.setattr(pxmx, "push_pxmx_agent_config", _push)
    monkeypatch.setattr(pxmx, "bust_pxmx_agents_cache", lambda: None)
    client, hub = _build(admin=True)
    hub.state.system_state["agent_config"] = {
        "a1": {"display_name": "node-a1", "display_name_source": "auto"},
    }

    payload = {
        "client_simulation": {"enabled": True, "tenant_id": "tenant-a"},
        "managed_crontab": "",
        **name_fields,
    }
    response = client.post("/api/pxmx/agents/a1/config", json=payload)

    assert response.status_code == 200, response.text
    entry = hub.state.system_state["agent_config"]["a1"]
    assert entry["display_name"] == expected_name
    assert entry["display_name_source"] == expected_source
    assert entry["client_simulation"]["tenant_id"] == "tenant-a"


def test_agents_list_needs_a_tenant_unless_admin(monkeypatch):
    """A None scope lists every tenant's agents, so (as on the nodes view) a
    non-admin with no tenant is refused instead of shown the whole roster."""
    seen = []

    async def _payload(hub, tid):
        """Record the scope the route asked for."""
        seen.append(tid)
        return {"agents": []}

    monkeypatch.setattr(pxmx, "pxmx_agents_payload", _payload)
    codes = []
    for admin in (False, True):
        ctx = _ctx(admin)
        ctx._resolve_tenant = lambda request, explicit=None: explicit or None
        app = FastAPI()
        hub = _Hub()
        app.state.hub = hub
        pxmx.register(app, hub, ctx)
        c = TestClient(app)
        codes += [c.get("/api/pxmx/agents").status_code,
                  c.get("/api/pxmx/agents?tenant=acme").status_code]
    assert codes == [403, 200, 200, 200]
    assert seen == ["acme", None, "acme"]
