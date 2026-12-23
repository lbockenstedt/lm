"""Tests for the Royal inventory export."""

from types import SimpleNamespace

import access
import api as api_mod
import api_tokens
import royal_broker
from routes.royal import build_royal_export
from royal_broker import broker_for
from royal_inventory import removal_evidence
from test_auth_session_security import _build

_CLIENT = "SHA256:" + "A" * 43


class _State:
    def __init__(self):
        self.tenant_state = {
            "tenants": {
                "acme": {"name": "Acme"},
                "beta": {"name": "Beta"},
            }
        }
        self.system_state = {
            "global_config": {
                "nw_devices": [
                    {
                        "id": "acme-sw",
                        "tenant_id": "acme",
                        "name": "ACME-SW1",
                        "address": "10.0.0.10",
                        "object_type": "aos_switch",
                        "password": "must-not-export",
                        "api_token": "must-not-export",
                        "vault_credential": {"bucket": "devices", "name": "acme-login"},
                        "site": {"password": "nested-secret"},
                    },
                    {
                        "id": "beta-sw",
                        "tenant_id": "beta",
                        "name": "BETA-SW1",
                        "address": "10.1.0.10",
                        "object_type": "aos_switch",
                    },
                    {
                        "id": "excluded",
                        "tenant_id": "acme",
                        "name": "EXCLUDED",
                        "address": "10.0.0.11",
                        "royal_exclude": True,
                    },
                ]
            }
        }


class _Hub:
    def __init__(self):
        self.state = _State()

    def nw_cache_get_device(self, device_id, endpoint):
        if device_id == "acme-sw" and endpoint == "info":
            return {"data": {"serial": "ACME123", "model": "CX 6300", "password": "not-used"}}
        return {}


def test_export_is_secret_free_and_tenant_scoped():
    hub = _Hub()
    payload = build_royal_export(hub, "acme")
    assert payload["tenant"] == "acme"
    assert [row["name"] for row in payload["devices"]] == ["ACME-SW1"]
    row = payload["devices"][0]
    assert row["serial"] == "ACME123"
    assert row["model"] == "CX 6300"
    serialized = repr(payload)
    assert "must-not-export" not in serialized
    assert "vault_credential" not in serialized
    assert "password" not in serialized
    assert "nested-secret" not in serialized


def test_export_fails_closed_for_tenant_case_twins_and_duplicate_device_ids(monkeypatch):
    """Case-twin tenants and ambiguous device IDs never produce targets."""
    monkeypatch.setattr(access, "_AMBIGUOUS_TENANT_IDS", {"acme"})
    hub = _Hub()
    hub.state.system_state["global_config"]["nw_devices"].append({
        "id": "acme-sw", "tenant_id": "ACME", "name": "OTHER",
        "address": "10.0.0.20",
    })
    payload = build_royal_export(hub, "acme")
    assert payload["devices"] == []


def test_export_omits_duplicate_ids_within_a_tenant():
    """A device ID must resolve unambiguously before it can be exported."""
    hub = _Hub()
    hub.state.system_state["global_config"]["nw_devices"].append({
        "id": "acme-sw", "tenant_id": "acme", "name": "OTHER",
        "address": "10.0.0.20",
    })
    assert build_royal_export(hub, "acme")["devices"] == []


def test_removal_evidence_separates_removed_from_unavailable_devices():
    """Only a deleted, reassigned or excluded device may look removed to the sync."""
    hub = _Hub()
    config = hub.state.system_state["global_config"]
    config["nw_devices"] += [
        {"id": "nameless", "tenant_id": "acme", "address": "10.0.0.12"},
        {"id": "no-address", "tenant_id": "acme", "name": "NOADDR"},
        {"id": "twin", "tenant_id": "acme", "name": "TWIN", "address": "10.0.0.13"},
        {"id": " twin ", "tenant_id": "beta", "name": "TWIN", "address": "10.1.0.13"},
        {"id": "beta-nameless", "tenant_id": "beta"},
        {"id": None, "tenant_id": "beta"},
    ]
    # Excluded and beta-owned devices are absent: they are removals for acme, never named.
    assert removal_evidence(hub, "acme", {"acme-sw"}) == (["nameless", "no-address", "twin"], True)
    assert removal_evidence(hub, "beta", {"beta-sw"}) == (["beta-nameless", "twin"], False)

    # An unassigned device left this tenant; an unreadable owner proves nothing.
    config["nw_devices"] += [{"id": "unassigned"}, {"id": "cleared", "tenant_id": ""}]
    assert removal_evidence(hub, "acme", {"acme-sw"})[1] is True
    owners = (["acme"], [], {}, False, 0)
    for damaged in ("damaged", *({"id": "lost", "tenant_id": owner} for owner in owners)):
        config["nw_devices"].append(damaged)
        assert removal_evidence(hub, "acme", {"acme-sw"})[1] is False
        config["nw_devices"].pop()
    for damaged in ({"nw_devices": None}, {"nw_devices": {}}, {}, None):
        hub.state.system_state["global_config"] = damaged
        assert removal_evidence(hub, "acme", set()) == ([], False)
    hub.state.system_state["global_config"] = {"nw_devices": []}
    assert removal_evidence(hub, "acme", set()) == ([], True)


def test_real_middleware_authorization_and_tenant_opt_in(tmp_path, monkeypatch):
    """Inventory needs authentication, NW permission and an opted-in owned tenant."""
    api_mod._sessions.clear()
    monkeypatch.setattr("access._SHARED_TENANT_ID", None)
    client, hub = _build(tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {
        "acme": {"royal_sync": {"enabled": True}},
        "beta": {"royal_sync": {"enabled": False}},
        "shared": {"royal_sync": {"enabled": True}},
    }}
    hub.state.system_state["global_config"] = _State().system_state["global_config"]
    hub.nw_cache_get_device = _Hub().nw_cache_get_device

    def session(uid, tenants, permissions):
        """Create a session with explicit tenant and module grants."""
        return api_mod._record_session(
            hub, {"user_id": uid, "permissions": permissions, "tenants": tenants})

    assert client.get("/api/royal/export?tenant=acme").status_code == 401
    assert client.get("/api/royal/export?tenant=acme",
                      headers={"Authorization": "Bearer invalid"}).status_code == 401
    no_nw = session("limited", ["acme"], {})
    assert client.get("/api/royal/export?tenant=acme",
                      cookies={"lm_session": no_nw}).status_code == 403
    own = session("operator", ["acme", "beta"], {"nw": True})
    response = client.get("/api/royal/export?tenant=acme", cookies={"lm_session": own})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert [row["name"] for row in response.json()["devices"]] == ["ACME-SW1"]
    assert "must-not-export" not in response.text
    assert "vault_credential" not in response.text
    disabled = client.get("/api/royal/export?tenant=beta", cookies={"lm_session": own})
    assert disabled.json()["royal_sync"] is False
    assert disabled.json()["devices"] == []
    hub.state.tenant_state["tenants"]["beta"]["royal_sync"]["enabled"] = "true"
    assert not client.get("/api/royal/export?tenant=beta",
                          cookies={"lm_session": own}).json()["royal_sync"]
    assert client.get("/api/royal/export?tenant=shared",
                      cookies={"lm_session": own}).status_code in (403, 404)
    assert client.get("/api/royal/export?tenant=Acme",
                      cookies={"lm_session": own}).status_code in (403, 404)
    assert client.get("/api/royal/export", cookies={"lm_session": own}).status_code == 404
    only_acme = session("one-tenant", ["acme"], {"nw": True})
    assert client.get("/api/royal/export?tenant=beta",
                      cookies={"lm_session": only_acme}).status_code == 403
    admin = session("admin", [], {"admin": True})
    assert client.get("/api/royal/export?tenant=shared",
                      cookies={"lm_session": admin}).status_code == 404

    user = {"user_id": "bearer", "permissions": {"nw": True}, "tenants": ["acme"]}
    token, _, _ = api_tokens.issue_pair(hub, "bearer", user, _persist=False)
    bearer = client.get("/api/royal/export?tenant=acme",
                        headers={"Authorization": f"Bearer {token}"})
    assert bearer.status_code == 200
    assert [row["name"] for row in bearer.json()["devices"]] == ["ACME-SW1"]

def test_document_inventory_requires_own_opt_in_and_tenant_authorization(tmp_path, monkeypatch):
    """Document exports stay disabled until a direct administrator opts in."""
    api_mod._sessions.clear()
    monkeypatch.setattr("access._SHARED_TENANT_ID", None)
    client, hub = _build(tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {
        "acme": {"royal_sync": {"enabled": False}},
        "beta": {"royal_sync": {"enabled": True}},
        "shared": {},
    }}
    hub.state.system_state["global_config"] = _State().system_state["global_config"]
    hub.nw_cache_get_device = _Hub().nw_cache_get_device
    hub.state.update_tenant = lambda tid, data: hub.state.tenant_state["tenants"][tid].update(data)

    def session(uid, tenants, permissions):
        """Create a session for the requested permissions."""
        return api_mod._record_session(
            hub, {"user_id": uid, "permissions": permissions, "tenants": tenants})

    own = session("reader", ["acme"], {"nw": True})
    no_nw = session("limited", ["acme"], {})
    other = session("other", ["beta"], {"nw": True})
    admin = session("admin", [], {"admin": True})
    url = "/api/royal/document-inventory?tenant=acme"
    settings = "https://testserver/api/royal/inventory-settings?tenant=acme"
    headers = {"origin": "https://testserver"}
    assert client.get(url).status_code == 401
    assert client.get(url, cookies={"lm_session": no_nw}).status_code == 403
    assert client.get(url, cookies={"lm_session": other}).status_code in (403, 404)
    assert client.get("/api/royal/document-inventory?tenant=shared",
                      cookies={"lm_session": admin}).status_code == 404
    disabled = client.get(url, cookies={"lm_session": own})
    assert disabled.json() == {"tenant": "acme", "inventory_enabled": False, "devices": []}
    assert disabled.headers["cache-control"] == "no-store"
    assert client.post(settings, headers=headers, cookies={"lm_session": own},
                       json={"enabled": True}).status_code == 403
    assert client.post(settings, cookies={"lm_session": admin},
                       json={"enabled": True}).status_code == 403
    assert client.post(settings, headers=headers, cookies={"lm_session": admin},
                       json={"enabled": "true"}).status_code == 400
    response = client.post(settings, headers=headers, cookies={"lm_session": admin},
                           json={"enabled": True})
    assert response.status_code == 200
    assert hub.state.tenant_state["tenants"]["acme"]["royal_sync"]["enabled"] is False
    exported = client.get(url, cookies={"lm_session": own})
    assert exported.json()["inventory_enabled"] is True
    assert exported.json()["unavailable"] == [] and exported.json()["complete"] is True
    assert [row["name"] for row in exported.json()["devices"]] == ["ACME-SW1"]
    assert "must-not-export" not in exported.text and "vault_credential" not in exported.text
    user = {"user_id": "bearer", "permissions": {"nw": True}, "tenants": ["acme"]}
    token, _, _ = api_tokens.issue_pair(hub, "bearer", user, _persist=False)
    assert client.get(url, headers={"Authorization": f"Bearer {token}"}).json() == exported.json()
    assert client.post(settings, headers=headers, cookies={"lm_session": admin},
                       json={"enabled": False}).status_code == 200
    assert client.get(url, cookies={"lm_session": own}).json()["devices"] == []


def test_real_browser_approval_requires_tenant_writer_and_never_returns_credentials(tmp_path, monkeypatch):
    """Only a direct HTTPS tenant writer can approve a one-use SSH request."""
    api_mod._sessions.clear()
    monkeypatch.setenv("LM_APP_ENCRYPTION", "1")
    client, hub = _build(tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"acme": {"name": "Acme", "royal_sync": {
        "enabled": True, "authorized_clients": [{"fingerprint": _CLIENT, "user_id": "writer"}],
        "device_bindings": [{
            "device_id": "acme-sw", "address": "10.0.0.10",
            "vault_credential": {"bucket": "acme", "name": "login"},
        }],
    }}}}
    hub.state.system_state["global_config"] = _State().system_state["global_config"]
    hub.state.system_state["users"] = {"writer": {}}
    hub.state.system_state["global_config"]["nw_devices"][0]["vault_credential"] = {
        "bucket": "acme", "name": "login",
    }
    hub.state.get_spoke_tenant = lambda pk: "acme"
    hub.state.get_module_name = lambda pk: "Tenant proxy"
    socket = object()
    hub.active_connections = {"proxy1": socket}
    hub.spoke_authenticated = {"proxy1": True}
    hub.spoke_enc_capable = {"proxy1": True}
    hub.spoke_module_types = {"proxy1": "proxy"}
    hub.approved_modules = {"proxy1": True}
    sent = []

    async def vault(_hub, bucket, name):
        return {"username": "operator", "password": "device-password-marker"}

    async def send(proxy, command, data, timeout):
        sent.append((proxy, command, data))
        return {"status": "SUCCESS"}

    monkeypatch.setattr(royal_broker.cred_vault, "automation_get", vault)
    hub.request_response = send
    broker = broker_for(hub)
    royal_config = hub.state.tenant_state["tenants"]["acme"]["royal_sync"]
    broker.set_bindings("acme", royal_config, broker.prepare_bindings("acme", royal_config))
    challenge = "a" * 32
    from royal_config import config_version
    version = config_version("acme", hub.state.tenant_state["tenants"]["acme"]["royal_sync"])
    assert broker.begin(SimpleNamespace(pk="proxy1", websocket=socket),
                        {"challenge": challenge, "device_id": "acme-sw",
                         "client_fingerprint": _CLIENT, "config_version": version})

    def session(uid, tenants, permissions):
        return api_mod._record_session(
            hub, {"user_id": uid, "tenant_id": tenants[0] if tenants else "",
                  "permissions": permissions, "tenants": tenants})

    base = "https://testserver"
    headers = {"origin": base}
    body = {"challenge": challenge}
    writer = session("writer", ["acme"], {"nw": True, "edit": True})
    viewer = session("viewer", ["acme"], {"nw": True})
    outsider = session("outsider", ["other"], {"nw": True, "edit": True})
    admin = session("admin", [], {"admin": True})

    for token in (viewer, outsider, admin):
        denied = client.post(base + "/api/royal/pending", headers=headers,
                             cookies={"lm_session": token}, json=body)
        assert denied.status_code == 404
    for url, extra in [
        ("http://testserver/api/royal/pending", {}),
        (base + "/api/royal/pending", {"origin": "https://evil.example"}),
        (base + "/api/royal/pending", {"x-forwarded-proto": "https"}),
    ]:
        rejected = client.post(url, headers={**headers, **extra},
                               cookies={"lm_session": writer}, json=body)
        assert rejected.status_code == 403
    preview = client.post(base + "/api/royal/pending", headers=headers,
                          cookies={"lm_session": writer}, json=body)
    assert preview.status_code == 200
    assert preview.json()["device"] == "ACME-SW1"
    assert "device-password-marker" not in preview.text
    approved = client.post(base + "/api/royal/approve", headers=headers,
                           cookies={"lm_session": writer}, json=body)
    assert approved.status_code == 200
    assert approved.json() == {"approved": True}
    assert "device-password-marker" not in approved.text
    assert len(sent) == 1
    assert client.post(base + "/api/royal/approve", headers=headers,
                       cookies={"lm_session": writer}, json=body).status_code == 404
