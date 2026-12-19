"""Royal proxy settings validation, delivery and tenant isolation tests."""

import asyncio
import datetime
import threading
from types import SimpleNamespace

import api as api_mod
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from royal_config import config_for_proxy, validate_config
from test_auth_session_security import _build

_CLIENT = "SHA256:" + "A" * 43


def _inspect(client, url, cookie, config):
    """Inspect a draft as the administrator before saving it."""
    response = client.post(url.replace("/settings", "/inspect-bindings"), json={"config": config},
                           cookies={"lm_session": cookie}, headers={"origin": "https://testserver"})
    assert response.status_code == 200
    return response.json()["inspection"]


@pytest.fixture
def config():
    """Make an enabled configuration with an explicit public host key."""
    private = Ed25519PrivateKey.generate()
    key = private.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test gateway")])
    now = datetime.datetime.now(datetime.timezone.utc)  # noqa: UP017 - Python 3.9
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(private.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(minutes=1))
                   .not_valid_after(now + datetime.timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .sign(private, None).public_bytes(serialization.Encoding.PEM).decode())
    return {"enabled": True, "port": 2222, "bind_host": "127.0.0.1",
            "proxy_host": "proxy.example.test", "gateway_cidrs": ["192.0.2.7/24"],
            "known_hosts": f"switch.example.test {key}",
            "gateway_ca": certificate, "gateway_certificates": certificate,
            "authorized_clients": [{"fingerprint": _CLIENT, "user_id": "operator"}]}


@pytest.mark.parametrize("field,value", [
    ("enabled", "true"), ("port", True), ("port", 0), ("bind_host", "invalid"),
    ("proxy_host", "https://example.test"), ("gateway_cidrs", ["0.0.0.0/0"]),
    ("gateway_cidrs", []), ("known_hosts", "-----BEGIN PRIVATE KEY-----"),
    ("device_bindings", [{"device_id": "one"}]),
    ("device_bindings", [{"device_id": "one", "address": "x", "vault_credential": {}}]),
    ("gateway_ca", ""), ("gateway_certificates", "not a certificate"),
    ("authorized_clients", []), ("authorized_clients", [{"fingerprint": "bad", "user_id": "operator"}]),
])
def test_invalid_or_unrestricted_config_rejected(config, field, value):
    """Unsafe source ranges, malformed fields and private keys cannot be saved."""
    config[field] = value
    with pytest.raises(ValueError):
        validate_config(config)


def test_proxy_projection_is_tenant_bound_and_versioned(config):
    """A proxy gets only its dedicated tenant's current, versioned settings."""
    state = SimpleNamespace(
        tenant_state={"tenants": {"acme": {"royal_sync": config}}},
        get_spoke_tenant=lambda pk: "acme",
    )
    hub = SimpleNamespace(state=state, _primary_key=lambda sid: sid,
                          spoke_module_types={"proxy": "proxy"}, approved_modules={"proxy": True})
    first = config_for_proxy(hub, "proxy")
    assert first["royal_sync"]["gateway_cidrs"] == ["192.0.2.0/24"]
    assert first["royal_sync"]["enabled"] is True
    assert "device_bindings" not in first["royal_sync"]
    assert first["royal_sync"]["authorized_clients"] == [_CLIENT]
    config["proxy_host"] = "new.example.test"
    assert config_for_proxy(hub, "proxy")["royal_sync"]["config_version"] != first["royal_sync"]["config_version"]
    state.get_spoke_tenant = lambda pk: "shared"
    assert config_for_proxy(hub, "proxy")["royal_sync"] == {"enabled": False}


@pytest.mark.asyncio
async def test_refresh_request_uses_only_authenticated_current_proxy(config):
    """Only the live, approved proxy can retrieve its own current configuration."""
    from main import LabManagerHub

    socket = object()
    sent = []

    async def send(message):
        sent.append(message.payload.data["result"])

    hub = SimpleNamespace(
        _primary_key=lambda sid: sid,
        state=SimpleNamespace(tenant_state={"tenants": {"acme": {"royal_sync": config}}},
                              get_spoke_tenant=lambda pk: "acme"),
        active_connections={"proxy": socket}, spoke_authenticated={"proxy": True},
        approved_modules={"proxy": True}, spoke_module_types={"proxy": "proxy"},
        send_to_spoke=send,
    )
    message = {"header": {"message_id": "request-id"}}
    payload = {"data": {"type": "ROYAL_CONFIG_GET"}}
    await LabManagerHub._handle_hub_request(hub, "proxy", message, payload, reply_socket=socket)
    assert sent[-1]["config"]["tenant_id"] == "acme"
    assert sent[-1]["config"]["royal_sync"]["enabled"] is True
    hub.spoke_authenticated["proxy"] = False
    await LabManagerHub._handle_hub_request(hub, "proxy", message, payload, reply_socket=socket)
    assert sent[-1]["status"] == "ERROR"
    hub.spoke_authenticated["proxy"] = True
    hub.active_connections["proxy"] = object()
    await LabManagerHub._handle_hub_request(hub, "proxy", message, payload, reply_socket=socket)
    assert len(sent) == 2


@pytest.mark.asyncio
async def test_reconnect_push_contains_current_tenant_configuration(config):
    """Reconnect projects the same current settings as a save-time refresh."""
    from main import LabManagerHub

    sent = []

    async def send(message):
        sent.append(message)

    state = SimpleNamespace(
        tenant_state={"tenants": {"acme": {"royal_sync": config}}},
        get_spoke_tenant=lambda pk: "acme", get_global_config=dict,
    )
    hub = SimpleNamespace(
        _primary_key=lambda sid: sid, state=state,
        active_connections={"proxy": object()}, spoke_module_types={"proxy": "proxy"},
        approved_modules={"proxy": True}, synthetic_spokes=set(),
        key_manager=SimpleNamespace(hub_secrets=["synthetic-secret"],
                                    recovery_psk_for=lambda sid: "synthetic-psk"),
        send_setup_to_spoke=send,
    )
    await LabManagerHub.push_config_to_spoke(hub, "proxy")
    configs = [message.payload.data for message in sent if message.payload.type == "UPDATE_CONFIG"]
    assert configs == [config_for_proxy(hub, "proxy")]


def test_settings_require_direct_admin_and_queue_content_free_refresh(tmp_path, config):
    """Only direct HTTPS admins can save; offline deliveries never contain stale settings."""
    api_mod._sessions.clear()
    client, hub = _build(tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"acme": {"name": "Acme"}, "other": {"name": "Other"}}}
    hub.state.system_state["users"] = {"operator": {}}
    hub.state.system_state["module_metadata"] = {"offline": {"module_type": "proxy"}}
    hub.state.get_spoke_tenant = lambda sid: {"online": "acme", "offline": "acme", "other": "other"}[sid]
    hub.state.update_tenant = lambda tenant, data: hub.state.tenant_state["tenants"][tenant].update(data)
    hub.approved_modules = {"online": True, "offline": True, "other": True}
    hub.spoke_module_types = {"online": "proxy", "other": "proxy"}
    sent = []

    async def push(sid, command, data, timeout=None):
        sent.append((sid, command, data))
        return {"queued": sid == "offline", "result": {"status": "SUCCESS"}}

    hub.push_or_queue_to_spoke = push
    admin = api_mod._record_session(hub, {"user_id": "admin", "permissions": {"admin": True}, "tenants": []})
    user = api_mod._record_session(hub, {"user_id": "operator", "permissions": {"nw": True}, "tenants": ["acme"]})
    url = "https://testserver/api/royal/settings?tenant=acme"
    assert client.post(url, json={"config": config}).status_code == 401
    assert client.post(url, json={"config": config}, cookies={"lm_session": user},
                       headers={"origin": "https://testserver"}).status_code == 403
    assert client.post(url, json={"config": config}, cookies={"lm_session": admin}).status_code == 403
    assert client.post(url, json={"config": config}, cookies={"lm_session": admin},
                       headers={"origin": "https://testserver"}).status_code == 400
    inspection = _inspect(client, url, admin, config)
    response = client.post(url, cookies={"lm_session": admin},
                           headers={"origin": "https://testserver"},
                           json={"config": config, "confirmed_clients": [_CLIENT], "inspection": inspection})
    assert response.status_code == 200
    assert (response.json()["pushed"], response.json()["queued"], response.json()["failed"]) == (1, 1, 0)
    assert {sid for sid, _, _ in sent} == {"online", "offline"}
    assert all(command == "ROYAL_CONFIG_REFRESH" and data == {} for _, command, data in sent)
    assert hub.state.tenant_state["tenants"]["acme"]["royal_sync"]["gateway_cidrs"] == ["192.0.2.0/24"]
    old_user = hub.state.system_state["users"]["operator"]
    hub.state.system_state["users"]["operator"] = {}
    assert client.post(url, json={"config": config}, cookies={"lm_session": admin},
                       headers={"origin": "https://testserver"}).status_code == 400
    assert hub._royal_broker.device_bindings["acme"][1]["users"]["operator"] is old_user
    assert client.post(url, cookies={"lm_session": admin}, headers={"origin": "https://testserver"},
                       json={"config": config, "confirmed_clients": [_CLIENT],
                             "inspection": inspection}).status_code == 409
    inspection = _inspect(client, url, admin, config)
    response = client.post(url, cookies={"lm_session": admin}, headers={"origin": "https://testserver"},
                           json={"config": config, "confirmed_clients": [_CLIENT], "inspection": inspection})
    assert response.status_code == 200
    assert hub._royal_broker.device_bindings["acme"][1]["users"]["operator"] is not old_user


def test_settings_require_explicit_confirmation_of_every_device(tmp_path, config):
    """A recreated device cannot be implicitly approved by an unrelated settings save."""
    api_mod._sessions.clear()
    client, hub = _build(tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"acme": {}}}
    hub.state.system_state["users"] = {"operator": {}}
    device = {"id": "switch-1", "tenant_id": "acme", "address": "192.0.2.1",
              "vault_credential": {"bucket": "acme", "name": "login"}}
    hub.state.system_state["global_config"] = {"nw_devices": [device]}
    hub.state.update_tenant = lambda tenant, data: hub.state.tenant_state["tenants"][tenant].update(data)
    hub.approved_modules = {}
    config["device_bindings"] = [{"device_id": "switch-1", "address": "192.0.2.1",
                                  "vault_credential": {"bucket": "acme", "name": "login"}}]
    admin = api_mod._record_session(hub, {"user_id": "admin", "permissions": {"admin": True}, "tenants": []})
    url = "https://testserver/api/royal/settings?tenant=acme"
    headers = {"origin": "https://testserver"}
    body = {"config": config, "confirmed_clients": [_CLIENT], "confirmed_devices": ["switch-1"],
            "inspection": _inspect(client, url, admin, config)}
    assert client.post(url, json=body, cookies={"lm_session": admin}, headers=headers).status_code == 200
    body["inspection"] = _inspect(client, url, admin, config)
    hub.state.system_state["global_config"]["nw_devices"][0] = dict(device)
    assert client.post(url, json=body, cookies={"lm_session": admin}, headers=headers).status_code == 409
    for confirmations in ([], ["other"], ["switch-1", "switch-1"]):
        body["confirmed_devices"] = confirmations
        assert client.post(url, json=body, cookies={"lm_session": admin}, headers=headers).status_code == 400
        assert hub._royal_broker.device_bindings["acme"][1]["devices"]["switch-1"] is device
    body["confirmed_devices"] = ["switch-1"]
    body["inspection"] = _inspect(client, url, admin, config)
    assert client.post(url, json=body, cookies={"lm_session": admin}, headers=headers).status_code == 200
    assert hub._royal_broker.device_bindings["acme"][1]["devices"]["switch-1"] is not device
    config["enabled"] = False
    hub.state.system_state["users"].clear()
    hub.state.system_state["global_config"]["nw_devices"].clear()
    assert client.post(url, json={"config": config}, cookies={"lm_session": admin},
                       headers=headers).status_code == 200
    assert hub._royal_broker.device_bindings["acme"][1] == {"devices": {}, "users": {}}


def test_inspection_is_bound_to_session_config_and_current_records(tmp_path, config):
    """Inspections cannot be replayed, transferred, or used after records change."""
    api_mod._sessions.clear()
    client, hub = _build(tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"acme": {}}}
    hub.state.system_state["users"] = {"operator": {"name": "Original"}}
    hub.state.update_tenant = lambda tenant, data: hub.state.tenant_state["tenants"][tenant].update(data)
    hub.approved_modules = {}
    admin = api_mod._record_session(hub, {"user_id": "admin", "permissions": {"admin": True}, "tenants": []})
    other = api_mod._record_session(hub, {"user_id": "admin", "permissions": {"admin": True}, "tenants": []})
    url = "https://testserver/api/royal/settings?tenant=acme"
    headers = {"origin": "https://testserver"}
    body = {"config": config, "confirmed_clients": [_CLIENT]}

    body["inspection"] = _inspect(client, url, admin, config)
    assert client.post(url, json=body, cookies={"lm_session": other}, headers=headers).status_code == 409
    assert client.post(url, json=body, cookies={"lm_session": admin}, headers=headers).status_code == 409

    body["inspection"] = _inspect(client, url, admin, config)
    hub.state.system_state["users"]["operator"]["name"] = "Changed"
    assert client.post(url, json=body, cookies={"lm_session": admin}, headers=headers).status_code == 409

    body["inspection"] = _inspect(client, url, admin, config)
    config["proxy_host"] = "changed.example.test"
    assert client.post(url, json=body, cookies={"lm_session": admin}, headers=headers).status_code == 409

    body["inspection"] = _inspect(client, url, admin, config)
    disabled = dict(config, enabled=False)
    assert client.post(url, json={"config": disabled}, cookies={"lm_session": admin}, headers=headers).status_code == 200
    assert client.post(url, json=body, cookies={"lm_session": admin}, headers=headers).status_code == 409

    body["inspection"] = _inspect(client, url, admin, config)
    hub._royal_broker.restore_pending = True
    assert client.post(url, json=body, cookies={"lm_session": admin}, headers=headers).status_code == 409
    inspect_url = url.replace("/settings", "/inspect-bindings")
    assert client.post(inspect_url, json={"config": config}, cookies={"lm_session": admin},
                       headers=headers).status_code == 400


@pytest.mark.asyncio
async def test_cancelled_restore_keeps_inspections_blocked_until_worker_finishes(monkeypatch):
    """A cancelled HTTP request cannot release the restore barrier while its thread is active."""
    import httpx
    import routes.key_vault as routes_key_vault
    from fastapi import FastAPI
    from royal_broker import broker_for

    started, release = threading.Event(), threading.Event()

    def restore(_hub, _bundle):
        started.set()
        if not release.wait(5):
            raise RuntimeError("test restore was not released")
        return {"users": 0}

    monkeypatch.setattr(routes_key_vault._kv, "apply_min_backup", restore)
    hub = SimpleNamespace()
    app = FastAPI()
    routes_key_vault.register(app, hub, SimpleNamespace())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        task = asyncio.create_task(client.post("/setup/key-vault/restore", json={"bundle": {"test": 1}}))
        try:
            assert await asyncio.to_thread(started.wait, 2)
            assert broker_for(hub).restore_pending
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert broker_for(hub).restore_pending
        finally:
            release.set()
        async def restored():
            while broker_for(hub).restore_pending:
                await asyncio.sleep(0.01)
        await asyncio.wait_for(restored(), 5)


@pytest.mark.asyncio
async def test_settings_save_waits_for_drain_and_cancel_leaves_old_config(tmp_path, config, monkeypatch):
    """A cancelled settings write cannot commit while old approvals are draining."""
    import httpx
    from royal_broker import broker_for

    api_mod._sessions.clear()
    client, hub = _build(tmp_path=tmp_path)
    original = validate_config(config)
    hub.state.tenant_state = {"tenants": {"acme": {"royal_sync": original}}}
    hub.state.update_tenant = lambda tenant, data: hub.state.tenant_state["tenants"][tenant].update(data)
    hub.approved_modules = {}
    admin = api_mod._record_session(hub, {"user_id": "admin", "permissions": {"admin": True}, "tenants": []})
    broker = broker_for(hub)
    started, release = asyncio.Event(), asyncio.Event()

    async def drain(tenant, timeout):
        assert tenant == "acme"
        started.set()
        await release.wait()
        return True

    monkeypatch.setattr(broker, "drain_approvals", drain)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=client.app),
                                 base_url="https://testserver") as session:
        task = asyncio.create_task(session.post("/api/royal/settings?tenant=acme",
            json={"config": dict(config, enabled=False)}, cookies={"lm_session": admin},
            headers={"origin": "https://testserver"}))
        await asyncio.wait_for(started.wait(), 5)
        assert "acme" in broker.frozen_tenants
        assert hub.state.tenant_state["tenants"]["acme"]["royal_sync"] is original
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert "acme" not in broker.frozen_tenants
        assert hub.state.tenant_state["tenants"]["acme"]["royal_sync"] is original
        async def timed_out(tenant, timeout):
            return False
        monkeypatch.setattr(broker, "drain_approvals", timed_out)
        response = await session.post("/api/royal/settings?tenant=acme",
            json={"config": dict(config, enabled=False)}, cookies={"lm_session": admin},
            headers={"origin": "https://testserver"})
        assert response.status_code == 503
        assert "acme" not in broker.frozen_tenants
        assert hub.state.tenant_state["tenants"]["acme"]["royal_sync"] is original


def test_rjson_contains_only_proxy_connections_for_authorized_tenant(tmp_path, config):
    """Royal receives the proxy address and device identifier, never device secrets."""
    api_mod._sessions.clear()
    client, hub = _build(tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"acme": {"royal_sync": validate_config(config)}}}
    hub.state.system_state["global_config"] = {"nw_devices": [
        {"id": "switch-1", "name": "Switch", "tenant_id": "acme", "address": "192.0.2.1",
         "password": "device-password-marker", "vault_credential": {"bucket": "acme", "name": "secret"}},
        {"id": "switch-2", "name": "Other", "tenant_id": "other", "address": "192.0.2.2"},
    ]}
    user = api_mod._record_session(hub, {"user_id": "operator", "permissions": {"nw": True},
                                         "tenants": ["acme"]})
    url = "/api/royal/rjson?tenant=acme"
    assert client.get(url).status_code == 401
    response = client.get(url, cookies={"lm_session": user})
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    assert response.json()["Objects"] == [{
        "Type": "TerminalConnection", "TerminalConnectionType": "SSH", "ID": "lm:acme:switch-1",
        "Name": "Switch", "ComputerName": "proxy.example.test", "Port": 2222,
        "Username": "switch-1|" + _CLIENT, "SecureGatewayFromParent": True,
    }]
    assert "device-password-marker" not in response.text and "vault_credential" not in response.text


def test_proxy_status_returns_only_the_selected_tenant(tmp_path):
    """Explicit status exposes only the assigned proxy's public fingerprint."""
    api_mod._sessions.clear()
    client, hub = _build(tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"acme": {}, "other": {}}}
    hub.state.system_state["module_metadata"] = {}
    hub.state.get_spoke_tenant = lambda sid: {"proxy1": "acme", "proxy2": "other"}[sid]
    hub.state.get_module_name = lambda sid: sid
    hub.approved_modules = {"proxy1": True, "proxy2": True}
    hub.spoke_module_types = {"proxy1": "proxy", "proxy2": "proxy"}
    hub.spoke_authenticated = {"proxy1": True, "proxy2": True}
    hub.active_connections = {"proxy1": object(), "proxy2": object()}
    seen = []

    async def status(sid, command, data, timeout):
        seen.append(sid)
        return {"role": "proxy", "royal_ssh": True,
                "royal_ssh_host_fingerprint": "SHA256:public-fingerprint",
                "private": "do-not-export"}

    hub.request_response = status
    admin = api_mod._record_session(hub, {"user_id": "admin", "permissions": {"admin": True}, "tenants": []})
    response = client.post("https://testserver/api/royal/proxy-status?tenant=acme", json={},
                           cookies={"lm_session": admin}, headers={"origin": "https://testserver"})
    assert response.status_code == 200 and seen == ["proxy1"]
    assert response.json()["proxies"] == [{"name": "Tenant proxy", "running": True,
                                            "fingerprint": "SHA256:public-fingerprint", "error": ""}]
    assert "private" not in response.text
