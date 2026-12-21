"""A DPA save must re-cache the spoke's port list before returning.

The Console page is served from the hub's console_ports warm cache (refreshed
every ~30s). Pre-fix, enabling DPA (or pinning a port) and then reloading the
page kept serving the pre-change snapshot, so the "🔐 DPA host:port" badge
didn't appear until the next background refresh — looking like DPA was broken.
"""
import asyncio

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

import access
import cred_vault
from routes import console
from test_console_ports_warm_cache import _FakeAccess, _Hub, _ctx

import pytest


@pytest.fixture(autouse=True)
def _stub_access(monkeypatch, tmp_path):
    _FakeAccess.same_tenant = staticmethod(access.same_tenant)
    monkeypatch.setattr(console, "access", _FakeAccess)
    state_class = type(_Hub().state)
    monkeypatch.setattr(state_class, "tenant_key", lambda self, tenant: tenant, raising=False)
    monkeypatch.setattr(state_class, "get_tenant", lambda self, tenant: {}, raising=False)

    def guard_for(hub):
        if not hasattr(hub, "_console_dpa_guard"):
            hub._console_dpa_guard = console.console_dpa_guard.ConsoleDpaGuard(
                tmp_path / str(id(hub)) / "owners.json")
        return hub._console_dpa_guard

    monkeypatch.setattr(console.console_dpa_guard, "guard_for", guard_for)
    async def get_secret(hub, bucket, name):
        return {"password": "test-password"}
    monkeypatch.setattr(cred_vault, "automation_get", get_secret)


class _DpaHub(_Hub):
    def __init__(self):
        super().__init__(connected=["c1"])
        self.dpa_on = False
        self.refreshed = []
        self.payloads = []
        self.credential = None
        self.vault_supported = True
        self.scoped_supported = False
        self.scoped_pool_supported = False
        self.scoped = None
        self.port_tenant = ""
        self.reject_bind = False
        self.reject_revoke = False

    async def request_response(self, sid, cmd, payload, timeout=15.0, signing_secret=None):
        self._rr_calls.append((sid, cmd))
        if cmd == "CONSOLE_GET_DPA":
            return {"payload": {"data": {"status": "SUCCESS", "config": {
                "enabled": self.dpa_on, "vault_credential_supported": self.vault_supported,
                "vault_credential": self.credential}, "scoped_supported": self.scoped_supported,
                "scoped": self.scoped, "scoped_pool_supported": self.scoped_pool_supported}}}
        if cmd == "CONSOLE_SET_DPA":
            self.payloads.append(payload)
            self.dpa_on = bool(payload.get("enabled"))
            self.credential = payload.get("vault_credential", self.credential)
            return {"payload": {"data": {"status": "SUCCESS", "config": {
                "vault_credential": self.credential}, "runtime": {}}}}
        if cmd == "CONSOLE_SET_DPA_PORT":
            return {"payload": {"data": {"status": "SUCCESS", "port": payload.get("port")}}}
        if cmd == "CONSOLE_BIND_SCOPED_DPA":
            self.payloads.append(payload)
            if self.reject_bind:
                return {"payload": {"data": {"status": "ERROR", "message": "bind failed"}}}
            self.scoped = {"phase": "active", "generation": (payload.get("expected_generation") or 0) + 2,
                           "bindings": {payload["port_id"]: {"tenant_id": payload["tenant_id"]}}}
            return {"payload": {"data": {"status": "SUCCESS", "scoped": self.scoped}}}
        if cmd == "CONSOLE_UNBIND_SCOPED_DPA":
            self.payloads.append(payload)
            self.scoped = {"phase": "active", "generation": payload["expected_generation"] + 2, "bindings": {}}
            return {"payload": {"data": {"status": "SUCCESS", "scoped": self.scoped}}}
        if cmd == "CONSOLE_CONFIGURE_SCOPED_POOL":
            self.payloads.append(payload)
            self.scoped = {**(self.scoped or {"phase": "active", "bindings": {}}),
                           "generation": (payload["expected_generation"] or 0) + 3,
                           "pool_tenant": payload["tenant_id"], "pool_credential": payload["vault_credential"]}
            return {"payload": {"data": {"status": "SUCCESS", "scoped": self.scoped}}}
        if cmd == "CONSOLE_CLEAR_SCOPED_POOL":
            self.payloads.append(payload)
            if self.scoped.get("bindings"):
                return {"payload": {"data": {"status": "ERROR", "message": "bindings remain"}}}
            self.scoped = {**self.scoped, "phase": "quarantined", "pool_tenant": "",
                           "generation": payload["expected_generation"] + 2}
            return {"payload": {"data": {"status": "SUCCESS", "scoped": self.scoped,
                                          "config": {"enabled": False}}}}
        if cmd == "CONSOLE_REVOKE_SCOPED_DPA":
            self.payloads.append(payload)
            if self.reject_revoke:
                return {"payload": {"data": {"status": "ERROR", "message": "revoke failed"}}}
            self.scoped = {"phase": "quarantined", "generation": (payload["expected_generation"] or 0) + 2,
                           "bindings": {}}
            return {"payload": {"data": {"status": "SUCCESS", "scoped": self.scoped}}}
        dpa = {"host": "10.0.0.5", "ssh_port": 3002, "proto": "ssh"} if self.dpa_on else None
        return {"payload": {"data": {"status": "SUCCESS",
                                     "ports": [{"port_id": "p1", "device": "/dev/ttyUSB0",
                                                "tenant_id": self.port_tenant, "dpa": dpa}]}}}

    async def refresh_console_ports_cache(self, sids=None, timeout=None):
        self.refreshed.append(list(sids))
        for sid in sids:
            r = await self.request_response(sid, "CONSOLE_LIST_PORTS", {})
            await self.warm_set("console_ports", sid, r["payload"]["data"]["ports"])
        return set(sids)


def _client(hub):
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, _ctx())
    return TestClient(app)


def test_enabling_dpa_shows_badge_on_next_page_load():
    hub = _DpaHub()
    c = _client(hub)
    first = c.get("/api/console/ports").json()["ports"]
    assert first[0]["dpa"] is None                      # warm cache now holds "off"

    ref = {"bucket": "__admin__", "name": "dpa"}
    assert c.post("/api/console/dpa", json={"spoke_id": "c1", "enabled": True,
                                            "vault_credential": ref}).status_code == 200
    assert hub.refreshed == [["c1"]]
    assert hub.payloads[-1]["password"] == "test-password"
    from log_redaction import _redact
    assert "test-password" not in str(_redact("CONSOLE_SET_DPA", hub.payloads[-1]))

    after = c.get("/api/console/ports").json()["ports"]
    assert after[0]["dpa"] == {"host": "10.0.0.5", "ssh_port": 3002, "proto": "ssh"}


def test_scoped_dpa_uses_only_the_port_tenants_vault_password():
    """Only a live, assigned port with a matching Vault bucket is sent to the spoke."""
    hub = _DpaHub()
    hub.scoped_supported = True
    hub.port_tenant = "tenant-a"
    client = _client(hub)
    body = {"spoke_id": "c1", "port_id": "p1", "generation": None,
            "vault_credential": {"bucket": "tenant-a", "name": "dpa"}}
    for bad in ({**body, "vault_credential": {"bucket": "tenant-b", "name": "dpa"}},
                {**body, "password": "insecure-inline"},
                {**body, "port_id": "missing"}):
        assert client.post("/api/console/dpa-scoped", json=bad).status_code in (400, 409)
    assert not hub.payloads
    response = client.post("/api/console/dpa-scoped", json=body)
    assert response.status_code == 200
    assert hub.payloads[-1]["tenant_id"] == "tenant-a"
    assert hub.payloads[-1]["password"] == "test-password"
    assert hub._console_dpa_guard.tenants("c1") == ["tenant-a"]
    assert "test-password" not in response.text
    from log_redaction import _redact
    assert "test-password" not in str(_redact("CONSOLE_BIND_SCOPED_DPA", hub.payloads[-1]))
    assert client.post("/api/console/dpa-scoped", json=body).status_code == 409
    unbind = {"spoke_id": "c1", "port_id": "p1", "generation": response.json()["scoped"]["generation"]}
    assert client.post("/api/console/dpa-scoped/unbind", json=unbind).status_code == 200
    assert hub._console_dpa_guard.tenants("c1") == []
    assert client.post("/api/console/dpa-scoped/unbind", json=unbind).status_code == 409


def test_scoped_dpa_requires_capability_and_global_admin(monkeypatch):
    monkeypatch.setattr(console, "access", _TaAccess)
    hub = _DpaHub()
    hub.port_tenant = "tenant-a"
    body = {"spoke_id": "c1", "port_id": "p1", "generation": None,
            "vault_credential": {"bucket": "tenant-a", "name": "dpa"}}
    assert _client(hub).post("/api/console/dpa-scoped", json=body).status_code == 409
    hub.scoped_supported = True
    hub.scoped = {"phase": "active", "generation": 2, "bindings": {}}
    hub.state._tenants = {"c1": "tenant-a"}
    ctx = _ctx()
    ctx._is_admin = lambda sess: False
    ctx._is_tenant_admin = lambda sess: True
    ctx._session_user = lambda request: {"user": {"tenants": ["tenant-a"]}}
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, ctx)
    client = TestClient(app)
    assert client.post("/api/console/dpa-scoped", json=body).status_code == 403
    assert client.get("/api/console/dpa?spoke_id=c1").status_code == 403


def test_scoped_pool_requires_shared_owner_and_admin_vault(monkeypatch):
    """Only a shared console's admin Vault reference reaches its spoke."""
    monkeypatch.setattr(_FakeAccess, "tenant_is_shared", staticmethod(lambda tenant: tenant == "shared"))
    hub = _DpaHub()
    hub.state._tenants = {"c1": "shared"}
    hub.scoped_supported = hub.scoped_pool_supported = True
    hub.scoped = {"phase": "active", "generation": 2, "bindings": {}}
    client = _client(hub)
    body = {"spoke_id": "c1", "generation": 2,
            "vault_credential": {"bucket": "__admin__", "name": "pool"}}
    for bad in ({**body, "password": "inline-password"},
                {**body, "vault_credential": {"bucket": "tenant-a", "name": "dpa"}},
                {**body, "generation": 1}):
        assert client.post("/api/console/dpa-scoped/pool", json=bad).status_code in (400, 409)
    assert not hub.payloads
    response = client.post("/api/console/dpa-scoped/pool", json=body)
    assert response.status_code == 200
    assert hub.payloads[-1]["tenant_id"] == "shared"
    assert hub.payloads[-1]["password"] == "test-password"
    assert "test-password" not in response.text
    assert hub._console_dpa_guard.tenants("c1") == ["shared"]
    from log_redaction import _redact
    assert "test-password" not in str(_redact("CONSOLE_CONFIGURE_SCOPED_POOL", hub.payloads[-1]))
    hub.scoped_pool_supported = False
    assert client.post("/api/console/dpa-scoped/pool", json={**body, "generation": 5}).status_code == 409


def test_scoped_pool_guard_is_forgotten_only_after_safe_retirement(monkeypatch):
    """A failed pool clear cannot allow the parent console to move."""
    monkeypatch.setattr(_FakeAccess, "tenant_is_shared", staticmethod(lambda tenant: tenant == "shared"))
    hub = _DpaHub()
    hub.state._tenants = {"c1": "shared"}
    hub.scoped_pool_supported = True
    hub.scoped = {"phase": "active", "generation": 5, "pool_tenant": "shared",
                  "bindings": {"p1": {"tenant_id": "tenant-a"}}}
    guard = console.console_dpa_guard.guard_for(hub)
    guard.remember("c1", "shared")
    client = _client(hub)
    body = {"spoke_id": "c1", "generation": 5}
    assert client.post("/api/console/dpa-scoped/pool/clear", json=body).status_code == 400
    assert guard.tenants("c1") == ["shared"]
    hub.scoped["bindings"] = {}
    assert client.post("/api/console/dpa-scoped/pool/clear", json=body).status_code == 200
    assert guard.tenants("c1") == []


def test_scoped_pool_can_bootstrap_before_any_tenant_binding(monkeypatch):
    """The pool can be set before the first scoped port exists."""
    monkeypatch.setattr(_FakeAccess, "tenant_is_shared", staticmethod(lambda tenant: tenant == "shared"))
    hub = _DpaHub()
    hub.state._tenants = {"c1": "shared"}
    hub.scoped_pool_supported = True
    response = _client(hub).post("/api/console/dpa-scoped/pool", json={
        "spoke_id": "c1", "generation": None, "vault_credential": {"bucket": "__admin__", "name": "pool"},
    })
    assert response.status_code == 200
    assert hub.payloads[-1]["expected_generation"] is None


def test_failed_scoped_bind_remains_registered_until_spoke_fences_it():
    """A timed-out or rejected bind must not permit premature tenant deletion."""
    hub = _DpaHub()
    hub.scoped_supported = True
    hub.port_tenant = "tenant-a"
    hub.reject_bind = True
    client = _client(hub)
    body = {"spoke_id": "c1", "port_id": "p1", "generation": None,
            "vault_credential": {"bucket": "tenant-a", "name": "dpa"}}
    assert client.post("/api/console/dpa-scoped", json=body).status_code == 400
    assert hub._console_dpa_guard.tenants("c1") == ["tenant-a"]
    status = client.get("/api/console/dpa?spoke_id=c1").json()
    assert status["registered_tenant_options"] == [
        {"tenant_id": "tenant-a", "name": "Unavailable tenant"}]
    response = client.post("/api/console/dpa-scoped/revoke", json={
        "spoke_id": "c1", "tenant_id": "tenant-a",
    })
    assert response.status_code == 200
    assert hub.payloads[-1]["expected_generation"] is None
    assert hub.payloads[-1]["tenants"] == ["tenant-a"]
    assert hub._console_dpa_guard.tenants("c1") == []


def test_scoped_revoke_rejects_malformed_json():
    hub = _DpaHub()
    response = _client(hub).post("/api/console/dpa-scoped/revoke", content="{",
                                 headers={"content-type": "application/json"})
    assert response.status_code == 400


def test_scoped_revoke_keeps_owner_on_spoke_failure_or_disconnect():
    """Unconfirmed revocation must not permit deletion or parent reassignment."""
    hub = _DpaHub()
    hub.scoped_supported = True
    client = _client(hub)
    guard = console.console_dpa_guard.guard_for(hub)
    guard.remember("c1", "tenant-a")
    hub.reject_revoke = True
    body = {"spoke_id": "c1", "tenant_id": "tenant-a"}
    assert client.post("/api/console/dpa-scoped/revoke", json=body).status_code == 400
    assert guard.consoles("tenant-a") == ["c1"]
    hub._connected = []
    assert client.post("/api/console/dpa-scoped/revoke", json=body).status_code == 400
    assert guard.consoles("tenant-a") == ["c1"]


@pytest.mark.asyncio
async def test_cancelled_bind_keeps_owner_until_the_spoke_finishes():
    """A disconnected HTTP caller cannot release the guard around a live bind."""
    entered, release = asyncio.Event(), asyncio.Event()

    class SlowHub(_DpaHub):
        async def request_response(self, sid, cmd, payload, timeout=15.0, signing_secret=None):
            if cmd == "CONSOLE_BIND_SCOPED_DPA":
                entered.set()
                await release.wait()
            return await super().request_response(sid, cmd, payload, timeout, signing_secret)

    hub = SlowHub()
    hub.scoped_supported = True
    hub.port_tenant = "tenant-a"
    transport = httpx.ASGITransport(app=_client(hub).app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        task = asyncio.create_task(client.post("/api/console/dpa-scoped", json={
            "spoke_id": "c1", "port_id": "p1", "generation": None,
            "vault_credential": {"bucket": "tenant-a", "name": "dpa"},
        }))
        await asyncio.wait_for(entered.wait(), 5)
        guard = hub._console_dpa_guard
        assert guard.consoles("tenant-a") == ["c1"]
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert guard.lock.locked()
        release.set()
        async with guard.lock:
            assert guard.consoles("tenant-a") == ["c1"]
            assert hub.scoped["bindings"]["p1"]["tenant_id"] == "tenant-a"


def test_port_override_refreshes_cache():
    hub = _DpaHub()
    c = _client(hub)
    r = c.post("/api/console/dpa-port", json={"spoke_id": "c1", "port_id": "p1", "proto": "ssh", "port": 4000})
    assert r.status_code == 200
    assert hub.refreshed == [["c1"]]


class _TaAccess(_FakeAccess):
    @staticmethod
    def tenant_is_shared(t):
        return t == "shared"

    tenant_among = staticmethod(access.tenant_among)
    same_tenant = staticmethod(access.same_tenant)


def test_tenant_admin_gets_dpa_on_own_console_servers_only(monkeypatch):
    """A tenant admin manages DPA on console servers dedicated to its tenant,
    never on a shared or another tenant's server (DPA is whole-server). A
    server bound to the same tenant spelled differently ("DXP") is still
    theirs."""
    monkeypatch.setattr(console, "access", _TaAccess)
    hub = _DpaHub()
    hub._connected = ["c1", "c2", "c3", "c4"]
    hub._console_creds_seeded = set(hub._connected)
    hub.state._tenants = {"c1": "dxp", "c2": "shared", "c3": "ra", "c4": "DXP"}
    hub.state.system_state = {}
    ctx = _ctx()
    ctx._is_admin = lambda sess: False
    ctx._is_tenant_admin = lambda sess: True
    ctx._session_user = lambda request: {"user": {"tenant_id": "dxp", "tenants": ["dxp"]}}
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, ctx)
    c = TestClient(app)

    body = c.get("/api/console/ports?tenant=dxp").json()
    assert [d["spoke_id"] for d in body["dpa_consoles"]] == ["c1", "c4"]
    for sid in ("c1", "c4"):
        assert c.get(f"/api/console/dpa?spoke_id={sid}").status_code == 200
        ref = {"bucket": "dxp", "name": "dpa"}
        assert c.post("/api/console/dpa", json={"spoke_id": sid, "enabled": True,
                                                "vault_credential": ref}).status_code == 200
    for sid in ("c2", "c3"):
        assert c.get(f"/api/console/dpa?spoke_id={sid}").status_code == 403
        assert c.post("/api/console/dpa", json={"spoke_id": sid, "enabled": True}).status_code == 403


def test_dpa_port_requires_console_administrator(monkeypatch):
    """Port owners cannot reconfigure DPA listeners on a shared console."""
    monkeypatch.setattr(console, "access", _TaAccess)
    hub = _DpaHub()
    hub.state._tenants = {"c1": "shared"}
    ctx = _ctx()
    ctx._is_admin = lambda sess: False
    ctx._is_tenant_admin = lambda sess: True
    ctx._session_user = lambda request: {"user": {"tenant_id": "dxp", "tenants": ["dxp"]}}
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, ctx)
    response = TestClient(app).post("/api/console/dpa-port",
                                    json={"spoke_id": "c1", "port_id": "p1", "port": 4000})
    assert response.status_code == 403
    assert ("c1", "CONSOLE_SET_DPA_PORT") not in hub._rr_calls


def test_enabling_requires_reachable_vault_password():
    hub = _DpaHub()
    hub.state._tenants = {"c1": "dxp"}
    c = _client(hub)
    for body in ({"enabled": True}, {"enabled": True, "password": "test-password"},
                 {"enabled": True, "vault_credential": {"bucket": "other", "name": "dpa"}}):
        assert c.post("/api/console/dpa", json={"spoke_id": "c1", **body}).status_code == 400
    assert not hub.payloads


def test_unreadable_or_short_vault_password_is_not_sent(monkeypatch):
    hub = _DpaHub()
    c = _client(hub)
    ref = {"bucket": "__admin__", "name": "dpa"}

    async def get_secret(hub, bucket, name):
        return {"password": "short"}

    monkeypatch.setattr(cred_vault, "automation_get", get_secret)
    assert c.post("/api/console/dpa", json={"spoke_id": "c1", "enabled": True,
                                            "vault_credential": ref}).status_code == 400
    assert not hub.payloads

    async def unavailable(hub, bucket, name):
        raise cred_vault.CredVaultError("unavailable")

    monkeypatch.setattr(cred_vault, "automation_get", unavailable)
    assert c.post("/api/console/dpa", json={"spoke_id": "c1", "enabled": True,
                                            "vault_credential": ref}).status_code == 404
    assert not hub.payloads


def test_existing_reference_is_reused_and_old_spokes_fail_closed():
    hub = _DpaHub()
    hub.dpa_on = True
    hub.credential = {"bucket": "__admin__", "name": "dpa"}
    c = _client(hub)
    r = c.post("/api/console/dpa", json={"spoke_id": "c1", "enabled": True})
    assert r.status_code == 200
    assert hub.payloads[-1]["vault_credential"] == hub.credential
    assert "test-password" not in r.text
    hub.payloads.clear()
    hub.vault_supported = False
    r = c.post("/api/console/dpa", json={"spoke_id": "c1", "enabled": True})
    assert r.status_code == 409
    assert not hub.payloads


def test_disabled_dpa_rejects_credential_change_but_can_be_disabled_on_old_spoke():
    hub = _DpaHub()
    hub.vault_supported = False
    c = _client(hub)
    ref = {"bucket": "__admin__", "name": "dpa"}
    r = c.post("/api/console/dpa", json={"spoke_id": "c1", "enabled": False,
                                         "vault_credential": ref})
    assert r.status_code == 400
    assert not hub.payloads
    assert c.post("/api/console/dpa", json={"spoke_id": "c1", "enabled": False}).status_code == 200


def test_dpa_responses_hide_former_tenant_reference(monkeypatch):
    monkeypatch.setattr(console, "access", _TaAccess)
    hub = _DpaHub()
    hub.state._tenants = {"c1": "dxp"}
    hub.credential = {"bucket": "other", "name": "former-secret"}
    hub.state.system_state = {}
    ctx = _ctx()
    ctx._is_admin = lambda sess: False
    ctx._is_tenant_admin = lambda sess: True
    ctx._session_user = lambda request: {"user": {"tenant_id": "dxp", "tenants": ["dxp"]}}
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, ctx)
    c = TestClient(app)
    for response in (
        c.get("/api/console/dpa?spoke_id=c1"),
        c.post("/api/console/dpa", json={"spoke_id": "c1", "enabled": False}),
    ):
        assert response.status_code == 200
        assert response.json()["config"]["vault_credential"] is None
        assert "former-secret" not in response.text
    hub.credential = {"bucket": "dxp", "name": "current-secret"}
    assert c.get("/api/console/dpa?spoke_id=c1").json()["config"]["vault_credential"] == hub.credential


@pytest.mark.parametrize(("method", "move_at"), [
    ("get", "CONSOLE_GET_DPA"),
    ("post", "CONSOLE_GET_DPA"),
    ("post", "CONSOLE_SET_DPA"),
    ("post", "CONSOLE_LIST_PORTS"),
])
def test_dpa_rejects_response_if_console_changes_tenant(monkeypatch, method, move_at):
    """A request authorized before reassignment must not return another tenant's DPA data."""
    monkeypatch.setattr(console, "access", _TaAccess)
    hub = _DpaHub()
    hub.state._tenants = {"c1": "dxp"}
    hub.state.system_state = {}
    hub.credential = {"bucket": "other", "name": "new-tenant-secret"}
    original = hub.request_response

    async def move_during_request(sid, cmd, payload, **kwargs):
        result = await original(sid, cmd, payload, **kwargs)
        if cmd == move_at:
            hub.state._tenants["c1"] = "other"
        return result

    hub.request_response = move_during_request
    ctx = _ctx()
    ctx._is_admin = lambda sess: False
    ctx._is_tenant_admin = lambda sess: True
    ctx._session_user = lambda request: {"user": {"tenant_id": "dxp", "tenants": ["dxp"]}}
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, ctx)
    client = TestClient(app)
    response = (client.get("/api/console/dpa?spoke_id=c1") if method == "get"
                else client.post("/api/console/dpa", json={"spoke_id": "c1", "enabled": False}))
    assert response.status_code == 409
    assert "new-tenant-secret" not in response.text
    if move_at == "CONSOLE_GET_DPA":
        assert not hub.payloads


def test_dpa_does_not_send_password_after_console_changes_tenant(monkeypatch):
    """A Vault lookup admitted for the former tenant cannot initiate a DPA save."""
    monkeypatch.setattr(console, "access", _TaAccess)
    hub = _DpaHub()
    hub.state._tenants = {"c1": "dxp"}
    hub.state.system_state = {}

    async def move_during_vault_read(hub, bucket, name):
        hub.state._tenants["c1"] = "other"
        return {"password": "test-password"}

    monkeypatch.setattr(cred_vault, "automation_get", move_during_vault_read)
    ctx = _ctx()
    ctx._is_admin = lambda sess: False
    ctx._is_tenant_admin = lambda sess: True
    ctx._session_user = lambda request: {"user": {"tenant_id": "dxp", "tenants": ["dxp"]}}
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, ctx)
    response = TestClient(app).post("/api/console/dpa", json={
        "spoke_id": "c1", "enabled": True,
        "vault_credential": {"bucket": "dxp", "name": "dpa"},
    })
    assert response.status_code == 409
    assert not hub.payloads
