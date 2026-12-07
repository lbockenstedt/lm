"""WebUI auth/session security regressions (item 12).

Covers the seven fixes through the real ``create_app`` stack (FastAPI
``TestClient``) plus targeted unit tests for the pure helpers:

  1. Login rate limiting — failed-attempt lockout (429 + Retry-After) + the
     per-IP spray window; a successful login clears the username's counters.
  2. First-run setup token (install flag) — ``LM_SETUP_TOKEN`` gates
     ``POST /auth/setup`` via ``X-Setup-Token``; absent env = open first run.
  3. Secure cookie flag + HSTS — ``lm_session`` carries ``Secure`` and responses
     carry ``Strict-Transport-Security`` when the hub serves TLS; both off on
     plaintext.
  4. ``LM_CORS_ORIGINS`` — credentialed cross-origin is opt-in only; default
     (unset) reflects no Origin (no wildcard+credentials).
  5. Session invalidation on privilege/password/tenant/user change.
  6. Idle timeout (``LM_SESSION_IDLE_TIMEOUT_S``) + per-user session cap
     (``LM_MAX_SESSIONS_PER_USER``).
  7. ``/admin/sessions`` exposes a non-secret ``sid`` (not the cookie prefix)
     and revocation matches by ``sid``.
"""
import asyncio
import time

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import api as api_mod
import access as access_mod
from access import session_user  # noqa: E402
from warm_cache import WarmCacheMixin  # noqa: E402
from state.manager import StateManager  # noqa: E402


# ── Fakes ────────────────────────────────────────────────────────────────────

class _FakeState:
    def __init__(self, data_dir, system_state=None):
        self.data_dir = data_dir
        self.system_state = system_state or {}

    def ensure_admin_lockout(self):
        return False

    def save_state(self):
        pass

    def _mark_dirty(self):  # parity with StateManager dirty-flag persistence
        pass

    async def save_state_now(self):
        self.save_state()

    def get_tenant(self, tid):
        return None

    # The real lookup, over the tenant_state a test sets.
    tenant_key = StateManager.tenant_key


class _FakeHub(WarmCacheMixin):
    def __init__(self, data_dir, system_state=None):
        self.state = _FakeState(data_dir, system_state)
        # The real hub data cache (routes read through hub.cache_read).
        self.cache_dir = data_dir
        self.warm_cache_init()
        self.simulations_store = type("_Store", (), {})()
        self.simulations_cache = {}
        self.active_connections = set()
        # NetBox cross-tenant-ownership tests need a connected ipam spoke + a
        # benign request_response so _verify_owns / _fetch_module can run.
        self.approved_modules = {}
        self.spoke_module_types = {}
        self._spokes_by_type = {"ipam": "ipam-spoke"}

    def get_spoke_by_type(self, t):
        return self._spokes_by_type.get(t)

    def _primary_key(self, spoke_id):
        """Spoke-id alias resolution. Routes now go through this before every
        active_connections lookup (e.g. help_assistant's _ab_agent), so a fake
        without it 500s the route. No aliasing here: identity."""
        return spoke_id

    def get_all_spokes_by_type(self, t):
        """The DHCP list routes now consult this to decide between the normal
        single-spoke relay and the admin multi-spoke merge fan-out (2+ spokes,
        admin, no tenant selected). This fake registers at most one spoke per
        type, so the merge never triggers and the single-spoke relay these
        tests exercise still runs -- previously the missing method 500'd the
        whole route."""
        sid = self._spokes_by_type.get(t)
        return [sid] if sid else []

    async def request_response(self, spoke_id, cmd, data, timeout=30.0):
        # A NETBOX_GET_* round-trip (the ownership guard's live re-check on a miss) returns
        # an empty list so a not-owned object is fail-closed; any other command
        # (delete/update) returns a SUCCESS body so the handler proceeds past
        # the ownership gate.
        if cmd and cmd.startswith("NETBOX_GET"):
            return {"payload": {"data": []}}
        return {"payload": {"data": {"status": "SUCCESS"}}}


def _ensure_loop():
    try:
        asyncio.get_event_loop()
    except RuntimeError:
        asyncio.set_event_loop(asyncio.new_event_loop())


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    """Per-test clean slate for the module-global session/lockout stores and
    the env knobs the security code reads."""
    api_mod._sessions.clear()
    api_mod._login_attempts.clear()
    api_mod._login_ip_attempts.clear()
    for v in ("LM_TLS_CERT", "LM_TLS_KEY", "LM_CORS_ORIGINS", "LM_SETUP_TOKEN",
              "LM_COOKIE_SECURE", "LM_MAX_SESSIONS_PER_USER",
              "LM_SESSION_IDLE_TIMEOUT_S", "LM_LOGIN_MAX_FAILS",
              "LM_LOGIN_IP_MAX", "LM_LOGIN_IP_WINDOW_S", "LM_TRUSTED_PROXIES"):
        monkeypatch.delenv(v, raising=False)


def _build(users=None, tmp_path=None, extra_state=None):
    import tempfile
    tmp = tmp_path or tempfile.mkdtemp()
    _ensure_loop()
    sys_state = {"users": users or {}}
    if extra_state:
        sys_state.update(extra_state)
    hub = _FakeHub(tmp, sys_state)
    app = api_mod.create_app(hub)
    return TestClient(app), hub


def _admin_user(uid="admin", password="pass1234"):
    return {
        "auth_type": "local",
        "password_hash": api_mod._hash_password(password),
        "permissions": {"role": "admin", "admin": True},
        "tenants": [],
        "protected": False,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_llm_commit", [False, True])
async def test_admin_normalization_revokes_before_identity_change(tmp_path, monkeypatch, fail_llm_commit):
    """Normalization cannot persist while an affected LLM revocation fails."""
    import api_tokens
    from types import SimpleNamespace

    class NormalizingState(_FakeState):
        ensure_admin_lockout = StateManager.ensure_admin_lockout

    users = {
        "first": {"permissions": {}, "tenants": ["lab-a"]},
        "other": {"permissions": {"role": "admin", "admin": True}, "protected": True, "tenants": []},
    }
    hub = _FakeHub(str(tmp_path), {"users": users})
    hub.state = NormalizingState(str(tmp_path), {"users": users})
    hub.state.tenant_state = {"tenants": {"lab-a": {"name": "A"}}}
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        normal, refresh, _ = await api_tokens.issue_pair_durable(hub, lambda: ("first", {"user_id": "first"}))
        llm = await api_tokens.issue_llm_key_durable(hub, lambda _: ("first", {"user_id": "first"}), "lab-a")
        other, _, _ = await api_tokens.issue_pair_durable(hub, lambda: ("other", {"user_id": "other"}))
        def request(token):
            return SimpleNamespace(headers={"Authorization": f"Bearer {token}"})
        llm_request = SimpleNamespace(headers={"Authorization": f"Bearer {llm}"},
                                      url=SimpleNamespace(path="/api/llm/openai/lab-a/v1/models"))
        if fail_llm_commit:
            async def fail(*_args):
                raise OSError("simulated vault failure")

            monkeypatch.setattr(api_tokens._durable_store, "commit", fail)
            with pytest.raises(OSError):
                await api_mod._ensure_admin_lockout(hub)
            assert users["first"]["tenants"] == ["lab-a"]
            assert api_tokens.bearer_session(llm_request)
            await api_tokens.start_durable(hub)
            assert api_tokens.bearer_session(request(normal)) is None
            assert api_tokens.bearer_session(llm_request)
            await api_mod._ensure_admin_lockout(hub)
            assert api_tokens.bearer_session(llm_request) is None
        else:
            await api_mod._ensure_admin_lockout(hub)
            assert users["first"]["protected"] is True
            assert users["first"]["tenants"] == []
            await api_tokens.start_durable(hub)
            assert api_tokens.bearer_session(llm_request) is None
        assert api_tokens.bearer_session(request(normal)) is None
        assert await api_tokens.refresh_durable(hub, refresh) is None
        assert api_tokens.bearer_session(request(other))
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_startup_normalizes_after_legacy_token_migration(tmp_path, monkeypatch):
    """Legacy families are revoked before the initial admin record is repaired."""
    import api_tokens
    from types import SimpleNamespace

    class NormalizingState(_FakeState):
        ensure_admin_lockout = StateManager.ensure_admin_lockout

    users = {"first": {"permissions": {}, "tenants": ["lab-a"]}}
    hub = _FakeHub(str(tmp_path), {"users": users})
    hub.state = NormalizingState(str(tmp_path), {"users": users})
    hub.state.tenant_state = {"tenants": {}}
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    api_tokens._durable_enabled = False
    try:
        token, _, _ = api_tokens.issue_pair(hub, "first", {"user_id": "first"})
        app = api_mod.create_app(hub)
        assert users["first"]["tenants"] == ["lab-a"]
        startup = next(fn for fn in app.router.on_startup if fn.__name__ == "_start_token_storage")
        await startup()
        assert users["first"]["protected"] is True
        await api_tokens.start_durable(hub)
        assert api_tokens.bearer_session(SimpleNamespace(headers={"Authorization": f"Bearer {token}"})) is None
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_admin_normalization_serializes_token_issuance(tmp_path, monkeypatch):
    """A token issued during normalization uses the repaired identity."""
    import api_tokens

    class NormalizingState(_FakeState):
        ensure_admin_lockout = StateManager.ensure_admin_lockout

    users = {"first": {"permissions": {}, "tenants": ["lab-a"]}}
    hub = _FakeHub(str(tmp_path), {"users": users})
    hub.state = NormalizingState(str(tmp_path), {"users": users})
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        await api_tokens.issue_pair_durable(hub, lambda: ("first", {"user_id": "first"}))
        entered, release = asyncio.Event(), asyncio.Event()
        original_commit = api_tokens._normal_store.commit

        async def hold_commit(*args):
            entered.set()
            await release.wait()
            return await original_commit(*args)

        monkeypatch.setattr(api_tokens._normal_store, "commit", hold_commit)
        normalize = asyncio.create_task(api_mod._ensure_admin_lockout(hub))
        await asyncio.wait_for(entered.wait(), 5)
        authorized = []

        def authorize():
            authorized.append(True)
            return "first", {"user_id": "first", "permissions": dict(users["first"]["permissions"])}

        issue = asyncio.create_task(api_tokens.issue_pair_durable(hub, authorize))
        await asyncio.sleep(0)
        assert not authorized
        release.set()
        await normalize
        token, _, _ = await issue
        assert api_tokens._access[api_tokens._hash(token)]["user"]["permissions"]["admin"] is True
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_write", [False, True])
async def test_vault_admin_rotation_requires_durable_token_revocation(
        tmp_path, monkeypatch, fail_write):
    """Do not rotate the password in the vault if revocation cannot be committed."""
    import api_token_store
    import api_tokens
    import key_vault
    import security.oidc

    hub = _FakeHub(str(tmp_path), {
        "users": {"admin": {**_admin_user(), "protected": True}},
        "global_config": {"key_vault": {"vault_url": "https://vault.example"}},
    })
    old_hash = hub.state.system_state["users"]["admin"]["password_hash"]
    sent = []

    async def set_secret(*args):
        sent.append(True)

    monkeypatch.setattr(key_vault, "set_secret", set_secret)
    monkeypatch.setattr(security.oidc, "get_oidc_config", lambda _hub: None)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        token, _, _ = await api_tokens.issue_pair_durable(
            hub, lambda: ("admin", {"user_id": "admin"}))
        if fail_write:
            def reject_write(_path, _data):
                raise OSError("simulated disk failure")

            monkeypatch.setattr(api_token_store, "write_local", reject_write)
            with pytest.raises(OSError):
                await key_vault.do_rotate_admin(hub)
            assert not sent
            assert hub.state.system_state["users"]["admin"]["password_hash"] == old_hash
        else:
            await key_vault.do_rotate_admin(hub)
            assert sent == [True]
            assert hub.state.system_state["users"]["admin"]["password_hash"] != old_hash
            await api_tokens.start_durable(hub)
            assert api_tokens._hash(token) not in api_tokens._access
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_durable_token_routes_issue_refresh_and_revoke(tmp_path, monkeypatch):
    """Route replies reflect token state that survives a restart."""
    import httpx
    import api_tokens

    client, hub = _build({"alice": _admin_user()}, tmp_path=tmp_path)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            issued = await http.post("/auth/token", json={"username": "alice", "password": "pass1234"})
            assert issued.status_code == 200
            pair = issued.json()
            await api_tokens.start_durable(hub)
            rotated = await http.post("/auth/token/refresh", json={"refresh_token": pair["refresh_token"]})
            assert rotated.status_code == 200
            new_access = rotated.json()["access_token"]
            token_id = api_tokens.list_tokens("alice")[0]["id"]
            revoked = await http.post("/auth/token/revoke", json={"id": token_id},
                                      headers={"Authorization": f"Bearer {new_access}"})
            assert revoked.status_code == 200
            assert revoked.json()["status"] == "ok"
            await api_tokens.start_durable(hub)
            assert api_tokens._hash(new_access) not in api_tokens._access
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_token_revoke_route_during_llm_vault_outage(tmp_path, monkeypatch):
    """Regular token revocation works; an unavailable LLM key is not reported missing."""
    import httpx
    import api_token_store
    import api_tokens

    client, hub = _build({"alice": _admin_user()}, tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"lab-a": {"name": "A"}}}
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        access, _, _ = await api_tokens.issue_pair_durable(hub, lambda: ("alice", {"user_id": "alice"}))
        await api_tokens.issue_llm_key_durable(hub, lambda _: ("alice", {"user_id": "alice"}), "lab-a")
        tokens = api_tokens.list_tokens("alice")
        normal_id = next(item["id"] for item in tokens if item.get("scope") != "llm")
        llm_id = next(item["id"] for item in tokens if item.get("scope") == "llm")

        def unavailable(_hub):
            raise RuntimeError("vault unavailable")

        monkeypatch.setattr(api_token_store, "backend", unavailable)
        with pytest.raises(RuntimeError):
            await api_tokens.start_durable(hub)
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            headers = {"Authorization": f"Bearer {access}"}
            response = await http.post("/auth/token/revoke", json={"id": llm_id}, headers=headers)
            assert response.status_code == 503
            response = await http.post("/auth/token/revoke", json={"id": normal_id}, headers=headers)
            assert response.status_code == 200 and response.json()["status"] == "ok"
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_llm_key_route_binds_tenant_and_requires_edit_access(tmp_path, monkeypatch):
    """Only an interactive authorized user can mint a tenant-bound key."""
    import httpx
    import api_tokens
    from types import SimpleNamespace

    users = {
        "admin": _admin_user(),
        "editor": {"auth_type": "local", "permissions": {"edit": True}, "tenants": ["lab-a"]},
        "viewer": {"auth_type": "local", "permissions": {}, "tenants": ["lab-a"]},
    }
    client, hub = _build(users, tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"lab-a": {"name": "A"}, "lab-b": {"name": "B"}}}
    hub.state.get_tenant = lambda tid: hub.state.tenant_state["tenants"].get(tid)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        admin = _mint_session(hub)
        editor = _mint_tenant_session(hub, "editor", "lab-a", rights=("edit",))
        viewer = _mint_tenant_session(hub, "viewer", "lab-a", rights=())
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            denied = await http.post("/auth/token/llm", json={"tenant": "lab-b"},
                                     cookies={"lm_session": editor})
            assert denied.status_code == 403
            denied = await http.post("/auth/token/llm", json={"tenant": "lab-a"},
                                     cookies={"lm_session": viewer})
            assert denied.status_code == 403
            editor_key = await http.post("/auth/token/llm", json={"tenant": "lab-a"},
                                         cookies={"lm_session": editor})
            assert editor_key.status_code == 200
            response = await http.post("/auth/token/llm", json={"tenant": "lab-a"},
                                       cookies={"lm_session": admin})
            assert response.status_code == 200
            assert response.headers["cache-control"] == "no-store"
            body = response.json()
            assert body["tenant"] == "lab-a" and body["expires_in"] is None
            token = body["access_token"]
            await api_tokens.start_durable(hub)
            def request(path):
                return SimpleNamespace(headers={"Authorization": f"Bearer {token}"},
                                       url=SimpleNamespace(path=path))

            assert api_tokens.bearer_session(request("/api/llm/openai/lab-a/v1/models"))
            assert not api_tokens.bearer_session(request("/api/llm/openai/lab-b/v1/models"))
            assert not api_tokens.bearer_session(request("/auth/token/llm"))
            token_id = api_tokens.list_tokens("admin")[0]["id"]
            revoked = await http.post("/auth/token/revoke", json={"id": token_id},
                                      cookies={"lm_session": admin})
            assert revoked.status_code == 200 and revoked.json()["status"] == "ok"
            await api_tokens.start_durable(hub)
            assert not api_tokens.bearer_session(request("/api/llm/openai/lab-a/v1/models"))
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_llm_key_route_rechecks_live_permissions_after_waiting(tmp_path, monkeypatch):
    """A user demoted during issuance cannot receive a non-expiring key."""
    import httpx
    import api_tokens

    users = {"editor": {"auth_type": "local", "permissions": {"edit": True}, "tenants": ["lab-a"]}}
    client, hub = _build(users, tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"lab-a": {"name": "A"}}}
    hub.state.get_tenant = lambda tid: hub.state.tenant_state["tenants"].get(tid)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    entered = asyncio.Event()
    original_issue = api_tokens.issue_llm_key_durable

    async def observed_issue(*args, **kwargs):
        entered.set()
        return await original_issue(*args, **kwargs)

    monkeypatch.setattr(api_tokens, "issue_llm_key_durable", observed_issue)
    try:
        await api_tokens.start_durable(hub)
        cookie = _mint_tenant_session(hub, "editor", "lab-a", rights=("edit",))
        await api_tokens._identity_lock.acquire()
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            request = asyncio.create_task(http.post(
                "/auth/token/llm", json={"tenant": "lab-a"}, cookies={"lm_session": cookie}))
            await asyncio.wait_for(entered.wait(), 2)
            hub.state.system_state["users"]["editor"]["permissions"] = {}
            api_tokens._identity_lock.release()
            response = await request
        assert response.status_code == 403
        assert not api_tokens._access
    finally:
        if api_tokens._identity_lock.locked():
            api_tokens._identity_lock.release()
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_llm_key_route_does_not_return_key_when_persistence_fails(tmp_path, monkeypatch):
    """A failed token-store write must never return a usable key."""
    import httpx
    import api_token_store
    import api_tokens

    client, hub = _build({"admin": _admin_user()}, tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"lab-a": {"name": "A"}}}
    hub.state.get_tenant = lambda tid: hub.state.tenant_state["tenants"].get(tid)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        cookie = _mint_session(hub)

        def reject_write(_path, _data):
            raise OSError("simulated disk failure")

        monkeypatch.setattr(api_token_store, "write_local", reject_write)
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            response = await http.post("/auth/token/llm", json={"tenant": "lab-a"},
                                       cookies={"lm_session": cookie})
        assert response.status_code == 503
        assert "access_token" not in response.text
        assert not api_tokens._durable_store.ready
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_app_startup_enables_llm_keys(tmp_path, monkeypatch):
    """The registered startup hook makes key creation available to a real session."""
    import httpx
    import api_tokens

    client, hub = _build({"admin": _admin_user()}, tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"lab-a": {"name": "A"}}}
    hub.state.get_tenant = lambda tid: hub.state.tenant_state["tenants"].get(tid)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        start = next(callback for callback in client.app.router.on_startup
                     if callback.__name__ == "_start_token_storage")
        await start()
        cookie = _mint_session(hub)
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            response = await http.post("/auth/token/llm", json={"tenant": "lab-a"},
                                       cookies={"lm_session": cookie})
        assert response.status_code == 200
        assert response.json().get("access_token")
        assert response.headers["cache-control"] == "no-store"
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_llm_reset_requires_confirmed_interactive_admin(tmp_path, monkeypatch):
    """Only a confirmed admin reset may revoke all LLM keys."""
    import httpx
    import api_tokens

    client, hub = _build({"admin": _admin_user()}, tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {"lab-a": {"name": "A"}}}
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        key = await api_tokens.issue_llm_key_durable(
            hub, lambda _tenant: ("admin", {"user_id": "admin"}), "lab-a")
        admin_token, _, _ = await api_tokens.issue_pair_durable(
            hub, lambda: ("admin", {"user_id": "admin", "permissions": {"admin": True}}))
        request = type("Request", (), {"headers": {"Authorization": f"Bearer {key}"},
                                       "url": type("URL", (), {
                                           "path": "/api/llm/openai/lab-a/v1/models"})()})()
        cookie = _mint_session(hub)
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            missing = await http.post("/auth/token/llm/reset", json={},
                                      cookies={"lm_session": cookie})
            assert missing.status_code == 400
            assert api_tokens.bearer_session(request)
            bearer = await http.post("/auth/token/llm/reset",
                                     json={"revoke_all_llm_keys": True},
                                     headers={"Authorization": f"Bearer {admin_token}"})
            assert bearer.status_code in (401, 403)
            response = await http.post("/auth/token/llm/reset",
                                       json={"revoke_all_llm_keys": True},
                                       cookies={"lm_session": cookie})
        assert response.status_code == 200
        assert api_tokens.bearer_session(request) is None
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_llm_key_tenant_list_excludes_other_and_shared_tenants(tmp_path):
    """A tenant editor sees only issuable tenants and no shared tenant names."""
    import httpx

    users = {"editor": {"auth_type": "local", "permissions": {"edit": True}, "tenants": ["lab-a"]}}
    client, hub = _build(users, tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {
        "lab-a": {"name": "Allowed"}, "lab-b": {"name": "Private"},
        "shared-x": {"name": "Shared infrastructure", "shared": True}}}
    hub.state.get_tenant = lambda tid: hub.state.tenant_state["tenants"].get(tid)
    cookie = _mint_tenant_session(hub, "editor", "lab-a", rights=("edit",))
    transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
        response = await http.get("/auth/token/llm/tenants", cookies={"lm_session": cookie})
    assert response.status_code == 200
    assert response.json() == {"tenants": [{"id": "lab-a", "name": "Allowed"}]}


@pytest.mark.asyncio
async def test_durable_token_issue_rechecks_password_after_waiting(tmp_path, monkeypatch):
    """An old password cannot mint a token after its account changes."""
    import httpx
    import api_tokens

    client, hub = _build({"alice": _admin_user()}, tmp_path=tmp_path)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    entered = asyncio.Event()
    original_issue = api_tokens.issue_pair_durable

    async def observed_issue(*args, **kwargs):
        entered.set()
        return await original_issue(*args, **kwargs)

    monkeypatch.setattr(api_tokens, "issue_pair_durable", observed_issue)
    try:
        await api_tokens.start_durable(hub)
        await api_tokens._identity_lock.acquire()
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            request = asyncio.create_task(http.post(
                "/auth/token", json={"username": "alice", "password": "pass1234"}))
            await asyncio.wait_for(entered.wait(), 2)
            hub.state.system_state["users"]["alice"]["password_hash"] = api_mod._hash_password("newpassword")
            api_tokens._identity_lock.release()
            response = await request
        assert response.status_code == 401
        assert not api_tokens._access
    finally:
        if api_tokens._identity_lock.locked():
            api_tokens._identity_lock.release()
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_write", [False, True])
async def test_first_run_revokes_old_families_before_reusing_username(
        tmp_path, monkeypatch, fail_write):
    """A newly created admin cannot inherit an old identity's API token."""
    import httpx
    import api_token_store
    import api_tokens

    client, hub = _build(tmp_path=tmp_path)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        old, _, _ = await api_tokens.issue_pair_durable(
            hub, lambda: ("admin", {"user_id": "admin"}))
        if fail_write:
            def reject_write(_path, _data):
                raise OSError("simulated disk failure")

            monkeypatch.setattr(api_token_store, "write_local", reject_write)
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            response = await http.post("/auth/setup", json={"username": "admin", "password": "password123"})
        if fail_write:
            assert response.status_code == 500
            assert not hub.state.system_state["users"]
        else:
            assert response.status_code == 200
            await api_tokens.start_durable(hub)
            assert api_tokens._hash(old) not in api_tokens._access
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


def _mint_session(hub, uid="admin", perms=None, last_seen=None):
    """Drop a live admin session straight into the store (bypass login)."""
    user_data = {"user_id": uid, "auth_type": "local",
                 "permissions": perms or {"role": "admin", "admin": True},
                 "tenants": [], "tenant_id": None, "protected": False}
    token = api_mod._record_session(hub, user_data)
    if last_seen is not None:
        api_mod._sessions[token]["last_seen"] = last_seen
    return token


def _mint_tenant_session(hub, uid, tenant_id, rights=("ipam",)):
    """Drop a live NON-admin session scoped to ``tenant_id`` with the given
    module rights. Used by the cross-tenant / shared-infra write-gate tests."""
    user_data = {"user_id": uid, "auth_type": "local",
                 "permissions": {r: True for r in rights},
                 "tenants": [tenant_id], "tenant_id": tenant_id, "protected": False}
    return api_mod._record_session(hub, user_data)


def _mint_tenant_admin_session(hub, uid, tenants):
    """Drop a live tenant-Admin session (role:"tenant_admin", NO admin flag)
    scoped to ``tenants`` (a list — a tenant Admin may own several). Used by
    the Phase-3 shared-infra write-gate tests."""
    user_data = {"user_id": uid, "auth_type": "local",
                 "permissions": {"role": "tenant_admin"},
                 "tenants": list(tenants), "tenant_id": tenants[0],
                 "protected": False}
    return api_mod._record_session(hub, user_data)


class _Req:
    """Minimal stand-in for Starlette Request with a cookie jar."""
    def __init__(self, cookie=None):
        self._cookie = cookie
        self.cookies = {"lm_session": cookie} if cookie else {}

    def cookies_get(self, key):
        return self.cookies.get(key)


# ── 1. Login rate limiting ───────────────────────────────────────────────────

def test_login_lockout_after_max_failures(monkeypatch, tmp_path):
    monkeypatch.setenv("LM_LOGIN_MAX_FAILS", "5")
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    for i in range(5):
        r = c.post("/auth/login", json={"username": "admin", "password": "wrong"})
        assert r.status_code == 401, f"attempt {i+1} should be 401, got {r.status_code}"
    # 6th attempt is locked out before the password check.
    r = c.post("/auth/login", json={"username": "admin", "password": "wrong"})
    assert r.status_code == 429
    assert "Retry-After" in r.headers


def test_login_success_clears_lockout(monkeypatch, tmp_path):
    monkeypatch.setenv("LM_LOGIN_MAX_FAILS", "5")
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    for _ in range(3):
        c.post("/auth/login", json={"username": "admin", "password": "wrong"})
    assert "admin" in api_mod._login_attempts
    # Correct password logs in and clears the lockout record.
    r = c.post("/auth/login", json={"username": "admin", "password": "pass1234"})
    assert r.status_code == 200
    assert "admin" not in api_mod._login_attempts


def test_login_does_not_leak_username_existence(tmp_path):
    """No-such-user and wrong-password both return the same 401 message."""
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    r1 = c.post("/auth/login", json={"username": "ghost", "password": "x"})
    r2 = c.post("/auth/login", json={"username": "admin", "password": "x"})
    assert r1.status_code == 401 and r2.status_code == 401
    assert r1.json()["detail"] == r2.json()["detail"] == "Invalid credentials"


def test_login_lockout_case_fold_shares_one_counter(monkeypatch, tmp_path):
    """Case-variant brute force ("admin", "Admin", "ADMIN", …) must NOT get a
    fresh ``_LOGIN_MAX_FAILS`` budget per variant — the lockout key is
    case-folded so all variants share one counter and trip the throttle after
    the same N failures the single-variant case would. Without the fold, an
    attacker gets N tries × (case permutations) before lockout."""
    monkeypatch.setenv("LM_LOGIN_MAX_FAILS", "5")
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    variants = ["admin", "Admin", "ADMIN", "aDmIn", "AdMin"]
    for v in variants:
        r = c.post("/auth/login", json={"username": v, "password": "wrong"})
        assert r.status_code == 401, f"{v!r} should be 401, got {r.status_code}"
    # 5 failures across 5 case variants → all fold to "admin", so the 6th
    # (any variant) is locked out. If each variant had its own counter, every
    # one would still be under the limit and this would be 401.
    r = c.post("/auth/login", json={"username": "aDmIn", "password": "wrong"})
    assert r.status_code == 429
    # And the folded key is the one in the lockout store (not any variant).
    assert "admin" in api_mod._login_attempts
    assert "Admin" not in api_mod._login_attempts
    assert "ADMIN" not in api_mod._login_attempts


# ── 2. First-run setup token (install flag) ──────────────────────────────────

def test_setup_requires_token_when_env_set(monkeypatch, tmp_path):
    monkeypatch.setenv("LM_SETUP_TOKEN", "install-secret")
    c, hub = _build({}, tmp_path)  # no users → first run
    r = c.post("/auth/setup", json={"username": "admin", "password": "pass1234"})
    assert r.status_code == 403
    # Matching header succeeds.
    r = c.post("/auth/setup", json={"username": "admin", "password": "pass1234"},
               headers={"X-Setup-Token": "install-secret"})
    assert r.status_code == 200


def test_setup_open_when_env_unset(tmp_path):
    c, hub = _build({}, tmp_path)
    r = c.post("/auth/setup", json={"username": "admin", "password": "pass1234"})
    assert r.status_code == 200


def test_setup_403_once_users_exist(monkeypatch, tmp_path):
    monkeypatch.setenv("LM_SETUP_TOKEN", "install-secret")
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    r = c.post("/auth/setup", json={"username": "other", "password": "pass1234"},
               headers={"X-Setup-Token": "install-secret"})
    assert r.status_code == 403  # "Setup already complete"


# ── 3. Secure cookie + HSTS ──────────────────────────────────────────────────

def test_secure_cookie_and_hsts_when_tls(monkeypatch, tmp_path):
    monkeypatch.setenv("LM_TLS_CERT", "/etc/ssl/hub.crt")
    monkeypatch.setenv("LM_TLS_KEY", "/etc/ssl/hub.key")
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    r = c.post("/auth/login", json={"username": "admin", "password": "pass1234"})
    assert r.status_code == 200
    sc = r.headers.get("set-cookie", "")
    assert "Secure" in sc
    # HSTS on a public response.
    s = c.get("/status")
    assert "strict-transport-security" in {k.lower() for k in s.headers}


def test_csp_header_present_and_hardened(tmp_path):
    """Content-Security-Policy is emitted on every response (http and https) and
    pins the cheap high-value directives while allowing the one CDN the WebUI
    still actually loads from (jsdelivr, for xterm/noVNC). Tailwind is
    precompiled and vendored locally (WebUI/assets/tailwind.css) rather than
    loaded from the Play CDN, so that origin is no longer allowlisted."""
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    s = c.get("/status")
    csp = {k.lower(): v for k, v in s.headers.items()}.get("content-security-policy")
    assert csp is not None
    assert "default-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "base-uri 'self'" in csp
    assert "https://cdn.tailwindcss.com" not in csp
    assert "https://cdn.jsdelivr.net" in csp


def test_extra_hardening_headers_present(tmp_path):
    """Zero-risk hardening headers scanners commonly flag as missing."""
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    h = {k.lower(): v for k, v in c.get("/status").headers.items()}
    assert h.get("x-permitted-cross-domain-policies") == "none"
    assert h.get("x-xss-protection") == "0"
    pp = h.get("permissions-policy") or ""
    assert "geolocation=()" in pp and "camera=()" in pp and "microphone=()" in pp


def test_no_secure_cookie_no_hsts_on_plaintext(tmp_path):
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    r = c.post("/auth/login", json={"username": "admin", "password": "pass1234"})
    sc = r.headers.get("set-cookie", "")
    assert "Secure" not in sc
    s = c.get("/status")
    assert "strict-transport-security" not in {k.lower() for k in s.headers}


def test_cookie_secure_env_override(monkeypatch, tmp_path):
    """LM_COOKIE_SECURE=1 forces Secure even without LM_TLS_CERT (Azure front-end
    that terminates TLS without forwarding X-Forwarded-Proto)."""
    monkeypatch.setenv("LM_COOKIE_SECURE", "1")
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    r = c.post("/auth/login", json={"username": "admin", "password": "pass1234"})
    assert "Secure" in r.headers.get("set-cookie", "")


# ── 3b. Shared-cache identity-bleed guard ────────────────────────────────────
# Dynamic (auth/api) responses must be no-store + Vary: Cookie so no shared or
# intermediary cache replays one user's per-cookie payload (esp. /auth/me) to
# another user — the "two users see each other's WebUI / kick each other out"
# bug. Static assets keep their own long-lived Cache-Control.

def test_auth_me_is_no_store_and_varies_on_cookie(tmp_path):
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    tok = _mint_session(hub, "admin")
    r = c.get("/auth/me", cookies={"lm_session": tok})
    assert r.status_code == 200
    assert "no-store" in (r.headers.get("cache-control", "").lower())
    assert "cookie" in (r.headers.get("vary", "").lower())


def test_auth_me_unauth_is_no_store(tmp_path):
    # Even the 401 (first-run/unauthenticated) identity response must not be
    # cached and replayed to a different user by a shared cache.
    c, hub = _build({}, tmp_path)
    r = c.get("/auth/me")
    assert r.status_code == 401
    assert "no-store" in (r.headers.get("cache-control", "").lower())


def test_status_endpoint_is_no_store(tmp_path):
    c, hub = _build({}, tmp_path)
    r = c.get("/status")
    assert "no-store" in (r.headers.get("cache-control", "").lower())


def test_static_asset_keeps_its_own_cache_control(tmp_path):
    # The no-store guard must NOT clobber the long-lived immutable caching that
    # serve_ui sets on versioned static assets (that caching is a perf win and
    # is per-URL, not per-user).
    c, hub = _build({}, tmp_path)
    r = c.get("/main.js?v=1.00.test")
    if r.status_code == 200:
        cc = r.headers.get("cache-control", "").lower()
        assert "immutable" in cc or "max-age=31536000" in cc
        assert "no-store" not in cc


def test_unversioned_static_asset_is_revalidated(tmp_path):
    # ES modules import js/core/* without ?v=; those must never be served stale
    # next to a freshly deployed (versioned) view module.
    c, hub = _build({}, tmp_path)
    r = c.get("/js/core/view.js")
    assert r.status_code == 200
    assert r.headers.get("cache-control") == "no-cache"


# ── 4. LM_CORS_ORIGINS (no wildcard+credentials) ─────────────────────────────

def test_cors_default_reflects_no_origin(tmp_path):
    c, hub = _build({}, tmp_path)
    r = c.get("/status", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}


def test_cors_explicit_origin_reflected(monkeypatch, tmp_path):
    monkeypatch.setenv("LM_CORS_ORIGINS", "https://app.example")
    c, hub = _build({}, tmp_path)
    r = c.get("/status", headers={"Origin": "https://app.example"})
    assert r.headers.get("access-control-allow-origin") == "https://app.example"


def test_cors_unlisted_origin_not_reflected(monkeypatch, tmp_path):
    monkeypatch.setenv("LM_CORS_ORIGINS", "https://app.example")
    c, hub = _build({}, tmp_path)
    r = c.get("/status", headers={"Origin": "https://evil.example"})
    assert r.headers.get("access-control-allow-origin") != "https://evil.example"


def test_cors_wildcard_rejected(monkeypatch, tmp_path):
    # LM_CORS_ORIGINS="*" is spec-invalid with credentials and unsafe (would
    # reflect arbitrary Origin). It's rejected → falls back to the no-
    # credentialed default (no Origin reflected), NOT a wildcard+creds policy.
    monkeypatch.setenv("LM_CORS_ORIGINS", "*")
    c, hub = _build({}, tmp_path)
    r = c.get("/status", headers={"Origin": "https://evil.example"})
    assert r.headers.get("access-control-allow-origin") != "https://evil.example"
    assert r.headers.get("access-control-allow-credentials") != "true"


# ── 4b. Trusted-proxy XFF parsing (LM_TRUSTED_PROXIES) ───────────────────────

class _FakeReq:
    """Minimal stand-in for a Starlette Request for _client_ip unit tests."""
    def __init__(self, peer, xff=""):
        self.client = type("C", (), {"host": peer})()
        self.headers = {"x-forwarded-for": xff} if xff else {}


def test_client_ip_no_trusted_proxies_ignores_xff(monkeypatch):
    # Fail-safe: with no trusted-proxy config, XFF is spoofable so it's IGNORED
    # — the per-IP limiter uses the TCP peer (a misconfigured Azure deploy
    # self-DoSes rather than trusting spoofable XFF).
    monkeypatch.setattr(api_mod, "_TRUSTED_PROXY_NETS", ())
    r = _FakeReq("203.0.113.9", xff="198.51.100.7")  # client-set (spoofed) XFF
    assert api_mod._client_ip(r) == "203.0.113.9"


def test_client_ip_trusted_peer_walks_xff_to_real_client(monkeypatch):
    import ipaddress
    monkeypatch.setattr(api_mod, "_TRUSTED_PROXY_NETS",
                        (ipaddress.ip_network("10.0.0.0/8"),))
    # Peer is the Azure proxy; XFF chain is [real-client, proxy]. Walk right-to-
    # left past the trusted proxy hop to the real client.
    r = _FakeReq("10.0.0.5", xff="203.0.113.9, 10.0.0.5")
    assert api_mod._client_ip(r) == "203.0.113.9"


def test_client_ip_untrusted_peer_ignores_xff(monkeypatch):
    import ipaddress
    monkeypatch.setattr(api_mod, "_TRUSTED_PROXY_NETS",
                        (ipaddress.ip_network("10.0.0.0/8"),))
    # Peer is NOT a trusted proxy → XFF is untrusted → return the peer.
    r = _FakeReq("198.51.100.7", xff="203.0.113.9")
    assert api_mod._client_ip(r) == "198.51.100.7"


def test_client_ip_multi_hop_skips_all_trusted(monkeypatch):
    import ipaddress
    monkeypatch.setattr(api_mod, "_TRUSTED_PROXY_NETS",
                        (ipaddress.ip_network("10.0.0.0/8"),))
    # Two trusted proxy hops, then the real client at the left.
    r = _FakeReq("10.0.0.9", xff="203.0.113.99, 10.0.0.5, 10.0.0.9")
    assert api_mod._client_ip(r) == "203.0.113.99"


# ── 5. Session invalidation on privilege/password/tenant change ──────────────

def test_invalidate_user_sessions_drops_all(tmp_path):
    c, hub = _build({}, tmp_path)
    t1 = _mint_session(hub, "alice")
    t2 = _mint_session(hub, "alice")
    _mint_session(hub, "bob")
    n = api_mod._invalidate_user_sessions(hub, "alice")
    assert n == 2
    assert t1 not in api_mod._sessions and t2 not in api_mod._sessions
    assert any(s.get("user_id") == "bob" for s in api_mod._sessions.values())


def test_update_user_invalidates_sessions(tmp_path):
    users = {"alice": {"auth_type": "local",
                       "password_hash": api_mod._hash_password("pass1234"),
                       "permissions": {}, "tenants": []}}
    c, hub = _build(users, tmp_path)
    token = _mint_session(hub, "alice",
                          perms={"role": "user"})  # non-admin session for alice
    # An admin edits alice (e.g. grants admin). The admin needs a session too.
    admin_token = _mint_session(hub, "admin")
    r = c.post("/setup/users", json={"user_id": "alice",
                                     "permissions": {"admin": True, "role": "admin"}},
               cookies={"lm_session": admin_token})
    assert r.status_code == 200
    # alice's prior session is revoked.
    assert token not in api_mod._sessions


def test_set_password_invalidates_sessions(tmp_path):
    users = {"alice": {"auth_type": "local",
                       "password_hash": api_mod._hash_password("old1234"),
                       "permissions": {}, "tenants": []}}
    c, hub = _build(users, tmp_path)
    token = _mint_session(hub, "alice", perms={})
    admin_token = _mint_session(hub, "admin")
    r = c.post("/setup/users/alice/set-password", json={"password": "new1234"},
               cookies={"lm_session": admin_token})
    assert r.status_code == 200
    assert token not in api_mod._sessions


def test_delete_user_invalidates_sessions(tmp_path):
    users = {"alice": {"auth_type": "local",
                       "password_hash": api_mod._hash_password("pass1234"),
                       "permissions": {}, "tenants": []}}
    c, hub = _build(users, tmp_path)
    token = _mint_session(hub, "alice", perms={})
    admin_token = _mint_session(hub, "admin")
    r = c.delete("/setup/users/alice", cookies={"lm_session": admin_token})
    assert r.status_code == 200
    assert token not in api_mod._sessions


@pytest.mark.asyncio
async def test_delete_user_durably_revokes_api_tokens(tmp_path, monkeypatch):
    import httpx
    import api_tokens

    users = {"alice": {"auth_type": "local", "permissions": {}, "tenants": []}}
    c, hub = _build(users, tmp_path)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        access, _, _ = await api_tokens.issue_pair_durable(
            hub, lambda: ("alice", {"user_id": "alice"}))
        admin_token = _mint_session(hub, "admin")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=c.app),
                                     base_url="http://testserver") as client:
            response = await client.delete("/setup/users/alice", cookies={"lm_session": admin_token})
        assert response.status_code == 200
        await api_tokens.start_durable(hub)
        request = type("Request", (), {"headers": {"Authorization": f"Bearer {access}"}})()
        assert api_tokens.bearer_session(request) is None
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_delete_user_does_not_change_identity_when_token_store_fails(tmp_path, monkeypatch):
    import httpx
    import api_token_store
    import api_tokens

    users = {"alice": {"auth_type": "local", "permissions": {}, "tenants": []}}
    c, hub = _build(users, tmp_path)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        await api_tokens.issue_pair_durable(hub, lambda: ("alice", {"user_id": "alice"}))
        admin_token = _mint_session(hub, "admin")

        def fail_write(_path, _data):
            raise OSError("simulated disk failure")

        monkeypatch.setattr(api_token_store, "write_local", fail_write)
        transport = httpx.ASGITransport(app=c.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            response = await client.delete("/setup/users/alice", cookies={"lm_session": admin_token})
        assert response.status_code == 500
        assert "alice" in hub.state.system_state["users"]
        assert not api_tokens._normal_store.ready
        assert api_tokens._durable_store.ready
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
@pytest.mark.parametrize("path,body", [
    ("/setup/users", {"user_id": "alice", "permissions": {"admin": True}}),
    ("/setup/users/alice/set-password", {"password": "replacement"}),
    ("/setup/users/assign-tenant", {"user_id": "alice", "tenant_id": "lab"}),
    ("/setup/users/remove-tenant", {"user_id": "alice", "tenant_id": "lab"}),
    ("/setup/users/set-tenants", {"user_id": "alice", "add": ["lab"]}),
])
async def test_user_change_waits_for_durable_revocation(tmp_path, monkeypatch, path, body):
    import httpx
    import api_token_store
    import api_tokens

    users = {"alice": {"auth_type": "local", "permissions": {}, "tenants": []}}
    c, hub = _build(users, tmp_path)
    monkeypatch.setattr(hub.state, "get_tenant", lambda _tenant: {"name": "lab"})
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    original = dict(hub.state.system_state["users"]["alice"])
    try:
        await api_tokens.start_durable(hub)
        await api_tokens.issue_pair_durable(hub, lambda: ("alice", {"user_id": "alice"}))
        admin_token = _mint_session(hub, "admin")

        def fail_write(_path, _data):
            raise OSError("simulated disk failure")

        monkeypatch.setattr(api_token_store, "write_local", fail_write)
        transport = httpx.ASGITransport(app=c.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            response = await client.post(path, json=body, cookies={"lm_session": admin_token})
        assert response.status_code == 500
        assert hub.state.system_state["users"]["alice"] == original
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,body", [
    ("POST", "/setup/groups", {"group_id": "operators", "name": "operators", "permissions": {}}),
    ("DELETE", "/setup/groups/operators", None),
])
async def test_group_change_waits_for_member_token_revocation(
        tmp_path, monkeypatch, method, path, body):
    import copy
    import httpx
    import api_token_store
    import api_tokens

    users = {"alice": {"permissions": {}, "tenants": [], "groups": ["operators"]}}
    groups = {"operators": {"name": "operators", "permissions": {"admin": True}}}
    c, hub = _build(users, tmp_path, {"permission_groups": groups})
    before = copy.deepcopy(hub.state.system_state)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        await api_tokens.issue_pair_durable(hub, lambda: ("alice", {"user_id": "alice"}))
        admin_token = _mint_session(hub, "admin")

        def fail_write(_path, _data):
            raise OSError("simulated disk failure")

        monkeypatch.setattr(api_token_store, "write_local", fail_write)
        transport = httpx.ASGITransport(app=c.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            response = await client.request(method, path, json=body, cookies={"lm_session": admin_token})
        assert response.status_code == 500
        assert hub.state.system_state["users"] == before["users"]
        assert hub.state.system_state["permission_groups"] == before["permission_groups"]
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


# ── 6. Idle timeout + per-user session cap ───────────────────────────────────

def test_idle_timeout_expires_inactive_session(monkeypatch, tmp_path):
    monkeypatch.setenv("LM_SESSION_IDLE_TIMEOUT_S", "1800")
    access_mod._SESSION_IDLE_TIMEOUT_S = 1800.0  # env read at import; force live
    try:
        c, hub = _build({}, tmp_path)
        token = _mint_session(hub, "alice", last_seen=time.time() - 3600)
        # /auth/me sees the idle-expired session as no session → 401.
        r = c.get("/auth/me", cookies={"lm_session": token})
        assert r.status_code == 401
        assert token not in api_mod._sessions  # popped on read
    finally:
        access_mod._SESSION_IDLE_TIMEOUT_S = float(
            __import__("os").environ.get("LM_SESSION_IDLE_TIMEOUT_S", "1800"))


def test_idle_timeout_zero_disables(tmp_path):
    access_mod._SESSION_IDLE_TIMEOUT_S = 0.0
    try:
        c, hub = _build({}, tmp_path)
        token = _mint_session(hub, "alice", last_seen=time.time() - 999999)
        r = c.get("/auth/me", cookies={"lm_session": token})
        assert r.status_code == 200  # absolute TTL still honored; idle disabled
    finally:
        access_mod._SESSION_IDLE_TIMEOUT_S = float(
            __import__("os").environ.get("LM_SESSION_IDLE_TIMEOUT_S", "1800"))


def test_session_cap_evicts_oldest(monkeypatch, tmp_path):
    monkeypatch.setenv("LM_MAX_SESSIONS_PER_USER", "3")
    api_mod._MAX_SESSIONS_PER_USER = 3
    try:
        c, hub = _build({}, tmp_path)
        tokens = [_mint_session(hub, "alice") for _ in range(5)]
        live = [t for t, s in api_mod._sessions.items()
                if s.get("user_id") == "alice"]
        assert len(live) == 3
        # The oldest (first two minted) were evicted; the newest three survive.
        assert tokens[0] not in api_mod._sessions
        assert tokens[1] not in api_mod._sessions
        assert tokens[2] in api_mod._sessions
        assert tokens[4] in api_mod._sessions
    finally:
        api_mod._MAX_SESSIONS_PER_USER = int(
            __import__("os").environ.get("LM_MAX_SESSIONS_PER_USER", "5"))


# ── 7. /admin/sessions uses sid, not the cookie prefix ───────────────────────

def test_admin_sessions_lists_sid_not_token_prefix(tmp_path):
    c, hub = _build({}, tmp_path)
    token = _mint_session(hub, "alice")
    admin_token = _mint_session(hub, "admin")
    r = c.get("/admin/sessions", cookies={"lm_session": admin_token})
    assert r.status_code == 200
    sessions = r.json()["sessions"]
    alice = next(s for s in sessions if s["user_id"] == "alice")
    assert "sid" in alice and alice["sid"]
    assert "token_hint" not in alice
    # The sid must NOT be a prefix of the actual session token.
    assert not token.startswith(alice["sid"])


def test_admin_revoke_by_sid(tmp_path):
    c, hub = _build({}, tmp_path)
    token = _mint_session(hub, "alice")
    admin_token = _mint_session(hub, "admin")
    r = c.get("/admin/sessions", cookies={"lm_session": admin_token})
    sid = next(s for s in r.json()["sessions"] if s["user_id"] == "alice")["sid"]
    r = c.delete(f"/admin/sessions/{sid}", cookies={"lm_session": admin_token})
    assert r.status_code == 200
    assert token not in api_mod._sessions


def test_admin_revoke_unknown_sid_404(tmp_path):
    c, hub = _build({}, tmp_path)
    admin_token = _mint_session(hub, "admin")
    r = c.delete("/admin/sessions/nope", cookies={"lm_session": admin_token})
    assert r.status_code == 404


# ── 8. Shared-infrastructure writes gated to admin (firewall / DNS / DHCP) ───

def test_firewall_write_requires_admin(tmp_path):
    # /api/firewall/* has no module-right gate; writes (POST/PUT/DELETE) now
    # require admin. A non-admin (even with ipam) is 403'd at the middleware.
    c, hub = _build({}, tmp_path)
    tok = _mint_tenant_session(hub, "alice", "tA", rights=("ipam",))
    r = c.post("/api/firewall/fw1/rules", json={"rule": {}},
               cookies={"lm_session": tok})
    assert r.status_code == 403
    # Admin passes the gate (the handler then runs against the fake hub — not 403).
    admin_tok = _mint_session(hub, "admin")
    r = c.post("/api/firewall/fw1/rules", json={"rule": {}},
               cookies={"lm_session": admin_tok})
    assert r.status_code != 403


def _fw_state(fw_id="fw1", tenant_id="tA"):
    """global_config with one firewall, so /api/firewall/* gets past the
    id lookup and reaches the tenant authorization it is being tested for."""
    return {"global_config": {"firewalls": [{"id": fw_id, "tenant_id": tenant_id,
                                             "spoke_id": "fw-spoke"}]}}


def test_firewall_read_stays_authed_not_admin(tmp_path):
    # GET is method-gated OUT of the admin requirement — a non-admin holding
    # the firewall right can still view (filtered) data for a firewall
    # dedicated to their own tenant; only writes are tier-gated.
    c, hub = _build({}, tmp_path, extra_state=_fw_state())
    tok = _mint_tenant_session(hub, "alice", "tA", rights=("firewall",))
    r = c.get("/api/firewall/fw1/rules", cookies={"lm_session": tok})
    assert r.status_code != 403


def test_firewall_read_requires_the_firewall_right(tmp_path):
    """Firewall is its own permission-gated module — the ipam right no longer
    carries access to it."""
    c, hub = _build({}, tmp_path, extra_state=_fw_state())
    tok = _mint_tenant_session(hub, "alice", "tA", rights=("ipam",))
    r = c.get("/api/firewall/fw1/rules", cookies={"lm_session": tok})
    assert r.status_code == 403


def test_firewall_read_other_tenants_firewall_denied(tmp_path):
    """Authorization is by the firewall's OWNING tenant: a firewall dedicated
    to another tenant is denied outright, not merely filtered."""
    c, hub = _build({}, tmp_path, extra_state=_fw_state(tenant_id="tOther"))
    tok = _mint_tenant_session(hub, "alice", "tA", rights=("firewall",))
    r = c.get("/api/firewall/fw1/rules", cookies={"lm_session": tok})
    assert r.status_code == 403


def test_dns_dhcp_write_requires_admin(tmp_path):
    c, hub = _build({}, tmp_path)
    tok = _mint_tenant_session(hub, "alice", "tA", rights=("ipam",))
    assert c.post("/api/dns/record", json={},
                  cookies={"lm_session": tok}).status_code == 403
    assert c.post("/api/dhcp/reservation", json={},
                  cookies={"lm_session": tok}).status_code == 403
    assert c.post("/api/dns/sync", cookies={"lm_session": tok}).status_code == 403
    # Admin passes the gate (handler then runs — not 403).
    admin_tok = _mint_session(hub, "admin")
    assert c.post("/api/dns/record", json={},
                  cookies={"lm_session": admin_tok}).status_code != 403


# ── 8a. External DNS (HE.NET): right-gated reads, tiered writes ──────────────
# Each record carries its tenant_id, so /api/henet/* reads need the dns or
# henet right (a tenant Admin qualifies; the record list is filtered to the
# caller's tenant), record and credential writes need the tenant-admin tier,
# and the bulk Sync and Import stay Global-Admin-only.

def test_henet_read_requires_dns_access(tmp_path):
    c, hub = _build({}, tmp_path)
    # No rights at all → still blocked.
    bare_tok = _mint_tenant_session(hub, "eve", "tA", rights=())
    assert c.get("/api/henet/records",
                 cookies={"lm_session": bare_tok}).status_code == 403
    # A user holding the internal-DNS right now passes the gate (External DNS
    # is per-tenant data since each record carries an explicit tenant_id —
    # the handler itself filters a non-admin's response to their own tenant,
    # see test_henet_records_filtered_by_tenant).
    dns_tok = _mint_tenant_session(hub, "alice", "tA", rights=("dns",))
    assert c.get("/api/henet/records",
                 cookies={"lm_session": dns_tok}).status_code != 403
    assert c.get("/api/henet/status",
                 cookies={"lm_session": dns_tok}).status_code != 403
    # A tenant Admin auto-qualifies (has_module_access grants tenant-admin any
    # module right) and likewise passes the gate.
    tadm_tok = _mint_tenant_admin_session(hub, "tadm", ["tA"])
    assert c.get("/api/henet/records",
                 cookies={"lm_session": tadm_tok}).status_code != 403
    # Global Admin passes the gate too.
    admin_tok = _mint_session(hub, "admin")
    assert c.get("/api/henet/records",
                 cookies={"lm_session": admin_tok}).status_code != 403


def test_henet_read_via_distinct_henet_right_without_dns(tmp_path):
    # 'henet' is a distinct, independently-grantable right (access.MODULE_RIGHTS)
    # — a user with ONLY 'henet' (no 'dns') must still pass the gate, so External
    # DNS can be granted without full internal-DNS/Unbound access.
    c, hub = _build({}, tmp_path)
    henet_tok = _mint_tenant_session(hub, "bob", "tA", rights=("henet",))
    assert c.get("/api/henet/records",
                 cookies={"lm_session": henet_tok}).status_code != 403
    # ...but that alone does NOT grant the internal DNS module.
    assert c.get("/api/dns/records",
                 cookies={"lm_session": henet_tok}).status_code == 403


def test_henet_record_writes_require_tenant_admin_tier(tmp_path):
    c, hub = _build({}, tmp_path)
    # A plain dns-right (view-tier) user — NOT a tenant-admin — is blocked from
    # writing a record even though they can now READ External DNS: writes need
    # the tenant-admin (or admin) floor, same tier as LE cert changes.
    dns_tok = _mint_tenant_session(hub, "alice", "tA", rights=("dns",))
    r = c.post("/api/henet/record", json={"name": "h.example.com", "type": "A", "value": "203.0.113.1"},
              cookies={"lm_session": dns_tok})
    assert r.status_code == 403
    r = c.request("DELETE", "/api/henet/record", json={"name": "h.example.com", "type": "A"},
                  cookies={"lm_session": dns_tok})
    assert r.status_code == 403
    # SYNC and IMPORT stay Global-Admin-only even for a tenant-admin — bulk,
    # no per-object tenant model.
    tadm_tok = _mint_tenant_admin_session(hub, "tadm", ["tA"])
    r = c.post("/api/henet/sync", json={"records": []}, cookies={"lm_session": tadm_tok})
    assert r.status_code == 403
    r = c.post("/api/henet/import", json={}, cookies={"lm_session": tadm_tok})
    assert r.status_code == 403


# ── 8b. Shared-infrastructure writes: tenant-Admin tier (Phase 3) ─────────────
# A tenant Admin may write firewall/DNS/DHCP ONLY for an explicit ?tenant= it
# owns. Without ?tenant= the write is ambiguous and rejected; a ?tenant= for a
# tenant it doesn't own is rejected; a plain (non-tier) user is still blocked.

def test_firewall_write_authorized_by_owning_tenant_not_query_param(tmp_path):
    """The whole /api/firewall/* surface is authorized by the firewall's OWNING
    tenant, not by a client-supplied ?tenant=. A tenant-admin writing to a
    firewall dedicated to a tenant they do NOT own is refused even though they
    are a tenant-admin — and passing ?tenant= cannot talk them past it.

    An unknown firewall id 404s before any 403: ids are server-issued UUIDs, so
    there is no meaningful existence leak (see _authz_firewall).
    """
    c, hub = _build({}, tmp_path, extra_state=_fw_state(tenant_id="tOther"))
    tok = _mint_tenant_admin_session(hub, "tadm", ["tA"])

    r = c.post("/api/firewall/fw1/rules", json={"rule": {}},
               cookies={"lm_session": tok})
    assert r.status_code == 403

    # Claiming the owning tenant via the query param does not help.
    r = c.post("/api/firewall/fw1/rules?tenant=tOther", json={"rule": {}},
               cookies={"lm_session": tok})
    assert r.status_code == 403

    # Unknown firewall id -> 404, deliberately before the 403.
    r = c.post("/api/firewall/nope/rules", json={"rule": {}},
               cookies={"lm_session": tok})
    assert r.status_code == 404


def test_firewall_write_own_dedicated_firewall_passes(tmp_path):
    """A tenant-admin writing to a firewall dedicated to a tenant they DO own
    is unconstrained (scope 'full') and gets past the gate."""
    c, hub = _build({}, tmp_path, extra_state=_fw_state(tenant_id="tA"))
    tok = _mint_tenant_admin_session(hub, "tadm", ["tA"])
    r = c.post("/api/firewall/fw1/rules", json={"rule": {}},
               cookies={"lm_session": tok})
    assert r.status_code != 403


def test_firewall_write_tenant_admin_owned_tenant_passes(tmp_path):
    c, hub = _build({}, tmp_path)
    tok = _mint_tenant_admin_session(hub, "tadm", ["tA"])
    # ?tenant=tA (owned) → middleware passes; the handler then runs (not 403).
    r = c.post("/api/firewall/fw1/rules?tenant=tA", json={"rule": {}},
               cookies={"lm_session": tok})
    assert r.status_code != 403


def test_firewall_write_tenant_admin_other_tenant_403(tmp_path):
    c, hub = _build({}, tmp_path)
    tok = _mint_tenant_admin_session(hub, "tadm", ["tA"])
    # ?tenant=other (not owned) → 403 (check_tenant_access fails).
    r = c.post("/api/firewall/fw1/rules?tenant=other", json={"rule": {}},
               cookies={"lm_session": tok})
    assert r.status_code == 403


def _tenant_prefixes(monkeypatch, tenant_id="tA", prefixes=("10.20.0.0/16",)):
    """Give the record-scope check a fixed prefix list for ``tenant_id``,
    bypassing the NetBox round-trip."""
    async def _fake_fetch(hub, tid):
        return list(prefixes) if tid == tenant_id else []
    monkeypatch.setattr(access_mod, "fetch_tenant_prefixes", _fake_fetch)


def test_dns_write_tenant_admin_confined_to_own_subnets(monkeypatch, tmp_path):
    """On the SHARED DNS server a tenant-admin may only touch records whose
    ADDRESS is inside their own prefixes. Owning the tenant is necessary but
    not sufficient — the record itself is attributed."""
    c, hub = _build({}, tmp_path)
    _tenant_prefixes(monkeypatch)
    tok = _mint_tenant_admin_session(hub, "tadm", ["tA"])

    # Outside the tenant's prefixes -> refused, with the record-scope reason.
    r = c.post("/api/dns/record?tenant=tA",
               json={"hostname": "x", "ip": "192.168.5.10"},
               cookies={"lm_session": tok})
    assert r.status_code == 403
    assert "your tenant's subnets" in r.json().get("detail", "")

    # Inside them -> past the gate (the handler then runs; no spoke -> not 403).
    r = c.post("/api/dns/record?tenant=tA",
               json={"hostname": "x", "ip": "10.20.0.10"},
               cookies={"lm_session": tok})
    assert r.status_code != 403


def test_dns_write_global_admin_unrestricted(monkeypatch, tmp_path):
    """A Global Admin is exempt from the record-scope constraint."""
    c, hub = _build({}, tmp_path)
    _tenant_prefixes(monkeypatch)
    admin_tok = _mint_session(hub, "admin")
    r = c.post("/api/dns/record?tenant=tA",
               json={"hostname": "x", "ip": "192.168.5.10"},
               cookies={"lm_session": admin_tok})
    assert r.status_code != 403


def test_dhcp_write_tenant_admin_confined_to_own_subnets(monkeypatch, tmp_path):
    """Same record-level constraint for DHCP reservations on the shared Kea."""
    c, hub = _build({}, tmp_path)
    _tenant_prefixes(monkeypatch)
    tok = _mint_tenant_admin_session(hub, "tadm", ["tA"])

    r = c.post("/api/dhcp/reservation?tenant=tA",
               json={"ip": "192.168.5.10", "mac": "aa:bb:cc:dd:ee:ff"},
               cookies={"lm_session": tok})
    assert r.status_code == 403
    assert "your tenant's subnets" in r.json().get("detail", "")

    r = c.post("/api/dhcp/reservation?tenant=tA",
               json={"ip": "10.20.0.10", "mac": "aa:bb:cc:dd:ee:ff"},
               cookies={"lm_session": tok})
    assert r.status_code != 403


def test_dhcp_write_tenant_admin_unaddressed_record_refused(monkeypatch, tmp_path):
    """Fail closed: a body with no address at all can't be attributed to the
    caller's tenant, so it must be refused rather than waved through."""
    c, hub = _build({}, tmp_path)
    _tenant_prefixes(monkeypatch)
    tok = _mint_tenant_admin_session(hub, "tadm", ["tA"])
    r = c.post("/api/dhcp/reservation?tenant=tA", json={},
               cookies={"lm_session": tok})
    assert r.status_code == 403


def test_firewall_write_global_admin_any_tenant(tmp_path):
    """A Global Admin writes for any tenant — no ?tenant= required (it may
    scope the push, but the tier gate doesn't demand it)."""
    c, hub = _build({}, tmp_path)
    admin_tok = _mint_session(hub, "admin")
    # No ?tenant= → still passes (Global admin is unconstrained at the tier gate).
    r = c.post("/api/firewall/fw1/rules", json={"rule": {}},
               cookies={"lm_session": admin_tok})
    assert r.status_code != 403
    # ?tenant=anything → the end-of-middleware check_tenant_access(admin, x) is
    # True for admins, so it passes too.
    r = c.post("/api/firewall/fw1/rules?tenant=zzz", json={"rule": {}},
               cookies={"lm_session": admin_tok})
    assert r.status_code != 403


def test_firewall_write_tenant_admin_multi_tenant_owned(tmp_path):
    """A tenant Admin owning several tenants may write for any of them."""
    c, hub = _build({}, tmp_path)
    tok = _mint_tenant_admin_session(hub, "tadm", ["tA", "tB"])
    assert c.post("/api/firewall/fw1/rules?tenant=tA", json={"rule": {}},
                  cookies={"lm_session": tok}).status_code != 403
    assert c.post("/api/firewall/fw1/rules?tenant=tB", json={"rule": {}},
                  cookies={"lm_session": tok}).status_code != 403
    # But not a third tenant.
    assert c.post("/api/firewall/fw1/rules?tenant=tC", json={"rule": {}},
                  cookies={"lm_session": tok}).status_code == 403


# ── 9. Help assistant admin-gate (cross-tenant LLM tools) ─────────────────────

def test_help_ask_is_authed_read_not_admin_only(tmp_path):
    """Ask AI is available to ANY signed-in user, not just admins.

    It used to be admin-gated because its LLM tools ran hub-wide. Those tools
    are now tenant-scoped to the CALLER (search_devices delegates to the scoped
    /api/search; get_spokes_status filters to the caller's spokes), so the
    blanket admin gate was dropped — the scoping, not the gate, is what keeps
    one tenant's data out of another tenant's answers.

    Both a non-admin and an admin therefore reach the handler, which 409s with
    no AppBuilder agent connected. A 403 here would mean the gate came back.
    """
    c, hub = _build({}, tmp_path)
    tok = _mint_tenant_session(hub, "alice", "tA", rights=("ipam",))
    r = c.post("/api/help/ask", json={"question": "list all spokes"},
               cookies={"lm_session": tok})
    assert r.status_code == 409
    assert c.get("/api/help/available",
                 cookies={"lm_session": tok}).status_code == 200
    admin_tok = _mint_session(hub, "admin")
    r = c.post("/api/help/ask", json={"question": "list all spokes"},
               cookies={"lm_session": admin_tok})
    assert r.status_code == 409


def test_help_ask_still_requires_a_session(tmp_path):
    """Authed-READ is not anonymous: no session cookie is still rejected."""
    c, hub = _build({}, tmp_path)
    r = c.post("/api/help/ask", json={"question": "list all spokes"})
    assert r.status_code in (401, 403)


# ── 10. NetBox cross-tenant mutation ownership check ──────────────────────────

def _seed_nb_devices(hub, tid, rows):
    """Put ``rows`` in the hub data cache as tenant ``tid``'s NetBox device
    list (same namespace/key the route's ownership guard reads)."""
    import time as _t
    from routes.netbox import nb_cache_job
    job = nb_cache_job(hub, "netbox_devices", api_mod.netbox_tenant_scope(hub, tid))
    hub.warm_cache.setdefault(job.ns, {})[job.key] = {
        "data": rows, "fetched_at": _t.time(), "tenants": list(job.tenants)}

def test_netbox_delete_not_owned_by_tenant_denied(tmp_path):
    # Seed tenant tA's device cache with device 5 only. A non-admin ipam user
    # scoped to tA may NOT delete device 999 (another tenant's, by ID enum) —
    # fail-closed 403.
    c, hub = _build({}, tmp_path)
    _seed_nb_devices(hub, "tA", [{"id": 5}])
    tok = _mint_tenant_session(hub, "alice", "tA", rights=("ipam", "edit"))
    r = c.delete("/api/netbox/devices/999", cookies={"lm_session": tok})
    assert r.status_code == 403


def test_netbox_delete_owned_by_tenant_passes_gate(tmp_path):
    # Device 5 IS in alice's tenant cache → ownership passes; the handler then
    # proceeds (fake request_response returns SUCCESS) → 200, not the 403 gate.
    c, hub = _build({}, tmp_path)
    _seed_nb_devices(hub, "tA", [{"id": 5}])
    tok = _mint_tenant_session(hub, "alice", "tA", rights=("ipam", "edit"))
    r = c.delete("/api/netbox/devices/5", cookies={"lm_session": tok})
    assert r.status_code == 200


def test_netbox_delete_admin_bypasses_ownership(tmp_path):
    # Admin may delete any device regardless of cache; ownership check returns
    # None for admin. The handler proceeds (fake SUCCESS) → 200, not 403.
    c, hub = _build({}, tmp_path)
    admin_tok = _mint_session(hub, "admin")
    r = c.delete("/api/netbox/devices/999", cookies={"lm_session": admin_tok})
    assert r.status_code == 200

# ── 9. H1: 5xx internal-exception detail scrubbing ───────────────────────────
# Routes raise HTTPException(500, detail=str(e)) in their except-Exception
# blocks. A non-Global caller must NOT see the raw internal exception text
# (paths, SQL/spoke error strings, stack fingerprints) — they get a generic
# "Internal server error" + a ref id; a Global admin retains the real detail
# for ops debugging. Authored 4xx messages pass through unscrubbed.

_INTERNAL_SECRET = "internal leak: /opt/lm/.env Fernet key path (psycopg2 OperationalError)"

def _build_with_error_routes(users=None, tmp_path=None):
    """Real create_app stack + two public test routes: one that 500s with an
    internal-looking detail, one that 400s with an authored message. Both are
    outside the gated prefixes so any session (or none) can reach them. They
    are inserted at the FRONT of the router so the ``/{full_path:path}``
    catch-all (serve_ui) does not shadow them."""
    c, hub = _build(users, tmp_path)
    app = c.app

    @app.get("/__test_500__")
    async def _boom():
        raise HTTPException(status_code=500, detail=_INTERNAL_SECRET)

    @app.get("/__test_400__")
    async def _bad():
        raise HTTPException(status_code=400, detail="Missing tenant_id")

    # Move the two just-added routes to the front so they match before the
    # /{full_path:path} UI catch-all registered inside create_app.
    routes = app.router.routes
    for _ in range(2):
        routes.insert(0, routes.pop())

    return c, hub


def test_5xx_detail_scrubbed_for_plain_user(tmp_path):
    c, hub = _build_with_error_routes({}, tmp_path)
    tok = _mint_tenant_session(hub, "op", "acme", rights=("ipam",))
    r = c.get("/__test_500__", cookies={"lm_session": tok})
    assert r.status_code == 500
    body = r.json()
    assert body["detail"] == "Internal server error"
    assert "ref" in body and body["ref"]
    # The raw internal text must not reach the client.
    assert _INTERNAL_SECRET not in r.text
    assert "Fernet" not in r.text


def test_5xx_detail_scrubbed_for_tenant_admin(tmp_path):
    c, hub = _build_with_error_routes({}, tmp_path)
    tok = _mint_tenant_admin_session(hub, "tadm", ["acme"])
    r = c.get("/__test_500__", cookies={"lm_session": tok})
    assert r.status_code == 500
    assert r.json()["detail"] == "Internal server error"
    assert _INTERNAL_SECRET not in r.text


def test_5xx_detail_preserved_for_global_admin(tmp_path):
    c, hub = _build_with_error_routes({}, tmp_path)
    tok = _mint_session(hub, "root")  # Global admin
    r = c.get("/__test_500__", cookies={"lm_session": tok})
    assert r.status_code == 500
    # Global admin sees the real detail (ops debugging), no ref substitution.
    assert r.json()["detail"] == _INTERNAL_SECRET


def test_5xx_detail_scrubbed_for_anonymous(tmp_path):
    # An anonymous caller (no session) is non-admin → scrubbed.
    c, hub = _build_with_error_routes({}, tmp_path)
    r = c.get("/__test_500__")
    assert r.status_code == 500
    assert r.json()["detail"] == "Internal server error"
    assert _INTERNAL_SECRET not in r.text


def test_4xx_authored_detail_preserved_for_non_admin(tmp_path):
    # A 400 with an authored validation message is NOT scrubbed — only 5xx is.
    c, hub = _build_with_error_routes({}, tmp_path)
    tok = _mint_tenant_session(hub, "op", "acme", rights=("ipam",))
    r = c.get("/__test_400__", cookies={"lm_session": tok})
    assert r.status_code == 400
    assert r.json()["detail"] == "Missing tenant_id"


def test_4xx_authored_detail_preserved_for_anonymous(tmp_path):
    c, hub = _build_with_error_routes({}, tmp_path)
    r = c.get("/__test_400__")
    assert r.status_code == 400
    assert r.json()["detail"] == "Missing tenant_id"


def test_5xx_scrub_ref_unique_and_logged(tmp_path, caplog):
    import logging
    c, hub = _build_with_error_routes({}, tmp_path)
    tok = _mint_tenant_admin_session(hub, "tadm", ["acme"])
    with caplog.at_level(logging.WARNING, logger="uvicorn.error"):
        r1 = c.get("/__test_500__", cookies={"lm_session": tok})
        r2 = c.get("/__test_500__", cookies={"lm_session": tok})
    assert r1.status_code == r2.status_code == 500
    ref1, ref2 = r1.json()["ref"], r2.json()["ref"]
    # Each 5xx gets a fresh ref id for operator correlation.
    assert ref1 and ref2 and ref1 != ref2
    # The real detail is logged server-side (with the ref) but not returned.
    log_text = caplog.text
    assert ref1 in log_text
    assert _INTERNAL_SECRET in log_text


# ── 10. L3: /api/agents roster is Global-Admin-only ─────────────────────────
# The fleet roster (all connected agents + roles, tenant-agnostic) was
# auth-only — any authenticated user could enumerate the whole fleet. Now
# admin-gated (fleet stays Global-only per the RBAC invariant).

def test_agents_roster_403_for_plain_user(tmp_path):
    c, hub = _build({}, tmp_path)
    hub.spoke_module_types = {"agent-1": "agent", "dns-1": "dns"}
    hub.active_connections = {"agent-1", "dns-1"}
    tok = _mint_tenant_session(hub, "op", "acme", rights=("ipam",))
    r = c.get("/api/agents", cookies={"lm_session": tok})
    assert r.status_code == 403


def test_agents_roster_403_for_tenant_admin(tmp_path):
    c, hub = _build({}, tmp_path)
    hub.spoke_module_types = {"agent-1": "agent"}
    hub.active_connections = {"agent-1"}
    tok = _mint_tenant_admin_session(hub, "tadm", ["acme"])
    r = c.get("/api/agents", cookies={"lm_session": tok})
    assert r.status_code == 403


def test_agents_roster_401_anonymous(tmp_path):
    c, hub = _build({}, tmp_path)
    hub.spoke_module_types = {"agent-1": "agent"}
    hub.active_connections = {"agent-1"}
    r = c.get("/api/agents")
    assert r.status_code == 401  # /api/ is auth-gated before the admin gate


def test_agents_roster_ok_for_global_admin(tmp_path):
    c, hub = _build({}, tmp_path)
    hub.spoke_module_types = {"agent-1": "agent", "dns-1": "dns"}
    hub.active_connections = {"agent-1", "dns-1"}
    tok = _mint_session(hub, "root")
    r = c.get("/api/agents", cookies={"lm_session": tok})
    assert r.status_code == 200
    ids = {a["spoke_id"] for a in r.json()["agents"]}
    # Only agent-typed + connected entries appear.
    assert ids == {"agent-1"}


# ── 11. M2: DHCP subnets + reservations are tenant-filtered ──────────────────
# /api/dhcp/leases + /api/dns/records were already subnet-filtered, but
# /api/dhcp/subnets and /api/dhcp/reservations were unfiltered relays → a
# non-admin could read every tenant's subnets (CIDR) and reservations
# (hostname/MAC/IP — tenant-identifying). Now filtered the same way (the dhcp
# subnet-filter module is ON by default).

class _DhcpHub(_FakeHub):
    """FakeHub with a connected DHCP spoke returning a mixed-tenant set of
    subnets + reservations so the filter can be seen dropping the off-tenant
    ones."""
    def __init__(self, data_dir, system_state=None):
        super().__init__(data_dir, system_state)
        self._spokes_by_type = {"ipam": "ipam-spoke", "dhcp": "dhcp-spoke"}
        # acme owns 10.20.0.0/16; other-tenant owns 192.168.5.0/24.
        self._subnets = [
            {"id": 1, "subnet": "10.20.0.0/24", "pools": []},      # acme
            {"id": 2, "subnet": "192.168.5.0/24", "pools": []},     # other
        ]
        self._reservations = [
            {"ip": "10.20.0.10", "mac": "aa:aa:aa:aa:aa:aa", "hostname": "acme-host", "subnet": "10.20.0.0/24"},
            {"ip": "192.168.5.10", "mac": "bb:bb:bb:bb:bb:bb", "hostname": "other-host", "subnet": "192.168.5.0/24"},
        ]

    # Once a tenant is in scope the route resolves the spoke tenant-aware
    # (dedicated per-tenant Kea) or via the shared path. This fake models the
    # common deployment the DHCP resolver's docstring calls out: ONE shared Kea
    # for the whole hub, where record-level subnet filtering -- what these
    # tests actually cover -- IS the tenant isolation. So both resolvers return
    # the single dhcp spoke.
    def get_dhcp_spoke_for_tenant(self, tenant_id=None):
        return self._spokes_by_type.get("dhcp")

    def get_dhcp_spoke_for_shared(self):
        return self._spokes_by_type.get("dhcp")

    async def request_response(self, spoke_id, cmd, data, timeout=30.0):
        if cmd == "DHCP_LIST_SUBNETS":            return {"payload": {"data": {"status": "SUCCESS", "subnets": self._subnets}}}
        if cmd == "DHCP_LIST_RES":
            return {"payload": {"data": {"status": "SUCCESS", "reservations": self._reservations}}}
        return await super().request_response(spoke_id, cmd, data, timeout)


def _build_dhcp(monkeypatch, tmp_path, prefixes_for="acme", prefixes=("10.20.0.0/16",)):
    # Bypass the NetBox prefix round-trip: hand resolve_prefixes a fixed list
    # so the filter has tenant prefixes to match against.
    async def _fake_fetch(hub, tenant_id):
        if tenant_id == prefixes_for:
            return list(prefixes)
        return []
    monkeypatch.setattr(access_mod, "fetch_tenant_prefixes", _fake_fetch)
    hub = _DhcpHub(tmp_path, {"users": {}})
    _ensure_loop()
    app = api_mod.create_app(hub)
    return TestClient(app), hub


def test_dhcp_subnets_filtered_for_non_admin(monkeypatch, tmp_path):
    c, hub = _build_dhcp(monkeypatch, tmp_path)
    tok = _mint_tenant_session(hub, "op", "acme", rights=("dhcp",))
    r = c.get("/api/dhcp/subnets", cookies={"lm_session": tok})
    assert r.status_code == 200
    subnets = r.json()["subnets"]
    cidrs = {s["subnet"] for s in subnets}
    assert cidrs == {"10.20.0.0/24"}  # other-tenant 192.168.5.0/24 dropped


def test_dhcp_reservations_filtered_for_non_admin(monkeypatch, tmp_path):
    c, hub = _build_dhcp(monkeypatch, tmp_path)
    tok = _mint_tenant_session(hub, "op", "acme", rights=("dhcp",))
    r = c.get("/api/dhcp/reservations", cookies={"lm_session": tok})
    assert r.status_code == 200
    reservations = r.json()["reservations"]
    ips = {x["ip"] for x in reservations}
    assert ips == {"10.20.0.10"}  # other-tenant 192.168.5.10 dropped
    # Tenant-identifying data (hostname) for the other tenant is withheld.
    assert "other-host" not in r.text


def test_dhcp_subnets_unfiltered_for_global_admin(monkeypatch, tmp_path):
    c, hub = _build_dhcp(monkeypatch, tmp_path)
    tok = _mint_session(hub, "root")
    r = c.get("/api/dhcp/subnets", cookies={"lm_session": tok})
    assert r.status_code == 200
    cidrs = {s["subnet"] for s in r.json()["subnets"]}
    assert cidrs == {"10.20.0.0/24", "192.168.5.0/24"}  # admin sees all


def test_dhcp_reservations_unfiltered_for_global_admin(monkeypatch, tmp_path):
    c, hub = _build_dhcp(monkeypatch, tmp_path)
    tok = _mint_session(hub, "root")
    r = c.get("/api/dhcp/reservations", cookies={"lm_session": tok})
    assert r.status_code == 200
    ips = {x["ip"] for x in r.json()["reservations"]}
    assert ips == {"10.20.0.10", "192.168.5.10"}


def test_dhcp_subnets_empty_for_non_admin_with_no_prefixes(monkeypatch, tmp_path):
    # A non-admin whose tenant has NO NetBox prefixes → resolve_prefixes [] →
    # filter_session FAILS CLOSED (empty result). A tenantless non-admin (no
    # tenant_id) → filter_session returns [] at the earlier tenant-id check.
    # This test covers the tenantless path: an op with no tenant_id gets
    # nothing, not the fleet.
    c, hub = _build_dhcp(monkeypatch, tmp_path)
    user_data = {"user_id": "lost", "auth_type": "local",
                 "permissions": {"dhcp": True},
                 "tenants": [], "tenant_id": None, "protected": False}
    tok = api_mod._record_session(hub, user_data)
    r = c.get("/api/dhcp/subnets", cookies={"lm_session": tok})
    assert r.status_code == 200
    # filter_session returns {} for a dict body when the caller has no tenant
    # → the whole fleet is withheld (no 'subnets' key, not the unfiltered set).
    assert r.json() == {}


def test_status_heartbeat_refreshes_last_seen(monkeypatch, tmp_path):
    """INVARIANT (auto-update idle-guard): an authenticated /status heartbeat
    refreshes the session's last_seen, so a user merely WATCHING dashboards (the
    WebUI polls ONLY /status) stays counted by _active_user_count() and the
    auto-update DEFERS instead of restarting under them. Regression guard for the
    api.py /status short-circuit — if the last_seen touch is dropped, the count
    ages to 0 and _gate_allows_restart_now would let the watchdog restart a
    logged-in user mid-session."""
    monkeypatch.setenv("LM_SESSION_IDLE_TIMEOUT_S", "86400")  # keep the aged session valid
    users = {"admin": _admin_user()}
    c, hub = _build(users, tmp_path)
    aged = time.time() - 350.0  # >300s → aged out of the 300s active-user window
    token = _mint_session(hub, "admin", last_seen=aged)
    assert api_mod._active_user_count() == 0  # aged out BEFORE the heartbeat
    # The last_seen touch is in the auth middleware, BEFORE the /status handler
    # runs — so it fires regardless of the handler's status code (the FakeHub's
    # /status returns 503 for reasons unrelated to this guard).
    c.get("/status", cookies={"lm_session": token})
    # the heartbeat must bump last_seen back to ~now → the session counts again
    assert api_mod._sessions[token]["last_seen"] > aged
    assert api_mod._active_user_count() == 1


# ── Read-only (probe) accounts ───────────────────────────────────────────────

_RO_PERMS = {"role": "admin", "admin": True, "read_only": True}


def test_read_only_admin_can_read_admin_views(tmp_path):
    c, hub = _build(tmp_path=tmp_path)
    token = _mint_session(hub, uid="probe", perms=_RO_PERMS)
    r = c.get("/admin/sessions", cookies={"lm_session": token})
    assert r.status_code == 200


def test_read_only_writes_rejected_and_logged(tmp_path, caplog):
    c, hub = _build(tmp_path=tmp_path)
    token = _mint_session(hub, uid="probe", perms=_RO_PERMS)
    other = _mint_session(hub, uid="admin")
    sid = api_mod._sessions[other]["sid"]
    with caplog.at_level("WARNING"):
        r = c.delete(f"/admin/sessions/{sid}", cookies={"lm_session": token})
        r2 = c.post("/setup/users", json={"user_id": "x"}, cookies={"lm_session": token})
    assert r.status_code == 403 and r2.status_code == 403
    assert other in api_mod._sessions
    assert "probe" not in hub.state.system_state.get("users", {})
    assert "[read-only] BLOCKED user=probe DELETE" in caplog.text


def test_read_only_can_log_out(tmp_path):
    c, hub = _build(tmp_path=tmp_path)
    token = _mint_session(hub, uid="probe", perms=_RO_PERMS)
    r = c.post("/auth/logout", cookies={"lm_session": token})
    assert r.status_code == 200
    assert token not in api_mod._sessions


def test_read_only_flag_survives_login(tmp_path):
    user = _admin_user(password="probe-pw-1234")
    user["permissions"]["read_only"] = True
    c, hub = _build(users={"probe": user}, tmp_path=tmp_path)
    r = c.post("/auth/login", json={"username": "probe", "password": "probe-pw-1234"})
    assert r.status_code == 200 and r.json()["permissions"]["read_only"] is True


def test_protect_mode_sheds_sim_api_but_not_sim_static_assets():
    client, hub = _build()
    client.app.state.hub = hub
    hub._protect_mode = True
    assert client.get("/sim/api/aggregate/clients").status_code == 503
    assert client.get("/sim-views.js").status_code != 503
