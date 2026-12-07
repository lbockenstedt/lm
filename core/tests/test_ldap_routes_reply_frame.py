"""``routes/ldap.py`` must read the spoke's result from inside the reply frame.

``hub.request_response`` returns the whole reply frame
(``{"header", "payload": {"type": "COMMAND_RESULT", "data": <spoke result>}}``).
The routes used to check ``status``/``data`` only at the top level, so on the
live hub the Directory list showed "no users" for a tenant that had one (the
frame itself was returned as the list) and a failed write showed "created".
"""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from routes import ldap as ldap_routes  # noqa: E402


def _frame(result):
    return {"correlation_id": "c1", "header": {"sender_id": "dir-spoke"},
            "payload": {"type": "COMMAND_RESULT", "data": result}}


class _FakeHub:
    def __init__(self, replies):
        self.replies = replies  # cmd -> spoke result
        self.state = SimpleNamespace(get_tenant=lambda tid: {"netbox_tenant_slug": tid})
        self.warm_cache = {}

    def get_directory_spoke_for_tenant(self, tid):
        return "dir-spoke"

    async def request_response(self, spoke_id, cmd, data, timeout=None):
        return _frame(self.replies[cmd])

    async def cache_read(self, ns, key, fetch, tenants=None, lane=None):
        return await fetch()

    def cache_annotate(self, data, ns, key):
        return data


def _client(replies):
    app = FastAPI()
    admin = {"user": {"permissions": {"admin": True}}}
    ldap_routes.register(app, _FakeHub(replies), SimpleNamespace(_session_user=lambda r: admin))
    return TestClient(app)


def test_user_list_is_unwrapped_from_the_reply_frame():
    users = [{"username": "test-account", "first_name": "Lance"}]
    c = _client({"LDAP_LIST_USERS": {"status": "SUCCESS", "data": users}})
    r = c.get("/api/ldap/users?tenant=lrb")
    assert r.status_code == 200
    assert r.json() == users


def test_create_returns_the_spoke_result():
    c = _client({"LDAP_CREATE_USER": {"status": "SUCCESS", "dn": "uid=a,ou=users,ou=lrb",
                                      "password": "pw"}})
    r = c.post("/api/ldap/users", json={"tenant_id": "lrb", "uid": "a"})
    assert r.status_code == 200
    assert r.json()["password"] == "pw"


def test_spoke_error_inside_the_frame_is_a_502():
    c = _client({"LDAP_CREATE_USER": {"status": "ERROR", "message": "SERVER_DOWN"},
                 "LDAP_LIST_USERS": {"status": "ERROR", "message": "SERVER_DOWN"}})
    r = c.post("/api/ldap/users", json={"tenant_id": "lrb", "uid": "a"})
    assert r.status_code == 502
    assert "SERVER_DOWN" in r.json()["detail"]
    assert c.get("/api/ldap/users?tenant=lrb").status_code == 502


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,command", [
    ("DELETE", "/api/ldap/users", "LDAP_DELETE_USER"),
    ("POST", "/api/ldap/users/password", "LDAP_SET_PASSWORD"),
])
@pytest.mark.parametrize("fail_write", [False, True])
async def test_identity_write_requires_durable_revocation(
        tmp_path, monkeypatch, method, path, command, fail_write):
    """Do not change the directory if the user's tokens cannot be revoked."""
    import httpx
    import api_token_store
    import api_tokens

    hub = _FakeHub({command: {"status": "SUCCESS"}})
    hub.state.data_dir = str(tmp_path)
    hub.state.system_state = {}
    sent = []
    relay = hub.request_response

    async def record_relay(spoke_id, cmd, data, timeout=None):
        sent.append(cmd)
        return await relay(spoke_id, cmd, data, timeout=timeout)

    hub.request_response = record_relay
    app = FastAPI()
    admin = {"user": {"permissions": {"admin": True}}}
    ldap_routes.register(app, hub, SimpleNamespace(_session_user=lambda r: admin))
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        token, _, _ = await api_tokens.issue_pair_durable(
            hub, lambda: ("alice", {"user_id": "alice"}))
        if fail_write:
            def reject_write(_path, _data):
                raise OSError("simulated disk failure")

            monkeypatch.setattr(api_token_store, "write_local", reject_write)
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            response = await client.request(
                method, path, json={"tenant_id": "lrb", "uid": "alice", "password": "new"})
        if fail_write:
            assert response.status_code == 500
            assert sent == []
        else:
            assert response.status_code == 200
            assert sent == [command]
            await api_tokens.start_durable(hub)
            assert api_tokens._hash(token) not in api_tokens._access
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_identity_write_rechecks_admin_after_waiting(tmp_path, monkeypatch):
    """A caller demoted while waiting cannot send a directory command."""
    import asyncio
    from contextlib import asynccontextmanager
    import httpx
    import api_tokens

    hub = _FakeHub({"LDAP_DELETE_USER": {"status": "SUCCESS"}})
    hub.state.data_dir = str(tmp_path)
    hub.state.system_state = {}
    sent = []

    async def record_relay(*args, **kwargs):
        sent.append(args)
        return _frame({"status": "SUCCESS"})

    hub.request_response = record_relay
    holder = {"session": {"user": {"permissions": {"admin": True}}}}
    app = FastAPI()
    ldap_routes.register(app, hub, SimpleNamespace(_session_user=lambda r: holder["session"]))
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    entered = asyncio.Event()
    original_guard = api_tokens.principal_change

    @asynccontextmanager
    async def observed_guard(*args, **kwargs):
        entered.set()
        async with original_guard(*args, **kwargs):
            yield

    monkeypatch.setattr(api_tokens, "principal_change", observed_guard)
    try:
        await api_tokens.start_durable(hub)
        await api_tokens._identity_lock.acquire()
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            request = asyncio.create_task(client.request(
                "DELETE", "/api/ldap/users", json={"tenant_id": "lrb", "uid": "alice"}))
            await asyncio.wait_for(entered.wait(), 2)
            holder["session"] = {"user": {"tenants": ["lrb"], "permissions": {"ldap": True}}}
            api_tokens._identity_lock.release()
            response = await request
        assert response.status_code == 403
        assert sent == []
    finally:
        if api_tokens._identity_lock.locked():
            api_tokens._identity_lock.release()
        api_tokens._access.clear()
        api_tokens._refresh.clear()
