"""Exercise account-removal safety against encrypted fake vaults and a mock vendor."""
import time
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import account_compliance as accounts
import cred_vault
import httpx
import pytest
import pytest_asyncio
from _fakes import FakeHub
from fastapi import FastAPI, HTTPException
from routes.compliance import register

NOW = int(time.time())
ADMIN, OLD, ACTIVE = (str(uuid.uuid4()) for _ in range(3))


def member(identifier, age=91, username=None):
    """Create timezone-aware vendor evidence without real identities."""
    return {"id": identifier, "username": username or identifier[:8] + "@example.invalid",
            "lastLogin": datetime.fromtimestamp(NOW - age * accounts.DAY, UTC).isoformat()}


@pytest_asyncio.fixture
async def env(tmp_path, monkeypatch):
    """Use only temporary state, encrypted fake credentials and a mock HTTP transport."""
    monkeypatch.setattr(accounts.time, "time", lambda: NOW)
    hub = FakeHub()
    hub.state.data_dir = str(tmp_path)
    hub.state.tenant_state["tenants"] = {"t1": {"name": "One"}, "t2": {"name": "Two"}}
    for tenant in ("t1", "t2"):
        await cred_vault.set_bucket_psk(hub, tenant, tenant + "-test-psk")
        await cred_vault.put_secret(hub, tenant, "identity", {"access_token": "opaque-test-token"},
                                    mode="hub", psk=tenant + "-test-psk")
    users = {u["id"]: u for u in (member(ADMIN), member(OLD), member(ACTIVE, 1))}
    calls = []

    def transport(request):
        """Serve a complete vendor list and verifiable membership removals."""
        calls.append(request)
        identifier = request.url.path.rsplit("/", 1)[-1]
        if identifier == "users":
            offset = int(request.url.params["offset"])
            items = list(users.values())[offset * 600:(offset + 1) * 600]
            return httpx.Response(200, json={"offset": offset, "count": len(items),
                                             "total": len(users), "items": items})
        if request.method == "DELETE":
            users.pop(identifier, None)
            return httpx.Response(204)
        return httpx.Response(200, json=users[identifier]) if identifier in users else httpx.Response(404)

    async def no_wait(*args):
        """Remove wall-clock waits while preserving exact request-order assertions."""
    monkeypatch.setattr(accounts.asyncio, "sleep", no_wait)
    service = accounts.AccountCompliance(hub, client_factory=lambda **kw: httpx.AsyncClient(
        transport=httpx.MockTransport(transport), **kw))
    service.throttle = no_wait
    hub.account_compliance = service
    identifier = await service.add("t1", "Workspace", {"bucket": "t1", "name": "identity"})
    yield SimpleNamespace(hub=hub, service=service, identifier=identifier, users=users,
                          calls=calls, transport=transport)
    await service.close()


async def approve(env):
    """Collect complete evidence and explicitly protect the essential administrator."""
    await env.service.audit("t1", env.identifier)
    await env.service.set_policy("t1", env.identifier, {
        "period_days": 90, "auto_purge": True, "protected_ids": [ADMIN],
        "confirm_workspace_removal": True})


@pytest.mark.asyncio
async def test_purge_keeps_vendor_failure_when_final_history_save_also_fails(env, monkeypatch):
    """Double failure preserves both sanitized causes and never retries the membership DELETE."""
    await approve(env)
    rejected = False
    original_save = env.hub.state.save_state_now

    def transport(request):
        """Reject the real guarded membership DELETE, retaining the existing read transport."""
        nonlocal rejected
        if request.method == "DELETE":
            rejected = True
            env.calls.append(request)
            return httpx.Response(403)
        return env.transport(request)

    async def save():
        """Allow durable intent, then fail only the final outcome write."""
        if rejected:
            raise OSError("synthetic storage failure")
        await original_save()

    env.service.client_factory = lambda **kw: httpx.AsyncClient(
        transport=httpx.MockTransport(transport), **kw)
    monkeypatch.setattr(env.hub.state, "save_state_now", save)
    with pytest.raises(HTTPException) as caught:
        await env.service.purge("t1", env.identifier, [OLD])
    assert caught.value.status_code == 502
    assert "HTTP 403" in caught.value.detail and "final outcome could not be saved" in caught.value.detail
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1


@pytest.mark.asyncio
async def test_successful_purge_does_not_inherit_an_unrelated_outer_exception(env, monkeypatch):
    """Final storage failure is not replaced by the caller's unrelated exception context."""
    await approve(env)
    original = env.hub.state.save_state_now

    async def save():
        """Allow pre-DELETE durability, fail only after the mock removes the account."""
        if OLD not in env.users:
            raise OSError("synthetic storage failure")
        await original()

    monkeypatch.setattr(env.hub.state, "save_state_now", save)
    try:
        raise ValueError("unrelated outer error")
    except ValueError:
        with pytest.raises(HTTPException) as caught:
            await env.service.purge("t1", env.identifier, [OLD])
    assert caught.value.status_code == 503
    assert "unrelated" not in caught.value.detail
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1


@pytest.mark.asyncio
async def test_cancelled_purge_retains_cancellation_when_final_save_fails(env, monkeypatch):
    """Cancellation remains cancellation even when final journal persistence is unavailable."""
    import asyncio
    await approve(env)
    cancelled = False
    original = env.hub.state.save_state_now

    def transport(request):
        """Interrupt only the destructive boundary in the fake vendor."""
        nonlocal cancelled
        if request.method == "DELETE":
            cancelled = True
            raise asyncio.CancelledError()
        return env.transport(request)

    async def save():
        """Fail final persistence only after the operation was interrupted."""
        if cancelled:
            raise OSError("synthetic storage failure")
        await original()

    env.service.client_factory = lambda **kw: httpx.AsyncClient(
        transport=httpx.MockTransport(transport), **kw)
    monkeypatch.setattr(env.hub.state, "save_state_now", save)
    with pytest.raises(asyncio.CancelledError):
        await env.service.purge("t1", env.identifier, [OLD])
    assert cancelled and OLD in env.users


@pytest.mark.asyncio
@pytest.mark.parametrize("compact", [False, True])
async def test_workspace_oauth_mints_token_before_identity_audit(env, compact):
    """Exercise the actual OAuth helper with a vaulted UI-shaped client, never a stubbed token method."""
    from urllib.parse import parse_qs
    workspace, client_id = str(uuid.uuid4()), str(uuid.uuid4())
    credential = {"client_id": client_id, "client_secret": "fake-greenlake-secret",
                  "workspace_id": workspace.replace("-", "") if compact else workspace}
    await cred_vault.put_secret(env.hub, "t1", "identity", credential,
                                mode="hub", sec_type="login", psk="t1-test-psk")
    def transport(request):
        """Verify the fixed workspace token URL and the separate bearer-authenticated identity request."""
        if request.method == "POST":
            env.calls.append(request)
            assert str(request.url) == (
                f"https://global.api.greenlake.hpe.com/authorization/v2/oauth2/{uuid.UUID(workspace).hex}/token")
            assert parse_qs(request.content.decode()) == {
                "grant_type": ["client_credentials"], "client_id": [client_id],
                "client_secret": ["fake-greenlake-secret"],
            }
            return httpx.Response(200, json={"access_token": "minted-test-token", "expires_in": 900})
        assert request.headers["Authorization"] == "Bearer minted-test-token"
        return env.transport(request)
    env.service.client_factory = lambda **kw: httpx.AsyncClient(
        transport=httpx.MockTransport(transport), **kw)
    await env.service.audit("t1", env.identifier)
    report = env.service.report("t1")
    assert len(report["instances"][0]["users"]) == 3
    assert [r.method for r in env.calls] == ["POST", "GET"]
    assert "fake-greenlake-secret" not in str(report)
    assert "minted-test-token" not in str(report)


@pytest.mark.asyncio
async def test_oauth_endpoint_401_is_distinct_and_secret_free(env):
    """Token-exchange rejection gives actionable sanitized diagnostics and never queries users."""
    await cred_vault.put_secret(env.hub, "t1", "identity", {
        "client_id": str(uuid.uuid4()), "client_secret": "fake-secret", "workspace_id": str(uuid.uuid4()),
    }, mode="hub", psk="t1-test-psk")
    def transport(request):
        """Reject the fake client without leaking its vendor response body."""
        env.calls.append(request)
        return httpx.Response(401, json={"error": "private-vendor-response"})
    env.service.client_factory = lambda **kw: httpx.AsyncClient(
        transport=httpx.MockTransport(transport), **kw)
    with pytest.raises(HTTPException) as caught:
        await env.service.audit("t1", env.identifier)
    assert caught.value.status_code == 502
    assert "OAuth token exchange failed (HTTP 401)" in caught.value.detail
    assert "private-vendor-response" not in caught.value.detail
    assert [r.method for r in env.calls] == ["POST"]
    assert "HTTP 401" in env.service.report("t1")["instances"][0]["error"]


@pytest.mark.asyncio
async def test_bearer_401_explains_client_id_is_not_a_token(env):
    """A rejected single-field credential fails closed and explains the OAuth credential distinction."""
    def transport(request):
        """Return only a mock authentication failure, never a real vendor response."""
        env.calls.append(request)
        return httpx.Response(401, json={"error": "private-vendor-response"})
    env.service.client_factory = lambda **kw: httpx.AsyncClient(
        transport=httpx.MockTransport(transport), **kw)
    with pytest.raises(HTTPException) as caught:
        await env.service.audit("t1", env.identifier)
    assert caught.value.status_code == 502
    assert "client ID alone is not a bearer token" in caught.value.detail
    assert "private-vendor-response" not in caught.value.detail
    assert [r.method for r in env.calls] == ["GET"]
    assert not env.service.instance("t1", env.identifier)["auto_purge"]


@pytest.mark.parametrize("value", [None, "", 123, "not-a-date", "2026-01-01T00:00:00",
                                   "9999-01-01T00:00:00Z"])
def test_unknown_dates_never_become_inactive(value):
    """Missing, malformed, naive and future login values fail closed."""
    assert accounts.user_status({"id": OLD, "username": "old", "lastLogin": value},
                                {"protected": [], "period_days": 90}, NOW) == "unknown"


def test_exact_boundary_and_identity_protections():
    """The exact 90-day boundary applies, but either stable ID or name protects."""
    instance = {"protected": [], "period_days": 90}
    assert accounts.user_status(member(OLD, 90), instance, NOW) == "inactive"
    assert accounts.user_status(member(OLD, 89), instance, NOW) == "active"
    instance["protected"] = [{"id": OLD, "username": "protected@example.invalid"}]
    assert accounts.user_status(member(OLD, username="renamed"), instance, NOW) == "protected"
    assert accounts.user_status(member(ACTIVE, username="PROTECTED@example.invalid"), instance, NOW) == "protected"


@pytest.mark.asyncio
async def test_default_audit_only_then_verified_named_removal(env):
    """Audits never delete; an approved named batch is freshly checked and verified."""
    await env.service.audit("t1", env.identifier)
    assert not any(r.method == "DELETE" for r in env.calls)
    assert env.service.report("t1")["instances"][0]["counts"] == {
        "active": 1, "inactive": 2, "protected": 0, "unknown": 0}
    with pytest.raises(HTTPException):
        await env.service.purge("t1", env.identifier, [OLD])
    await env.service.set_policy("t1", env.identifier, {
        "period_days": 90, "auto_purge": True, "protected_ids": [ADMIN], "confirm_workspace_removal": True})
    actions = await env.service.purge("t1", env.identifier, [OLD])
    assert actions[0]["outcome"] == "removed"
    assert [r.method for r in env.calls if r.url.path.endswith(OLD)] == ["GET", "DELETE", "GET"]
    assert not any(r.url.path.endswith(ADMIN) and r.method == "DELETE" for r in env.calls)
    assert OLD not in {u["id"] for u in env.service.report("t1")["instances"][0]["users"]}
    assert "opaque-test-token" not in str(env.service.report("t1"))


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["login", "identity", "vault", "unknown"])
async def test_fresh_changes_prevent_deletion(env, change):
    """Neither stale eligibility, identity drift nor credential changes authorize removal."""
    await approve(env)
    if change == "login":
        env.users[OLD] = member(OLD, 1)
    elif change == "identity":
        env.users[OLD]["username"] = "different@example.invalid"
    elif change == "unknown":
        env.users[OLD]["lastLogin"] = None
    else:
        await cred_vault.put_secret(env.hub, "t1", "identity", {"access_token": "new-test-token"},
                                    mode="hub", psk="t1-test-psk")
    try:
        actions = await env.service.purge("t1", env.identifier, [OLD])
        assert actions[0]["outcome"] in ("no_longer_inactive", "identity_changed")
    except HTTPException as exc:
        assert change == "vault" and exc.status_code == 409
    assert not any(r.method == "DELETE" for r in env.calls)


@pytest.mark.asyncio
async def test_pending_delete_is_not_retried_and_unstarted_rows_are_distinct(env):
    """A timeout may have removed membership, so it must never trigger another DELETE."""
    await approve(env)
    def transport(request):
        """Fail exactly the destructive request without asserting a successful outcome."""
        if request.method == "DELETE":
            env.calls.append(request)
            raise httpx.ReadTimeout("private-vendor-details")
        return env.transport(request)
    env.service.client_factory = lambda **kw: httpx.AsyncClient(transport=httpx.MockTransport(transport), **kw)
    with pytest.raises(HTTPException) as caught:
        await env.service.purge("t1", env.identifier, [OLD])
    assert "private-vendor-details" not in str(caught.value.detail)
    assert env.service.report("t1")["instances"][0]["users"][1]["status"] == "unknown"
    with pytest.raises(HTTPException):
        await env.service.purge("t1", env.identifier, [OLD])
    assert sum(r.method == "DELETE" for r in env.calls) == 1


@pytest.mark.asyncio
async def test_persistence_failure_prevents_delete_and_policy_disable_needs_no_vault(env):
    """No irreversible call happens without durable intent; emergency disable stays available."""
    await approve(env)
    async def fail():
        """Simulate unavailable durable storage."""
        raise OSError("private-state")
    env.hub.state.save_state_now = fail
    with pytest.raises(HTTPException) as caught:
        await env.service.purge("t1", env.identifier, [OLD])
    assert caught.value.status_code == 503
    assert not any(r.method == "DELETE" for r in env.calls)
    env.hub.state.save_state_now = lambda: accounts.asyncio.sleep(0)
    await cred_vault.delete_secret(env.hub, "t1", "identity", psk="t1-test-psk")
    await env.service.set_policy("t1", env.identifier, {
        "period_days": 90, "protected_ids": [ADMIN], "auto_purge": False})
    assert not env.service.instance("t1", env.identifier)["auto_purge"]


@pytest.mark.asyncio
async def test_sibling_protection_and_other_tenant_isolation(env):
    """A protected identity is shared only across the same tenant's connections."""
    await approve(env)
    await cred_vault.put_secret(env.hub, "t1", "second", {"access_token": "second-test-token"},
                                mode="hub", psk="t1-test-psk")
    sibling = await env.service.add("t1", "Second", {"bucket": "t1", "name": "second"})
    await env.service.audit("t1", sibling)
    await env.service.set_policy("t1", sibling, {
        "period_days": 90, "protected_ids": [OLD], "auto_purge": False})
    with pytest.raises(HTTPException):
        await env.service.purge("t1", env.identifier, [OLD])
    assert env.service.report("t1")["instances"][0]["counts"]["protected"] == 2
    assert env.service.report("t2")["instances"] == []
    with pytest.raises(HTTPException) as caught:
        env.service.instance("t2", env.identifier)
    assert caught.value.status_code == 404


@pytest.mark.asyncio
async def test_late_tenant_warm_cache_and_readded_membership(env):
    """New tenants receive a writer; a later complete audit can show a re-added account."""
    await approve(env)
    await env.service.purge("t1", env.identifier, [OLD])
    env.users[OLD] = member(OLD, 1)
    env.service.cache["t1"][env.identifier]["attempted_at"] -= 301
    # A new audit timestamp must be later than the verified previous removal.
    env.service.instance("t1", env.identifier)["history"][0]["at"] -= 1
    await env.service.audit("t1", env.identifier)
    assert OLD in {u["id"] for u in env.service.report("t1")["instances"][0]["users"]}
    env.hub.state.tenant_state["tenants"]["t3"] = {"name": "Three"}
    await cred_vault.set_bucket_psk(env.hub, "t3", "three-test-psk")
    await cred_vault.put_secret(env.hub, "t3", "identity", {"access_token": "three-test-token"},
                                mode="hub", psk="three-test-psk")
    third = await env.service.add("t3", "Third", {"bucket": "t3", "name": "identity"})
    await env.service.audit("t3", third)
    await env.service.close()
    restarted = accounts.AccountCompliance(env.hub)
    assert len(restarted.report("t3")["instances"][0]["users"]) == 3
    await restarted.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("permissions,tenants,read,write", [
    ({"role": "tenant_admin"}, ["t1"], 200, 200),
    ({"role": "tenant_admin"}, ["t2"], 404, 404),
    ({"admin": True}, [], 200, 200),
    ({"role": "tenant_admin", "read_only": True}, ["t1"], 200, 403),
])
async def test_route_authorization_and_strict_input(env, permissions, tenants, read, write):
    """Even without middleware, cross-tenant and read-only account writes are rejected."""
    env.hub.state.system_state["active_tenant"] = "t1"
    app = FastAPI()
    register(app, env.hub, SimpleNamespace(_session_user=lambda r: {
        "user": {"permissions": permissions, "tenants": tenants}}))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/tenant/compliance/accounts?tenant=t1")
        assert response.status_code == read
        response = await client.post("/tenant/compliance/accounts/audit",
                                     json={"tenant": "t1", "instance_id": env.identifier})
        assert response.status_code == write
        if write == 200:
            assert response.headers["cache-control"] == "no-store"
            for bad in ({"tenant": "t1", "name": "bad", "vault_credential": {"bucket": "t2", "name": "identity"}},
                        {"tenant": "t1", "name": "bad", "vault_credential": {"bucket": "t1", "name": "identity"},
                         "access_token": "inline-test-token"}):
                assert (await client.post("/tenant/compliance/accounts/instances", json=bad)).status_code == 400
        response = await client.post("/tenant/compliance/accounts/instances/remove", json={
            "tenant": "t1", "instance_id": env.identifier, "instance_name": "Workspace", "confirm_remove": True})
        assert response.status_code == write
        if write == 200:
            assert response.json()["instances"] == []
            assert response.headers["cache-control"] == "no-store"


@pytest.mark.asyncio
async def test_global_admin_links_only_active_tenant_vault_credential(env):
    """A global admin without tenant memberships can link an active-tenant secret."""
    env.hub.state.system_state["active_tenant"] = "t1"
    await cred_vault.put_secret(env.hub, "t1", "second", {"access_token": "second-test-token"},
                                mode="hub", psk="t1-test-psk")
    app = FastAPI()
    register(app, env.hub, SimpleNamespace(_session_user=lambda r: {
        "user": {"permissions": {"admin": True}, "tenants": []}}))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/tenant/compliance/accounts/instances", json={
            "tenant": "t1", "name": "Another", "vault_credential": {"bucket": "t1", "name": "second"}})
        assert response.status_code == 200
        response = await client.post("/tenant/compliance/accounts/instances", json={
            "tenant": "t1", "name": "Foreign", "vault_credential": {"bucket": "t2", "name": "identity"}})
        assert response.status_code == 400


@pytest.mark.asyncio
async def test_global_admin_purge_records_its_role(env):
    """A real named removal records the initiating administrator's role."""
    await approve(env)
    env.hub.state.system_state["active_tenant"] = "t1"
    app = FastAPI()
    register(app, env.hub, SimpleNamespace(_session_user=lambda r: {
        "user": {"permissions": {"admin": True}, "tenants": []}}))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/tenant/compliance/accounts/purge", json={
            "tenant": "t1", "instance_id": env.identifier, "user_ids": [OLD]})
    assert response.status_code == 200
    assert response.json()["instances"][0]["history"][-1]["actor"] == "Global administrator"
    assert OLD not in env.users


@pytest.mark.asyncio
async def test_remove_instance_is_local_durable_and_can_be_readded(env):
    """Removal stops scheduled work, retains the secret and persists a cache without the old report."""
    await env.service.audit("t1", env.identifier)
    calls = len(env.calls)
    saved = []
    async def persist():
        """Capture the exact configuration submitted to durable storage."""
        saved.append(list(env.hub.state.system_state["global_config"][accounts.STORE]))
    env.hub.state.save_state_now = persist
    await env.service.remove_instance("t1", env.identifier, "Workspace", True)
    assert saved == [[]]
    assert env.service.report("t1")["instances"] == []
    assert env.identifier not in env.service.cache["t1"]
    await env.service.cycle()
    assert len(env.calls) == calls
    assert await cred_vault.automation_get(env.hub, "t1", "identity") == {"access_token": "opaque-test-token"}
    await env.service.close()
    restarted = accounts.AccountCompliance(env.hub)
    assert env.identifier not in restarted.cache["t1"]
    await restarted.close()
    new = await env.service.add("t1", "Workspace", {"bucket": "t1", "name": "identity"})
    assert new != env.identifier
    assert not env.service.instance("t1", new)["auto_purge"]


@pytest.mark.asyncio
@pytest.mark.parametrize("confirmed,name,status", [
    (False, "Workspace", 400), ("true", "Workspace", 400), (1, "Workspace", 400),
    (True, None, 400), (True, "Different", 409),
])
async def test_remove_requires_exact_name_and_boolean_confirmation(env, confirmed, name, status):
    """Coerced consent and stale names cannot remove local state."""
    with pytest.raises(HTTPException) as caught:
        await env.service.remove_instance("t1", env.identifier, name, confirmed)
    assert caught.value.status_code == status
    assert env.service.instance("t1", env.identifier)
    assert not env.calls


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["history", "credential_history"])
async def test_remove_cannot_discard_uncertain_vendor_history(env, field):
    """An uncertain account or credential deletion must retain its no-retry journal."""
    record = env.service.instance("t1", env.identifier)
    record[field] = [{"id": OLD, "username": "old", "outcome": "pending", "at": NOW, "actor": "test"}]
    with pytest.raises(HTTPException) as caught:
        await env.service.remove_instance("t1", env.identifier, "Workspace", True)
    assert caught.value.status_code == 409
    assert record[field][0]["outcome"] == "pending"
    assert env.service.instance("t1", env.identifier) is record
    assert not env.calls


@pytest.mark.asyncio
@pytest.mark.parametrize("field,protection", [
    ("protected", {"id": ADMIN, "username": "ADMIN@example.invalid"}),
    ("protected_credentials", {"id": ADMIN, "client_id": "test-client", "name": "test"}),
])
async def test_remove_preserves_sibling_protection_union(env, field, protection):
    """Removing the only source of a saved exemption requires it to be saved elsewhere first."""
    await cred_vault.put_secret(env.hub, "t1", "other", {"access_token": "other-test-token"},
                                mode="hub", psk="t1-test-psk")
    sibling = await env.service.add("t1", "Other", {"bucket": "t1", "name": "other"})
    env.service.instance("t1", env.identifier)[field] = [protection]
    with pytest.raises(HTTPException) as caught:
        await env.service.remove_instance("t1", env.identifier, "Workspace", True)
    assert caught.value.status_code == 409
    saved = dict(protection)
    if field == "protected":
        saved["username"] = saved["username"].lower()
    env.service.instance("t1", sibling)[field] = [saved]
    await env.service.remove_instance("t1", env.identifier, "Workspace", True)
    assert env.service.instance("t1", sibling)[field] == [saved]
    assert not env.calls


@pytest.mark.asyncio
async def test_remove_storage_failure_restores_record_and_cache(env):
    """A failed durable save cannot report a removed instance or discard its evidence."""
    await env.service.audit("t1", env.identifier)
    record = env.service.instance("t1", env.identifier)
    audit = env.service.cache["t1"][env.identifier]
    async def fail():
        """Fail storage without disclosing private state."""
        raise OSError("private-state")
    env.hub.state.save_state_now = fail
    with pytest.raises(HTTPException) as caught:
        await env.service.remove_instance("t1", env.identifier, "Workspace", True)
    assert caught.value.status_code == 503
    assert "private-state" not in str(caught.value.detail)
    assert env.service.instance("t1", env.identifier) is record
    assert env.service.cache["t1"][env.identifier] is audit


@pytest.mark.asyncio
async def test_remove_waits_for_inflight_work_and_rejects_foreign_ids(env):
    """Removal uses the same lock as audits/purges and does not allocate locks for foreign IDs."""
    import asyncio
    with pytest.raises(HTTPException) as caught:
        await env.service.remove_instance("t2", env.identifier, "Workspace", True)
    assert caught.value.status_code == 404
    assert not env.service.operations
    lock = env.service.operations.setdefault(env.identifier, asyncio.Lock())
    started = asyncio.Event()
    async def remove():
        """Notify the test before waiting on the already-held instance lock."""
        started.set()
        await env.service.remove_instance("t1", env.identifier, "Workspace", True)
    async with lock:
        task = asyncio.create_task(remove())
        await started.wait()
        assert not task.done()
        assert env.service.instance("t1", env.identifier)
    await task
    assert env.service.instances("t1") == []


@pytest.mark.asyncio
async def test_removed_instance_operation_lock_is_released(env):
    """Unused locks disappear without disturbing a live holder or queued audit."""
    import asyncio
    lock = env.service.operations.setdefault(env.identifier, asyncio.Lock())
    async with lock:
        removal = asyncio.create_task(env.service.remove_instance("t1", env.identifier, "Workspace", True))
        await asyncio.sleep(0)
        audit = asyncio.create_task(env.service.audit("t1", env.identifier))
        await asyncio.sleep(0)
        assert env.service.operations[env.identifier] is lock
    await removal
    with pytest.raises(HTTPException) as caught:
        await audit
    assert caught.value.status_code == 404
    assert not env.calls
    new = await env.service.add("t1", "Workspace", {"bucket": "t1", "name": "identity"})
    await env.service.remove_instance("t1", new, "Workspace", True)
    assert new not in env.service.operations


@pytest.mark.asyncio
@pytest.mark.parametrize("save_fails", [False, True])
async def test_renamed_sibling_keeps_historical_protection_on_removal(env, save_fails):
    """Transfer historical names only to an already protected stable identity, atomically."""
    await cred_vault.put_secret(env.hub, "t1", "other", {"access_token": "other-test-token"},
                                mode="hub", psk="t1-test-psk")
    sibling = await env.service.add("t1", "Other", {"bucket": "t1", "name": "other"})
    old = {"id": ADMIN, "username": "old-admin@example.invalid"}
    renamed = {"id": ADMIN, "username": "new-admin@example.invalid"}
    env.service.instance("t1", env.identifier)["protected"] = [old]
    remaining = env.service.instance("t1", sibling)
    remaining["protected"] = [renamed]
    if save_fails:
        async def fail():
            """Reject the durable transaction before any cached evidence is discarded."""
            raise OSError("disk failure")
        env.hub.state.save_state_now = fail
        with pytest.raises(HTTPException) as caught:
            await env.service.remove_instance("t1", env.identifier, "Workspace", True)
        assert caught.value.status_code == 503
        assert remaining["protected"] == [renamed]
        assert env.service.instance("t1", env.identifier)["protected"] == [old]
    else:
        await env.service.remove_instance("t1", env.identifier, "Workspace", True)
        assert remaining["protected"] == [renamed, old]
        assert accounts.protected({"id": str(uuid.uuid4()), "username": old["username"]},
                                  env.service.effective(remaining)["protected"])
        await env.service.set_policy("t1", sibling, {
            "period_days": 90, "auto_purge": False, "protected_ids": [ADMIN]})
        assert old in remaining["protected"] and renamed in remaining["protected"]
        await env.service.set_policy("t1", sibling, {
            "period_days": 90, "auto_purge": False, "protected_ids": []})
        assert remaining["protected"] == []
    assert not env.calls


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["duplicate", "total", "empty", "failed", "forbidden", "rate_limit"])
async def test_incomplete_or_failed_provider_list_cannot_authorize_purge(failure):
    """Pagination inconsistencies and vendor failures never create complete evidence."""
    async def throttle():
        """No wall-clock waits in this contract test."""
    def transport(request):
        """Supply malformed pages or explicit vendor failures."""
        if failure in ("forbidden", "rate_limit"):
            return httpx.Response(403 if failure == "forbidden" else 429)
        if failure == "failed":
            return httpx.Response(200, json={"result": "failed"})
        items = [member(OLD), member(OLD)] if failure == "duplicate" else [member(OLD)]
        total = 0 if failure == "total" else 2
        if failure == "empty":
            items = []
        return httpx.Response(200, json={"offset": 0, "count": len(items), "total": total, "items": items})
    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as client:
        with pytest.raises(HTTPException):
            await accounts.GreenLakeUsers({"access_token": "test-token"}, client, throttle).users()


@pytest.mark.asyncio
async def test_page_offsets_and_oauth_aliases_and_no_delete_retry():
    """Follow the documented page offset and never retry a destructive OAuth request."""
    offsets, methods = [], []
    async def throttle():
        """Avoid elapsed-time assertions."""
    def transport(request):
        """Return two consistent pages or an expired-token DELETE rejection."""
        methods.append(request.method)
        if request.method == "DELETE":
            return httpx.Response(401)
        offset = int(request.url.params["offset"])
        offsets.append(offset)
        return httpx.Response(200, json={"offset": offset, "count": 1, "total": 2,
                                         "items": [member(OLD if not offset else ACTIVE)]})
    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as client:
        provider = accounts.GreenLakeUsers({"api_key": "test-client", "api_secret": "test-secret",
                                            "workspace_id": str(uuid.uuid4())}, client, throttle)
        class OAuth:
            """Stub renewable authentication, not the identity API itself."""
            async def _ensure_token(self, client):
                """Return a non-secret fake token."""
                return "test-token"
        assert provider.oauth is not None
        provider.oauth = OAuth()
        assert len(await provider.users()) == 2 and offsets == [0, 1]
        with pytest.raises(HTTPException):
            await provider.remove(OLD)
        assert methods.count("DELETE") == 1


@pytest.mark.asyncio
async def test_changed_policy_before_delete_and_failed_pending_journal(env):
    """A policy change during GET or failure to persist the final intent prevents DELETE."""
    await approve(env)
    original = env.transport
    def transport(request):
        """Change policy immediately after eligibility was cached but before final removal."""
        if request.url.path.endswith(OLD):
            env.service.instance("t1", env.identifier)["generation"] += 1
        return original(request)
    env.service.client_factory = lambda **kw: httpx.AsyncClient(transport=httpx.MockTransport(transport), **kw)
    actions = await env.service.purge("t1", env.identifier, [OLD])
    assert actions[0]["outcome"] == "policy_changed"
    env.service.client_factory = lambda **kw: httpx.AsyncClient(transport=httpx.MockTransport(original), **kw)
    count = 0
    async def fail_pending():
        """The batch journal succeeds but the immediately pre-DELETE journal fails."""
        nonlocal count
        count += 1
        if count == 2:
            raise OSError("disk full")
    env.hub.state.save_state_now = fail_pending
    with pytest.raises(HTTPException):
        await env.service.purge("t1", env.identifier, [OLD])
    assert not any(r.method == "DELETE" for r in env.calls)


@pytest.mark.asyncio
async def test_stale_failed_and_pending_source_never_authorizes_removal(env):
    """Expired/failed evidence and asynchronous removals remain explicit Unknown states."""
    await approve(env)
    cache = env.service.cache["t1"][env.identifier]
    cache["fetched_at"] -= accounts.DAY + 1
    assert env.service.report("t1")["instances"][0]["counts"]["unknown"] == 2
    with pytest.raises(HTTPException):
        await env.service.purge("t1", env.identifier, [OLD])
    cache["fetched_at"] = NOW
    cache["error"] = "Collection failed"
    assert env.service.report("t1")["instances"][0]["counts"]["unknown"] == 2
    cache["error"] = ""
    original = env.transport
    def transport(request):
        """Accepted asynchronous deletion does not prove disappearance."""
        if request.method == "DELETE":
            env.calls.append(request)
            return httpx.Response(202, json={})
        return original(request)
    env.service.client_factory = lambda **kw: httpx.AsyncClient(transport=httpx.MockTransport(transport), **kw)
    assert (await env.service.purge("t1", env.identifier, [OLD]))[0]["outcome"] == "pending"
    assert sum(r.method == "DELETE" for r in env.calls) == 1
    env.users.pop(OLD)
    cache["attempted_at"] -= 301
    await env.service.audit("t1", env.identifier)
    assert env.service.instance("t1", env.identifier)["history"][-1]["outcome"] == "already_absent"


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["missing_protection", "missing_confirmation", "forged_protection",
                                   "old_audit", "invalid_period", "invalid_boolean"])
async def test_policy_prerequisites_fail_closed(env, change):
    """Only an explicit fresh, complete and protected policy can enable removal."""
    await env.service.audit("t1", env.identifier)
    body = {"period_days": 90, "auto_purge": True, "protected_ids": [ADMIN],
            "confirm_workspace_removal": True}
    if change == "missing_protection":
        body["protected_ids"] = []
    elif change == "missing_confirmation":
        body["confirm_workspace_removal"] = False
    elif change == "forged_protection":
        body["protected_ids"] = [str(uuid.uuid4())]
    elif change == "old_audit":
        env.service.cache["t1"][env.identifier]["fetched_at"] -= 301
    elif change == "invalid_period":
        body["period_days"] = True
    else:
        body["auto_purge"] = "true"
    with pytest.raises(HTTPException):
        await env.service.set_policy("t1", env.identifier, body)
    assert not env.service.instance("t1", env.identifier)["auto_purge"]
    assert not any(r.method == "DELETE" for r in env.calls)


@pytest.mark.asyncio
async def test_api_get_refreshes_once_and_same_timestamp_credential_change_blocks(env):
    """OAuth GET may refresh, while actual credential changes require reapproval even with identical metadata."""
    await approve(env)
    previous_revision = env.service.revision(env.service.instance("t1", env.identifier))
    previous_timestamp = cred_vault._meta(env.hub)["secrets"]["t1"]["identity"]["updated_at"]
    await cred_vault.put_secret(env.hub, "t1", "identity", {"access_token": "different-test-token"},
                                mode="hub", psk="t1-test-psk")
    cred_vault._meta(env.hub)["secrets"]["t1"]["identity"]["updated_at"] = previous_timestamp
    assert env.service.revision(env.service.instance("t1", env.identifier)) == previous_revision
    with pytest.raises(HTTPException):
        await env.service.purge("t1", env.identifier, [OLD])
    assert not any(r.method == "DELETE" for r in env.calls)
    requests, cleared = [], []
    class OAuth:
        """Minimal token-state contract for the single allowed GET refresh."""
        async def _ensure_token(self, client):
            """Return a fake bearer credential."""
            return "test-token"
        def _token_state(self):
            """Record invalidation without making real authorization requests."""
            class State:
                """Expose the exact clearing hook used by ArubaClient."""
                def clear(self):
                    """Record one expired-token invalidation."""
                    cleared.append(True)
            return State()
    def transport(request):
        """Reject the first GET then provide the same freshly read membership."""
        requests.append(request)
        return httpx.Response(401) if len(requests) == 1 else httpx.Response(200, json=member(OLD))
    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as client:
        provider = accounts.GreenLakeUsers({"access_token": "test-token"}, client, env.service.throttle)
        provider.oauth = OAuth()
        assert (await provider.get(OLD))["id"] == OLD
    assert len(requests) == 2 and len(cleared) == 1


@pytest.mark.asyncio
async def test_scheduled_cycle_removes_only_approved_unprotected_users(env):
    """Automatic processing is audit-only until the tenant explicitly approves its policy."""
    await env.service.cycle()
    assert not any(r.method == "DELETE" for r in env.calls)
    await env.service.set_policy("t1", env.identifier, {
        "period_days": 90, "auto_purge": True, "protected_ids": [ADMIN], "confirm_workspace_removal": True})
    await env.service.cycle()
    assert [r.url.path.rsplit("/", 1)[-1] for r in env.calls if r.method == "DELETE"] == [OLD]


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["audit", "purge"])
async def test_invalid_or_foreign_instances_cannot_allocate_operation_locks(env, method):
    """Rejected instance IDs cannot retain attacker-controlled keys in the hub's lock map."""
    for tenant, identifier in (("t1", str(uuid.uuid4())), ("t2", env.identifier)):
        with pytest.raises(HTTPException) as caught:
            args = [tenant, identifier] + ([[]] if method == "purge" else [])
            await getattr(env.service, method)(*args)
        assert caught.value.status_code == 404
    assert env.service.operations == {}
