"""Verify tenant, vault, confirmation and uncertainty guards against a mock HPE transport."""
import asyncio
import copy
import json
import time
import uuid
from types import SimpleNamespace

import account_compliance as accounts
import cred_vault
import credential_compliance as credentials
import httpx
import pytest
import pytest_asyncio
from _fakes import FakeHub
from fastapi import FastAPI, HTTPException
from routes.compliance import register

AUTOMATION, RETIRED, IMPORTANT, WORKSPACE = (str(uuid.uuid4()) for _ in range(4))
NOW = int(time.time())


def key(identifier, name):
    """Create documented public metadata, including a poison field that must be discarded."""
    return {"id": identifier, "clientId": identifier, "credentialName": name,
            "type": "credentials", "generation": 1, "createdAt": "2024-01-22 14:09:42.883621",
            "updatedAt": "2024-01-22 14:09:42.883621", "clientSecret": "vendor-poison-secret"}


@pytest_asyncio.fixture
async def env(tmp_path, monkeypatch):
    """Use encrypted synthetic vault entries and a transport that never contacts HPE."""
    monkeypatch.setattr(credentials.time, "time", lambda: NOW)
    hub = FakeHub()
    hub.state.data_dir = str(tmp_path)
    hub.state.tenant_state["tenants"] = {"t1": {"name": "One"}, "t2": {"name": "Two"}}
    value = {"client_id": AUTOMATION, "client_secret": "fake-client-secret", "workspace_id": WORKSPACE}
    await cred_vault.set_bucket_psk(hub, "t1", "fake-tenant-psk")
    await cred_vault.put_secret(hub, "t1", "identity", value, mode="hub", psk="fake-tenant-psk")
    state = SimpleNamespace(keys={row["id"]: row for row in (
        key(AUTOMATION, "LM automation"), key(RETIRED, "Retired integration"), key(IMPORTANT, "Important integration"))},
        calls=[], saved=[], mode="", after_delete=False, malformed=None, hub=hub)

    async def token(self, client):
        """Avoid live OAuth while retaining the actual shared authentication/request code."""
        return "fake-access-token"

    async def no_wait(*args):
        """Remove vendor pacing without changing request ordering."""

    monkeypatch.setattr(accounts.ArubaClient, "_ensure_token", token)

    def transport(request):
        """Return full caller-visible lists and controlled deletion/rejection/uncertainty."""
        state.calls.append(request)
        if request.method == "GET":
            if state.mode == "inventory_forbidden":
                return httpx.Response(403, text="vendor-poison-secret")
            if state.mode == "verify_forbidden" and state.after_delete:
                return httpx.Response(403)
            body = {"items": list(state.keys.values()), "count": len(state.keys)}
            return httpx.Response(200, json=state.malformed if state.malformed is not None else body)
        if state.mode == "forbidden":
            return httpx.Response(403)
        if state.mode == "already_absent":
            state.keys.pop(request.url.path.rsplit("/", 1)[-1], None)
            return httpx.Response(404)
        if state.mode == "absent_still_listed":
            state.after_delete = True
            return httpx.Response(404)
        if state.mode == "timeout":
            raise httpx.ReadTimeout("vendor-poison-secret", request=request)
        if state.mode == "cancelled":
            state.after_delete = True
            raise asyncio.CancelledError()
        state.after_delete = True
        if state.mode != "pending":
            state.keys.pop(request.url.path.rsplit("/", 1)[-1], None)
        return httpx.Response(204)

    account_service = accounts.AccountCompliance(hub, client_factory=lambda **kw: httpx.AsyncClient(
        transport=httpx.MockTransport(transport), **kw))
    account_service.throttle = no_wait
    instance_id = await account_service.add("t1", "Workspace", {"bucket": "t1", "name": "identity"})
    service = credentials.CredentialCompliance(account_service)
    hub.account_compliance, hub.credential_compliance = account_service, service

    async def save():
        """Capture security state at each durable-save boundary."""
        state.saved.append(copy.deepcopy(account_service.instances("t1")))

    monkeypatch.setattr(hub.state, "save_state_now", save)
    state.accounts, state.service, state.instance_id, state.value = account_service, service, instance_id, value
    yield state
    await service.close()
    await account_service.close()


async def inventory(env):
    """Collect the initial complete evidence with no external write."""
    await env.service.audit("t1", env.instance_id)
    return env.service.report("t1")["instances"][0]


@pytest.mark.asyncio
async def test_inventory_surfaces_greenlake_denial_without_exposing_vendor_response(env):
    """A tenant admin gets actionable provider-denial guidance, not a generic 5xx."""
    app = FastAPI()
    session = {"user": {"permissions": {"role": "tenant_admin"}, "tenants": ["t1"]}}
    register(app, env.hub, SimpleNamespace(_session_user=lambda request: session))
    env.mode = "inventory_forbidden"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test.invalid") as client:
        response = await client.post("/tenant/compliance/credentials/audit", json={
            "tenant": "t1", "instance_id": env.instance_id})
    assert response.status_code == 403
    assert "GreenLake" in response.json()["detail"]
    assert "Workspace" in response.json()["detail"] and "View" in response.json()["detail"]
    assert "vendor-poison-secret" not in response.text
    report = env.service.report("t1")["instances"][0]
    assert report["deletion_blocked"] and "GreenLake" in report["error"]
    assert not any(request.method == "DELETE" for request in env.calls)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["vault", "unexpected", "cancelled"])
async def test_pre_delete_context_failure_is_not_an_attempt(env, monkeypatch, failure):
    """A durable journal is not evidence that the vendor DELETE was sent."""
    await inventory(env)
    original, calls = env.service.context, 0

    async def context(*args):
        """Fail only the final vault read after pending intent was durably saved."""
        nonlocal calls
        calls += 1
        if calls == 3:
            if failure == "cancelled":
                raise asyncio.CancelledError
            if failure == "unexpected":
                raise OSError("vendor-poison-secret")
            raise HTTPException(503, "synthetic vault failure")
        return await original(*args)

    monkeypatch.setattr(env.service, "context", context)
    with pytest.raises(asyncio.CancelledError if failure == "cancelled" else HTTPException):
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    history = env.accounts.instance("t1", env.instance_id)["credential_history"]
    assert history[-1]["outcome"] == "not_attempted"
    assert env.saved[-1][0]["credential_history"][-1]["outcome"] == "not_attempted"
    assert not any(r.method == "DELETE" for r in env.calls)
    assert "vendor-poison-secret" not in json.dumps(env.service.report("t1"))


@pytest.mark.asyncio
async def test_delete_404_requires_a_separate_inventory_to_reconcile_absence(env, monkeypatch):
    """Even real disappearance after 404 remains pending until a separate complete inventory."""
    await inventory(env)
    env.mode = "already_absent"
    with pytest.raises(HTTPException) as caught:
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    assert caught.value.status_code == 502 and "visibility is unverified" in caught.value.detail
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1
    report = env.service.report("t1")["instances"][0]
    assert any(k["id"] == RETIRED for k in report["credentials"])
    assert report["history"][-1]["outcome"] == "pending"
    assert report["fetched_at"] == NOW
    with pytest.raises(HTTPException):
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1
    env.mode = ""
    monkeypatch.setattr(credentials.time, "time", lambda: NOW + 301)
    await env.service.audit("t1", env.instance_id)
    report = env.service.report("t1")["instances"][0]
    assert report["history"][-1]["outcome"] == "already_absent"
    assert all(k["id"] != RETIRED for k in report["credentials"])
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1


@pytest.mark.asyncio
async def test_delete_404_cannot_claim_absence_for_a_still_visible_credential(env):
    """A scope or visibility not-found response never proves disappearance or permits retry."""
    await inventory(env)
    env.mode = "absent_still_listed"
    with pytest.raises(HTTPException) as caught:
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    assert caught.value.status_code == 502
    report = env.service.report("t1")["instances"][0]
    assert report["history"][-1]["outcome"] == "pending" and report["deletion_blocked"]
    assert any(row["id"] == RETIRED for row in report["credentials"])
    assert "deletion" in report["deletion_reason"]
    with pytest.raises(HTTPException):
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1
    assert "vendor-poison-secret" not in json.dumps(report)


@pytest.mark.asyncio
async def test_pre_delete_conflict_keeps_specific_safe_explanation(env, monkeypatch):
    """Changing connections after durable intent remains a clear 409 without any DELETE."""
    await inventory(env)
    original, calls = env.service.context, 0

    async def context(*args):
        """Change only the final connection fingerprint."""
        nonlocal calls
        calls += 1
        credential, metadata = await original(*args)
        return credential, {**metadata, "changed": True} if calls == 3 else metadata

    monkeypatch.setattr(env.service, "context", context)
    with pytest.raises(HTTPException) as caught:
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    assert caught.value.status_code == 409
    assert caught.value.detail == "Credential connections changed; deletion was not attempted"
    assert env.service.report("t1")["instances"][0]["history"][-1]["outcome"] == "not_attempted"
    assert not any(r.method == "DELETE" for r in env.calls)


@pytest.mark.asyncio
async def test_successful_delete_does_not_inherit_an_unrelated_outer_exception(env, monkeypatch):
    """A successful operation with failed final storage reports storage, not an ambient exception."""
    await inventory(env)
    original, saves = env.accounts.save, 0

    async def save():
        """Persist intent but refuse final outcome persistence."""
        nonlocal saves
        saves += 1
        if saves == 2:
            raise HTTPException(503, "Account-compliance state could not be saved")
        await original()

    monkeypatch.setattr(env.accounts, "save", save)
    try:
        raise ValueError("unrelated outer error")
    except ValueError:
        with pytest.raises(HTTPException) as caught:
            await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    assert caught.value.status_code == 503
    assert "unrelated" not in caught.value.detail
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1


@pytest.mark.asyncio
async def test_cancelled_delete_preserves_cancellation_when_final_save_fails(env, monkeypatch):
    """An interrupted vendor request remains pending and cannot become a storage-shaped result."""
    await inventory(env)
    env.mode = "cancelled"
    original = env.accounts.save

    async def save():
        """Allow intent persistence and fail only after the interrupted request."""
        if env.after_delete:
            raise HTTPException(503, "Account-compliance state could not be saved")
        await original()

    monkeypatch.setattr(env.accounts, "save", save)
    with pytest.raises(asyncio.CancelledError):
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    report = env.service.report("t1")["instances"][0]
    assert report["history"][-1]["outcome"] == "pending" and report["deletion_blocked"]
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("source,reason", [
    ("inventory", "Credential inventory failed"),
    ("deletion", "Credential deletion failed"),
    (None, "Credential operation failed"),
    ({"corrupt": True}, "Credential operation failed"),
])
async def test_report_distinguishes_failure_origin_without_authorizing_deletion(env, source, reason):
    """Known origins stay distinct and legacy/corrupt origins never masquerade as inventory errors."""
    await inventory(env)
    audit = env.service.cache["t1"][env.instance_id]
    audit.update(error="Previous operation failed", error_source=source)
    report = env.service.report("t1")["instances"][0]
    assert report["inventory_state"] == "failed" and report["deletion_reason"].startswith(reason)
    assert report["deletion_blocked"] and not any(row["can_delete"] for row in report["credentials"])


@pytest.mark.asyncio
async def test_report_reads_do_not_repeat_corrupt_retry_warnings_or_mutate_cache(env, caplog):
    """Read-only polling cannot flood logs; background validation still diagnoses invalid metadata."""
    await inventory(env)
    caplog.clear()
    audit = env.service.cache["t1"][env.instance_id]
    audit.update(attempted_at="bad timestamp", retry_at="bad retry")
    before, calls = copy.deepcopy(audit), len(env.calls)
    for _ in range(10):
        assert env.service.report("t1")["instances"][0]["retry_at"] is None
    assert not caplog.records and audit == before and len(env.calls) == calls
    assert env.service.retry_at(audit, NOW) == 0
    assert "Invalid credential inventory" in caplog.text


@pytest.mark.asyncio
async def test_fresh_inventory_clears_deletion_error_and_restores_other_rows(env, monkeypatch):
    """An accepted subsequent inventory lifts deletion blocking without repeating the rejected DELETE."""
    await inventory(env)
    env.mode = "forbidden"
    with pytest.raises(HTTPException):
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    assert "deletion" in env.service.report("t1")["instances"][0]["deletion_reason"]
    env.mode = ""
    monkeypatch.setattr(credentials.time, "time", lambda: NOW + 301)
    await env.service.audit("t1", env.instance_id)
    report = env.service.report("t1")["instances"][0]
    assert not report["error"] and not report["deletion_blocked"]
    assert env.service.cache["t1"][env.instance_id]["error_source"] == ""
    assert any(row["id"] == IMPORTANT and row["can_delete"] for row in report["credentials"])
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1


@pytest.mark.asyncio
async def test_delete_preserves_original_error_when_final_save_also_fails(env, monkeypatch):
    """Double failure surfaces the vendor rejection and the final persistence failure."""
    await inventory(env)
    env.mode = "forbidden"
    original, saves = env.accounts.save, 0

    async def save():
        """Save the intent, but fail the final outcome write."""
        nonlocal saves
        saves += 1
        if saves == 2:
            raise HTTPException(503, "Account-compliance state could not be saved")
        await original()

    monkeypatch.setattr(env.accounts, "save", save)
    with pytest.raises(HTTPException) as caught:
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    assert caught.value.status_code == 502
    assert "HTTP 403" in caught.value.detail and "final outcome could not be saved" in caught.value.detail
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1


@pytest.mark.asyncio
async def test_failed_inventory_backoff_is_bounded_and_manual_success_clears_it(env, monkeypatch):
    """Counting vendor requests verifies backoff, manual floor and successful recovery."""
    await inventory(env)
    clock = [NOW + accounts.DAY + 1]
    monkeypatch.setattr(credentials.time, "time", lambda: clock[0])
    env.malformed = {"items": [], "count": 1}
    for attempt in range(1, 12):
        calls = len(env.calls)
        await env.service.cycle()
        assert len(env.calls) == calls + 1
        audit = env.service.cache["t1"][env.instance_id]
        delay = min(accounts.DAY, 300 * 2 ** min(attempt - 1, 9))
        assert audit["failure_count"] == min(10, attempt)
        assert audit["retry_at"] == clock[0] + delay
        assert {k["id"] for k in audit["credentials"]} == {AUTOMATION, RETIRED, IMPORTANT}
        await env.service.cycle()
        assert len(env.calls) == calls + 1
        clock[0] += delay - 1
        await env.service.cycle()
        assert len(env.calls) == calls + 1
        clock[0] += 1
    # Binding changes do not bypass an active backoff; an explicit manual retry can.
    audit["bindings"] = {}
    calls = len(env.calls)
    clock[0] = audit["attempted_at"] + 1
    with pytest.raises(HTTPException) as caught:
        await env.service.audit("t1", env.instance_id)
    assert caught.value.status_code == 429
    await env.service.cycle()
    assert len(env.calls) == calls
    clock[0] = audit["attempted_at"] + 300
    env.malformed = None
    await env.service.audit("t1", env.instance_id)
    audit = env.service.cache["t1"][env.instance_id]
    assert audit["retry_at"] == 0 and audit["failure_count"] == 0
    await env.service.cycle()
    assert len(env.calls) == calls + 1


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [True, "garbage", float("nan"), float("inf"), NOW + 20 * accounts.DAY])
async def test_corrupt_retry_metadata_cannot_block_background_recovery(env, monkeypatch, bad):
    """Invalid persisted retries are diagnosed and replaced by a real successful inventory."""
    await inventory(env)
    clock = NOW + accounts.DAY + 1
    monkeypatch.setattr(credentials.time, "time", lambda: clock)
    audit = env.service.cache["t1"][env.instance_id]
    audit.update(error="Previous failure", retry_at=bad, attempted_at=bad)
    calls = len(env.calls)
    await env.service.cycle()
    assert len(env.calls) == calls + 1
    assert env.service.cache["t1"][env.instance_id]["retry_at"] == 0


@pytest.mark.asyncio
async def test_cancelled_inventory_backoff_survives_restart(env, monkeypatch):
    """Cancellation retains warm evidence and durably schedules a bounded retry."""
    await inventory(env)
    clock = NOW + accounts.DAY + 1
    monkeypatch.setattr(credentials.time, "time", lambda: clock)

    async def cancelled(*args):
        """Cancel before the vendor inventory request."""
        raise asyncio.CancelledError

    monkeypatch.setattr(env.service, "context", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await env.service.audit("t1", env.instance_id)
    await env.service.close()
    restarted = credentials.CredentialCompliance(env.accounts)
    try:
        audit = restarted.cache["t1"][env.instance_id]
        assert audit["failure_count"] == 1 and audit["retry_at"] == clock + 300
        calls = len(env.calls)
        await restarted.cycle()
        assert len(env.calls) == calls
        assert restarted.report("t1")["instances"][0]["deletion_blocked"]
    finally:
        await restarted.close()


@pytest.mark.asyncio
async def test_report_distinguishes_inventory_scope_and_hidden_pending_history(env):
    """Never-run, stale and wrong-workspace reasons do not obscure durable pending actions."""
    report = env.service.report("t1")["instances"][0]
    assert report["inventory_state"] == "not_run" and "No credential inventory" in report["error"]
    assert not env.calls
    await inventory(env)
    audit = env.service.cache["t1"][env.instance_id]
    next(k for k in audit["credentials"] if k["id"] == RETIRED)["scope_workspace"] = str(uuid.uuid4())
    row = next(k for k in env.service.report("t1")["instances"][0]["credentials"] if k["id"] == RETIRED)
    assert row["status"] == "unknown" and row["reason"] == "Credential belongs to another workspace"
    audit["fetched_at"] = NOW - 301
    assert env.service.report("t1")["instances"][0]["inventory_state"] == "stale"
    record = env.accounts.instance("t1", env.instance_id)
    record["credential_history"] = [{"id": RETIRED, "name": "Retired integration", "at": NOW,
                                     "outcome": "pending", "actor": "Tenant administrator"}]
    audit["credentials"] = []
    report = env.service.report("t1")["instances"][0]
    assert report["pending_count"] == 1 and report["history"][0]["outcome"] == "pending"


@pytest.mark.asyncio
async def test_removal_requires_real_sibling_credential_protection_and_invalidates_binding(env):
    """Connection removal cannot drop saved API-key protections on another instance."""
    await cred_vault.put_secret(env.hub, "t1", "sibling-identity", env.value,
                               mode="hub", psk="fake-tenant-psk")
    sibling = await env.accounts.add("t1", "Other workspace", {"bucket": "t1", "name": "sibling-identity"})
    await inventory(env)
    await env.service.audit("t1", sibling)
    await env.service.set_protections("t1", env.instance_id, [IMPORTANT])
    assert next(row for row in env.service.report("t1")["instances"][1]["credentials"]
                if row["id"] == IMPORTANT)["status"] == "protected"
    with pytest.raises(HTTPException) as caught:
        await env.accounts.remove_instance("t1", env.instance_id, "Workspace", True)
    assert caught.value.status_code == 409
    await env.service.set_protections("t1", sibling, [IMPORTANT])
    await env.accounts.remove_instance("t1", env.instance_id, "Workspace", True)
    report = env.service.report("t1")
    assert env.instance_id not in env.service.cache["t1"]
    assert [row["id"] for row in report["instances"]] == [sibling]
    assert report["instances"][0]["inventory_state"] == "connections_changed"
    assert next(row for row in report["instances"][0]["credentials"]
                if row["id"] == IMPORTANT)["status"] == "protected"
    assert next(row for row in report["instances"][0]["credentials"]
                if row["id"] == RETIRED)["status"] == "unknown"
    assert all(request.method == "GET" for request in env.calls)


@pytest.mark.asyncio
@pytest.mark.parametrize("pending", [False, True])
async def test_instance_removal_preserves_real_credential_journal_and_invalidates_cache(env, pending):
    """The published producer and connection-removal consumer share durable intent and caches."""
    await inventory(env)
    if pending:
        env.mode = "pending"
        action = await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
        assert action["outcome"] == "pending"
        with pytest.raises(HTTPException) as caught:
            await env.accounts.remove_instance("t1", env.instance_id, "Workspace", True)
        assert caught.value.status_code == 409
        assert env.accounts.instance("t1", env.instance_id)["credential_history"][-1]["outcome"] == "pending"
        assert env.instance_id in env.service.cache["t1"]
    else:
        calls = len(env.calls)
        await env.accounts.remove_instance("t1", env.instance_id, "Workspace", True)
        assert env.instance_id not in env.service.cache["t1"]
        assert env.service.report("t1")["instances"] == []
        await env.service.cycle()
        assert len(env.calls) == calls
        await env.service.close()
        restarted = credentials.CredentialCompliance(env.accounts)
        assert env.instance_id not in restarted.cache["t1"]
        await restarted.close()


@pytest.mark.asyncio
async def test_cached_public_inventory_and_verified_named_deletion(env):
    """Reports make no vendor call, discard secrets, and deletion journals before one DELETE."""
    report = await inventory(env)
    assert {row["id"]: row["status"] for row in report["credentials"]} == {
        AUTOMATION: "linked", RETIRED: "available", IMPORTANT: "available"}
    calls = len(env.calls)
    serialized = json.dumps(env.service.report("t1"))
    assert len(env.calls) == calls
    assert all(secret not in serialized for secret in ("fake-client-secret", "vendor-poison-secret", "fake-access-token"))
    assert all(secret not in json.dumps(env.service.cache) for secret in ("fake-client-secret", "vendor-poison-secret"))
    action = await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    assert action["outcome"] == "removed"
    assert RETIRED not in env.keys
    deletes = [request for request in env.calls if request.method == "DELETE"]
    assert len(deletes) == 1 and deletes[0].url.path.endswith(RETIRED)
    assert any(snapshot[0]["credential_history"][-1]["outcome"] == "pending" for snapshot in env.saved)


@pytest.mark.asyncio
async def test_global_admin_credential_deletion_records_its_role(env):
    """A confirmed global-admin deletion records its role in the real journal."""
    await inventory(env)
    env.hub.state.system_state["active_tenant"] = "t1"
    app = FastAPI()
    register(app, env.hub, SimpleNamespace(_session_user=lambda r: {
        "user": {"permissions": {"admin": True}, "tenants": []}}))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/tenant/compliance/credentials/delete", json={
            "tenant": "t1", "instance_id": env.instance_id, "credential_id": RETIRED,
            "credential_name": "Retired integration", "confirm_integration_impact": True})
    assert response.status_code == 200
    assert response.json()["instances"][0]["history"][-1]["actor"] == "Global administrator"
    assert RETIRED not in env.keys


@pytest.mark.asyncio
@pytest.mark.parametrize("target,confirmation,name", [
    (AUTOMATION, True, "LM automation"), (RETIRED, False, "Retired integration"),
    (RETIRED, 1, "Retired integration"), (RETIRED, True, "Wrong name")])
async def test_current_client_and_unconfirmed_targets_never_reach_vendor(env, target, confirmation, name):
    """Current automation identity and exact named consent are server-side requirements."""
    await inventory(env)
    calls = len(env.calls)
    with pytest.raises(HTTPException):
        await env.service.delete("t1", env.instance_id, target, name, confirmation)
    assert len(env.calls) == calls


@pytest.mark.asyncio
async def test_protection_survives_rename_and_missing_rows(env):
    """Saved protection uses identity, not a mutable label or presence in the next list."""
    await inventory(env)
    await env.service.set_protections("t1", env.instance_id, [IMPORTANT])
    env.keys[IMPORTANT]["credentialName"] = "Renamed critical integration"
    env.service.cache["t1"][env.instance_id]["attempted_at"] = 0
    await env.service.audit("t1", env.instance_id)
    assert next(k for k in env.service.report("t1")["instances"][0]["credentials"]
                if k["id"] == IMPORTANT)["status"] == "protected"
    env.keys.pop(IMPORTANT)
    env.service.cache["t1"][env.instance_id]["attempted_at"] = 0
    await env.service.audit("t1", env.instance_id)
    await env.service.set_protections("t1", env.instance_id, [IMPORTANT])
    assert env.service.report("t1")["instances"][0]["protected"][0]["id"] == IMPORTANT


@pytest.mark.asyncio
async def test_opaque_client_stale_inventory_and_actual_vault_changes_block(env, monkeypatch):
    """Missing current-client identity, old evidence and value-only changes never authorize deletion."""
    await inventory(env)
    audit = env.service.cache["t1"][env.instance_id]
    audit["fetched_at"] = NOW - 301
    with pytest.raises(HTTPException):
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    audit["fetched_at"] = NOW
    revision = env.accounts.revision(env.accounts.instance("t1", env.instance_id))
    monkeypatch.setattr(env.accounts, "revision", lambda record: revision)
    await cred_vault.put_secret(env.hub, "t1", "identity", {**env.value, "client_id": RETIRED},
                                mode="hub", psk="fake-tenant-psk")
    with pytest.raises(HTTPException):
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    await cred_vault.put_secret(env.hub, "t1", "identity", {"access_token": "opaque-test-token"},
                                mode="hub", psk="fake-tenant-psk")
    audit["attempted_at"] = 0
    report = await inventory(env)
    assert report["deletion_blocked"] and not any(k["can_delete"] for k in report["credentials"])
    assert not any(request.method == "DELETE" for request in env.calls)


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [
    {"items": [], "count": 1}, {"items": [], "count": 0, "total": 1},
    {"items": [], "count": 0, "next": "/another-page"},
    {"items": [key(RETIRED, "One"), key(RETIRED, "Duplicate")], "count": 2}])
async def test_partial_duplicate_and_inconsistent_lists_fail_closed(env, body):
    """The documented unpaginated envelope cannot silently become incomplete evidence."""
    env.malformed = body
    with pytest.raises(HTTPException):
        await inventory(env)
    assert not any(request.method == "DELETE" for request in env.calls)
    assert env.service.report("t1")["instances"][0]["error"]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode,outcome", [
    ("pending", "pending"), ("timeout", "pending"), ("verify_forbidden", "pending"), ("forbidden", "rejected")])
async def test_single_attempt_and_distinct_rejected_uncertain_outcomes(env, mode, outcome, caplog):
    """A rejected DELETE differs from a failed verification after accepted deletion."""
    await inventory(env)
    env.mode = mode
    try:
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    except HTTPException:
        pass
    history = env.accounts.instance("t1", env.instance_id)["credential_history"]
    assert history[-1]["outcome"] == outcome
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1
    assert "vendor-poison-secret" not in caplog.text
    with pytest.raises(HTTPException):
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1


@pytest.mark.asyncio
async def test_pending_cannot_be_retried_through_a_sibling_connection(env):
    """Uncertain credential identity is blocked across all instances of the same tenant."""
    await cred_vault.put_secret(env.hub, "t1", "second", env.value, mode="hub", psk="fake-tenant-psk")
    second = await env.accounts.add("t1", "Second", {"bucket": "t1", "name": "second"})
    await inventory(env)
    await env.service.audit("t1", second)
    env.mode = "pending"
    await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    with pytest.raises(HTTPException):
        await env.service.delete("t1", second, RETIRED, "Retired integration", True)
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1


@pytest.mark.asyncio
async def test_changed_caller_cannot_reconcile_an_old_pending_key(env):
    """Absence from a different client's visible list does not prove an earlier deletion."""
    await inventory(env)
    env.mode = "pending"
    await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    env.keys.pop(RETIRED)
    await cred_vault.put_secret(env.hub, "t1", "identity", {**env.value, "client_id": IMPORTANT},
                                mode="hub", psk="fake-tenant-psk")
    env.service.cache["t1"][env.instance_id]["attempted_at"] = 0
    await env.service.audit("t1", env.instance_id)
    assert env.accounts.instance("t1", env.instance_id)["credential_history"][-1]["outcome"] == "pending"


@pytest.mark.asyncio
async def test_same_source_absence_reconciles_only_after_successful_durable_save(env, monkeypatch):
    """A failed reconciliation save preserves pending intent and serializes security policy."""
    await inventory(env)
    env.mode = "pending"
    await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    env.keys.pop(RETIRED)
    original = env.accounts.save

    async def fail():
        """Verify reconciliation owns the shared policy lock before failing persistence."""
        assert env.accounts.policy_lock.locked()
        raise HTTPException(503, "State unavailable")

    monkeypatch.setattr(env.accounts, "save", fail)
    env.service.cache["t1"][env.instance_id]["attempted_at"] = 0
    with pytest.raises(HTTPException):
        await env.service.audit("t1", env.instance_id)
    assert env.accounts.instance("t1", env.instance_id)["credential_history"][-1]["outcome"] == "pending"
    monkeypatch.setattr(env.accounts, "save", original)
    env.service.cache["t1"][env.instance_id]["attempted_at"] = 0
    await env.service.audit("t1", env.instance_id)
    assert env.accounts.instance("t1", env.instance_id)["credential_history"][-1]["outcome"] == "already_absent"
    assert len([r for r in env.calls if r.method == "DELETE"]) == 1


@pytest.mark.asyncio
async def test_sibling_linked_clients_saved_protection_and_foreign_workspaces_are_blocked(env):
    """Every tenant connection's clients/protections and provider workspace scopes are honored."""
    await cred_vault.put_secret(env.hub, "t1", "second", {**env.value, "client_id": RETIRED},
                                mode="hub", psk="fake-tenant-psk")
    second = await env.accounts.add("t1", "Second", {"bucket": "t1", "name": "second"})
    await inventory(env)
    await env.service.audit("t1", second)
    await env.service.set_protections("t1", second, [IMPORTANT])
    report = env.service.report("t1")["instances"][0]
    assert {row["id"]: row["status"] for row in report["credentials"]} == {
        AUTOMATION: "linked", RETIRED: "linked", IMPORTANT: "protected"}
    await env.service.set_protections("t1", second, [])
    env.keys[IMPORTANT]["associatedTenant"] = {"resourceUri": "/workspaces/v1/workspaces/" + str(uuid.uuid4())}
    env.service.cache["t1"][env.instance_id]["attempted_at"] = 0
    await env.service.audit("t1", env.instance_id)
    for target, label in ((RETIRED, "Retired integration"), (IMPORTANT, "Important integration")):
        with pytest.raises(HTTPException):
            await env.service.delete("t1", env.instance_id, target, label, True)
    assert not any(r.method == "DELETE" for r in env.calls)


@pytest.mark.asyncio
async def test_failed_intent_save_prevents_delete_and_foreign_ids_do_not_allocate_locks(env, monkeypatch):
    """Durability precedes destruction; rejected instances cannot grow permanent operation maps."""
    await inventory(env)

    async def fail():
        """Simulate a failed durable security-state write."""
        raise HTTPException(503, "State unavailable")

    monkeypatch.setattr(env.accounts, "save", fail)
    with pytest.raises(HTTPException):
        await env.service.delete("t1", env.instance_id, RETIRED, "Retired integration", True)
    assert not any(r.method == "DELETE" for r in env.calls)
    size = len(env.accounts.operations)
    for i in range(5):
        with pytest.raises(HTTPException):
            await env.service.audit("t2", f"foreign-{i}")
    assert len(env.accounts.operations) == size


@pytest.mark.asyncio
@pytest.mark.parametrize("permissions,tenants", [
    ({"role": "admin", "admin": True}, ["t1"]),
    ({"role": "tenant_admin", "tenant_admin": True, "read_only": True}, ["t1"]),
    ({"role": "tenant_admin", "tenant_admin": True}, ["t2"])])
async def test_api_write_guards_reject_global_read_only_and_foreign_admins(env, permissions, tenants):
    """Credential routes retain the owning, non-read-only tenant-admin boundary."""
    app = FastAPI()
    session = {"user": {"permissions": permissions, "tenants": tenants}}
    register(app, env.hub, SimpleNamespace(_session_user=lambda request: session))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test.invalid") as client:
        response = await client.post("/tenant/compliance/credentials/audit", json={
            "tenant": "t1", "instance_id": env.instance_id})
    assert response.status_code in (403, 404)
    assert not env.calls
