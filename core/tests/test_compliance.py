"""Tenant compliance cache, route authorization and read-only NW collection."""
from types import SimpleNamespace

import compliance
import cred_vault
import credential_rotation
import httpx
import pytest
from _fakes import FakeHub, FakeState
from fastapi import FastAPI, HTTPException
from routes.compliance import register


@pytest.fixture
def hub():
    """Create two tenant firewalls with explicitly owned NW agents."""
    devices = [
        {"id": "f1", "name": "FIREWALL", "object_type": "pfsense", "tenant_id": "t1",
         "address": "192.0.2.1", "spoke_id": "nw1",
         "vault_credential": {"bucket": "t1", "name": "firewall"}},
        {"id": "f2", "name": "OTHER", "object_type": "pfsense", "tenant_id": "t2",
         "address": "192.0.2.2", "spoke_id": "nw2"},
    ]
    return FakeHub(FakeState(system_state={
        "global_config": {"nw_devices": devices},
        "module_metadata": {"nw1": {"tenant_id": "t1"}, "nw2": {"tenant_id": "t2"}},
    }, tenants={"t1": {"name": "Tenant One"}, "t2": {"name": "Tenant Two"}}))


def evidence(now=100000):
    """Provide the secret-free NW evidence contract."""
    return {"rules": [], "nat": [], "collected_at": now, "compliance": "not_assessed",
            "runtime": {"filter": {"collected": True}, "nat": {"collected": True}},
            "limitations": [], "allowed_rules": 0, "unresolved_rules": 0}


def test_report_is_scoped_and_reads_no_devices(hub):
    """An unaudited inventory entry is Unknown, not compliant."""
    report = compliance.report(hub, "t1")
    assert [f["name"] for f in report["firewalls"]] == ["FIREWALL"]
    assert report["firewalls"][0]["status"] == "unknown"
    assert report["criteria"] == "not_configured"
    assert report["coverage"]["unknown"] == 1


@pytest.mark.asyncio
async def test_collection_persists_and_cooldown_prevents_repeat_reads(hub, monkeypatch):
    """Only the owning NW agent receives one fixed command and no credentials."""
    monkeypatch.setattr(compliance.time, "time", lambda: 100000)
    calls = []

    async def relay(spoke, command, body, **kwargs):
        """Return a normal wrapped NW reply."""
        calls.append((spoke, command, body))
        return {"payload": {"data": {"status": "SUCCESS", "data": evidence()}}}

    hub.request_response = relay
    result = await compliance.audit(hub, "t1", "f1")
    assert result["firewalls"][0]["status"] == "collected"
    assert calls == [("nw1", "NW_AUDIT_FIREWALL", {"tenant": "t1", "device_id": "f1"})]
    with pytest.raises(HTTPException) as caught:
        await compliance.audit(hub, "t1", "f1")
    assert caught.value.status_code == 429 and len(calls) == 1
    row = compliance.report(hub, "t1")["firewalls"][0]
    assert row["compliance"] == "not_assessed"
    monkeypatch.setattr(compliance.time, "time", lambda: 100000 + 86401)
    assert compliance.report(hub, "t1")["firewalls"][0]["status"] == "unknown"


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", [None, {}, {"status": "ERROR", "message": "Unknown command"},
                                  {"status": "SUCCESS", "data": {"rules": []}}])
async def test_failed_or_invalid_audit_preserves_historical_evidence(hub, monkeypatch, reply):
    """An error cannot leave a stale successful audit looking current."""
    monkeypatch.setattr(compliance.time, "time", lambda: 100000)
    device = hub.state.system_state["global_config"]["nw_devices"][0]
    await compliance._save(hub, "t1", {"f1": {
        "identity": compliance._identity(device), "status": "collected",
        "attempted_at": 99000, "evidence": evidence(99000),
    }})

    async def relay(*args, **kwargs):
        """Emulate absent, unsupported or malformed command support."""
        return reply

    hub.request_response = relay
    with pytest.raises(HTTPException):
        await compliance.audit(hub, "t1", "f1")
    row = compliance.report(hub, "t1")["firewalls"][0]
    assert row["status"] == "unknown" and row["evidence"]["collected_at"] == 99000


@pytest.mark.asyncio
async def test_device_transfer_during_collection_does_not_publish_evidence(hub):
    """Re-check tenant ownership after the SSH round trip."""
    async def relay(*args, **kwargs):
        """Move the device while a response is in flight."""
        hub.state.system_state["global_config"]["nw_devices"][0]["tenant_id"] = "t2"
        return {"status": "SUCCESS", "data": evidence()}

    hub.request_response = relay
    with pytest.raises(HTTPException) as caught:
        await compliance.audit(hub, "t1", "f1")
    assert caught.value.status_code == 409
    assert compliance.report(hub, "t1")["firewalls"] == []
    assert not compliance.report(hub, "t2")["firewalls"][0]["evidence"]


@pytest.mark.asyncio
async def test_save_failure_restores_only_affected_tenant(hub):
    """A persistence failure must not remove another tenant's concurrent update."""
    await compliance._save(hub, "t1", {"old": True})

    async def fail():
        """Simulate another tenant write followed by persistence failure."""
        hub.state.system_state["global_config"]["compliance_audits"]["t2"] = {"concurrent": True}
        raise OSError("storage unavailable")

    hub.state.save_state_now = fail
    with pytest.raises(OSError):
        await compliance._save(hub, "t1", {"new": True})
    assert compliance._state(hub, "t1") == {"old": True}
    assert compliance._state(hub, "t2") == {"concurrent": True}


def test_spoke_projection_discards_raw_config_and_extra_secret_fields():
    """Unexpected spoke properties cannot become persisted/browser-facing data."""
    data = evidence()
    data["raw_configuration"] = "SHOULD-NOT-LEAVE-NW"
    data["rules"] = [{"order": 1, "password": "SHOULD-NOT-LEAVE-NW",
                      "source": {"address": "any", "private_key": "SHOULD-NOT-LEAVE-NW"},
                      "destination": {"address": "192.0.2.10", "port": "443"}}]
    projected = compliance._project_evidence(data)
    assert "SHOULD-NOT-LEAVE-NW" not in str(projected)
    assert projected["rules"][0]["destination"]["port"] == "443"


@pytest.mark.parametrize("reason", ["private-runtime-output", {"secret": "private-runtime-output"}])
def test_runtime_projection_accepts_only_fixed_diagnostics(reason):
    """Keep useful per-query status while dropping arbitrary spoke-provided text."""
    data = evidence()
    data["runtime"] = {
        "filter": {"collected": False, "attempted": True, "reason": "connection_lost"},
        "nat": {"collected": False, "attempted": False, "reason": reason},
    }
    result = compliance._project_evidence(data)["runtime"]
    assert result["filter"] == data["runtime"]["filter"]
    assert result["nat"] == {"collected": False, "attempted": False}
    assert "private-runtime-output" not in str(result)


@pytest.mark.asyncio
@pytest.mark.parametrize("permissions,tenants,expected_read,expected_write", [
    ({"role": "tenant_admin"}, ["t1"], 200, 200),
    ({"role": "tenant_admin"}, ["t2"], 404, 404),
    ({"role": "tenant_admin"}, [], 404, 404),
    ({}, ["t1"], 404, 404),
    ({"admin": True}, [], 200, 403),
    ({"role": "tenant_admin", "admin": True}, ["t1"], 200, 403),
    ({"role": "tenant_admin", "read_only": True}, ["t1"], 200, 403),
])
async def test_real_routes_scope_and_reject_unauthorized_ssh(
        hub, permissions, tenants, expected_read, expected_write):
    """Even without middleware, route handlers enforce roles and tenant scope."""
    app = FastAPI()
    session = {"user": {"permissions": permissions, "tenants": tenants}}
    register(app, hub, SimpleNamespace(_session_user=lambda request: session))
    calls = []

    async def relay(*args, **kwargs):
        """Confirm rejected requests never reach an agent."""
        calls.append(args)
        return {"status": "SUCCESS", "data": evidence()}

    hub.request_response = relay
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/tenant/compliance?tenant=t1")
        assert response.status_code == expected_read
        response = await client.post("/tenant/compliance/audit", json={"tenant": "t1", "device_id": "f1"})
        assert response.status_code == expected_write
        assert len(calls) == (1 if expected_write == 200 else 0)


@pytest.mark.asyncio
async def test_route_rejects_commands_and_foreign_inventory(hub):
    """The API accepts inventory identity only, never arbitrary SSH commands."""
    app = FastAPI()
    register(app, hub, SimpleNamespace(_session_user=lambda request: {
        "user": {"permissions": {"role": "tenant_admin"}, "tenants": ["t1"]}}))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.post("/tenant/compliance/audit", json={
            "tenant": "t1", "device_id": "f1", "command": "something"})).status_code == 400
        assert (await client.post("/tenant/compliance/audit", json={
            "tenant": "t1", "device_id": "f2"})).status_code == 404
    assert compliance._state(hub, "t1") == {}


@pytest.mark.asyncio
async def test_external_key_age_is_reported_and_never_inferred(hub, monkeypatch):
    """Tracking uses declared issuance, not a vault update or a saved policy date."""
    await cred_vault.set_bucket_psk(hub, "t1", "synthetic-passphrase")
    await cred_vault.put_secret(hub, "t1", "mist", {"api_token": "synthetic-key"},
                               mode="hub", sec_type="api", psk="synthetic-passphrase")
    await credential_rotation.set_policy(hub, "t1", 30, True, "tenant-admin")
    monkeypatch.setattr(compliance.time, "time", lambda: 100 * 86400)
    body = {"tenant": "t1", "provider": "Mist", "name": "Mist production",
            "vault_name": "mist", "issued_at": 60 * 86400, "expires_at": None}
    await compliance.track_key(hub, "t1", body)
    row = compliance.key_report(hub, "t1")[0]
    assert row["age_days"] == 40 and row["status"] == "due"
    assert row["next_due_at"] == 90 * 86400
    assert "not vendor-verified" in row["date_source"]
    assert "synthetic-key" not in str(compliance.report(hub, "t1"))
    body["issued_at"] = None
    await compliance.track_key(hub, "t1", body)
    assert compliance.key_report(hub, "t1")[0]["status"] == "unknown"
    assert compliance.key_report(hub, "t2") == []
    body["issued_at"] = 101 * 86400
    with pytest.raises(HTTPException):
        await compliance.track_key(hub, "t1", body)
    body["issued_at"], body["tenant"] = None, "t2"
    with pytest.raises(HTTPException):
        await compliance.track_key(hub, "t2", body)


def test_native_lm_keys_are_only_the_callers_explicit_tenant_keys(hub, monkeypatch):
    """Automatic native tracking never exposes a different tenant's LM key."""
    import api_tokens
    calls = []

    def tokens(user):
        """Return metadata already available to this token owner."""
        calls.append(user)
        return [{"name": "OWN KEY", "scope": "llm", "tenant": "t1", "created": 1000},
                {"name": "OTHER KEY", "scope": "llm", "tenant": "t2", "created": 1000},
                {"name": "MULTI-TENANT TOKEN", "created": 1000}]

    monkeypatch.setattr(api_tokens, "list_tokens", tokens)
    rows = compliance.key_report(hub, "t1", "owner")
    assert [r["name"] for r in rows] == ["OWN KEY"] and calls == ["owner"]
    assert rows[0]["age_days"] is not None and "LM-issued" in rows[0]["date_source"]


@pytest.mark.asyncio
async def test_audit_keeps_only_the_callers_native_key_metadata(hub, monkeypatch):
    """An explicit audit response preserves the caller-aware cached report."""
    import api_tokens
    calls = []

    def tokens(user):
        """Return the owner's public metadata, including a foreign tenant key."""
        calls.append(user)
        return [{"name": "OWN KEY", "scope": "llm", "tenant": "t1", "created": 1000},
                {"name": "OTHER KEY", "scope": "llm", "tenant": "t2", "created": 1000}]

    async def relay(*args, **kwargs):
        """Collect synthetic read-only firewall evidence."""
        return {"status": "SUCCESS", "data": evidence()}

    monkeypatch.setattr(api_tokens, "list_tokens", tokens)
    hub.request_response = relay
    result = await compliance.audit(hub, "t1", "f1", "owner")
    assert [row["name"] for row in result["api_keys"]] == ["OWN KEY"]
    assert calls == ["owner"]


@pytest.mark.asyncio
async def test_audit_and_key_save_routes_preserve_the_session_token_owner(hub, monkeypatch):
    """Both write responses keep the same owner-scoped keys as the report read."""
    import api_tokens
    calls = []

    def tokens(user):
        """Expose only public token metadata for the requested owner."""
        calls.append(user)
        return [{"name": "OWN KEY", "scope": "llm", "tenant": "t1", "created": 1000},
                {"name": "OTHER KEY", "scope": "llm", "tenant": "t2", "created": 1000}]

    async def relay(*args, **kwargs):
        """Return synthetic read-only firewall evidence."""
        return {"status": "SUCCESS", "data": evidence()}

    monkeypatch.setattr(api_tokens, "list_tokens", tokens)
    hub.request_response = relay
    await cred_vault.set_bucket_psk(hub, "t1", "synthetic-passphrase")
    await cred_vault.put_secret(hub, "t1", "mist", {"api_token": "synthetic-key"},
                               mode="hub", sec_type="api", psk="synthetic-passphrase")
    app = FastAPI()
    register(app, hub, SimpleNamespace(_session_user=lambda request: {
        "user_id": "owner", "user": {"permissions": {"role": "tenant_admin"}, "tenants": ["t1"]}}))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        responses = [
            await client.get("/tenant/compliance?tenant=t1"),
            await client.post("/tenant/compliance/audit", json={"tenant": "t1", "device_id": "f1"}),
            await client.post("/tenant/compliance/keys", json={
                "tenant": "t1", "provider": "Mist", "name": "Mist production",
                "vault_name": "mist", "issued_at": None, "expires_at": None}),
        ]
    assert all(response.status_code == 200 for response in responses)
    assert all("OWN KEY" in [row["name"] for row in response.json()["api_keys"]]
               and "OTHER KEY" not in str(response.json()) for response in responses)
    assert calls == ["owner"] * 3
