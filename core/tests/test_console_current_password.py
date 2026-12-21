"""Explicit Console current-password sources must follow versions without fallback."""
import time

import pytest

import credential_rotation
from fastapi import HTTPException

from test_console_credentials_selection import _client, _fake_modules  # noqa: F401


@pytest.fixture
def current_console(monkeypatch):
    """Provide a current login and two consoles in different tenant scopes."""
    app, client = _client(role="tenant_admin")
    hub = app.state.hub
    value = {"username": "current-admin", "password": "test-current-password"}
    calls = []

    async def current(_hub, bucket):
        """Resolve only the requested tenant's fake immutable password."""
        calls.append(bucket)
        assert bucket == "t1"
        return dict(value)

    async def request(sid, command, payload, **kwargs):
        """Acknowledge the actual credential payload without a live console."""
        hub.sent.append((sid, command, payload))
        return {"status": "SUCCESS"}

    monkeypatch.setattr(credential_rotation, "current_credential", current)
    hub.get_all_spokes_by_type = lambda kind: ["own", "foreign"]
    hub.state.get_spoke_tenant = lambda sid: {"own": "t1", "foreign": "t2"}[sid]
    hub.request_response = request
    hub._console_creds_seeded = {"foreign"}
    return hub, client, value, calls


def test_current_source_masks_values_and_reseeds_only_own_console(current_console):
    """Current mode excludes named accounts and does not invalidate another tenant."""
    hub, client, value, calls = current_console
    result = client.post("/api/console/credentials/selection",
                         json={"tenant": "t1", "source": "current_password"})
    assert result.status_code == 200
    assert result.json()["module_refresh"]["status"] == "queued"
    assert hub.sent == [("own", "CONSOLE_SET_CREDENTIALS", {"credentials": [value]})]
    assert hub._console_creds_seeded == {"own", "foreign"}
    report = client.get("/api/console/credentials?tenant=t1").json()
    assert report["source"] == "current_password"
    assert report["read_only"] is True
    assert report["shared_global_count"] == 0
    assert report["credentials"] == [{"username": "current-admin", "has_password": True}]
    assert value["password"] not in str(report)
    assert set(calls) == {"t1"}


def test_current_source_follows_latest_version_without_reselection(current_console):
    """A module refresh resolves the latest password while keeping the source stable."""
    hub, client, value, _calls = current_console
    client.post("/api/console/credentials/selection", json={"source": "current_password"})
    value["password"] = "test-next-password"
    import asyncio
    asyncio.run(hub.console_refresh_current_credentials("t1"))
    assert hub.sent[-1][2] == {"credentials": [value]}
    assert hub.state.system_state["global_config"]["console_credential_sources"] == {
        "t1": "current_password"}


def test_current_source_reports_no_connected_console(current_console):
    """A saved source without an eligible connection remains pending, not delivered."""
    hub, client, _value, _calls = current_console
    hub.get_all_spokes_by_type = lambda _kind: ["foreign"]
    response = client.post("/api/console/credentials/selection",
                           json={"tenant": "t1", "source": "current_password"})
    assert response.status_code == 200
    refresh = response.json()["module_refresh"]
    assert refresh["status"] == "pending"
    assert refresh["modules"]["console"]["reason_code"] == "no_connected_target"
    assert not hub.sent


@pytest.mark.parametrize("start_current", [False, True])
def test_blank_named_password_keeps_named_value_even_in_current_mode(
        current_console, monkeypatch, start_current):
    """Editing a named login must never copy the unrelated current-source password."""
    import cred_vault
    hub, client, value, _calls = current_console
    value["username"] = "u1"
    if start_current:
        assert client.post("/api/console/credentials/selection",
                           json={"source": "current_password"}).status_code == 200
    saved = []

    async def put(_hub, bucket, name, payload, **_kwargs):
        """Capture the actual named vault write."""
        saved.append((bucket, name, payload))

    monkeypatch.setattr(cred_vault, "put_secret", put, raising=False)
    result = client.post("/api/console/credentials/set", json={
        "tenant": "t1", "credentials": [{"username": "u1", "password": ""}]})
    assert result.status_code == 200, result.text
    assert saved == [("t1", "console-auto-credentials", {
        "credentials": [{"username": "u1", "password": "p1"}]})]


@pytest.mark.parametrize("failure", ["unavailable", "timeout"])
def test_current_seed_failure_does_not_break_another_tenants_ports(
        monkeypatch, caplog, failure):
    """A failed current seed remains isolated and never falls back or leaks its error."""
    # The existing auth fake pins its selected tenant to the first entry.
    app, client = _client(role="admin", tenants=("t2", "t1"))
    hub = app.state.hub
    hub.state.system_state["global_config"]["console_credential_sources"] = {
        "t1": "current_password"}
    hub.get_all_spokes_by_type = lambda _kind: ["own", "foreign"]
    hub.state.get_spoke_tenant = lambda sid: {"own": "t1", "foreign": "t2"}[sid]
    hub.state.get_module_name = lambda sid: sid
    hub.active_connections = {"own", "foreign"}
    hub._primary_key = lambda sid: sid
    hub.warm_get = lambda _kind, _sid: [
        {"id": "port", "name": "Available port", "connected": True}]
    hub.warm_fetched_at = lambda _kind, _sid: time.time()
    password = "test-private-seed-password"

    async def current(_hub, bucket):
        """Fail only the opted-in tenant's current resolution."""
        assert bucket == "t1"
        if failure == "unavailable":
            raise HTTPException(503, password)
        return {"username": "current-admin", "password": password}

    async def request(sid, command, payload, **kwargs):
        """Return ports independently from a failed credential acknowledgement."""
        hub.sent.append((sid, command, payload))
        if command == "CONSOLE_SET_CREDENTIALS":
            assert sid == "own"
            raise TimeoutError(password)
        return {"status": "SUCCESS", "data": {"ports": [
            {"id": "port", "name": "Available port", "connected": True}]}}

    monkeypatch.setattr(credential_rotation, "current_credential", current)
    hub.request_response = request
    response = client.get("/api/console/ports?tenant=t2")
    assert response.status_code == 200, response.text
    assert any(port["spoke_id"] == "foreign" for port in response.json()["ports"])
    assert "own" not in hub._console_creds_seeded
    attempted = [payload for sid, command, payload in hub.sent
                 if sid == "own" and command == "CONSOLE_SET_CREDENTIALS"]
    assert attempted == ([] if failure == "unavailable" else [
        {"credentials": [{"username": "current-admin", "password": password}]}])
    assert password not in response.text + caplog.text


def test_current_source_reconnect_resolves_equivalent_spoke_tenant(current_console):
    """A case/whitespace-equivalent spoke owner cannot trigger named credential fallback."""
    hub, client, value, calls = current_console
    client.post("/api/console/credentials/selection", json={"source": "current_password"})
    hub._console_creds_seeded.clear()
    hub.sent.clear()
    calls.clear()
    hub.state.get_spoke_tenant = lambda sid: {"own": " T1 ", "foreign": "t2"}[sid]
    hub.state.get_module_name = lambda sid: sid
    hub.active_connections = {"own", "foreign"}
    hub._primary_key = lambda sid: sid
    hub.warm_get = lambda _kind, _sid: [
        {"id": "port", "name": "Available port", "connected": True}]
    hub.warm_fetched_at = lambda _kind, _sid: time.time()
    response = client.get("/api/console/ports?tenant=t1")
    assert response.status_code == 200, response.text
    assert ("own", "CONSOLE_SET_CREDENTIALS", {"credentials": [value]}) in hub.sent
    assert set(calls) == {"t1"}


def test_unavailable_current_source_does_not_use_named_or_legacy_credentials(
        current_console, monkeypatch, caplog):
    """Unavailable current data remains an explicit error and never seeds old accounts."""
    hub, client, value, _calls = current_console
    client.post("/api/console/credentials/selection", json={"source": "current_password"})
    hub.sent.clear()

    async def unavailable(_hub, _bucket):
        """Simulate a credential-bearing provider error that must be sanitized."""
        raise HTTPException(503, value["password"])

    monkeypatch.setattr(credential_rotation, "current_credential", unavailable)
    report = client.get("/api/console/credentials?tenant=t1").json()
    assert report["credentials"] == []
    assert report["credential_error"] == "Current tenant password is unavailable"
    result = client.post("/api/console/credentials/selection", json={"source": "current_password"})
    assert result.status_code == 503
    assert hub.sent == []
    assert value["password"] not in str(report) + result.text + caplog.text


def test_invalid_named_selection_cannot_clear_current_mode(current_console):
    """Validate a source change before mutating the existing current binding."""
    hub, client, _value, _calls = current_console
    client.post("/api/console/credentials/selection", json={"source": "current_password"})
    result = client.post("/api/console/credentials/selection",
                         json={"source": "named", "selected": ["missing"]})
    assert result.status_code == 400
    assert hub.state.system_state["global_config"]["console_credential_sources"] == {
        "t1": "current_password"}


def test_switch_back_to_named_accounts_is_explicit_and_tenant_scoped(current_console):
    """A deliberate named selection replaces the current source with the chosen account."""
    hub, client, _value, _calls = current_console
    client.post("/api/console/credentials/selection", json={"source": "current_password"})
    hub.sent.clear()
    result = client.post("/api/console/credentials/selection",
                         json={"source": "named", "selected": ["primary"]})
    assert result.status_code == 200
    assert hub.sent == [("own", "CONSOLE_SET_CREDENTIALS", {
        "credentials": [{"username": "u1", "password": "p1"}]})]
    assert not credential_rotation.console_uses_current(hub, "t1")


@pytest.mark.parametrize("start_current", [False, True])
def test_named_source_without_selection_preserves_existing_subset(current_console, start_current):
    """Saving a source without rendered candidates must not widen a named selection."""
    hub, client, _value, _calls = current_console
    result = client.post("/api/console/credentials/selection",
                         json={"selected": ["primary"]})
    assert result.status_code == 200
    if start_current:
        assert client.post("/api/console/credentials/selection",
                           json={"source": "current_password"}).status_code == 200
    hub.sent.clear()
    result = client.post("/api/console/credentials/selection", json={"source": "named"})
    assert result.status_code == 200, result.text
    assert result.json()["selection_active"] is True
    assert hub.state.system_state["global_config"]["console_credential_selection"]["t1"] == ["primary"]
    assert not credential_rotation.console_uses_current(hub, "t1")
    if start_current:
        assert hub.sent == [("own", "CONSOLE_SET_CREDENTIALS", {
            "credentials": [{"username": "u1", "password": "p1"}]})]


@pytest.mark.parametrize("body", [{"source": "named", "selected": None}, {}])
def test_explicit_clear_and_legacy_omission_still_use_all(current_console, body):
    """Explicit null and older clients without a source retain clear semantics."""
    hub, client, _value, _calls = current_console
    assert client.post("/api/console/credentials/selection",
                       json={"selected": ["primary"]}).status_code == 200
    result = client.post("/api/console/credentials/selection", json=body)
    assert result.status_code == 200
    assert result.json()["selection_active"] is False
    assert "t1" not in hub.state.system_state["global_config"]["console_credential_selection"]


def test_named_source_switch_clears_an_equivalent_stored_tenant_key(current_console):
    """A deliberate named switch cannot leave an equivalent current-source flag behind."""
    hub, client, _value, _calls = current_console
    hub.state.system_state["global_config"]["console_credential_sources"] = {
        " T1 ": "current_password"}
    result = client.post("/api/console/credentials/selection",
                         json={"source": "named", "selected": ["primary"]})
    assert result.status_code == 200, result.text
    assert hub.state.system_state["global_config"]["console_credential_sources"] == {}


def test_refresh_resolution_failure_is_explicit_pending(current_console, monkeypatch, caplog):
    """A saved source reports delivery failure without returning private provider text."""
    import asyncio
    hub, client, value, _calls = current_console
    client.post("/api/console/credentials/selection", json={"source": "current_password"})
    hub.sent.clear()

    async def unavailable(_hub, _bucket):
        """Simulate a provider failure after the source was saved."""
        raise HTTPException(503, value["password"])

    monkeypatch.setattr(credential_rotation, "current_credential", unavailable)
    result = asyncio.run(hub.console_refresh_current_credentials("t1"))
    assert result["status"] == "pending"
    assert result["reason"] == "Console credential resolution is unavailable"
    assert hub.sent == []
    assert value["password"] not in str(result) + caplog.text


def test_named_candidate_failure_keeps_current_metadata_available(
        current_console, monkeypatch, caplog):
    """An independent named-account outage does not hide the current source."""
    import cred_vault
    _hub, client, value, _calls = current_console
    monkeypatch.setattr(credential_rotation, "_current_password",
                        lambda _hub, _tenant: {"version_name": "network-v1"})

    async def unavailable(*args, **kwargs):
        """Never expose a credential-bearing provider error."""
        raise RuntimeError(value["password"])

    monkeypatch.setattr(cred_vault, "automation_list_by_type", unavailable)
    result = client.get("/api/console/credentials/candidates?tenant=t1")
    assert result.status_code == 200
    report = result.json()
    assert report["status"] == "partial"
    assert report["candidate_error"] == "Named Console credential candidates are unavailable"
    assert report["current_password"]["available"] is True
    assert report["candidates"] == []
    assert value["password"] not in result.text + caplog.text
