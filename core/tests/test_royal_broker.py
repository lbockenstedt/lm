"""Tests for the Royal broker's pending-approval trust boundary."""

import asyncio
from types import SimpleNamespace

import pytest
import royal_broker
from royal_broker import RoyalBroker
from royal_config import config_version

_CLIENT = "SHA256:" + "A" * 43


def _request(hub, challenge):
    """Build the configuration-bound request a live proxy would send."""
    tenant = hub.state.get_spoke_tenant("proxy1") or "acme"
    record = hub.state.tenant_state["tenants"].get(tenant, {})
    return {"challenge": challenge, "device_id": "sw1",
            "client_fingerprint": _CLIENT,
            "config_version": config_version(tenant, record.get("royal_sync") or {})}


def _authorize_bindings(broker, hub):
    """Simulate a global administrator approving the current records."""
    config = hub.state.tenant_state["tenants"]["acme"]["royal_sync"]
    broker.set_bindings("acme", config, broker.prepare_bindings("acme", config))


@pytest.fixture
def proxy_hub(monkeypatch):
    """Provide one authenticated proxy and one explicitly owned device."""
    monkeypatch.setenv("LM_APP_ENCRYPTION", "1")
    socket = object()
    state = SimpleNamespace(
        tenant_state={"tenants": {"acme": {"royal_sync": {
            "enabled": True, "authorized_clients": [{"fingerprint": _CLIENT, "user_id": "alice"}],
            "device_bindings": [{
                "device_id": "sw1", "address": "10.1.1.1",
                "vault_credential": {"bucket": "acme", "name": "login"},
            }],
        }}}},
        system_state={"users": {"alice": {}}, "global_config": {"nw_devices": [
            {"id": "sw1", "tenant_id": "acme", "name": "Switch", "address": "10.1.1.1"},
        ]}},
        get_spoke_tenant=lambda pk: "acme",
    )
    hub = SimpleNamespace(
        state=state, spoke_module_types={"proxy1": "proxy"},
        approved_modules={"proxy1": True}, spoke_authenticated={"proxy1": True},
        active_connections={"proxy1": socket}, spoke_enc_capable={"proxy1": True},
    )
    conn = SimpleNamespace(pk="proxy1", websocket=socket)
    return hub, conn


def test_request_is_single_use_and_rechecks_bindings(proxy_hub):
    """A valid approval is consumed once and lost on a proxy reconnect."""
    hub, conn = proxy_hub
    broker = RoyalBroker(hub)
    challenge = "a" * 32
    assert broker.begin(conn, _request(hub, challenge))
    assert not broker.begin(conn, _request(hub, challenge))
    request = broker.peek(challenge)
    assert request and request["tenant"] == "acme"
    assert broker.consume(challenge, request)
    assert not broker.consume(challenge, request)
    assert broker.begin(conn, _request(hub, challenge))
    hub.active_connections["proxy1"] = object()
    assert broker.peek(challenge) is None


@pytest.mark.parametrize("change", [
    "unapproved", "unauthenticated", "wrong_role", "unassigned", "shared",
    "disabled", "wrong_tenant", "duplicate_id", "excluded", "encryption_off",
])
def test_request_refuses_invalid_trust_boundary(proxy_hub, monkeypatch, change):
    """Requests never cross tenants or originate from an untrusted proxy."""
    hub, conn = proxy_hub
    device = hub.state.system_state["global_config"]["nw_devices"][0]
    if change == "unapproved":
        hub.approved_modules["proxy1"] = False
    elif change == "unauthenticated":
        hub.spoke_authenticated["proxy1"] = False
    elif change == "wrong_role":
        hub.spoke_module_types["proxy1"] = "nw"
    elif change == "unassigned":
        hub.state.get_spoke_tenant = lambda pk: None
    elif change == "shared":
        hub.state.tenant_state["tenants"]["shared"] = {"royal_sync": {"enabled": True}}
        hub.state.get_spoke_tenant = lambda pk: "shared"
        device["tenant_id"] = "shared"
    elif change == "disabled":
        hub.state.tenant_state["tenants"]["acme"]["royal_sync"]["enabled"] = False
    elif change == "wrong_tenant":
        device["tenant_id"] = "other"
    elif change == "duplicate_id":
        hub.state.system_state["global_config"]["nw_devices"].append(dict(device))
    elif change == "excluded":
        device["royal_exclude"] = True
    elif change == "encryption_off":
        monkeypatch.setenv("LM_APP_ENCRYPTION", "0")
    broker = RoyalBroker(hub)
    assert not broker.begin(conn, _request(hub, "a" * 32))
    assert not broker.requests


def test_request_expires(proxy_hub, monkeypatch):
    """Expired requests cannot be inspected or consumed."""
    hub, conn = proxy_hub
    clock = [100.0]
    monkeypatch.setattr(royal_broker.time, "monotonic", lambda: clock[0])
    broker = RoyalBroker(hub)
    challenge = "a" * 32
    assert broker.begin(conn, _request(hub, challenge))
    request = broker.peek(challenge)
    clock[0] += 91
    assert broker.peek(challenge) is None
    assert not broker.consume(challenge, request)


@pytest.mark.asyncio
async def test_registration_acknowledges_only_a_valid_request(proxy_hub):
    """The proxy receives an acknowledgement only after the hub records its request."""
    from main import LabManagerHub

    hub, conn = proxy_hub
    conn.spoke_id = conn.pk
    sent = []

    async def send(message):
        sent.append(message.payload.data)

    hub.send_to_spoke = send
    msg = {"header": {"message_id": "request-id"}}
    payload = {"data": _request(hub, "a" * 32)}
    await LabManagerHub._spoke_msg_royal_ssh_request(hub, conn, msg, payload, None)
    assert sent[-1] == {"correlation_id": "request-id", "result": {"status": "SUCCESS"}}
    await LabManagerHub._spoke_msg_royal_ssh_request(hub, conn, msg, payload, None)
    assert sent[-1]["result"]["status"] == "ERROR"


@pytest.mark.asyncio
async def test_approval_sends_only_current_vault_login_to_bound_proxy(proxy_hub, monkeypatch, caplog):
    """A consumed approval delivers credentials only to the requesting proxy."""
    hub, conn = proxy_hub
    device = hub.state.system_state["global_config"]["nw_devices"][0]
    device["vault_credential"] = {"bucket": "acme", "name": "login"}
    sent = []

    async def vault(_hub, bucket, name):
        assert (bucket, name) == ("acme", "login")
        return {"username": "operator", "password": "device-password-marker"}

    async def send(proxy, command, data, timeout):
        sent.append((proxy, command, data))
        return {"status": "SUCCESS"}

    monkeypatch.setattr(royal_broker.cred_vault, "automation_get", vault)
    hub.request_response = send
    broker = RoyalBroker(hub)
    _authorize_bindings(broker, hub)
    challenge = "a" * 32
    assert broker.begin(conn, _request(hub, challenge))
    pending = broker.peek(challenge)
    results = await asyncio.gather(
        broker.approve(challenge, pending, lambda: True, "alice"),
        broker.approve(challenge, pending, lambda: True, "alice"),
    )
    assert sorted(results) == [False, True]
    assert len(sent) == 1
    assert sent[0][0:2] == ("proxy1", "ROYAL_SSH_CREDENTIAL")
    assert sent[0][2]["password"] == "device-password-marker"
    assert "device-password-marker" not in caplog.text
    assert challenge not in caplog.text


@pytest.mark.asyncio
async def test_freeze_blocks_new_approvals_and_drains_vault_lookup(proxy_hub, monkeypatch):
    """A settings freeze blocks new requests and invalidates a lookup already in progress."""
    hub, conn = proxy_hub
    hub.state.system_state["global_config"]["nw_devices"][0]["vault_credential"] = {
        "bucket": "acme", "name": "login"}
    started, release = asyncio.Event(), asyncio.Event()
    sent = []

    async def vault(*args):
        started.set()
        await release.wait()
        return {"username": "operator", "password": "marker"}

    async def send(*args, **kwargs):
        sent.append(True)
        return {"status": "SUCCESS"}

    monkeypatch.setattr(royal_broker.cred_vault, "automation_get", vault)
    hub.request_response = send
    broker = RoyalBroker(hub)
    _authorize_bindings(broker, hub)
    challenge = "a" * 32
    assert broker.begin(conn, _request(hub, challenge))
    approval = asyncio.create_task(broker.approve(challenge, broker.peek(challenge), lambda: True, "alice"))
    await asyncio.wait_for(started.wait(), 5)
    broker.frozen_tenants.add("acme")
    assert not broker.begin(conn, _request(hub, "b" * 32))
    assert not await broker.drain_approvals("acme", timeout=0)
    release.set()
    assert await asyncio.wait_for(broker.drain_approvals("acme", timeout=5), 5)
    assert not await approval and not sent


@pytest.mark.asyncio
async def test_cancelled_caller_does_not_hide_in_flight_delivery(proxy_hub, monkeypatch):
    """A cancelled browser request remains tracked until its existing send ends."""
    hub, conn = proxy_hub
    hub.state.system_state["global_config"]["nw_devices"][0]["vault_credential"] = {
        "bucket": "acme", "name": "login"}
    started, release = asyncio.Event(), asyncio.Event()

    async def vault(*args):
        return {"username": "operator", "password": "marker"}

    async def send(*args, **kwargs):
        started.set()
        await release.wait()
        return {"status": "SUCCESS"}

    monkeypatch.setattr(royal_broker.cred_vault, "automation_get", vault)
    hub.request_response = send
    broker = RoyalBroker(hub)
    _authorize_bindings(broker, hub)
    challenge = "a" * 32
    assert broker.begin(conn, _request(hub, challenge))
    approval = asyncio.create_task(broker.approve(challenge, broker.peek(challenge), lambda: True, "alice"))
    await asyncio.wait_for(started.wait(), 5)
    approval.cancel()
    with pytest.raises(asyncio.CancelledError):
        await approval
    broker.frozen_tenants.add("acme")
    assert not await broker.drain_approvals("acme", timeout=0)
    release.set()
    assert await asyncio.wait_for(broker.drain_approvals("acme", timeout=5), 5)


@pytest.mark.asyncio
async def test_cancelled_caller_cannot_start_delivery_after_vault_lookup(proxy_hub, monkeypatch):
    """Cancelling the browser during lookup prevents a later credential send."""
    hub, conn = proxy_hub
    hub.state.system_state["global_config"]["nw_devices"][0]["vault_credential"] = {
        "bucket": "acme", "name": "login"}
    started, release = asyncio.Event(), asyncio.Event()
    sent = []

    async def vault(*args):
        started.set()
        await release.wait()
        return {"username": "operator", "password": "marker"}

    async def send(*args, **kwargs):
        sent.append(True)
        return {"status": "SUCCESS"}

    monkeypatch.setattr(royal_broker.cred_vault, "automation_get", vault)
    hub.request_response = send
    broker = RoyalBroker(hub)
    _authorize_bindings(broker, hub)
    challenge = "a" * 32
    assert broker.begin(conn, _request(hub, challenge))
    approval = asyncio.create_task(broker.approve(challenge, broker.peek(challenge), lambda: True, "alice"))
    await asyncio.wait_for(started.wait(), 5)
    approval.cancel()
    with pytest.raises(asyncio.CancelledError):
        await approval
    release.set()
    assert await asyncio.wait_for(broker.drain_approvals("acme", timeout=5), 5)
    assert not sent


@pytest.mark.asyncio
async def test_approval_requires_proxy_acknowledgement(proxy_hub, monkeypatch):
    """A timeout or rejection is not reported as an approved connection."""
    hub, conn = proxy_hub
    hub.state.system_state["global_config"]["nw_devices"][0]["vault_credential"] = {
        "bucket": "acme", "name": "login"}

    async def vault(*args):
        return {"username": "operator", "password": "marker"}

    async def reject(*args, **kwargs):
        return {"status": "ERROR", "message": "timed out"}

    monkeypatch.setattr(royal_broker.cred_vault, "automation_get", vault)
    hub.request_response = reject
    broker = RoyalBroker(hub)
    _authorize_bindings(broker, hub)
    challenge = "a" * 32
    assert broker.begin(conn, _request(hub, challenge))
    pending = broker.peek(challenge)
    assert not await broker.approve(challenge, pending, lambda: True, "alice")
    assert broker.peek(challenge) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["missing", "destination", "credential", "duplicate"])
async def test_approval_rejects_unapproved_device_binding(proxy_hub, monkeypatch, change):
    """Only the independently approved destination and vault reference reach the vault."""
    hub, conn = proxy_hub
    device = hub.state.system_state["global_config"]["nw_devices"][0]
    device["vault_credential"] = {"bucket": "acme", "name": "login"}
    broker = RoyalBroker(hub)
    _authorize_bindings(broker, hub)
    bindings = hub.state.tenant_state["tenants"]["acme"]["royal_sync"]["device_bindings"]
    if change == "missing":
        bindings.clear()
    elif change == "destination":
        device["address"] = "10.1.1.2"
    elif change == "credential":
        device["vault_credential"]["name"] = "another-login"
    else:
        bindings.append(dict(bindings[0]))
    calls = []

    async def vault(*args):
        calls.append(args)

    monkeypatch.setattr(royal_broker.cred_vault, "automation_get", vault)
    challenge = "a" * 32
    assert broker.begin(conn, _request(hub, challenge))
    assert not await broker.approve(challenge, broker.peek(challenge), lambda: True, "alice")
    assert calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["recreated", "restart"])
async def test_device_identity_must_be_reapproved_after_replacement_or_restart(proxy_hub, monkeypatch, change):
    """Reused IDs and new hub processes cannot inherit an old approval."""
    hub, conn = proxy_hub
    devices = hub.state.system_state["global_config"]["nw_devices"]
    devices[0]["vault_credential"] = {"bucket": "acme", "name": "login"}
    broker = RoyalBroker(hub)
    _authorize_bindings(broker, hub)
    if change == "recreated":
        devices[0] = dict(devices[0])
    else:
        broker = RoyalBroker(hub)
    calls = []

    async def vault(*args):
        calls.append(args)

    monkeypatch.setattr(royal_broker.cred_vault, "automation_get", vault)
    challenge = "a" * 32
    assert broker.begin(conn, _request(hub, challenge))
    assert not await broker.approve(challenge, broker.peek(challenge), lambda: True, "alice")
    assert calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["different_user", "recreated_user"])
async def test_client_key_is_bound_to_the_approved_user_record(proxy_hub, monkeypatch, change):
    """A different or recreated account cannot approve another user's client key."""
    hub, conn = proxy_hub
    hub.state.system_state["global_config"]["nw_devices"][0]["vault_credential"] = {
        "bucket": "acme", "name": "login"}
    broker = RoyalBroker(hub)
    _authorize_bindings(broker, hub)
    challenge = "a" * 32
    assert broker.begin(conn, _request(hub, challenge))
    if change == "recreated_user":
        hub.state.system_state["users"]["alice"] = {}
    calls = []

    async def vault(*args):
        calls.append(args)

    monkeypatch.setattr(royal_broker.cred_vault, "automation_get", vault)
    actor = "bob" if change == "different_user" else "alice"
    assert not await broker.approve(challenge, broker.peek(challenge), lambda: True, actor)
    assert not calls


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["wrong_bucket", "revoked", "rebound", "credential_changed", "config_changed"])
async def test_approval_does_not_send_after_boundary_changes(proxy_hub, monkeypatch, change):
    """Vault access and delivery fail closed on wrong or changed bindings."""
    hub, conn = proxy_hub
    device = hub.state.system_state["global_config"]["nw_devices"][0]
    device["vault_credential"] = {"bucket": "acme", "name": "login"}
    sent = []
    authorized = [True]

    async def vault(_hub, bucket, name):
        if change == "revoked":
            authorized[0] = False
        elif change == "rebound":
            hub.active_connections["proxy1"] = object()
        elif change == "credential_changed":
            device["vault_credential"] = {"bucket": "acme", "name": "new-login"}
        elif change == "config_changed":
            hub.state.tenant_state["tenants"]["acme"]["royal_sync"]["gateway_cidrs"] = ["192.0.2.0/24"]
        return {"username": "operator", "password": "marker"}

    async def send(proxy, command, data, timeout):
        sent.append((proxy, command, data))
        return {"status": "SUCCESS"}

    monkeypatch.setattr(royal_broker.cred_vault, "automation_get", vault)
    hub.request_response = send
    broker = RoyalBroker(hub)
    _authorize_bindings(broker, hub)
    challenge = "a" * 32
    assert broker.begin(conn, _request(hub, challenge))
    pending = broker.peek(challenge)
    if change == "wrong_bucket":
        device["vault_credential"] = {"bucket": "other", "name": "login"}
    assert not await broker.approve(challenge, pending, lambda: authorized[0], "alice")
    assert sent == []
