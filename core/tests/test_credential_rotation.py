"""Tenant rotation evidence, immutable credentials and failure recovery."""
import ast
import copy
from pathlib import Path

import access
import cred_vault as cv
import credential_rotation as rotation
import pytest
from _fakes import FakeHub, FakeState


@pytest.fixture
def hub():
    """Create a tenant-owned target and an unrelated tenant's matching name."""
    devices = [
        {"id": "d1", "name": "SWITCH", "tenant_id": "t1", "spoke_id": "nw1",
         "vault_credential": {"bucket": "t1", "name": "network"}},
        {"id": "d2", "name": "OTHER", "tenant_id": "t2", "spoke_id": "nw2",
         "vault_credential": {"bucket": "t2", "name": "network"}},
    ]
    h = FakeHub(FakeState(system_state={
        "global_config": {"nw_devices": devices},
        "module_metadata": {"nw1": {"tenant_id": "t1"}, "nw2": {"tenant_id": "t2"}},
    }, tenants={"t1": {}, "t2": {}}))
    async def push(spoke):
        """Stand in for the normal reconnect/configuration push."""
        return
    h.push_config_to_spoke = push
    return h


async def seed(hub):
    """Store a real encrypted login and enable the tenant policy."""
    await cv.set_bucket_psk(hub, "t1", "test-passphrase")
    await cv.put_secret(hub, "t1", "network", {"password": "old-test-password"},
                        mode="hub", sec_type="login", psk="test-passphrase")
    await rotation.set_policy(hub, "t1", 30, True, "tenant-admin")


@pytest.mark.asyncio
async def test_stage_keeps_old_secret_and_rejects_reuse(hub):
    """Staging leaves device authentication intact and exposes no plaintext."""
    await seed(hub)
    await rotation.stage(hub, "t1", "network", {"password": "new-test-password"},
                         "test-passphrase", "tenant-admin")
    assert await cv.automation_get(hub, "t1", "network") == {"password": "old-test-password"}
    report = rotation.report(hub, "t1")
    assert report["targets"][0]["status"] == "unknown"
    assert [r["target"] for r in report["targets"]] == ["SWITCH"]
    assert "test-password" not in str(report)
    assert "test-password" not in str(hub.state.system_state)
    with pytest.raises(cv.CredVaultError, match="differ"):
        await rotation.stage(hub, "t1", "network", {"password": "new-test-password"},
                             "test-passphrase", "tenant-admin")
    assert rotation.managed_ref(hub, "t1", "network")
    for version in rotation._state(hub, "t1")["groups"]["network"]["versions"]:
        assert rotation.managed_ref(hub, "t1", version["name"])


@pytest.mark.asyncio
async def test_report_includes_unenrolled_targets_and_unknown_dates(hub):
    """No vault update timestamp is mistaken for a verified target change."""
    await seed(hub)
    row = rotation.report(hub, "t1")["targets"][0]
    assert row["status"] == "unknown" and row["last_verified_rotation_at"] is None
    assert rotation.report(hub, "t2")["targets"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("state,expected", [
    ("missing", "unknown"), ("failed", "unknown"), ("stale", "unknown"),
    ("identity_changed", "unknown"), ("older", "non_compliant"),
    ("current", "policy_disabled"),
])
async def test_disabled_policy_preserves_credential_evidence_states(hub, state, expected):
    """Disabling the age deadline must not hide unknown or older credentials."""
    await seed(hub)
    await rotation.stage(hub, "t1", "network", {"password": "new-test-password"},
                         "test-passphrase", "tenant-admin")
    await rotation.set_policy(hub, "t1", 30, False, "tenant-admin")
    if state != "missing":
        target = hub.state.system_state["global_config"]["nw_devices"][0]
        obs = {"version": 1 if state == "older" else 2, "outcome": "verified",
               "checked_at": 100000, "last_verified_rotation_at": 99000,
               "identity": rotation._identity(target)}
        if state == "failed":
            obs["outcome"] = "unknown"
        elif state == "stale":
            obs["checked_at"] = 1
        elif state == "identity_changed":
            obs["identity"] = []
        rotation._state(hub, "t1")["groups"]["network"]["observations"]["nw_devices:d1"] = obs
    assert rotation.report(hub, "t1", now=100000)["targets"][0]["status"] == expected


@pytest.mark.asyncio
async def test_verified_transition_and_repeat_check_does_not_reset_age(hub, monkeypatch):
    """Only observing an older then newer version records a verified change."""
    await seed(hub)
    clock = [100000]
    monkeypatch.setattr(rotation.time, "time", lambda: clock[0])
    version = [1]
    calls = []

    async def relay(spoke, command, body, **kwargs):
        """Return a transport envelope with only authenticated version evidence."""
        calls.append((spoke, command, body))
        return {"payload": {"data": {"status": "SUCCESS", "data": {"version": version[0]}}}}

    hub.request_response = relay
    await rotation.stage(hub, "t1", "network", {"password": "new-test-password"},
                         "test-passphrase", "tenant-admin")
    await rotation.check(hub, "t1", "network", "d1")
    assert rotation.report(hub, "t1")["targets"][0]["status"] == "non_compliant"
    clock[0] += 301
    version[0] = 2
    await rotation.check(hub, "t1", "network", "d1")
    row = rotation.report(hub, "t1")["targets"][0]
    assert row["status"] == "current"
    changed = row["last_verified_rotation_at"]
    clock[0] += 301
    await rotation.check(hub, "t1", "network", "d1")
    assert rotation.report(hub, "t1")["targets"][0]["last_verified_rotation_at"] == changed
    with pytest.raises(cv.CredVaultError, match="five minutes"):
        await rotation.check(hub, "t1", "network", "d1")
    assert all(c[0] == "nw1" and c[2]["tenant"] == "t1" for c in calls)
    assert rotation.report(hub, "t1", now=changed + 30 * 86400)["targets"][0]["status"] == "unknown"


@pytest.mark.asyncio
async def test_check_returns_completion_time_not_attempt_start(hub, monkeypatch):
    """A slow successful authentication labels when verification actually finished."""
    await seed(hub)
    clock = [100000]
    monkeypatch.setattr(rotation.time, "time", lambda: clock[0])
    await rotation.stage(hub, "t1", "network", {"password": "new-test-password"},
                         "test-passphrase", "tenant-admin")

    async def relay(*args, **kwargs):
        """Advance the clock during the real command boundary."""
        clock[0] += 20
        return {"status": "SUCCESS", "data": {"version": 2}}

    hub.request_response = relay
    result = await rotation.check(hub, "t1", "network", "d1")
    assert result["checked_at"] == 100020
    state = rotation._state(hub, "t1")["groups"]["network"]
    assert state["observations"]["nw_devices:d1"]["checked_at"] == result["checked_at"]


@pytest.mark.asyncio
async def test_unknown_reply_preserves_history_but_is_not_current(hub):
    """An old spoke, timeout or empty reply never certifies compliance."""
    await seed(hub)

    async def relay(*args, **kwargs):
        """Emulate a spoke that does not implement the new command."""
        return {"status": "ERROR", "message": "Unknown command"}

    hub.request_response = relay
    with pytest.raises(cv.CredVaultError, match="not verified"):
        await rotation.check(hub, "t1", "network", "d1")
    assert rotation.report(hub, "t1")["targets"][0]["status"] == "unknown"
    with pytest.raises(cv.CredVaultError, match="not found"):
        await rotation.check(hub, "t1", "network", "d2")


@pytest.mark.asyncio
async def test_failed_persist_rolls_back_policy(hub, monkeypatch):
    """A persistence failure must not return an unsaved success."""
    before = copy.deepcopy(rotation.policy(hub, "t1"))

    async def fail():
        """Emulate an unavailable durable state writer."""
        raise OSError("disk full")

    monkeypatch.setattr(hub.state, "save_state_now", fail)
    with pytest.raises(OSError):
        await rotation.set_policy(hub, "t1", 7, True, "tenant-admin")
    assert rotation.policy(hub, "t1") == before


@pytest.mark.asyncio
@pytest.mark.parametrize("period,enabled", [(0, True), (True, True), ("30", True), (30, "yes")])
async def test_policy_rejects_invalid_input(hub, period, enabled):
    """Invalid rotation intervals and flags are explicitly rejected."""
    with pytest.raises(cv.CredVaultError):
        await rotation.set_policy(hub, "t1", period, enabled, "tenant-admin")


def route_guard(hub, session):
    """Lift real route guards without booting the complete hub."""
    tree = ast.parse((Path(__file__).parents[1] / "src/routes/cred_vault.py").read_text())
    namespace = {"hub": hub, "access": access, "_cv": cv, "_rotation": rotation,
                 "_sess": lambda request: session}
    from fastapi import HTTPException, Request
    namespace["HTTPException"] = HTTPException
    namespace["Request"] = Request
    wanted = {"_acting_tenants", "_all_tenants", "_rotation_tenant", "_protect_rotation_ref",
              "_is_global_admin", "_reachable", "_require_reach", "_body"}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in wanted:
            exec(compile(ast.Module(body=[node], type_ignores=[]), "<guards>", "exec"), namespace)  # noqa: S102
    return namespace


@pytest.mark.parametrize("role,tenants,bucket", [
    ("tenant_admin", ["t1"], "t2"), ("admin", ["t1"], "t1"),
    ("tenant_admin", [], "t1"), ("tenant_admin", ["t1"], "__admin__"),
    ("user", ["t1"], "t1"), ("tenant_admin", ["T1"], "t1"),
])
def test_rotation_guard_denies_non_owner(hub, role, tenants, bucket):
    """Role, exact bucket ownership and live tenant identity all gate access."""
    session = {"user": {"permissions": {"role": role}, "tenants": tenants}}
    with pytest.raises(Exception) as error:
        route_guard(hub, session)["_rotation_tenant"](None, bucket)
    assert error.value.status_code == 404


def test_rotation_guard_allows_own_tenant_admin(hub):
    """An assigned tenant administrator may manage their own rotation policy."""
    session = {"user": {"permissions": {"role": "tenant_admin"}, "tenants": ["t1"]}}
    assert route_guard(hub, session)["_rotation_tenant"](None, "t1") == session


@pytest.mark.parametrize("extra", [{"admin": True}, {"read_only": True}])
def test_rotation_guard_denies_global_or_readonly_tenant_role(hub, extra):
    """Mixed-role and read-only sessions cannot gain tenant rotation writes."""
    session = {"user": {"permissions": {"role": "tenant_admin", **extra}, "tenants": ["t1"]}}
    with pytest.raises(Exception) as error:
        route_guard(hub, session)["_rotation_tenant"](None, "t1")
    assert error.value.status_code == 404


@pytest.mark.asyncio
async def test_wrong_psk_and_account_change_leave_versions_untouched(hub):
    """A tenant cannot stage without the vault PSK or change account identity."""
    await seed(hub)
    for value, psk in [({"password": "new-test-password"}, "wrong"),
                       ({"password": "new-test-password", "username": "other"}, "test-passphrase")]:
        with pytest.raises(cv.CredVaultError):
            await rotation.stage(hub, "t1", "network", value, psk, "tenant-admin")
    assert not rotation._state(hub, "t1").get("groups")
    assert await cv.automation_get(hub, "t1", "network") == {"password": "old-test-password"}


@pytest.mark.asyncio
async def test_api_key_cannot_be_certified_by_an_ssh_password(hub):
    """Password success cannot certify an unrelated API-key rotation."""
    await seed(hub)
    await cv.put_secret(hub, "t1", "network",
                        {"password": "old-test-password", "api_key": "old-api-test"},
                        mode="hub", psk="test-passphrase")
    await rotation.stage(hub, "t1", "network", {"api_key": "new-api-test"},
                         "test-passphrase", "tenant-admin")
    assert rotation.report(hub, "t1")["targets"][0]["check_supported"] is False
    with pytest.raises(cv.CredVaultError, match="adapter unavailable"):
        await rotation.check(hub, "t1", "network", "d1")


@pytest.mark.asyncio
@pytest.mark.parametrize(("family", "transport"), [("cx_switch", "ssh"), ("aos_switch", "ssh"), ("aos_switch", "auto")])
async def test_password_reset_records_verified_change_and_updates_saved_reference(hub, monkeypatch, family, transport):
    """Only an explicit successful adapter response records a device reset."""
    await seed(hub)
    target = hub.state.system_state["global_config"]["nw_devices"][0]
    target.update(object_type=family, transport=transport, username="operator")
    await rotation.stage(hub, "t1", "network", {"password": "new-test-password"},
                         "test-passphrase", "tenant-admin")
    calls, clock = [], [100000]
    monkeypatch.setattr(rotation.time, "time", lambda: clock[0])

    async def relay(spoke, command, body, **kwargs):
        """Return freshly authenticated and persisted adapter evidence."""
        calls.append((spoke, command, body))
        return {"status": "SUCCESS", "data": {"version": 2, "changed": len(calls) == 1}}

    hub.request_response = relay
    assert rotation.report(hub, "t1")["targets"][0]["reset_supported"]
    await rotation.check(hub, "t1", "network", "d1", apply=True)
    row = rotation.report(hub, "t1")["targets"][0]
    assert row["status"] == "current" and row["last_verified_rotation_at"] == 100000
    assert calls[0][1] == "NW_RESET_CREDENTIAL" and calls[0][2]["tenant"] == "t1"
    assert target["vault_credential"]["name"] != "network"
    clock[0] += 301
    await rotation.check(hub, "t1", "network", "d1", apply=True)
    assert rotation.report(hub, "t1")["targets"][0]["last_verified_rotation_at"] == 100000


@pytest.mark.asyncio
async def test_password_reset_failure_keeps_recovery_reference_and_unknown_status(hub):
    """An inconclusive write cannot publish a successful reset or discard old credentials."""
    await seed(hub)
    target = hub.state.system_state["global_config"]["nw_devices"][0]
    target.update(object_type="cx_switch", transport="ssh", username="operator")
    await rotation.stage(hub, "t1", "network", {"password": "new-test-password"},
                         "test-passphrase", "tenant-admin")

    async def relay(*args, **kwargs):
        """Emulate a timeout after an attempted reset."""
        return {"status": "ERROR", "message": "manual recovery required"}

    hub.request_response = relay
    with pytest.raises(cv.CredVaultError, match="outcome unknown"):
        await rotation.check(hub, "t1", "network", "d1", apply=True)
    assert target["vault_credential"]["name"] == "network"
    assert rotation.report(hub, "t1")["targets"][0]["status"] == "unknown"


@pytest.mark.asyncio
@pytest.mark.parametrize("apply", [False, True])
@pytest.mark.parametrize("observed", [None, 2])
async def test_multiple_pending_versions_use_the_targets_known_recovery_password(hub, monkeypatch, apply, observed):
    """A lagging device must not lose its usable password when other versions are staged."""
    await seed(hub)
    target = hub.state.system_state["global_config"]["nw_devices"][0]
    target.update(object_type="cx_switch", transport="ssh", username="operator")
    await rotation.stage(hub, "t1", "network", {"password": "second-test-password"},
                         "test-passphrase", "tenant-admin")
    await rotation.stage(hub, "t1", "network", {"password": "third-test-password"},
                         "test-passphrase", "tenant-admin")
    monkeypatch.setattr(rotation.time, "time", lambda: 100000)
    if observed:
        group = rotation._state(hub, "t1")["groups"]["network"]
        group["observations"]["nw_devices:d1"] = {
            "version": observed, "identity": rotation._identity(target), "checked_at": 99000,
            "outcome": "verified"}
    calls = []

    async def relay(spoke, command, payload, **kwargs):
        """Capture the actual bounded candidate list sent to NW."""
        calls.append(payload)
        return {"status": "SUCCESS", "data": {"version": 3, "changed": apply}}

    hub.request_response = relay
    await rotation.check(hub, "t1", "network", "d1", apply=apply)
    assert [candidate["version"] for candidate in calls[0]["candidates"]] == [3, observed or 1]
    assert calls[0]["candidates"][1]["credential"]["password"] == (
        "second-test-password" if observed else "old-test-password")


def test_reset_route_uses_the_same_own_tenant_guard():
    """The write adapter cannot bypass the vault's existing tenant/role guard."""
    tree = ast.parse((Path(__file__).parents[1] / "src/routes/cred_vault.py").read_text())
    route = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)
                 and n.name == "cv_rotation_apply")
    source = ast.unparse(route)
    assert "_rotation_tenant(request, bucket)" in source
    assert "apply=True" in source


@pytest.mark.asyncio
@pytest.mark.parametrize("permissions,tenants,allowed", [
    ({"role": "tenant_admin"}, ["t1"], True),
    ({"role": "tenant_admin"}, ["t2"], False),
    ({"role": "tenant_admin", "read_only": True}, ["t1"], False),
    ({"role": "tenant_admin", "admin": True}, ["t1"], False),
    ({"admin": True}, [], False),
])
async def test_reset_route_executes_real_guard_before_adapter(hub, monkeypatch, permissions, tenants, allowed):
    """The actual route function refuses unauthorized writes before dispatch."""
    session = {"user": {"permissions": permissions, "tenants": tenants}}
    namespace = route_guard(hub, session)
    calls = []

    async def body(request):
        """Return a validated synthetic request body."""
        return {"bucket": "t1", "name": "network", "device_id": "d1"}

    async def check(*args, **kwargs):
        """Capture adapter selection after authorization."""
        calls.append(kwargs)
        return {"version": 2}

    namespace.update({"Request": object, "_rotation_body": body})
    monkeypatch.setattr(rotation, "check", check)
    tree = ast.parse((Path(__file__).parents[1] / "src/routes/cred_vault.py").read_text())
    route = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)
                 and n.name == "cv_rotation_apply")
    route.decorator_list = []
    exec(compile(ast.Module(body=[route], type_ignores=[]), "<reset-route>", "exec"), namespace)  # noqa: S102
    if allowed:
        assert await namespace["cv_rotation_apply"](None) == {"status": "ok", "version": 2}
        assert calls == [{"apply": True}]
    else:
        with pytest.raises(Exception) as error:
            await namespace["cv_rotation_apply"](None)
        assert error.value.status_code == 404 and not calls
