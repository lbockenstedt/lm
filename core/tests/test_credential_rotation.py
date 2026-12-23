"""Tenant rotation evidence, immutable credentials and failure recovery."""
import asyncio
import ast
import copy
from pathlib import Path

import access
import cred_vault as cv
import credential_rotation as rotation
import instance_vault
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
async def test_nw_scan_current_label_preserves_history_and_references(hub):
    """Current has a stable dynamic reference while named versions remain fixed."""
    path = Path(__file__).resolve().parents[1] / "src/routes/nw.py"
    node = next(node for node in ast.walk(ast.parse(path.read_text()))
                if isinstance(node, ast.FunctionDef) and node.name == "_vault_scan_sets")
    namespace = {"access": access}
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), namespace)
    scan_sets = namespace["_vault_scan_sets"]
    await seed(hub)
    await cv.put_secret(hub, "t1", "manual (rotation 1 example)", {"password": "manual-test"},
                        mode="hub", sec_type="login", psk="test-passphrase")
    current = scan_sets(hub, "t1")[0]
    assert current == {"id": "current_password:t1", "name": "Current (not selected)", "username": "",
                       "tenant_id": "t1",
                       "vault_credential": {"bucket": "t1", "source": "current_password"}}
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    current["name"] = "Current (network)"
    first = rotation._current_password(hub, "t1")["version_name"]
    await rotation.stage(hub, "t1", "network", {"password": "new-test-password"},
                         "test-passphrase", "admin")
    latest = rotation._current_password(hub, "t1")["version_name"]
    before = copy.deepcopy(hub.state.system_state)
    assert scan_sets(hub, "t1")[0] == current
    assert scan_sets(hub, " T1 ")[0]["id"] == current["id"]
    rows = {row["vault_credential"]["name"]: row for row in scan_sets(hub, "t1")
            if row["vault_credential"].get("name")}
    for name in ("network", first, latest, "manual (rotation 1 example)"):
        assert rows[name]["name"] == f"{name} (vault)"
    for name, row in rows.items():
        assert row["id"] == f"vault:t1:{name}"
        assert row["vault_credential"] == {"bucket": "t1", "name": name}
    assert hub.state.system_state == before
    assert "test-password" not in str(rows)
    assert await cv.automation_get(hub, "t1", latest) == {"password": "new-test-password"}
    assert await rotation.current_credential(hub, "t1") == {"password": "new-test-password"}
    await cv.set_bucket_psk(hub, "t2", "other-test-passphrase")
    await cv.put_secret(hub, "t2", latest, {"password": "other-test-password"},
                        mode="hub", sec_type="login", psk="other-test-passphrase")
    assert scan_sets(hub, "t2")[1]["name"] == f"{latest} (vault)"
    await cv.put_secret(hub, "t1", "Local Admin Account - 12/25", {"password": "replacement-test"},
                        mode="hub", sec_type="login", psk="test-passphrase")
    await rotation.set_current_password(hub, "t1", "Local Admin Account - 12/25",
                                        "test-passphrase", "admin")
    current["name"] = "Current (Local Admin Account - 12/25)"
    assert scan_sets(hub, "t1")[0] == current
    await rotation.set_current_password(hub, "t1", "", "", "admin")
    current["name"] = "Current (not selected)"
    assert scan_sets(hub, "t1")[0] == current
    with pytest.raises(cv.CredVaultError):
        await rotation.current_credential(hub, "t1")


@pytest.mark.parametrize("bucket", [None, "ACME", " ACME "])
@pytest.mark.parametrize("requested", ["acme", "ACME", " acme "])
def test_nw_current_selection_uses_canonical_tenant_not_legacy_bucket(hub, bucket, requested):
    """Current uses the live tenant key; named references keep their actual bucket."""
    path = Path(__file__).resolve().parents[1] / "src/routes/nw.py"
    node = next(node for node in ast.walk(ast.parse(path.read_text()))
                if isinstance(node, ast.FunctionDef) and node.name == "_vault_scan_sets")
    namespace = {"access": access}
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), namespace)
    hub.state.tenant_state = {"tenants": {"acme": {}}}
    hub.state.system_state["global_config"] = {
        "credential_rotation": {"acme": {"current_password": "Local Admin Account - 12/25",
            "groups": {"Local Admin Account - 12/25": {
                "versions": [{"number": 1, "name": "snapshot"}]}}}},
        "cred_vault": {"secrets": {bucket: {"historical": {"mode": "hub", "type": "login"}}}
                      if bucket else {}},
    }
    rows = namespace["_vault_scan_sets"](hub, requested)
    assert rows[0] == {"id": "current_password:acme",
                      "name": "Current (Local Admin Account - 12/25)", "username": "",
                      "tenant_id": "acme",
                      "vault_credential": {"bucket": "acme", "source": "current_password"}}
    if bucket:
        assert rows[1]["id"] == f"vault:{bucket}:historical"
        assert rows[1]["vault_credential"] == {"bucket": bucket, "name": "historical"}
    else:
        assert len(rows) == 1


@pytest.mark.parametrize("requested", ["acme", "ACME", "Acme"])
def test_nw_current_selection_never_merges_legacy_twin_tenants(hub, monkeypatch, requested):
    """Distinct legacy tenants keep separate Current sources, never guessed aliases."""
    path = Path(__file__).resolve().parents[1] / "src/routes/nw.py"
    node = next(node for node in ast.walk(ast.parse(path.read_text()))
                if isinstance(node, ast.FunctionDef) and node.name == "_vault_scan_sets")
    namespace = {"access": access}
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), namespace)
    tenants = {"acme": {}, "ACME": {}}
    monkeypatch.setattr(access, "_AMBIGUOUS_TENANT_IDS", access._case_collisions(tenants))
    hub.state.tenant_state = {"tenants": tenants}
    hub.state.system_state["global_config"] = {"credential_rotation": {
        tenant: {"current_password": tenant, "groups": {
            tenant: {"versions": [{"number": 1, "name": "snapshot"}]}}}
        for tenant in tenants}}
    rows = namespace["_vault_scan_sets"](hub, requested)
    if requested not in tenants:
        assert rows == []
    else:
        assert len(rows) == 1
        assert rows[0]["id"] == f"current_password:{requested}"
        assert rows[0]["name"] == f"Current ({requested})"
        assert rows[0]["vault_credential"] == {"bucket": requested, "source": "current_password"}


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


@pytest.mark.parametrize("reference", [
    {"bucket": " t1 ", "name": "network"},
    {"bucket": " t1 ", "source": "current_password"},
])
def test_targets_normalize_reference_without_merging_distinct_vault_buckets(hub, reference):
    """Report the resolved bucket, but never alias different vault bucket keys."""
    config = hub.state.system_state["global_config"]
    config["credential_rotation"] = {"t1": {"current_password": "network"}}
    config["nw_devices"] = [
        {"id": "matched", "tenant_id": " T1 ", "vault_credential": reference},
        {"id": "different-bucket", "tenant_id": "t1",
         "vault_credential": {**reference, "bucket": "T1"}},
        {"id": "other-tenant", "tenant_id": "t2", "vault_credential": reference},
    ]
    assert [record["id"] for _, record in rotation.targets(hub, "t1", "network")] == ["matched"]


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
async def test_current_password_selection_snapshots_without_device_changes(hub):
    """Selection is tenant-local, immutable and report-only; clearing retains recovery."""
    await seed(hub)
    devices = copy.deepcopy(hub.state.system_state["global_config"]["nw_devices"])
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    context = rotation.scan_context(hub, "t1")
    assert context["current"]["version_name"] != "network"
    assert await cv.automation_get(hub, "t1", context["current"]["version_name"]) == {
        "password": "old-test-password"}
    assert hub.state.system_state["global_config"]["nw_devices"] == devices
    assert rotation.managed_ref(hub, "t1", "network")
    assert rotation.report(hub, "t1")["current_password"] == "network"
    assert "test-password" not in str(rotation.report(hub, "t1"))
    assert rotation.report(hub, "t2")["current_password"] is None
    await rotation.set_current_password(hub, "t1", "", "", "admin")
    assert rotation.report(hub, "t1")["current_password"] is None
    assert rotation.managed_ref(hub, "t1", context["current"]["version_name"])


@pytest.mark.asyncio
async def test_current_binding_follows_versions_and_preserves_device_identity(hub):
    """A live binding follows staging without changing stored refs or account names."""
    await seed(hub)
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    record = {"tenant_id": "t1", "username": "device-operator",
              "vault_credential": {"bucket": "t1", "source": "current_password"}}
    before = copy.deepcopy(record)
    first = await instance_vault.overlay(hub, record, "nw_devices")
    assert first == {"tenant_id": "t1", "username": "device-operator",
                     "password": "old-test-password"}
    await rotation.stage(hub, "t1", "network", {"password": "new-test-password"},
                         "test-passphrase", "admin")
    assert (await instance_vault.overlay(hub, record, "nw_devices"))["password"] == "new-test-password"
    assert record == before
    assert "test-password" not in str(hub.state.system_state)


@pytest.mark.asyncio
async def test_current_binding_keeps_ancillary_secrets_and_exact_password(hub):
    """Following a password must not lose same-entry SNMP/enable secrets or rename a login."""
    await seed(hub)
    await cv.put_secret(hub, "t1", "network", {
        "password": " exact-test-password ", "username": "vault-user",
        "snmp_community": "test-community", "enable_secret": "test-enable"},
        mode="hub", sec_type="login", psk="test-passphrase")
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    record = {"tenant_id": "t1", "username": "device-user", "api_token": "stale-inline",
              "vault_credential": {"bucket": "t1", "source": "current_password"}}
    result = await instance_vault.overlay(hub, record, "nw_devices")
    assert result == {"tenant_id": "t1", "username": "device-user",
                      "password": " exact-test-password ",
                      "snmp_community": "test-community", "enable_secret": "test-enable"}
    assert record["api_token"] == "stale-inline"


@pytest.mark.asyncio
async def test_current_binding_fails_closed_without_selection_or_for_another_tenant(hub):
    """No inline or retained fallback may satisfy an unavailable dynamic binding."""
    from fastapi import HTTPException
    await seed(hub)
    record = {"tenant_id": "t1", "username": "operator", "password": "unsafe-inline",
              "vault_credential": {"bucket": "t1", "source": "current_password"}}
    with pytest.raises(HTTPException) as failure:
        await instance_vault.overlay(hub, record, "nw_devices")
    assert failure.value.status_code == 503
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    record["tenant_id"] = "t2"
    with pytest.raises(HTTPException):
        await instance_vault.overlay(hub, record, "nw_devices")


@pytest.mark.asyncio
async def test_current_binding_rejects_an_obsolete_inflight_vault_read(hub, monkeypatch):
    """An asynchronously changed designation never supplies a stale module password."""
    await seed(hub)
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    async def changed(*args):
        """Change selection while the provider is returning its old value."""
        hub.state.system_state["global_config"]["credential_rotation"]["t1"]["current_password"] = None
        return {"password": "old-test-password"}
    monkeypatch.setattr(cv, "automation_get", changed)
    with pytest.raises(cv.CredVaultError, match="changed"):
        await rotation.current_credential(hub, "t1")


@pytest.mark.asyncio
@pytest.mark.parametrize("failed", [False, True])
async def test_selected_stage_refreshes_own_bindings_and_reports_partial_delivery(hub, failed, caplog):
    """A saved version drives refresh, but delivery failure is not a failed vault save."""
    await seed(hub)
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    device = hub.state.system_state["global_config"]["nw_devices"][0]
    device.update(username="device-user", vault_credential={"bucket": "t1", "source": "current_password"})
    seen = []

    async def refresh(tenant):
        """Inspect the newly saved immutable source without calling a vendor."""
        value = await rotation.current_credential(hub, tenant)
        seen.append((tenant, value["password"]))
        if failed:
            raise RuntimeError(value["password"])
        return {"status": "queued", "spokes": 1}

    hub.nw_refresh_current_credentials = refresh
    result = await rotation.stage(hub, "t1", "network", {"password": "next-test-password"},
                                  "test-passphrase", "admin")
    assert seen == [("t1", "next-test-password")]
    assert result["desired_version"] == 2
    assert result["module_refresh"]["status"] == ("pending" if failed else "queued")
    assert (await rotation.current_credential(hub, "t1"))["password"] == "next-test-password"
    assert device["vault_credential"] == {"bucket": "t1", "source": "current_password"}
    assert rotation.report(hub, "t1")["targets"][0]["last_verified_rotation_at"] is None
    assert "next-test-password" not in str(result) + caplog.text


@pytest.mark.asyncio
async def test_current_designation_cannot_be_cleared_while_modules_use_it(hub):
    """Do not leave an active dynamic binding with an absent current password."""
    await seed(hub)
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    hub.state.system_state["global_config"]["nw_devices"][0]["vault_credential"] = {
        "bucket": "t1", "source": "current_password"}
    with pytest.raises(cv.CredVaultError, match="change NW and Console bindings"):
        await rotation.set_current_password(hub, "t1", "", "", "admin")
    assert rotation._current_password(hub, "t1")["name"] == "network"


@pytest.mark.asyncio
async def test_selected_password_group_rejects_api_rotation_without_creating_versions(hub):
    """Current Password cannot silently turn into a mixed/API-only rotation group."""
    await seed(hub)
    await cv.put_secret(hub, "t1", "network", {"password": "old-test-password", "api_key": "old-api"},
                        mode="hub", sec_type="login", psk="test-passphrase")
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    hub.state.system_state["global_config"]["nw_devices"][0]["vault_credential"] = {
        "bucket": "t1", "source": "current_password"}
    before = copy.deepcopy(rotation._state(hub, "t1"))
    with pytest.raises(cv.CredVaultError, match="only the password"):
        await rotation.stage(hub, "t1", "network", {"api_key": "new-api"},
                             "test-passphrase", "admin")
    assert rotation._state(hub, "t1") == before


@pytest.mark.asyncio
async def test_current_scan_designation_preserves_existing_api_staging(hub):
    """The new binding restriction does not change legacy scan-only rotation."""
    await seed(hub)
    await cv.put_secret(hub, "t1", "network", {"password": "old-test-password", "api_key": "old-api"},
                        mode="hub", sec_type="login", psk="test-passphrase")
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    result = await rotation.stage(hub, "t1", "network", {"api_key": "new-api"},
                                  "test-passphrase", "admin")
    assert result["desired_version"] == 2
    assert (await rotation.current_credential(hub, "t1"))["password"] == "old-test-password"
    assert rotation.report(hub, "t1")["targets"][0]["check_supported"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("invalid", ["psk", "api_only", "snapshot", "save"])
async def test_current_password_selection_rejects_invalid_or_unpersisted_designations(hub, monkeypatch, invalid):
    """Invalid selections and failed saves preserve the existing designation and recovery."""
    await seed(hub)
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    before = copy.deepcopy(rotation._state(hub, "t1"))
    name, psk = "network", "test-passphrase"
    if invalid == "psk":
        psk = "wrong"
    elif invalid == "snapshot":
        name = rotation.scan_context(hub, "t1")["current"]["version_name"]
    else:
        name = "another"
        await cv.put_secret(hub, "t1", name,
                            {"api_key": "test-api"} if invalid == "api_only" else {"password": "test-other"},
                            mode="hub", psk=psk)
    if invalid == "save":
        async def failed_save():
            """Simulate a failed durable metadata write after the immutable snapshot."""
            raise OSError("test disk failure")
        monkeypatch.setattr(hub.state, "save_state_now", failed_save)
    with pytest.raises((cv.CredVaultError, OSError)):
        await rotation.set_current_password(hub, "t1", name, psk, "admin")
    assert rotation._state(hub, "t1") == before
    assert await cv.automation_get(hub, "t1", "network") == {"password": "old-test-password"}


@pytest.mark.asyncio
@pytest.mark.parametrize("ambiguous", ["address", "credential_id", "vault"])
async def test_scan_ambiguity_or_unavailable_vault_cannot_keep_previous_success(hub, monkeypatch, ambiguous):
    """Duplicate identities and failed desired-secret resolution cannot certify a fresh scan."""
    await seed(hub)
    target = hub.state.system_state["global_config"]["nw_devices"][0]
    target.update(address="192.0.2.1", username="operator")
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    context = rotation.scan_context(hub, "t1")
    hits = [{"address": target["address"], "credential_id": "scan1", "method": "ssh",
             "password_verified": True}]
    credentials = [{"id": "scan1", "username": "operator", "password": "old-test-password"}]
    await rotation.observe_scan(hub, "t1", "nw1", hits, credentials, context)
    assert rotation.report(hub, "t1")["scan_credentials"][0]["status"] == "current"
    if ambiguous == "address":
        duplicate = {**target, "id": "duplicate"}
        hub.state.system_state["global_config"]["nw_devices"].append(duplicate)
        context = rotation.scan_context(hub, "t1")
    elif ambiguous == "credential_id":
        credentials.append({**credentials[0], "password": "test-different"})
    else:
        async def unavailable(*args):
            """Simulate unavailable automation access to the selected immutable password."""
            raise cv.CredVaultError("unavailable")
        monkeypatch.setattr(cv, "automation_get", unavailable)
    if ambiguous == "vault":
        with pytest.raises(cv.CredVaultError, match="Unknown"):
            await rotation.observe_scan(hub, "t1", "nw1", hits, credentials, context)
    else:
        await rotation.observe_scan(hub, "t1", "nw1", hits, credentials, context)
    assert all(row["status"] == "unknown" for row in rotation.report(hub, "t1")["scan_credentials"])


@pytest.mark.asyncio
@pytest.mark.parametrize("result_kind,expected", [
    ("trusted", "current"), ("legacy", "unknown"), ("different", "non_compliant"),
    ("added", "current"), ("added_legacy", "unknown"), ("added_no_id", "unknown"),
    ("failed", "unknown"),
    ("vault_missing", "unknown"), ("failed_vault_missing", "unknown"),
    ("scheduled_failed_vault_missing", "unknown"), ("storage_failure", "unknown"),
    ("failed_storage", "unknown"), ("cancelled", "unknown"),
])
async def test_normal_scan_executor_uses_real_vault_overlay_and_persists_evidence(
        hub, monkeypatch, result_kind, expected):
    """The actual normal-scan executor carries trusted evidence from its RPC to the report."""
    from routes import nw
    await seed(hub)
    target = hub.state.system_state["global_config"]["nw_devices"][0]
    target.update(address="192.0.2.1", username="operator")
    await cv.put_secret(hub, "t1", "network",
                        {"username": "operator", "password": "old-test-password"},
                        mode="hub", psk="test-passphrase")
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    if result_kind == "different":
        await cv.put_secret(hub, "t1", "other",
                            {"username": "operator", "password": "test-other"},
                            mode="hub", psk="test-passphrase")
    credential = {"id": "scan1", "name": "Selected login", "tenant_id": "t1",
                  "vault_credential": {"bucket": "t1", "name": "other" if result_kind == "different" else "network"}}
    hub.state.system_state["global_config"]["nw_scan_credentials"] = [credential]
    adding = result_kind.startswith("added")
    if adding:
        hub.state.system_state["global_config"]["nw_devices"].remove(target)
    calls = []

    async def relay(spoke, command, payload, **kwargs):
        """Stand in only for the remote producer; use real hub overlay and consumer."""
        assert spoke == "nw1" and command == "NW_SCAN" and payload["tenant"] == "t1"
        calls.append(payload)
        assert payload["credentials"][0]["username"] == "operator"
        assert payload["credentials"][0]["password_evidence"] is True
        assert payload["credentials"][0]["password"] == (
            "test-other" if result_kind == "different" else "old-test-password")
        if "vault_missing" in result_kind:
            async def unavailable(*args):
                """Lose vault automation access only after the actual discovery succeeds."""
                raise cv.CredVaultError("unavailable")
            monkeypatch.setattr(cv, "automation_get", unavailable)
        if "storage" in result_kind or result_kind == "cancelled":
            async def failed_save(*args):
                """Fail observation persistence, distinctly from unavailable vault evidence."""
                if result_kind == "cancelled":
                    raise asyncio.CancelledError
                raise cv.CredVaultError("synthetic storage failure")
            monkeypatch.setattr(rotation, "_save", failed_save)
        if "failed" in result_kind:
            raise OSError("test scan unavailable")
        hit = {"address": target["address"], "hostname": "SWITCH", "object_type": "switch",
               "method": "ssh", "credential_id": "scan1"}
        if result_kind not in ("legacy", "added_legacy"):
            hit["password_verified"] = True
        if result_kind == "added_no_id":
            hit.pop("credential_id")
        return {"payload": {"data": {"status": "SUCCESS", "scanned": 1,
                                    "identified": [hit], "reachable": []}}}

    async def no_foreign(*args, **kwargs):
        """Keep external inventory unrelated to this producer/consumer regression."""
        return set()

    async def ping(*args):
        """Use the same address as the actual scan's reachable target."""
        return {target["address"]}

    async def no_side_effect(*args):
        """Exclude responder bookkeeping and configuration push from this evidence test."""
        return

    async def aggregate(hub, tenant, sources, subnets, explicit, cap):
        """Use the real target-pool builder without external inventory providers."""
        return nw.build_scan_target_pool(explicit, subnets, cap)

    hub.request_response = relay
    # No shared agent is registered, so "nw1" scans as the tenant's own.
    hub.get_all_spokes_by_type = lambda kind: []
    monkeypatch.setattr(access, "foreign_tenant_ips", no_foreign)
    tree = ast.parse((Path(__file__).parents[1] / "src/routes/nw.py").read_text())
    executor = next(node for node in ast.walk(tree)
                    if isinstance(node, ast.AsyncFunctionDef) and node.name == "_execute_nw_scan")
    namespace = {**vars(nw), "hub": hub, "_is_admin": lambda session: False,
                 "_scan_set_visible": lambda *args: True,
                 "resolve_nw_scan_spoke": lambda *args: "nw1",
                 "_nw_ping_all": ping, "_nw_note_responders": no_side_effect,
                 "_nw_push_fleet": no_side_effect, "_nw_spawn_refresh": lambda *args: None,
                 "_aggregate_scan_targets": aggregate,
                 "_SCAN_OBJECT_TYPES": {"switch", "router", "firewall"}}
    selection = next(node for node in ast.walk(tree)
                     if isinstance(node, ast.FunctionDef) and node.name == "_scan_uses_vault_sets")
    exec(compile(ast.Module(body=[selection, executor], type_ignores=[]), "<normal-scan>", "exec"), namespace)  # noqa: S102
    request = {"credential_ids": ["scan1"], "targets": [target["address"]],
               "ip_sources": [], "auto_add": adding, "dry_run": not adding}
    if result_kind == "scheduled_failed_vault_missing":
        response = await namespace["_execute_nw_scan"](
            "t1", {"try_snmp": False}, sess=None, data=request)
        assert response["status"] == "error" and response["reason"] == "test scan unavailable"
        assert response["warnings"] and "Unknown" in response["warnings"][0]
    elif "failed" in result_kind:
        with pytest.raises(nw.HTTPException) as error:
            await namespace["_execute_nw_scan"]("t1", {"try_snmp": False}, sess={}, data=request)
        assert error.value.status_code == 500 and "test scan unavailable" in error.value.detail
    elif result_kind in ("storage_failure", "cancelled"):
        with pytest.raises(asyncio.CancelledError if result_kind == "cancelled" else cv.CredVaultError):
            await namespace["_execute_nw_scan"]("t1", {"try_snmp": False}, sess={}, data=request)
    else:
        response = await namespace["_execute_nw_scan"]("t1", {"try_snmp": False}, sess={}, data=request)
        assert response["status"] == ("partial" if result_kind == "vault_missing" else "ok")
        if result_kind == "vault_missing":
            assert response["credential_evidence"] == "unavailable"
            assert response["warnings"] and response["identified"] and response["scanned"] == 1
            assert "vault password is unavailable" in rotation.report(hub, "t1")["scan_credentials"][0]["reason"]
        if adding:
            stored = next(d for d in hub.state.system_state["global_config"]["nw_devices"]
                          if d.get("address") == target["address"])
            assert stored.get("vault_credential") == credential["vault_credential"]
            assert stored["username"] == "operator" and "password" not in stored
    assert calls and "password" not in credential and "username" not in credential
    assert rotation.report(hub, "t1")["scan_credentials"][0]["status"] == expected
    assert "old-test-password" not in str(hub.state.system_state)


@pytest.mark.asyncio
@pytest.mark.parametrize("change,expected", [
    ("match", "current"), ("different_password", "non_compliant"),
    ("snmp", "unknown"), ("legacy", "unknown"), ("untrusted", "unknown"),
    ("unknown_id", "unknown"), ("malformed_id", "unknown"), ("duplicate", "unknown"),
    ("wrong_account", "unknown"), ("wrong_port", "unknown"),
])
async def test_scan_evidence_requires_actual_password_account_and_endpoint(hub, change, expected):
    """Only pinned password-only SSH for this inventory account can certify a password."""
    await seed(hub)
    target = hub.state.system_state["global_config"]["nw_devices"][0]
    target.update(address="192.0.2.1", username="operator")
    if change == "wrong_port":
        target["port"] = 2222
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    context = rotation.scan_context(hub, "t1")
    candidate = {"id": "scan1", "name": "Inventory login", "username": "operator",
                 "password": "other-test-password" if change == "different_password" else "old-test-password"}
    hit = {"address": target["address"], "credential_id": "scan1", "method": "ssh",
           "password_verified": True}
    if change == "snmp":
        hit["method"] = "snmp"
    elif change == "legacy":
        hit.pop("password_verified")
    elif change == "untrusted":
        hit["password_verified"] = False
    elif change == "unknown_id":
        hit["credential_id"] = "unselected"
    elif change == "malformed_id":
        hit["credential_id"] = {}
    elif change == "wrong_account":
        candidate["username"] = "other-account"
    hits = [hit, hit] if change == "duplicate" else [hit]
    await rotation.observe_scan(hub, "t1", "nw1", hits, [candidate], context)
    report = rotation.report(hub, "t1")
    assert report["scan_credentials"][0]["status"] == expected
    assert report["targets"][0]["last_verified_rotation_at"] is None
    assert report["targets"][0]["status"] == "unknown"
    assert len(report["scan_credentials"]) == 1
    assert "test-password" not in str(report) and "test-password" not in str(hub.state.system_state)


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["tenant", "spoke", "address", "account", "desired_version"])
async def test_scan_cannot_publish_after_identity_or_desired_password_changes(hub, change):
    """Delayed results are bound to the same tenant, device, endpoint, account and version."""
    await seed(hub)
    target = hub.state.system_state["global_config"]["nw_devices"][0]
    target.update(address="192.0.2.1", username="operator")
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    context = rotation.scan_context(hub, "t1")
    hit = {"address": "192.0.2.1", "credential_id": "scan1", "method": "ssh",
           "password_verified": True}
    if change == "desired_version":
        await rotation.stage(hub, "t1", "network", {"password": "new-test-password"},
                             "test-passphrase", "admin")
    else:
        target[{"tenant": "tenant_id", "spoke": "spoke_id", "address": "address",
                "account": "username"}[change]] = "changed"
    await rotation.observe_scan(hub, "t1", "nw1", [hit], [
        {"id": "scan1", "name": "Login", "username": "operator", "password": "old-test-password"}], context)
    assert not rotation._state(hub, "t1").get("scan_observations")


@pytest.mark.asyncio
async def test_scan_report_expires_and_invalidates_saved_identity(hub, monkeypatch):
    """Historical success never certifies a stale or reassigned device."""
    await seed(hub)
    monkeypatch.setattr(rotation.time, "time", lambda: 100000)
    target = hub.state.system_state["global_config"]["nw_devices"][0]
    target.update(address="192.0.2.1", username="operator")
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    await rotation.observe_scan(hub, "t1", "nw1", [
        {"address": "192.0.2.1", "credential_id": "scan1", "method": "ssh", "password_verified": True}],
        [{"id": "scan1", "name": "Login", "username": "operator", "password": "old-test-password"}],
        rotation.scan_context(hub, "t1"))
    assert rotation.report(hub, "t1", now=100000)["scan_credentials"][0]["status"] == "current"
    assert rotation.report(hub, "t1", now=100000 + 86401)["scan_credentials"][0]["status"] == "unknown"
    assert rotation.report(hub, "t1", now=99999)["scan_credentials"][0]["status"] == "unknown"
    target["username"] = "changed"
    assert rotation.report(hub, "t1", now=100000)["scan_credentials"][0]["status"] == "unknown"


@pytest.mark.asyncio
async def test_failed_scanned_target_invalidates_previous_password_evidence(hub):
    """A later failed scan is Unknown while an unscanned device keeps its evidence."""
    await seed(hub)
    target = hub.state.system_state["global_config"]["nw_devices"][0]
    target.update(address="192.0.2.1", username="operator")
    await rotation.set_current_password(hub, "t1", "network", "test-passphrase", "admin")
    context = rotation.scan_context(hub, "t1")
    await rotation.observe_scan(hub, "t1", "nw1", [
        {"address": "192.0.2.1", "credential_id": "scan1", "method": "ssh", "password_verified": True}],
        [{"id": "scan1", "name": "Login", "username": "operator", "password": "old-test-password"}], context)
    await rotation.observe_scan(hub, "t1", "nw1", [], [], context, scanned_addresses={"192.0.2.2"})
    assert rotation.report(hub, "t1")["scan_credentials"][0]["status"] == "current"
    await rotation.observe_scan(hub, "t1", "nw1", [], [], context, scanned_addresses={"192.0.2.1"})
    assert rotation.report(hub, "t1")["scan_credentials"][0]["status"] == "unknown"


@pytest.mark.asyncio
@pytest.mark.parametrize("permissions,tenants,bucket,expected", [
    ({"role": "tenant_admin"}, ["t1"], "t1", 200),
    ({"role": "tenant_admin"}, ["t2"], "t1", 404),
    ({"admin": True}, [], "t1", 404),
    ({"role": "tenant_admin", "admin": True}, ["t1"], "t1", 404),
    ({"role": "tenant_admin", "read_only": True}, ["t1"], "t1", 404),
])
async def test_current_password_route_requires_owning_or_active_tenant(
        hub, permissions, tenants, bucket, expected):
    """Global vault reach alone does not grant selection without an active tenant."""
    from types import SimpleNamespace
    import httpx
    from fastapi import FastAPI
    from routes.cred_vault import register
    await seed(hub)
    app = FastAPI()
    register(app, hub, SimpleNamespace(_session_user=lambda request: {
        "user": {"permissions": permissions, "tenants": tenants}}))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/tenant/cred-vault/rotation/current", json={
            "bucket": bucket, "name": "network", "psk": "test-passphrase"})
    assert response.status_code == expected
    assert bool(rotation._state(hub, "t1").get("current_password")) == (expected == 200)


@pytest.mark.asyncio
async def test_global_admin_current_password_is_active_tenant_only_and_never_relays(hub):
    """Global selection exposes only the active bucket and does not control its spokes."""
    from types import SimpleNamespace
    import httpx
    from fastapi import FastAPI
    from routes.cred_vault import register

    await seed(hub)
    await cv.put_secret(hub, "t1", "api-only", {"api_key": "test-key"},
                        mode="hub", psk="test-passphrase")
    await cv.set_bucket_psk(hub, "t2", "other-passphrase")
    await cv.put_secret(hub, "t2", "other-password", {"password": "other-test-password"},
                        mode="hub", psk="other-passphrase")
    hub.state.system_state["active_tenant"] = "t1"
    hub.state.system_state["global_config"]["nw_devices"][0]["vault_credential"] = {
        "bucket": "t1", "source": "current_password"}
    hub.state.system_state["global_config"]["console_credential_sources"] = {"t1": "current_password"}
    calls = []

    async def refresh(tenant):
        """Record any forbidden direct refresh."""
        calls.append(tenant)
        return {"status": "queued"}

    hub.nw_refresh_current_credentials = refresh
    hub.console_refresh_current_credentials = refresh
    session = {"user": {"permissions": {"admin": True}, "tenants": []}}
    app = FastAPI()
    register(app, hub, SimpleNamespace(_session_user=lambda request: session))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        buckets = (await client.get("/tenant/cred-vault/buckets")).json()["buckets"]
        allowed = {row["bucket"] for row in buckets if row["can_select_current"]}
        assert allowed == {"t1"}
        options = await client.get("/tenant/cred-vault/rotation/current", params={"bucket": "t1"})
        assert options.status_code == 200
        assert options.json() == {"groups": [{"name": "network"}], "current_password": None}
        assert options.headers["cache-control"].startswith("no-store")
        assert (await client.get("/tenant/cred-vault/rotation/current", params={"bucket": "t2"})).status_code == 404
        wrong_name = await client.post("/tenant/cred-vault/rotation/current", json={
            "bucket": "t1", "name": "other-password", "psk": "test-passphrase"})
        assert wrong_name.status_code == 400
        wrong_psk = await client.post("/tenant/cred-vault/rotation/current", json={
            "bucket": "t1", "name": "network", "psk": "wrong"})
        assert wrong_psk.status_code == 400
        non_password = await client.post("/tenant/cred-vault/rotation/current", json={
            "bucket": "t1", "name": "api-only", "psk": "test-passphrase"})
        assert non_password.status_code == 400
        result = await client.post("/tenant/cred-vault/rotation/current", json={
            "bucket": "t1", "name": "network", "psk": "test-passphrase"})
        assert result.status_code == 200
        assert result.json()["module_refresh"] == {
            "status": "pending", "modules": {
                "nw": {"status": "pending", "reason_code": "tenant_admin_required"},
                "console": {"status": "pending", "reason_code": "tenant_admin_required"}}}
        assert calls == []
        assert rotation._state(hub, "t1")["current_password"] == "network"
        assert not rotation._state(hub, "t2").get("current_password")
        for path, body in [("", None), ("/policy", {"period_days": 30, "enabled": True}),
                           ("/stage", {"name": "network"}), ("/check", {"name": "network"}),
                           ("/apply", {"name": "network"})]:
            if body is None:
                denied = await client.get("/tenant/cred-vault/rotation", params={"bucket": "t1"})
            else:
                denied = await client.post("/tenant/cred-vault/rotation" + path,
                                           json={"bucket": "t1", **body})
            assert denied.status_code == 404
        hub.state.system_state["active_tenant"] = "t2"
        assert (await client.get("/tenant/cred-vault/rotation/current", params={"bucket": "t1"})).status_code == 404
        assert (await client.post("/tenant/cred-vault/rotation/current", json={
            "bucket": "t1", "name": "network", "psk": "test-passphrase"})).status_code == 404
        session["user"]["permissions"]["read_only"] = True
        assert (await client.get("/tenant/cred-vault/rotation/current", params={"bucket": "t2"})).status_code == 404
        assert (await client.post("/tenant/cred-vault/rotation/current", json={
            "bucket": "t2", "name": "other-password", "psk": "other-passphrase"})).status_code == 404
        session["user"]["permissions"]["read_only"] = False
        hub.state.system_state["active_tenant"] = "__admin__"
        assert (await client.get("/tenant/cred-vault/rotation/current", params={"bucket": "__admin__"})).status_code == 404


@pytest.mark.asyncio
async def test_global_selection_scan_only_needs_no_agent_refresh(hub):
    """Scan-only bindings resolve the selected source on the next scan."""
    await seed(hub)
    scan = {"tenant_id": "t1", "username": "operator",
            "vault_credential": {"bucket": "t1", "source": "current_password"}}
    hub.state.system_state["global_config"]["nw_scan_credentials"] = [scan]
    result = await rotation.set_current_password(
        hub, "t1", "network", "test-passphrase", "admin", refresh=False)
    assert result["module_refresh"] == {"status": "queued", "modules": {}}
    assert rotation.scan_context(hub, "t1")["current"]["name"] == "network"
    assert (await instance_vault.overlay(hub, scan, "nw_scan_credentials"))["password"] == "old-test-password"
    await cv.put_secret(hub, "t1", "replacement", {"password": "new-test-password"},
                        mode="hub", psk="test-passphrase")
    await rotation.set_current_password(hub, "t1", "replacement", "test-passphrase", "admin", refresh=False)
    resolved = await instance_vault.overlay(hub, scan, "nw_scan_credentials")
    assert resolved["password"] == "new-test-password"
    assert resolved["username"] == "operator"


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
