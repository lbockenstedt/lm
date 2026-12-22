"""Dynamic password references stay inside their owning spoke's tenant."""
import ast
import asyncio
import copy
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import access
import credential_rotation
import instance_vault
from test_push_config_instance_no_cross_spoke_leak import _FakeHub, _config_pushed, _push
from test_nw_tenant_scoping import _add_second_acme_scanner, _build, _mint, _scan_stubs


@pytest.mark.asyncio
@pytest.mark.parametrize("storage_key", ["nw_devices", "nw_scan_credentials"])
async def test_current_save_rejects_mismatched_tenant_and_guides_recovery(storage_key, monkeypatch):
    """Keep reach checks first, report invalid scope, and never leak a failed source."""
    device = {"tenant_id": "t2", "username": "device-user",
              "vault_credential": {"bucket": "t1", "source": "current_password"}}
    calls = []

    async def unavailable(*args):
        """A missing source must never leak its underlying error or fall back."""
        calls.append(True)
        raise ValueError("private-provider-error")

    monkeypatch.setattr(credential_rotation, "current_credential", unavailable)
    with pytest.raises(HTTPException) as denied:
        await instance_vault.validate_ref(None, device, {"user": {"tenants": []}},
                                          is_admin=False, storage_key=storage_key)
    assert denied.value.status_code == 404 and not calls
    with pytest.raises(HTTPException) as mismatch:
        await instance_vault.validate_ref(None, device, {"user": {"tenants": ["t1"]}},
                                          is_admin=False, storage_key=storage_key)
    assert mismatch.value.status_code == 400 and not calls
    device["tenant_id"] = " T1 "
    with pytest.raises(HTTPException) as missing:
        await instance_vault.validate_ref(None, device, {"user": {"tenants": ["t1"]}},
                                          is_admin=False, storage_key=storage_key)
    assert missing.value.status_code == 503 and calls
    assert "restore it or choose a named credential" in missing.value.detail
    assert "private-provider-error" not in missing.value.detail


def test_failed_device_edit_preserves_saved_configuration(monkeypatch, tmp_path):
    """A failed Current Password resolution must not mutate the live inventory."""
    device = {"id": "d1", "name": "old-name", "tenant_id": "acme", "address": "10.0.0.6",
              "username": "device-user",
              "vault_credential": {"bucket": "acme", "source": "current_password"}}
    client, hub = _build(monkeypatch, tmp_path, gc_extra={"nw_devices": [device]})
    before = dict(device)

    async def unavailable(*args):
        """Do not resolve or substitute any password."""
        raise ValueError("private-provider-error")

    monkeypatch.setattr(credential_rotation, "current_credential", unavailable)
    token = _mint(hub, "admin", [], admin=True)
    response = client.put("/setup/nw-devices/d1", cookies={"lm_session": token},
                          json={"config": {"name": "new-name"}})
    assert response.status_code == 503
    assert "restore it or choose a named credential" in response.json()["detail"]
    assert "private-provider-error" not in response.text
    assert hub.state.system_state["global_config"]["nw_devices"] == [before]


@pytest.mark.asyncio
@pytest.mark.parametrize("concurrent_change", [
    "edit", "delete", "replace_list", "replace_record", "replace_config", "nested_edit",
])
async def test_device_edit_rejects_inventory_changes_during_validation(monkeypatch, concurrent_change):
    """A pending validation must not overwrite a concurrent inventory change."""
    path = Path(__file__).resolve().parents[1] / "src/routes/nw.py"
    node = next(node for node in ast.walk(ast.parse(path.read_text()))
                if isinstance(node, ast.AsyncFunctionDef) and node.name == "update_nw_device")
    node.decorator_list = []
    device = {"id": "d1", "name": "old", "address": "10.0.0.6",
              "settings": {"label": "old"}}
    config = {"nw_devices": [device]}
    hub = SimpleNamespace(state=SimpleNamespace(
        system_state={"global_config": config}, _mark_dirty=lambda: None))
    started, release = asyncio.Event(), asyncio.Event()

    async def validate(_hub, record, *_args, **_kwargs):
        """Pause the first request while another change commits."""
        if record["name"] == "first":
            started.set()
            await release.wait()

    class FakeRequest:
        """Provide the route's request body."""
        def __init__(self, changes):
            """Keep the request's proposed changes."""
            self.changes = changes

        async def json(self):
            """Return the requested device changes."""
            return {"config": self.changes}

    monkeypatch.setattr(instance_vault, "validate_ref", validate)
    monkeypatch.setattr(instance_vault, "strip_inline_secrets", lambda *_args: None)
    namespace = {"app": SimpleNamespace(state=SimpleNamespace(hub=hub)),
                 "Request": FakeRequest, "HTTPException": HTTPException,
                 "_validate_nw_address": lambda _addr: None,
                 "_session_user": lambda _request: {}, "_is_admin": lambda _user: True,
                 "instance_vault": instance_vault, "copy": copy,
                 "logger": logging.getLogger(__name__)}
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), namespace)
    update = namespace["update_nw_device"]
    first = asyncio.create_task(update("d1", FakeRequest({"name": "first"})))
    await asyncio.wait_for(started.wait(), timeout=10)
    if concurrent_change == "edit":
        await update("d1", FakeRequest({"address": "10.0.0.7"}))
    elif concurrent_change == "delete":
        config["nw_devices"].pop()
    elif concurrent_change == "replace_list":
        config["nw_devices"] = []
    elif concurrent_change == "replace_record":
        config["nw_devices"][0] = copy.deepcopy(device)
    elif concurrent_change == "replace_config":
        hub.state.system_state["global_config"] = {"nw_devices": []}
    else:
        device["settings"]["label"] = "new"
    release.set()
    with pytest.raises(HTTPException) as conflict:
        await first
    assert conflict.value.status_code == 409
    if concurrent_change == "edit":
        assert config["nw_devices"][0]["address"] == "10.0.0.7"
    elif concurrent_change in {"delete", "replace_list", "replace_config"}:
        assert hub.state.system_state["global_config"]["nw_devices"] == []
    elif concurrent_change == "replace_record":
        assert config["nw_devices"][0] == device
    else:
        assert device["settings"]["label"] == "new"


def _route_push():
    """Load the real nested push helpers without unrelated API registration."""
    path = Path(__file__).resolve().parents[1] / "src/routes/nw.py"
    names = {"_nw_devices_for_spoke", "_project_nw_devices_for_push", "_nw_push_fleet"}
    nodes = [node for node in ast.walk(ast.parse(path.read_text()))
             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in names]
    namespace = {"access": access, "instance_vault": instance_vault,
                 "_hub_msg": lambda sid, command, data: SimpleNamespace(
                     payload=SimpleNamespace(type=command, data=data))}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)
    return namespace["_nw_push_fleet"]


@pytest.mark.asyncio
@pytest.mark.parametrize(("device_spoke", "bound_slices", "failures", "expected"), [
    ("", {}, set(), "queued"),
    ("", {}, {"nw-b"}, "pending"),
    ("", {"nw-a": True}, {"nw-b"}, "pending"),
    ("", {"nw-a": True, "nw-b": True}, set(), "pending"),
    ("nw-a", {}, {"nw-b"}, "queued"),
    ("nw-a", {}, {"nw-a"}, "pending"),
    ("nw-offline", {}, set(), "pending"),
])
async def test_current_refresh_only_reports_queued_for_all_actual_device_slices(
        device_spoke, bound_slices, failures, expected):
    """Current devices need actual slices, and every intended send must succeed."""
    path = Path(__file__).resolve().parents[1] / "src/routes/nw.py"
    nodes = [node for node in ast.walk(ast.parse(path.read_text()))
             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
             and node.name in {"_nw_devices_for_spoke", "_nw_refresh_current_credentials"}]
    device = {"id": "current", "tenant_id": "t1", "spoke_id": device_spoke,
              "vault_credential": {"bucket": "t1", "source": "current_password"}}
    devices = [device] + [{"id": sid, "tenant_id": "t1", "spoke_id": sid}
                          for sid in bound_slices]
    config = {"nw_devices": devices}
    hub = SimpleNamespace(
        state=SimpleNamespace(get_global_config=lambda: config,
                              system_state={"global_config": config,
                                            "module_metadata": {
                                                sid: {"tenant_id": "t1"}
                                                for sid in ("nw-a", "nw-b")}}),
        get_all_spokes_by_type=lambda _kind: ["nw-a", "nw-b"],
        _primary_key=lambda sid: sid)

    async def push(_hub, sid):
        """Simulate a delivery failure on a selected eligible spoke."""
        return sid not in failures

    namespace = {"access": access, "instance_vault": instance_vault,
                 "_nw_push_fleet": push, "hub": hub,
                 "logger": logging.getLogger(__name__)}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)
    result = await namespace["_nw_refresh_current_credentials"]("t1")
    assert result["status"] == expected
    if device_spoke == "nw-offline" or (not device_spoke and len(bound_slices) == 2):
        assert result["reason_code"] == "no_connected_target"
    elif expected == "pending":
        assert result["reason_code"] == "delivery_incomplete"


@pytest.mark.asyncio
@pytest.mark.parametrize("reconnect", [False, True])
@pytest.mark.parametrize("spoke_tenant", ["t1", "t2", None])
async def test_current_push_never_resolves_foreign_tenant(reconnect, spoke_tenant, monkeypatch):
    """Both normal pushes and reconnects filter before reading any password."""
    devices = [{"id": tenant, "tenant_id": tenant, "username": "device-user",
                "vault_credential": {"bucket": tenant, "source": "current_password"}}
               for tenant in ("t1", "t2")]
    hub = _FakeHub({"nw_devices": devices}, module_type="nw")
    hub.spoke_module_types["network"] = "nw"
    hub.active_connections = {"network": object()}
    hub.state.system_state = {"global_config": {"nw_devices": devices},
                              "module_metadata": {"network": {"tenant_id": spoke_tenant}}}
    hub.state.get_spoke_tenant = lambda sid: spoke_tenant
    calls = []

    async def current(_hub, tenant):
        """Fail if a foreign password is resolved, even if it would not be sent."""
        calls.append(tenant)
        assert tenant == spoke_tenant
        return {"password": "test-current-password", "username": "vault-user"}

    monkeypatch.setattr(credential_rotation, "current_credential", current)
    if reconnect:
        await _push(hub, "network")
    else:
        await _route_push()(hub, "network")
    payload = _config_pushed(hub)
    expected = [spoke_tenant] if spoke_tenant else []
    assert [device["id"] for device in payload["devices"]] == expected
    assert calls == expected
    for device in payload["devices"]:
        assert device["username"] == "device-user"
        assert device["password"] == "test-current-password"
        assert "vault_credential" not in device
    assert "test-current-password" not in str(devices)


@pytest.mark.asyncio
@pytest.mark.parametrize("reconnect", [False, True])
async def test_bound_current_device_matches_primary_spoke_alias(reconnect, monkeypatch):
    """A migrated spoke still receives its explicitly bound dynamic credential."""
    device = {"id": "own", "tenant_id": "t1", "spoke_id": "legacy",
              "username": "device-user",
              "vault_credential": {"bucket": "t1", "source": "current_password"}}
    hub = _FakeHub({"nw_devices": [device]}, module_type="nw", alias={"legacy": "primary"})
    hub.spoke_module_types["primary"] = "nw"
    hub.active_connections = {"primary": object()}
    hub.state.system_state = {"global_config": {"nw_devices": [device]},
                              "module_metadata": {"primary": {"tenant_id": "t1"}}}
    hub.state.get_spoke_tenant = lambda sid: "t1"

    async def current(_hub, tenant):
        """Return the owning tenant's password only."""
        assert tenant == "t1"
        return {"password": "test-current-password"}

    monkeypatch.setattr(credential_rotation, "current_credential", current)
    await instance_vault.validate_ref(hub, device, {"user": {"tenants": ["t1"]}},
                                      is_admin=False, storage_key="nw_devices")
    if reconnect:
        await _push(hub, "primary")
    else:
        await _route_push()(hub, "legacy")
    assert [row["id"] for row in _config_pushed(hub)["devices"]] == ["own"]


@pytest.mark.parametrize("scheduled", [False, True])
@pytest.mark.parametrize("distributed", [False, True])
def test_current_scan_refuses_shared_spoke_before_resolving_password(
        scheduled, distributed, monkeypatch, tmp_path):
    """Interactive and scheduled scans cannot send a tenant's current source to shared."""
    import asyncio
    source = {"id": "current", "name": "Current Password", "tenant_id": "beta",
              "username": "device-user",
              "vault_credential": {"bucket": "beta", "source": "current_password"}}
    client, hub = _build(monkeypatch, tmp_path, shared=True,
                         gc_extra={"nw_scan_credentials": [source]})
    if distributed:
        hub.spoke_module_types["nw-shared-2"] = "nw"
        hub.active_connections.add("nw-shared-2")
        hub.approved_modules["nw-shared-2"] = True
        hub.state.system_state["module_metadata"]["nw-shared-2"] = {"tenant_id": "shared"}
        hub.state.system_state["global_config"]["nw_tenant_cfg"] = {
            "beta": {"scan": {"distributed": True}}}
    resolved = []

    async def current(_hub, tenant):
        """Record an attempted resolution that the spoke guard must prevent."""
        resolved.append(tenant)
        return {"password": "test-current-password"}

    monkeypatch.setattr(credential_rotation, "current_credential", current)
    if scheduled:
        result = asyncio.run(hub.run_nw_scheduled_scan("beta", targets=["10.0.0.6"], dry_run=True))
        assert result["status"] == "error"
        assert "own-tenant NW spoke" in result["reason"]
    else:
        token = _mint(hub, "operator", ["beta"], role="tenant_admin")
        response = client.post("/setup/nw-scan/run?tenant=beta",
                               cookies={"lm_session": token},
                               json={"credential_ids": ["current"], "targets": ["10.0.0.6"],
                                     "ip_sources": ["explicit"], "dry_run": True,
                                     "distributed": distributed})
        assert response.status_code == 503, response.text
        assert "own-tenant NW spoke" in response.json()["detail"]
    assert resolved == []
    assert not any(command == "NW_SCAN" for _sid, command, _payload in hub.calls)


@pytest.mark.parametrize(("tenant", "dynamic", "spoke"), [
    ("acme", True, "nw-acme"), ("beta", False, "nw-shared")])
def test_current_own_scan_and_legacy_named_shared_scan_remain_available(
        tenant, dynamic, spoke, monkeypatch, tmp_path):
    """The new source guard preserves own-current and existing named/shared scanning."""
    source = {"id": "chosen", "name": "chosen", "tenant_id": tenant,
              "username": "device-user"}
    if dynamic:
        source["vault_credential"] = {"bucket": tenant, "source": "current_password"}
    else:
        source["password"] = "test-scan-password"
    client, hub = _build(monkeypatch, tmp_path, shared=True,
                         gc_extra={"nw_scan_credentials": [source]})

    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant",
                 "get_cppm_spoke_for_tenant"):
        monkeypatch.setattr(hub, name, lambda _tenant: "", raising=False)

    async def current(_hub, bucket):
        """Return only the selected owning tenant's current password."""
        assert dynamic and bucket == tenant
        return {"password": "test-scan-password"}

    monkeypatch.setattr(credential_rotation, "current_credential", current)
    token = _mint(hub, "operator", [tenant], role="tenant_admin")
    response = client.post("/setup/nw-scan/run?tenant=" + tenant,
                           cookies={"lm_session": token},
                           json={"credential_ids": ["chosen"], "targets": ["10.0.0.6"],
                                 "ip_sources": ["explicit"], "dry_run": True})
    assert response.status_code == 200, response.text
    scans = [(sid, payload) for sid, command, payload in hub.calls if command == "NW_SCAN"]
    assert len(scans) == 1 and scans[0][0] == spoke
    assert "test-scan-password" in str(scans[0][1])
    assert "test-scan-password" not in response.text


def test_current_password_distributed_only_to_own_tenant_scanners(monkeypatch, tmp_path):
    """A distributed current-password scan sends credentials only to own agents."""
    source = {"id": "current", "tenant_id": "acme", "username": "device-user",
              "vault_credential": {"bucket": "acme", "source": "current_password"}}
    client, hub = _build(monkeypatch, tmp_path, shared=True,
                         gc_extra={"nw_scan_credentials": [source]})
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)

    async def current(_hub, tenant):
        """Return the selected tenant's mocked current credential."""
        assert tenant == "acme"
        return {"password": "test-scan-password"}

    monkeypatch.setattr(credential_rotation, "current_credential", current)
    token = _mint(hub, "operator", ["acme"], role="tenant_admin")
    response = client.post("/setup/nw-scan/run?tenant=acme", cookies={"lm_session": token}, json={
        "distributed": True, "credential_ids": ["current"], "targets": ["10.0.0.6", "10.0.0.7"],
        "ip_sources": ["explicit"], "dry_run": True})
    assert response.status_code == 200, response.text
    scans = [(sid, payload) for sid, command, payload in hub.calls
             if command == "NW_SCAN" and not payload.get("options", {}).get("pinged")]
    assert {sid for sid, _ in scans} == {"nw-acme", "nw-acme-2"}
    assert all("test-scan-password" in str(payload) for _, payload in scans)
    assert "test-scan-password" not in response.text


@pytest.mark.parametrize("tenant", ["acme", "beta"])
@pytest.mark.parametrize("select_current", [False, True])
def test_synthetic_current_scan_selection_resolves_only_on_own_spoke(
        tenant, select_current, monkeypatch, tmp_path):
    """Current is explicit and own-spoke-only; default scans remain unchanged."""
    selected = [f"current_password:{tenant}"] if select_current else []
    config = {"cred_vault": {"secrets": {tenant: {}}},
              "credential_rotation": {tenant: {
                  "current_password": "Local Admin Account - 12/25",
                  "groups": {"Local Admin Account - 12/25": {
                      "versions": [{"number": 1, "name": "snapshot"}]}}}},
              "nw_tenant_cfg": {tenant: {"scan": {
                  "credential_ids": selected}}}}
    client, hub = _build(monkeypatch, tmp_path, shared=True, gc_extra=config)
    resolved = []
    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant",
                 "get_cppm_spoke_for_tenant"):
        monkeypatch.setattr(hub, name, lambda _tenant: "", raising=False)

    async def current(_hub, bucket):
        """Resolve synthetic credentials only after the existing spoke scope guard."""
        resolved.append(bucket)
        return {"password": "test-scan-password"}

    async def observe(*args, **kwargs):
        """Leave vault-backed evidence collection to the rotation tests."""
        return None

    monkeypatch.setattr(credential_rotation, "observe_scan", observe)
    monkeypatch.setattr(credential_rotation, "current_credential", current)
    token = _mint(hub, "admin", [], admin=True)
    cookies = {"lm_session": token}
    listed = client.get(f"/setup/nw-scan-credentials?tenant={tenant}", cookies=cookies)
    assert listed.status_code == 200
    row = next(r for r in listed.json()["instances"] if r["id"] == f"current_password:{tenant}")
    assert row["name"] == "Current (Local Admin Account - 12/25)"
    assert row["vault_credential"] == {"bucket": tenant, "source": "current_password"}
    schedule = client.get(f"/api/nw/scan-schedules?tenant={tenant}", cookies=cookies)
    assert schedule.json()["schedules"][0]["credential_names"] == ([row["name"]] if select_current else [])
    response = client.post(f"/setup/nw-scan/run?tenant={tenant}", cookies=cookies,
                           json={"tenant": tenant, "credential_ids": selected, "targets": ["10.0.0.6"],
                                 "ip_sources": ["explicit"], "dry_run": True})
    if not select_current:
        assert response.status_code == 200, response.text
        assert resolved == []
    elif tenant == "beta":
        assert response.status_code == 503
        assert "own-tenant NW spoke" in response.json()["detail"]
        assert resolved == []
    else:
        assert response.status_code == 200, response.text
        assert resolved == ["acme"]
        scans = [payload for _sid, command, payload in hub.calls if command == "NW_SCAN"]
        assert len(scans) == 1 and "test-scan-password" in str(scans[0])
    assert "test-scan-password" not in response.text
