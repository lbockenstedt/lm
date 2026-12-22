"""Regression tests for tenant-scoped tenant editing (Phase 4).

A tenant Admin may EDIT a tenant in its own ``user.tenants`` list — display
name, description, quotas — via ``/api/tenant/{tenant}`` (GET details + POST
edit). Creating a tenant, deleting a tenant, and editing a tenant the admin
does NOT own stay Global-Admin-only (``/setup/tenants*`` untouched). Safety
rules under test:

* the path {tenant} must be in the caller's user.tenants — a tenant_admin for
  "acme" cannot GET or POST ``/api/tenant/other`` (403);
* a tenant_admin may only merge the editable allowlist (name/description/
  quotas) — scoping fields (netbox_tenant_slug, proxmox_tag, ldap_base_dn,
  netbox_id) and `active` are silently dropped, so a tenant_admin cannot
  re-scope its tenant to another tenant's NetBox/Proxmox/LDAP data
  (cross-tenant escalation prevention);
* a Global admin using the same route is unconstrained (full merge, mirrors
  ``/setup/tenant``) and may set scoping/active;
* a plain (non-admin) user is blocked (403) — tenant edit is an admin op;
* a 404 is returned for an unknown tenant.
"""
import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

import access
from access import resolve_effective_permissions  # noqa: F401  (import side-effect parity)
import routes.tenants_users as tenants_users
from state.manager import StateManager


@pytest.fixture(autouse=True)
def _dpa_guard(monkeypatch, tmp_path):
    """Keep the shared DPA registry in this test's isolated state directory."""
    import console_probe_fence

    def guard_for_state(state):
        if not hasattr(state, "_console_dpa_guard"):
            state._console_dpa_guard = tenants_users.console_dpa_guard.ConsoleDpaGuard(
                tmp_path / str(id(state)) / "owners.json")
        return state._console_dpa_guard

    def guard_for(hub):
        return guard_for_state(hub.state)

    def fence_for(hub):
        if not hasattr(hub, "_console_probe_fence"):
            hub._console_probe_fence = console_probe_fence.ConsoleProbeFence(
                tmp_path / str(id(hub.state)) / "outbox.json")
            hub._console_probe_fence.confirm_drain({})
        return hub._console_probe_fence

    monkeypatch.setattr(tenants_users.console_dpa_guard, "guard_for", guard_for)
    monkeypatch.setattr(tenants_users.console_dpa_guard, "guard_for_state", guard_for_state)
    monkeypatch.setattr(console_probe_fence, "fence_for", fence_for)


# ── session builders ───────────────────────────────────────────────────────
def _sess(*, role=None, admin=False, tenants=None, tenant_id=None, rights=None,
          user_id="caller"):
    perms = dict(rights or {})
    if admin:
        perms["admin"] = True
    if role:
        perms["role"] = role
    return {"user": {
        "user_id": user_id,
        "tenants": tenants or [],
        "tenant_id": tenant_id,
        "permissions": perms,
    }}


def _global_admin():
    return _sess(role="admin", admin=True, user_id="root")


def _tenant_admin(tenant="acme"):
    return _sess(role="tenant_admin", tenants=[tenant], tenant_id=tenant,
                 user_id=f"tadm-{tenant}")


def _plain_cs_user(tenant="acme"):
    return _sess(tenants=[tenant], tenant_id=tenant, rights={"cs": True},
                 user_id=f"cs-{tenant}")


# ── fake hub/state with a real tenant store ─────────────────────────────────
class _State:
    def __init__(self, tenants=None):
        self.system_state = {"users": {}, "permission_groups": {},
                             "module_metadata": {}, "active_tenant": "default"}
        # tenant_state mirrors StateManager: a dict of tenant_id -> record.
        self.tenant_state = {"tenants": dict(tenants or {})}

    def get_tenant(self, tid):
        return self.tenant_state.get("tenants", {}).get(tid)

    # The real lookup, merge and delete, so another spelling of a stored
    # tenant id names that tenant here as it does on the hub.
    tenant_key = StateManager.tenant_key
    update_tenant = StateManager.update_tenant
    delete_tenant = StateManager.delete_tenant
    get_spoke_tenant = StateManager.get_spoke_tenant
    # The real batch too: the NetBox sync loops write through it.
    batch_tenant_writes = StateManager.batch_tenant_writes
    _tenant_batch_depth = 0

    def save_state(self):
        return None

    def _mark_dirty(self):  # parity with StateManager dirty-flag persistence
        pass

    async def save_state_now(self):
        self.save_state()


class _Hub:
    def __init__(self, tenants=None):
        self.state = _State(tenants=tenants)


# ── app builder ──────────────────────────────────────────────────────────────
class _Ctx:
    def __init__(self, holder):
        self._session_user = lambda req: holder.current
        self._is_admin = access.is_admin
        self._is_tenant_admin = access.is_tenant_admin
        self._check_tenant_access = access.check_tenant_access


class _Holder:
    def __init__(self):
        self.current = None


def _build(tenants=None):
    hub = _Hub(tenants=tenants)
    holder = _Holder()
    app = FastAPI()
    app.state.hub = hub
    tenants_users.register(app, hub, _Ctx(holder))
    return TestClient(app), hub, holder


def _acme_record():
    return {"acme": {
        "name": "Acme Corp", "netbox_tenant_slug": "acme",
        "netbox_id": 11, "proxmox_tag": "tenant-acme",
        "ldap_base_dn": "ou=acme,dc=corp,dc=com",
        "description": "original", "quotas": {"vm": 5},
    }}


# ── GET /setup/tenants display-name rename (default → ADMIN) ────────────────
# The built-in 'default' tenant is the global-admin scope and must ALWAYS
# render as 'ADMIN' in the header picker / tenant lists — even when a real
# 'default' record is persisted (which shadows the fallback injection and,
# with name=None, would otherwise fall back to the raw 'default' id).
def test_setup_tenants_persisted_default_renders_as_admin():
    # Persisted 'default' record with a null name (the live-hub condition).
    c, hub, holder = _build({
        "default": {"name": None},
        "acme": {"name": "Acme Corp"},
    })
    holder.current = _global_admin()
    r = c.get("/setup/tenants")
    assert r.status_code == 200
    by_id = {t["id"]: t["name"] for t in r.json()["tenants"]}
    assert by_id["default"] == "ADMIN"
    assert by_id["acme"] == "Acme Corp"


def test_setup_tenants_default_named_default_still_renders_as_admin():
    # Even a stored name of "Default" is overridden to "ADMIN".
    c, hub, holder = _build({"default": {"name": "Default"}})
    holder.current = _global_admin()
    r = c.get("/setup/tenants")
    assert r.status_code == 200
    by_id = {t["id"]: t["name"] for t in r.json()["tenants"]}
    assert by_id["default"] == "ADMIN"


def test_setup_tenants_injects_admin_when_default_absent():
    # Fallback path (no persisted default) still injects the ADMIN label.
    c, hub, holder = _build({"acme": {"name": "Acme Corp"}})
    holder.current = _global_admin()
    r = c.get("/setup/tenants")
    assert r.status_code == 200
    by_id = {t["id"]: t["name"] for t in r.json()["tenants"]}
    assert by_id["default"] == "ADMIN"


def test_setup_tenants_carry_the_hub_tenant_key():
    # Managed Devices matches a tenant record to its spoke bindings by the
    # hub's key, not a JS case fold ("Straße" and "STRASSE" are one tenant).
    c, hub, holder = _build({"Straße": {"name": "Straße GmbH"}})
    holder.current = _global_admin()
    keys = {t["id"]: t["tenant_key"] for t in c.get("/setup/tenants").json()["tenants"]}
    assert keys == {"Straße": "strasse", "default": "default"}


# ── GET details ──────────────────────────────────────────────────────────────
def test_get_own_tenant_as_tenant_admin():
    c, hub, holder = _build(_acme_record())
    holder.current = _tenant_admin("acme")
    r = c.get("/api/tenant/acme")
    assert r.status_code == 200
    cfg = r.json()["config"]
    # editable + scoping-for-display only; system fields (netbox_id) excluded.
    assert cfg["name"] == "Acme Corp"
    assert cfg["description"] == "original"
    assert cfg["quotas"] == {"vm": 5}
    assert "netbox_tenant_slug" in cfg  # read-only display
    assert "netbox_id" not in cfg       # system field withheld


def test_get_403_for_other_tenant_as_tenant_admin():
    c, hub, holder = _build(_acme_record())
    holder.current = _tenant_admin("acme")
    r = c.get("/api/tenant/other")
    assert r.status_code == 403


def test_get_403_for_plain_cs_user():
    c, hub, holder = _build(_acme_record())
    holder.current = _plain_cs_user("acme")
    r = c.get("/api/tenant/acme")
    assert r.status_code == 403


def test_get_401_no_session():
    c, hub, holder = _build(_acme_record())
    holder.current = None
    r = c.get("/api/tenant/acme")
    assert r.status_code == 401


def test_get_404_unknown_tenant():
    c, hub, holder = _build(_acme_record())
    holder.current = _tenant_admin("acme")
    r = c.get("/api/tenant/ghost")
    # 'ghost' isn't in the admin's tenants → 403 (ownership gate fires first).
    assert r.status_code == 403


def test_get_any_tenant_as_global_admin_returns_full_record():
    c, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    r = c.get("/api/tenant/acme")
    assert r.status_code == 200
    cfg = r.json()["config"]
    # Global sees everything, including system fields.
    assert cfg["netbox_id"] == 11
    assert cfg["proxmox_tag"] == "tenant-acme"


# ── POST edit ───────────────────────────────────────────────────────────────
def test_edit_own_tenant_name_description_quotas_as_tenant_admin():
    c, hub, holder = _build(_acme_record())
    holder.current = _tenant_admin("acme")
    r = c.post("/api/tenant/acme", json={"config": {
        "name": "Acme Renamed", "description": "updated",
        "quotas": {"vm": 9, "cppm": 2}}})
    assert r.status_code == 200
    rec = hub.state.tenant_state["tenants"]["acme"]
    assert rec["name"] == "Acme Renamed"
    assert rec["description"] == "updated"
    assert rec["quotas"] == {"vm": 9, "cppm": 2}


def test_edit_drops_scoping_fields_as_tenant_admin():
    """The whole point: a tenant_admin cannot re-scope to another tenant's
    NetBox/Proxmox/LDAP data. Sent scoping fields are silently dropped."""
    c, hub, holder = _build(_acme_record())
    holder.current = _tenant_admin("acme")
    r = c.post("/api/tenant/acme", json={"config": {
        "name": "Acme",
        "netbox_tenant_slug": "other-tenant",  # attempted cross-tenant re-scope
        "proxmox_tag": "tenant-other",
        "ldap_base_dn": "ou=other,dc=corp,dc=com",
        "netbox_id": 999,
        "active": True}})
    assert r.status_code == 200
    rec = hub.state.tenant_state["tenants"]["acme"]
    # Scoping fields UNCHANGED — the attempted re-scope was dropped.
    assert rec["netbox_tenant_slug"] == "acme"
    assert rec["proxmox_tag"] == "tenant-acme"
    assert rec["ldap_base_dn"] == "ou=acme,dc=corp,dc=com"
    assert rec["netbox_id"] == 11
    assert "active" not in rec
    # The cosmetic edit DID land.
    assert rec["name"] == "Acme"
    # The response lists only what was actually applied.
    assert "netbox_tenant_slug" not in r.json()["updated"]


def test_edit_400_when_only_scoping_fields_supplied_as_tenant_admin():
    """If a tenant_admin sends ONLY scoping fields (no editable ones), nothing
    is applicable → 400 (not a silent no-op that looks like success)."""
    c, hub, holder = _build(_acme_record())
    holder.current = _tenant_admin("acme")
    r = c.post("/api/tenant/acme", json={"config": {
        "netbox_tenant_slug": "other", "proxmox_tag": "tenant-other"}})
    assert r.status_code == 400
    rec = hub.state.tenant_state["tenants"]["acme"]
    assert rec["netbox_tenant_slug"] == "acme"  # unchanged


def test_edit_403_for_other_tenant_as_tenant_admin():
    c, hub, holder = _build(_acme_record())
    holder.current = _tenant_admin("acme")
    r = c.post("/api/tenant/other", json={"config": {"name": "x"}})
    assert r.status_code == 403


def test_edit_403_for_plain_cs_user():
    c, hub, holder = _build(_acme_record())
    holder.current = _plain_cs_user("acme")
    r = c.post("/api/tenant/acme", json={"config": {"name": "x"}})
    assert r.status_code == 403


def test_edit_401_no_session():
    c, hub, holder = _build(_acme_record())
    holder.current = None
    r = c.post("/api/tenant/acme", json={"config": {"name": "x"}})
    assert r.status_code == 401


def test_edit_404_unknown_owned_tenant():
    """Admin owns 'ghost' (in user.tenants) but no record exists → 404."""
    c, hub, holder = _build(_acme_record())
    holder.current = _sess(role="tenant_admin", tenants=["ghost"],
                           tenant_id="ghost", user_id="tadm-ghost")
    r = c.post("/api/tenant/ghost", json={"config": {"name": "x"}})
    assert r.status_code == 404


def test_edit_as_global_admin_can_set_scoping_and_active():
    """A Global admin via the same route is unconstrained — full merge,
    mirrors /setup/tenant (can re-scope, set active)."""
    c, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    r = c.post("/api/tenant/acme", json={"config": {
        "name": "Acme", "netbox_tenant_slug": "other-tenant", "active": True}})
    assert r.status_code == 200
    rec = hub.state.tenant_state["tenants"]["acme"]
    assert rec["netbox_tenant_slug"] == "other-tenant"
    assert rec.get("active") is True


@pytest.mark.parametrize("path,body", [
    ("/setup/tenant", {"tenant_id": "acme", "config": {"royal_sync": {"enabled": True}}}),
    ("/api/tenant/acme", {"config": {"royal_sync": {"enabled": True}}}),
    ("/setup/tenant", {"tenant_id": "acme", "config": [["royal_sync", {"enabled": True}]]}),
    ("/api/tenant/acme", {"config": [["royal_sync", {"enabled": True}]]}),
])
def test_generic_tenant_writes_cannot_change_royal_settings(path, body):
    """Royal approvals cannot be bypassed through generic tenant updates."""
    c, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    assert c.post(path, json=body).status_code == 400
    assert "royal_sync" not in hub.state.tenant_state["tenants"]["acme"]


def test_edit_does_not_create_tenant_as_tenant_admin():
    """A tenant_admin editing a tenant it owns but that has no record yet is
    NOT silently created — edit is for an existing record (404). Creating a
    tenant stays Global-only (/setup/tenants)."""
    c, hub, holder = _build({})  # no tenants seeded
    holder.current = _sess(role="tenant_admin", tenants=["acme"],
                           tenant_id="acme", user_id="tadm-acme")
    r = c.post("/api/tenant/acme", json={"config": {"name": "Acme"}})
    assert r.status_code == 404
    assert "acme" not in hub.state.tenant_state.get("tenants", {})


def test_edit_merge_preserves_existing_fields_as_tenant_admin():
    """update_tenant merges; a tenant_admin editing `name` must not wipe
    scoping/quotas it didn't send."""
    c, hub, holder = _build(_acme_record())
    holder.current = _tenant_admin("acme")
    r = c.post("/api/tenant/acme", json={"config": {"name": "Just Rename"}})
    assert r.status_code == 200
    rec = hub.state.tenant_state["tenants"]["acme"]
    assert rec["name"] == "Just Rename"
    # Untouched fields preserved.
    assert rec["netbox_tenant_slug"] == "acme"
    assert rec["quotas"] == {"vm": 5}
    assert rec["description"] == "original"

# ── DELETE /setup/tenants/{id} ──────────────────────────────────────────────
def test_delete_tenant_journals_offline_console_and_reserves_name(monkeypatch):
    """Deleting a tenant retains its offline return until the console reconnects."""
    client, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    hub.state.system_state["module_metadata"]["offline-console"] = {
        "module_type": "console", "tenant_id": "shared"}

    async def networks(_hub, require_complete=False):
        assert require_complete
        return {"acme": [], "shared": []}

    monkeypatch.setattr(access, "_tenant_networks", networks)
    guard = tenants_users.console_dpa_guard.guard_for(hub)
    guard.remember("offline-console", "acme")
    response = client.delete("/setup/tenants/acme")
    assert response.status_code == 200
    assert response.json()["status"] == "pending"
    assert hub.state.get_tenant("acme") is not None
    assert guard.pending_deletions("offline-console") == ["acme"]


def test_pending_delete_does_not_revoke_active_tenant_tokens(monkeypatch):
    """A pending tenant remains active, including its existing API credentials."""
    from contextlib import asynccontextmanager
    import api_tokens

    client, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    hub.state.system_state["users"] = {"user": {"tenants": ["acme"]}}
    hub.state.system_state["module_metadata"]["console"] = {
        "module_type": "console", "tenant_id": "shared"}
    revoked = []

    @asynccontextmanager
    async def principal_change(_hub, *, authorize=None, targets=None):
        if authorize:
            authorize()
        revoked.append(targets())
        yield

    async def networks(_hub, require_complete=False):
        return {"acme": [], "shared": []}

    monkeypatch.setattr(api_tokens, "principal_change", principal_change)
    monkeypatch.setattr(access, "_tenant_networks", networks)
    response = client.delete("/setup/tenants/acme")
    assert response.json()["status"] == "pending"
    assert revoked == [([], [])]


def test_pending_delete_finalizes_only_after_console_confirms(monkeypatch):
    """Reconnect returns the port before detaching the tenant and its users."""
    import asyncio
    import api
    import console_return

    client, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    hub.state.system_state["users"] = {"user": {"tenants": ["acme"]}}
    hub.state.system_state["module_metadata"]["console"] = {
        "module_type": "console", "tenant_id": "shared"}
    ended = []
    monkeypatch.setattr(api, "_invalidate_user_sessions",
                        lambda _hub, user, **kwargs: ended.append(user))

    async def networks(_hub, require_complete=False):
        return {"acme": [], "shared": []}

    async def reply(_sid, command, _payload, timeout):
        if command == "CONSOLE_RETURN_INVENTORY":
            return {"status": "SUCCESS", "ports": []}
        if command == "CONSOLE_GET_DPA":
            return {"status": "SUCCESS", "scoped": None}
        return {"status": "SUCCESS", "scoped": None, "return_complete": True,
                "config": {"enabled": False}}

    monkeypatch.setattr(access, "_tenant_networks", networks)
    hub.request_response = reply
    import console_probe_fence
    fence = console_probe_fence.fence_for(hub)
    fence.confirm_drain({})
    assert client.delete("/setup/tenants/acme").json()["status"] == "pending"
    asyncio.run(console_return.finalize_ready(hub))
    assert hub.state.get_tenant("acme") is not None
    old_guard = tenants_users.console_dpa_guard.guard_for(hub)
    hub.state._console_dpa_guard = tenants_users.console_dpa_guard.ConsoleDpaGuard(old_guard.path)
    asyncio.run(console_return.reconcile_console(hub, "console"))
    asyncio.run(console_return.finalize_ready(hub))
    assert hub.state.get_tenant("acme") is None
    assert hub.state.system_state["users"]["user"]["tenants"] == []
    assert ended == ["user"]
    assert not tenants_users.console_dpa_guard.guard_for(hub).deleting("acme")


def test_ready_delete_stays_pending_if_new_spoke_is_bound():
    """A late spoke binding prevents automatic deletion from orphaning the spoke."""
    import asyncio
    import console_return

    _, hub, _ = _build(_acme_record())
    guard = tenants_users.console_dpa_guard.guard_for(hub)
    guard.begin_deletion("acme", [])
    hub.state.system_state["module_metadata"]["late"] = {"tenant_id": "acme"}
    with pytest.raises(tenants_users.console_dpa_guard.ConsoleDpaGuardError, match="bound"):
        asyncio.run(console_return.finalize_ready(hub))
    assert hub.state.get_tenant("acme") is not None
    assert guard.ready_deletions() == ["acme"]


def test_ready_delete_stays_pending_if_console_inventory_changed():
    """A newly registered console must not be omitted from the return."""
    import asyncio
    import console_return

    _, hub, _ = _build(_acme_record())
    guard = tenants_users.console_dpa_guard.guard_for(hub)
    guard.begin_deletion("acme", [])
    hub.state.system_state["module_metadata"]["late"] = {
        "module_type": "console", "tenant_id": "shared"}
    with pytest.raises(tenants_users.console_dpa_guard.ConsoleDpaGuardError, match="inventory"):
        asyncio.run(console_return.finalize_ready(hub))
    assert hub.state.get_tenant("acme") is not None
    assert guard.ready_deletions() == ["acme"]


def test_ready_delete_keeps_intent_after_state_save_failure(monkeypatch):
    """A failed state save cannot erase the deletion journal."""
    import asyncio
    import console_return

    _, hub, _ = _build(_acme_record())
    guard = tenants_users.console_dpa_guard.guard_for(hub)
    guard.begin_deletion("acme", [])

    async def fail_save():
        raise OSError("disk unavailable")

    monkeypatch.setattr(hub.state, "save_state_now", fail_save)
    with pytest.raises(OSError, match="disk unavailable"):
        asyncio.run(console_return.finalize_ready(hub))
    assert guard.ready_deletions() == ["acme"]

    async def save():
        pass

    monkeypatch.setattr(hub.state, "save_state_now", save)
    asyncio.run(console_return.finalize_ready(hub))
    assert not guard.deleting("acme")


# The /setup prefix is Global-Admin-gated by the app middleware (not present in
# this route-level harness), so these exercise the route's own guardrails.
def test_delete_tenant_removes_record_and_detaches_users():
    c, hub, holder = _build(_acme_record())
    hub.state.system_state["users"] = {
        "u1": {"tenants": ["acme", "other"]},
        "u2": {"tenants": ["other"]},
    }
    hub.state.system_state["active_tenant"] = "acme"
    holder.current = _global_admin()
    r = c.delete("/setup/tenants/acme")
    assert r.status_code == 200
    assert "acme" not in hub.state.tenant_state["tenants"]
    # User assignments detached; unrelated tenants untouched.
    assert hub.state.system_state["users"]["u1"]["tenants"] == ["other"]
    assert hub.state.system_state["users"]["u2"]["tenants"] == ["other"]
    # Active pointer falls back to default.
    assert hub.state.system_state["active_tenant"] == "default"


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_write", [False, True])
async def test_delete_tenant_durably_revokes_affected_keys(tmp_path, monkeypatch, fail_write):
    """Deletion revokes the tenant's keys, or leaves its state intact on failure."""
    import httpx
    import api_token_store
    import api_tokens

    client, hub, holder = _build({"acme": {"name": "Acme"}, "ACME": {"name": "Twin"}})
    holder.current = _global_admin()
    hub.state.data_dir = str(tmp_path)
    hub.state.system_state["users"] = {
        "member": {"tenants": ["acme"]},
        "twin_member": {"tenants": ["ACME"]},
    }
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        member, _, _ = await api_tokens.issue_pair_durable(
            hub, lambda: ("member", {"user_id": "member"}))
        twin_member, _, _ = await api_tokens.issue_pair_durable(
            hub, lambda: ("twin_member", {"user_id": "twin_member"}))
        key = await api_tokens.issue_llm_key_durable(
            hub, lambda _: ("root", {"user_id": "root"}), "acme")
        twin_key = await api_tokens.issue_llm_key_durable(
            hub, lambda _: ("root", {"user_id": "root"}), "ACME")
        if fail_write:
            def reject_write(_path, _data):
                raise OSError("simulated disk failure")

            monkeypatch.setattr(api_token_store, "write_local", reject_write)
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            response = await http.delete("/setup/tenants/acme")
        if fail_write:
            assert response.status_code == 500
            assert "acme" in hub.state.tenant_state["tenants"]
            assert hub.state.system_state["users"]["member"]["tenants"] == ["acme"]
        else:
            assert response.status_code == 200
            assert "acme" not in hub.state.tenant_state["tenants"]
            assert hub.state.system_state["users"]["member"]["tenants"] == []
            assert hub.state.system_state["users"]["twin_member"]["tenants"] == ["ACME"]
            assert api_tokens._hash(member) not in api_tokens._access
            assert api_tokens._hash(key) not in api_tokens._access
            assert api_tokens._hash(twin_member) in api_tokens._access
            assert api_tokens._hash(twin_key) in api_tokens._access
            await api_tokens.start_durable(hub)
            assert api_tokens._hash(member) not in api_tokens._access
            assert api_tokens._hash(key) not in api_tokens._access
            assert api_tokens._hash(twin_key) in api_tokens._access
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_create_tenant_rechecks_admin_after_waiting(tmp_path, monkeypatch):
    """A demoted caller cannot create a tenant after waiting for identity changes."""
    import asyncio
    from contextlib import asynccontextmanager
    import httpx
    import api_tokens

    client, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    hub.state.data_dir = str(tmp_path)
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
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            request = asyncio.create_task(http.post("/setup/tenants", json={"tenant_id": "new"}))
            await asyncio.wait_for(entered.wait(), 2)
            holder.current = _plain_cs_user()
            api_tokens._identity_lock.release()
            response = await request
        assert response.status_code == 403
        assert "new" not in hub.state.tenant_state["tenants"]
    finally:
        if api_tokens._identity_lock.locked():
            api_tokens._identity_lock.release()
        api_tokens._access.clear()
        api_tokens._refresh.clear()


@pytest.mark.asyncio
async def test_tenant_edit_rechecks_scope_after_waiting(tmp_path, monkeypatch):
    """A tenant admin demoted while waiting cannot edit the tenant."""
    import asyncio
    from contextlib import asynccontextmanager
    import httpx
    import api_tokens

    client, hub, holder = _build(_acme_record())
    holder.current = _tenant_admin()
    hub.state.data_dir = str(tmp_path)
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
        transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            request = asyncio.create_task(http.post(
                "/api/tenant/acme", json={"config": {"description": "changed"}}))
            await asyncio.wait_for(entered.wait(), 2)
            holder.current = _plain_cs_user()
            api_tokens._identity_lock.release()
            response = await request
        assert response.status_code == 403
        assert hub.state.tenant_state["tenants"]["acme"]["description"] == "original"
    finally:
        if api_tokens._identity_lock.locked():
            api_tokens._identity_lock.release()
        api_tokens._access.clear()
        api_tokens._refresh.clear()


def test_delete_default_tenant_rejected():
    c, hub, holder = _build({"default": {"name": "Default"}})
    holder.current = _global_admin()
    r = c.delete("/setup/tenants/default")
    assert r.status_code == 400
    assert "default" in hub.state.tenant_state["tenants"]


def test_delete_unknown_tenant_404():
    c, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    r = c.delete("/setup/tenants/ghost")
    assert r.status_code == 404


def test_delete_tenant_with_bound_spoke_rejected_409():
    c, hub, holder = _build(_acme_record())
    hub.state.system_state["module_metadata"] = {
        "spoke-1": {"tenant_id": "acme", "display_name": "acme-fw"},
    }
    holder.current = _global_admin()
    r = c.delete("/setup/tenants/acme")
    assert r.status_code == 409
    assert "acme-fw" in r.json()["detail"]
    # Tenant NOT removed while a spoke is still bound.
    assert "acme" in hub.state.tenant_state["tenants"]


# ── tenant sharing changes drop the NAC caches ──────────────────────────────
# A cached NAC entry is served without re-resolving its ClearPass, so a write
# that changes which tenant is shared, or a tenant's shared access, must drop
# the NAC caches; a write that changes neither keeps them.
@pytest.fixture
def nac_drops(monkeypatch):
    """Record drop_nac_caches calls and restore the shared-tenant cache after."""
    drops = []
    monkeypatch.setattr(tenants_users, "drop_nac_caches", drops.append)
    monkeypatch.setattr(access, "_SHARED_TENANT_ID", access._SHARED_TENANT_ID)
    monkeypatch.setattr(access, "_GROUP_MEMBERS", access._GROUP_MEMBERS)
    return drops


def test_setup_tenant_drops_nac_caches_only_when_sharing_changes(nac_drops):
    c, hub, holder = _build({**_acme_record(), "beta": {"name": "Beta"}})
    holder.current = _global_admin()
    assert c.post("/setup/tenant", json={"tenant_id": "acme",
                                         "config": {"description": "x"}}).status_code == 200
    assert nac_drops == []
    assert c.post("/setup/tenant", json={"tenant_id": "acme",
                                         "config": {"shared_access": "deny"}}).status_code == 200
    assert nac_drops == [hub]
    assert c.post("/setup/tenant", json={"tenant_id": "beta",
                                         "config": {"shared": True}}).status_code == 200
    assert nac_drops == [hub, hub]


def test_tenant_edit_route_drops_nac_caches_for_a_global_sharing_change(nac_drops):
    c, hub, holder = _build({"beta": {"name": "Beta", "shared": True}, **_acme_record()})
    access.refresh_shared_tenant(hub)
    holder.current = _tenant_admin("acme")
    assert c.post("/api/tenant/acme", json={"config": {"name": "Acme 2"}}).status_code == 200
    assert nac_drops == []
    holder.current = _global_admin()
    assert c.post("/api/tenant/acme", json={"config": {"shared": True}}).status_code == 200
    assert nac_drops == [hub]
    # One shared tenant, as /setup/tenant keeps it: beta's flag is cleared.
    assert hub.state.get_tenant("beta")["shared"] is False
    assert access.shared_tenant_id() == "acme"


def test_delete_tenant_drops_nac_caches(nac_drops):
    c, hub, holder = _build({**_acme_record(), "beta": {"name": "Beta", "shared": True}})
    access.refresh_shared_tenant(hub)
    holder.current = _global_admin()
    assert c.delete("/setup/tenants/beta").status_code == 200
    assert nac_drops == [hub]
    assert access.shared_tenant_id() is None


def test_delete_without_consoles_waits_for_probe_drain(tmp_path):
    """An empty console inventory cannot prove earlier probe writes have settled."""
    import console_probe_fence

    client, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    hub.state.system_state["users"] = {"user": {"tenants": ["acme"]}}
    hub._console_probe_fence = console_probe_fence.ConsoleProbeFence(tmp_path / "undrained.json")

    response = client.delete("/setup/tenants/acme")
    assert response.status_code == 200
    assert response.json()["status"] == "pending"
    assert hub.state.get_tenant("acme") is not None
    assert hub.state.system_state["users"]["user"]["tenants"] == ["acme"]
    assert tenants_users.console_dpa_guard.guard_for(hub).deleting("acme")


@pytest.mark.asyncio
async def test_delete_reauthorizes_without_durable_tokens(monkeypatch):
    """A demoted administrator cannot create a durable deletion intent."""
    import asyncio

    import api_tokens
    import httpx

    client, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    monkeypatch.setattr(api_tokens, "_durable_enabled", False)
    monkeypatch.setattr(api_tokens, "_identity_lock", None)
    monkeypatch.setattr(api_tokens, "_identity_loop", None)
    entered = asyncio.Event()
    original = api_tokens.principal_change

    async def delete():
        entered.set()
        transport = httpx.ASGITransport(app=client.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            return await http.delete("/setup/tenants/acme")

    async with original(hub):
        task = asyncio.create_task(delete())
        await entered.wait()
        await asyncio.sleep(0)
        holder.current = _plain_cs_user()
    response = await task
    assert response.status_code == 403
    assert hub.state.get_tenant("acme") is not None
    assert not tenants_users.console_dpa_guard.guard_for(hub).deleting("acme")


@pytest.mark.asyncio
async def test_group_without_consoles_waits_for_probe_drain(tmp_path, monkeypatch):
    """Group pruning leaves grants intact until pre-upgrade writes are drained."""
    import console_probe_fence
    import main

    hub = _Hub({"group:pending": {"is_tenant_group": True}})
    hub.state.system_state["users"] = {"user": {"tenants": ["group:pending"]}}
    hub._console_probe_fence = console_probe_fence.ConsoleProbeFence(tmp_path / "undrained.json")

    async def request_response(*args, **kwargs):
        return {"payload": {"data": {"status": "SUCCESS", "groups": []}}}

    hub.request_response = request_response
    await main.LabManagerHub._sync_tenant_groups(hub, "nb-1")
    assert hub.state.get_tenant("group:pending") is not None
    assert hub.state.system_state["users"]["user"]["tenants"] == ["group:pending"]
    assert tenants_users.console_dpa_guard.guard_for(hub).deleting("group:pending")


def test_tenant_group_prune_drops_nac_caches(monkeypatch, nac_drops):
    """The NetBox group sync deletes a group that left NetBox, which may be
    the shared tenant, so it drops the NAC caches; a sync that prunes nothing
    keeps them."""
    import asyncio
    import main
    import routes.cppm as cppm
    monkeypatch.setattr(cppm, "drop_nac_caches", nac_drops.append)
    hub = _Hub({**_acme_record(),
                "group:emea": {"name": "EMEA", "is_tenant_group": True, "shared": True}})
    access.refresh_shared_tenant(hub)
    groups = [{"slug": "emea", "name": "EMEA", "tenant_slugs": ["acme"]}]

    async def _rr(spoke_id, cmd, payload, timeout=None):
        """The NetBox spoke's NETBOX_GET_TENANT_GROUPS reply."""
        return {"payload": {"data": {"status": "SUCCESS", "groups": list(groups)}}}
    hub.request_response = _rr

    asyncio.run(main.LabManagerHub._sync_tenant_groups(hub, "nb-1"))
    assert nac_drops == [] and access.shared_tenant_id() == "group:emea"
    groups.clear()
    asyncio.run(main.LabManagerHub._sync_tenant_groups(hub, "nb-1"))
    assert nac_drops == [hub] and access.shared_tenant_id() is None
    assert "group:emea" not in hub.state.tenant_state["tenants"]
def test_delete_tenant_with_spoke_bound_in_another_case_rejected_409():
    # The access checks match a spoke tag in any case, so "ACME" binds the
    # spoke to "acme" and deleting it would orphan that binding.
    c, hub, holder = _build(_acme_record())
    hub.state.system_state["module_metadata"] = {
        "spoke-1": {"tenant_id": "ACME", "display_name": "acme-fw"},
    }
    holder.current = _global_admin()
    r = c.delete("/setup/tenants/acme")
    assert r.status_code == 409
    assert "acme" in hub.state.tenant_state["tenants"]


def test_delete_tenant_detaches_every_spelling_of_the_grant():
    # Another spelling of the id is the same grant; left behind, it would grant
    # a tenant later re-created under the id.
    c, hub, holder = _build(_acme_record())
    hub.state.system_state["users"] = {"u1": {"tenants": ["ACME", "other"]}}
    hub.state.system_state["active_tenant"] = "Acme"
    holder.current = _global_admin()
    assert c.delete("/setup/tenants/acme").status_code == 200
    assert hub.state.system_state["users"]["u1"]["tenants"] == ["other"]
    assert hub.state.system_state["active_tenant"] == "default"
    # Without a twin left, nothing is kept as retired.
    assert "retired_twin_ids" not in hub.state.tenant_state


def test_delete_tenant_ends_the_sessions_of_users_who_lose_it(monkeypatch, keep_tenant_cache):
    # Each session and API token holds a snapshot of the user's tenants. One
    # still naming "ACME" would reach the per-module records left tagged
    # "ACME", so whoever lost "ACME" is logged out.
    ended = []
    monkeypatch.setattr(tenants_users, "_invalidate_user_sessions",
                        lambda hub, user_id: ended.append(user_id))
    c, hub, holder = _build({"ACME": {"name": "Acme"}, "acme": {"name": "acme"}})
    hub.state.system_state["users"] = {
        "u-upper": {"tenants": ["ACME"]},
        "u-lower": {"tenants": ["acme"], "default_tenant": "acme"},
        "u-other": {"tenants": ["beta"]},
        "admin": {"tenants": [], "default_tenant": "ACME"},
    }
    hub.state.system_state["permission_groups"] = {
        "g1": {"ldap_group": "grp-1", "tenants": ["ACME", "beta"]},
        "g2": {"ldap_group": "grp-2", "tenants": ["acme"]},
    }
    holder.current = _global_admin()
    assert c.delete("/setup/tenants/ACME").status_code == 200
    assert ended == ["u-upper"]
    users = hub.state.system_state["users"]
    assert users["u-upper"]["tenants"] == [] and users["u-lower"]["tenants"] == ["acme"]
    # A saved default that named it is cleared, so it never opens the twin.
    assert "default_tenant" not in users["admin"] and users["u-lower"]["default_tenant"] == "acme"
    # A group drops the grant too, so an Entra login through it can't grant
    # the deleted id again; the twin's grant stays.
    groups = hub.state.system_state["permission_groups"]
    assert groups["g1"]["tenants"] == ["beta"] and groups["g2"]["tenants"] == ["acme"]
    assert access.groups_and_tenants_for_membership(hub, ["grp-1"]) == (["g1"], ["beta"])


def test_tenant_group_prune_ends_the_sessions_of_users_who_lose_it(monkeypatch, keep_tenant_cache):
    """Pruning a tenant group that left NetBox logs out its members, as
    deleting a tenant in Setup does."""
    import asyncio
    import main
    import routes.cppm as cppm
    monkeypatch.setattr(cppm, "drop_nac_caches", lambda hub: None)
    ended = []
    monkeypatch.setattr(main, "_invalidate_user_sessions",
                        lambda hub, user_id: ended.append(user_id))
    hub = _Hub({**_acme_record(), "group:emea": {"name": "EMEA", "is_tenant_group": True}})
    hub.state.system_state["users"] = {"u1": {"tenants": ["group:emea"]},
                                       "u2": {"tenants": ["acme"]}}

    async def _rr(spoke_id, cmd, payload, timeout=None):
        """A NetBox spoke reporting no tenant groups."""
        return {"payload": {"data": {"status": "SUCCESS", "groups": []}}}
    hub.request_response = _rr

    asyncio.run(main.LabManagerHub._sync_tenant_groups(hub, "nb-1"))
    assert "group:emea" not in hub.state.tenant_state["tenants"]
    assert ended == ["u1"]


def test_tenant_group_prune_journals_offline_console(monkeypatch, keep_tenant_cache):
    """A pruned group retains its offline console return instead of blocking forever."""
    import asyncio
    import console_probe_fence
    import main
    import routes.cppm as cppm

    monkeypatch.setattr(cppm, "drop_nac_caches", lambda hub: None)
    hub = _Hub({"group:emea": {"name": "EMEA", "is_tenant_group": True}})
    hub.state.system_state["module_metadata"]["con"] = {"module_type": "console", "tenant_id": "shared"}
    guard = tenants_users.console_dpa_guard.guard_for(hub)
    guard.remember("con", "group:emea")
    console_probe_fence.fence_for(hub).confirm_drain({})

    async def networks(_hub, require_complete=False):
        return {"shared": []}

    async def request_response(*args, **kwargs):
        return {"payload": {"data": {"status": "SUCCESS", "groups": []}}}

    monkeypatch.setattr(access, "_tenant_networks", networks)
    hub.request_response = request_response
    asyncio.run(main.LabManagerHub._sync_tenant_groups(hub, "nb-1"))
    assert "group:emea" in hub.state.tenant_state["tenants"]
    assert guard.pending_deletions("con") == ["group:emea"]
    guard.acknowledge_deletion("con", "group:emea")
    asyncio.run(main.LabManagerHub._sync_tenant_groups(hub, "nb-1"))
    assert "group:emea" not in hub.state.tenant_state["tenants"]
    assert not guard.deleting("group:emea")


@pytest.mark.asyncio
async def test_tenant_group_prune_revokes_only_validated_groups(monkeypatch, keep_tenant_cache):
    """A blocked group keeps its users' API grants when another group is pruned."""
    from contextlib import asynccontextmanager

    import api_tokens
    import console_dpa_guard
    import console_return
    import main
    from routes import cppm

    hub = _Hub({"group:blocked": {"is_tenant_group": True},
                "group:ready": {"is_tenant_group": True}})
    hub.state.system_state["users"] = {
        "blocked-user": {"tenants": ["group:blocked"]},
        "ready-user": {"tenants": ["group:ready"]},
    }
    revoked = []
    original_check = console_return.assert_console_set_unchanged

    def check(hub, guard, tenant):
        if tenant == "group:blocked":
            raise console_dpa_guard.ConsoleDpaGuardError("inventory changed")
        original_check(hub, guard, tenant)

    @asynccontextmanager
    async def principal_change(_hub, *, authorize, targets):
        authorize()
        revoked.append(targets())
        yield

    async def request_response(*args, **kwargs):
        return {"payload": {"data": {"status": "SUCCESS", "groups": []}}}

    monkeypatch.setattr(cppm, "drop_nac_caches", lambda hub: None)
    monkeypatch.setattr(console_return, "assert_console_set_unchanged", check)
    monkeypatch.setattr(api_tokens, "principal_change", principal_change)
    monkeypatch.setattr(main, "_invalidate_user_sessions", lambda *args, **kwargs: None)
    hub.request_response = request_response
    await main.LabManagerHub._sync_tenant_groups(hub, "nb-1")

    assert revoked == [(["ready-user"], ["group:ready"])]
    assert "group:blocked" in hub.state.tenant_state["tenants"]
    assert "group:ready" not in hub.state.tenant_state["tenants"]
    assert hub.state.system_state["users"]["blocked-user"]["tenants"] == ["group:blocked"]


@pytest.mark.asyncio
async def test_tenant_group_prune_rechecks_before_revoking(monkeypatch, keep_tenant_cache):
    """Inventory changes while waiting for the identity lock prevent revocation."""
    from contextlib import asynccontextmanager

    import api_tokens
    import console_dpa_guard
    import console_return
    import main

    hub = _Hub({"group:ready": {"is_tenant_group": True}})
    changed = False
    revoked = []

    def check(_hub, _guard, _tenant):
        if changed:
            raise console_dpa_guard.ConsoleDpaGuardError("inventory changed")

    @asynccontextmanager
    async def principal_change(_hub, *, authorize, targets):
        nonlocal changed
        changed = True
        authorize()
        revoked.append(targets())
        yield

    async def request_response(*args, **kwargs):
        return {"payload": {"data": {"status": "SUCCESS", "groups": []}}}

    monkeypatch.setattr(console_return, "assert_console_set_unchanged", check)
    monkeypatch.setattr(api_tokens, "principal_change", principal_change)
    hub.request_response = request_response
    with pytest.raises(console_dpa_guard.ConsoleDpaGuardError, match="inventory changed"):
        await main.LabManagerHub._sync_tenant_groups(hub, "nb-1")
    assert not revoked
    assert "group:ready" in hub.state.tenant_state["tenants"]


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_write", [False, True])
async def test_tenant_group_prune_requires_durable_revocation(
        tmp_path, monkeypatch, keep_tenant_cache, fail_write):
    """Keep the group and grants if its users' and keys' revocation fails."""
    import api_token_store
    import api_tokens
    import main
    import routes.cppm as cppm

    monkeypatch.setattr(cppm, "drop_nac_caches", lambda hub: None)
    hub = _Hub({"group:emea": {"name": "EMEA", "is_tenant_group": True}})
    hub.state.data_dir = str(tmp_path)
    hub.state.system_state["users"] = {"u1": {"tenants": ["group:emea"]}}

    async def request_response(*args, **kwargs):
        return {"payload": {"data": {"status": "SUCCESS", "groups": []}}}

    hub.request_response = request_response
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    try:
        await api_tokens.start_durable(hub)
        token, _, _ = await api_tokens.issue_pair_durable(
            hub, lambda: ("u1", {"user_id": "u1"}))
        key = await api_tokens.issue_llm_key_durable(
            hub, lambda _: ("admin", {"user_id": "admin"}), "group:emea")
        if fail_write:
            def reject_write(_path, _data):
                raise OSError("simulated disk failure")

            monkeypatch.setattr(api_token_store, "write_local", reject_write)
            with pytest.raises(OSError):
                await main.LabManagerHub._sync_tenant_groups(hub, "nb-1")
            assert "group:emea" in hub.state.tenant_state["tenants"]
            assert hub.state.system_state["users"]["u1"]["tenants"] == ["group:emea"]
        else:
            await main.LabManagerHub._sync_tenant_groups(hub, "nb-1")
            assert "group:emea" not in hub.state.tenant_state["tenants"]
            await api_tokens.start_durable(hub)
            assert api_tokens._hash(token) not in api_tokens._access
            assert api_tokens._hash(key) not in api_tokens._access
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


# ── tenant ids are unique ignoring case ─────────────────────────────────────
# The access checks compare tenant ids in any case, so two stored tenants that
# differ only by case would be one tenant to them: a member of "acme" would
# pass the gates for "ACME".
@pytest.fixture
def keep_tenant_cache(monkeypatch):
    """Restore access's cached tenant data after a route reloads it."""
    for name in ("_SHARED_TENANT_ID", "_GROUP_MEMBERS", "_AMBIGUOUS_TENANT_IDS"):
        monkeypatch.setattr(access, name, getattr(access, name, None), raising=False)


def test_create_refuses_another_spelling_of_a_stored_tenant(keep_tenant_cache):
    c, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    r = c.post("/setup/tenants", json={"tenant_id": "ACME"})
    assert r.status_code == 409
    assert set(hub.state.tenant_state["tenants"]) == {"acme"}
    # A missing id is the caller's error, not a server error.
    assert c.post("/setup/tenants", json={}).status_code == 400
    # A new tenant is still created.
    assert c.post("/setup/tenants", json={"tenant_id": "beta"}).status_code == 200
    assert set(hub.state.tenant_state["tenants"]) == {"acme", "beta"}


def test_pending_console_deletion_blocks_name_reuse_without_changing_shared_tenant(keep_tenant_cache):
    """A recreated name cannot inherit a disconnected console's old bindings."""
    c, hub, holder = _build({"shared": {"shared": True}})
    holder.current = _global_admin()
    guard = tenants_users.console_dpa_guard.guard_for(hub)
    guard.begin_deletion("acme", ["console-1"])

    assert c.post("/setup/tenants", json={"tenant_id": "ACME"}).status_code == 409
    response = c.post("/setup/tenant", json={
        "tenant_id": "acme", "config": {"shared": True},
    })
    assert response.status_code == 409
    assert hub.state.tenant_state["tenants"]["shared"]["shared"] is True
    guard.acknowledge_deletion("console-1", "acme")
    guard.commit_deletion("acme")
    assert c.post("/setup/tenants", json={"tenant_id": "acme"}).status_code == 200


@pytest.mark.parametrize("spelling", ["ACME", "Acme"])
def test_create_names_the_tenant_and_the_deleted_twin_it_clashes_with(keep_tenant_cache,
                                                                      spelling):
    """Before, this clash was reported as "Tenant 'ACME' already exists",
    naming the id the caller typed, which no stored tenant has."""
    c, hub, holder = _build(_acme_record())
    hub.state.tenant_state["retired_twin_ids"] = ["ACME"]
    holder.current = _global_admin()
    r = c.post("/setup/tenants", json={"tenant_id": spelling})
    detail = r.json()["detail"]
    assert r.status_code == 409
    assert "'acme'" in detail and "deleted" in detail and "already exists" not in detail
    assert set(hub.state.tenant_state["tenants"]) == {"acme"}


@pytest.mark.parametrize("spelling", [" acme ", "acme ", " ACME"])
def test_create_refuses_a_padded_spelling_of_a_stored_tenant(keep_tenant_cache, spelling):
    """Surrounding spaces make another spelling too. Before, " acme " passed
    the check (compared stripped), changed nothing and replied "created"."""
    c, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    before = dict(hub.state.tenant_state["tenants"])
    r = c.post("/setup/tenants", json={"tenant_id": spelling})
    assert r.status_code == 409 and "'acme'" in r.json()["detail"]
    assert hub.state.tenant_state["tenants"] == before


def test_create_refuses_another_spelling_of_the_built_in_default(keep_tenant_cache):
    """With no "default" record stored, "Default" is still the built-in Admin
    tenant: create refuses it, and the editor saves into "default"."""
    c, hub, holder = _build({})
    holder.current = _global_admin()
    assert c.post("/setup/tenants", json={"tenant_id": "Default"}).status_code == 409
    assert hub.state.tenant_state["tenants"] == {}
    r = c.post("/setup/tenant", json={"tenant_id": "DEFAULT", "config": {"name": "Admin"}})
    assert r.status_code == 200
    assert hub.state.tenant_state["tenants"] == {"default": {"name": "Admin"}}


def test_netbox_sync_merges_case_variants_and_skips_ambiguous_slugs(keep_tenant_cache):
    c, hub, holder = _build({"ACME": {"name": "A1"}, "acme": {"name": "A2"},
                             "beta": {"name": "B", "quotas": {"vm": 1}}})
    holder.current = _global_admin()
    hub.get_spoke_by_type = lambda module_type: "nb-1" if module_type == "ipam" else None

    async def _reply(spoke_id, command, payload, **kw):
        """NetBox's tenants: one slug matching two stored tenants, one matching one."""
        return {"payload": {"data": {"status": "SUCCESS", "tenants": [
            {"slug": "Acme", "name": "Acme", "id": 1},
            {"slug": "BETA", "name": "Beta", "id": 2}]}}}

    hub.request_response = _reply
    r = c.post("/setup/sync-tenants")
    assert r.status_code == 200, r.text
    assert (r.json()["skipped"], r.json()["updated"], r.json()["added"]) == (["Acme"], ["BETA"], [])
    tenants = hub.state.tenant_state["tenants"]
    # Neither stored acme was touched, and no third spelling was created.
    assert set(tenants) == {"ACME", "acme", "beta"}
    assert tenants["ACME"] == {"name": "A1"} and tenants["acme"] == {"name": "A2"}
    # "BETA" updated the stored "beta" and kept its local quotas.
    assert tenants["beta"]["netbox_id"] == 2 and tenants["beta"]["quotas"] == {"vm": 1}


def test_netbox_sync_rebuilds_the_tenant_caches_once(keep_tenant_cache, monkeypatch):
    """POST /setup/sync-tenants writes every NetBox tenant, then rebuilds the
    tenant caches once, not once per tenant, and they hold every write."""
    c, hub, holder = _build({})
    holder.current = _global_admin()
    hub.get_spoke_by_type = lambda module_type: "nb-1" if module_type == "ipam" else None
    # 200 NetBox tenants, "acme" among them beside a deleted twin "ACME".
    hub.state.tenant_state["retired_twin_ids"] = ["ACME"]
    nb = [{"slug": f"t{i}", "name": f"T{i}", "id": i} for i in range(199)]
    nb.append({"slug": "acme", "name": "Acme", "id": 999})

    async def _reply(spoke_id, command, payload, **kw):
        """NetBox's tenants."""
        return {"payload": {"data": {"status": "SUCCESS", "tenants": nb}}}

    hub.request_response = _reply
    rebuilds = []
    real = access.refresh_tenant_caches
    monkeypatch.setattr(access, "refresh_tenant_caches",
                        lambda tenant_state: rebuilds.append(1) or real(tenant_state))
    access.refresh_tenant_caches(hub.state.tenant_state)
    rebuilds.clear()
    r = c.post("/setup/sync-tenants")
    assert r.status_code == 200, r.text
    assert len(r.json()["added"]) == 200 and len(rebuilds) == 1
    assert not access.same_tenant("ACME", "acme")


# ── blank tenant ids ─────────────────────────────────────────────────────────
# A blank id names no tenant, and as a picker selection it would read as no
# selection (access.tenant_scope_ids), so no route stores one as a tenant or a
# grant.
def test_routes_refuse_a_blank_tenant_id(keep_tenant_cache):
    c, hub, holder = _build(_acme_record())
    hub.state.system_state["users"] = {"u1": {"tenants": ["acme"]}}
    holder.current = _global_admin()
    assert c.post("/setup/tenants", json={"tenant_id": "  "}).status_code == 400
    for tid in ("  ", None):
        r = c.post("/setup/tenant", json={"tenant_id": tid, "config": {"name": "X"}})
        assert r.status_code == 400 and r.json()["detail"] == "Missing tenant_id"
    assert c.post("/setup/users/assign-tenant",
                  json={"user_id": "u1", "tenant_id": " "}).status_code == 400
    r = c.post("/setup/users/set-tenants", json={"user_id": "u1", "add": [" ", ""]})
    assert r.status_code == 200 and r.json()["errors"] == ["blank tenant id"] * 2
    # A Global Admin naming a blank path tenant on the tenant-scoped routes.
    assert c.get("/api/tenant/%20/users").status_code == 400
    assert set(hub.state.tenant_state["tenants"]) == {"acme"}
    assert hub.state.system_state["users"]["u1"]["tenants"] == ["acme"]


def test_user_edits_drop_blank_tenant_grants(keep_tenant_cache, monkeypatch):
    monkeypatch.setattr(tenants_users, "_invalidate_user_sessions", lambda hub, uid: 0)
    c, hub, holder = _build(_acme_record())
    holder.current = _global_admin()
    r = c.post("/setup/users", json={"user_id": "u2", "tenants": ["acme", " ", ""],
                                     "tenant_id": "  "})
    assert r.status_code == 200, r.text
    assert hub.state.system_state["users"]["u2"]["tenants"] == ["acme"]
    r = c.post("/api/tenant/acme/users/u2", json={"tenants": ["acme", "  "]})
    assert r.status_code == 200, r.text
    assert hub.state.system_state["users"]["u2"]["tenants"] == ["acme"]


# ── a legacy "Default" record beside the built-in default ───────────────────
# The built-in Admin tenant "default" exists without a record and can never be
# deleted. A record spelt "Default" saved beside it is a tenant of its own
# (access._case_collisions), so it can be, by its exact id.
def test_delete_a_legacy_Default_record_but_never_the_built_in(keep_tenant_cache):
    c, hub, holder = _build({"Default": {"name": "Old"}, "acme": {}})
    hub.state.system_state["users"] = {
        "u1": {"tenants": ["default", "Default", "DEFAULT", "acme"]}}
    hub.state.system_state["module_metadata"] = {
        "spoke-1": {"tenant_id": "default", "display_name": "admin-fw"}}
    access.refresh_shared_tenant(hub)
    holder.current = _global_admin()
    assert c.delete("/setup/tenants/default").status_code == 400
    # A third spelling cannot pick between them.
    assert c.delete("/setup/tenants/DEFAULT").status_code == 409
    # The built-in tenant's spoke does not block deleting the record ...
    assert c.delete("/setup/tenants/Default").status_code == 200
    assert set(hub.state.tenant_state["tenants"]) == {"acme"}
    # ... and the built-in tenant's own grant stays, while "DEFAULT" (which
    # named neither while both existed) does not come to name it.
    assert hub.state.system_state["users"]["u1"]["tenants"] == ["default", "acme"]
    # Records left tagged "Default" never come to name the built-in tenant.
    assert hub.state.tenant_state["retired_twin_ids"] == ["Default"]
    assert not access.same_tenant("Default", "default")


def test_delete_a_legacy_blank_tenant_record_by_its_exact_id(keep_tenant_cache):
    # Saved before blank ids were refused. An unassigned spoke is not bound to it.
    c, hub, holder = _build({" ": {"name": "Blank"}, "acme": {}})
    hub.state.system_state["users"] = {"u1": {"tenants": [" ", "acme"]}}
    hub.state.system_state["module_metadata"] = {
        "s-1": {"tenant_id": "", "display_name": "unassigned-fw"}}
    holder.current = _global_admin()
    assert c.delete("/setup/tenants/%20%20").status_code == 404
    assert c.delete("/setup/tenants/%20").status_code == 200
    assert set(hub.state.tenant_state["tenants"]) == {"acme"}
    assert hub.state.system_state["users"]["u1"]["tenants"] == ["acme"]


def test_deleting_one_twin_keeps_the_other_and_refuses_unplaceable_tags(keep_tenant_cache):
    # "ACME" and "acme" were both saved before ids were kept unique. A spoke
    # tagged "Acme" names neither; deleting one twin would move it into the
    # other, so it must be re-bound first.
    c, hub, holder = _build({"ACME": {}, "acme": {}})
    hub.state.system_state["users"] = {"u1": {"tenants": ["ACME", "acme", "Acme"]}}
    hub.state.system_state["module_metadata"] = {
        "s-1": {"tenant_id": "acme", "display_name": "twin-fw"},
        "s-2": {"tenant_id": "Acme", "display_name": "loose-fw"}}
    access.refresh_shared_tenant(hub)
    holder.current = _global_admin()
    r = c.delete("/setup/tenants/ACME")
    assert r.status_code == 409 and "loose-fw" in r.json()["detail"]
    assert "twin-fw" not in r.json()["detail"]
    del hub.state.system_state["module_metadata"]["s-2"]
    assert c.delete("/setup/tenants/ACME").status_code == 200
    assert set(hub.state.tenant_state["tenants"]) == {"acme"}
    assert hub.state.system_state["users"]["u1"]["tenants"] == ["acme"]


def test_a_deleted_twins_id_stays_retired(keep_tenant_cache):
    """Per-module records tagged "ACME" stay in place when the twin "ACME" is
    deleted, so its id is kept as retired and still told apart from the
    surviving "acme": those records never come to name "acme", and no other
    spelling names "acme" either. A repeated delete is refused rather than
    deleting the survivor, a sync push for "ACME" goes nowhere, and a group
    grant spelt "ACME" grants neither."""
    c, hub, holder = _build({"ACME": {}, "acme": {}})
    holder.current = _global_admin()
    assert c.delete("/setup/tenants/ACME").status_code == 200
    assert hub.state.tenant_state["retired_twin_ids"] == ["ACME"]
    assert not access.tenant_among("ACME", ["acme"])
    assert access.tenant_among("acme", ["acme"])
    for spelling in ("ACME", "Acme"):
        assert c.delete(f"/setup/tenants/{spelling}").status_code == 409
    assert set(hub.state.tenant_state["tenants"]) == {"acme"}
    assert access.push_tenant_key(hub, "ACME") == ""
    r = c.post("/setup/groups", json={"name": "Ops", "tenants": ["ACME", "acme"]})
    assert r.status_code == 200
    assert hub.state.system_state["permission_groups"][r.json()["group_id"]]["tenants"] == ["acme"]
    # Recomputed from the saved tenant state alone, as after a restart.
    access._AMBIGUOUS_TENANT_IDS = frozenset()
    access.refresh_shared_tenant(hub)
    assert not access.tenant_among("ACME", ["acme"])


def test_group_grants_each_tenant_by_its_stored_id(monkeypatch):
    """A group's tenant list stores each tenant's own id: " ACME " is the
    legacy twin itself (not stripped into "ACME"), "acme" names both twins
    and so grants neither, "other" names "Other", and an unknown id is
    dropped."""
    monkeypatch.setattr(access, "_AMBIGUOUS_TENANT_IDS", frozenset({"acme"}))
    c, hub, holder = _build({"ACME": {}, " ACME ": {}, "Other": {}})
    holder.current = _global_admin()
    r = c.post("/setup/groups", json={"name": "Ops",
                                      "tenants": [" ACME ", "acme", "other", "ghost", " ACME "]})
    assert r.status_code == 200
    gid = r.json()["group_id"]
    assert hub.state.system_state["permission_groups"][gid]["tenants"] == [" ACME ", "Other"]


# ── GET /api/tenant/scoping is scoped to the caller (fleet rule 6.1) ────────
def _two_tenants():
    """acme and other, each with its own NetBox, Proxmox and LDAP scope."""
    recs = _acme_record()
    recs["other"] = {"name": "Other Inc", "netbox_tenant_slug": "other",
                     "proxmox_tag": "tenant-other", "ldap_base_dn": "ou=other,dc=corp,dc=com"}
    return recs


@pytest.mark.parametrize("query", ["", "?tenant=other", "?tenant=OTHER"])
def test_scoping_gives_a_tenant_user_only_its_own_tenant(keep_tenant_cache, query):
    # Any signed-in user used to get the tenant it named, or with none named
    # the hub's active tenant (the one a Global Admin last marked active).
    c, hub, holder = _build(_two_tenants())
    hub.state.system_state["active_tenant"] = "other"
    holder.current = _plain_cs_user("acme")
    r = c.get("/api/tenant/scoping" + query)
    assert r.status_code == 200
    assert r.json() == {"netbox_tenant_slug": "acme", "proxmox_tag": "tenant-acme",
                        "ldap_base_dn": "ou=acme,dc=corp,dc=com", "tenant_id": "acme"}


def test_scoping_gives_a_user_with_no_tenant_empty_scoping(keep_tenant_cache):
    c, hub, holder = _build(_two_tenants())
    hub.state.system_state["active_tenant"] = "other"
    holder.current = _sess(user_id="nobody")
    for query in ("", "?tenant=other"):
        assert c.get("/api/tenant/scoping" + query).json() == {
            "netbox_tenant_slug": "", "proxmox_tag": "", "ldap_base_dn": "", "tenant_id": None}


def test_scoping_reads_the_stored_spelling_of_a_grant(keep_tenant_cache):
    # get_tenant does not fold case, so the grant "ACME" must find "acme".
    c, hub, holder = _build(_two_tenants())
    holder.current = _sess(tenants=["ACME"], tenant_id="ACME", user_id="u-acme")
    body = c.get("/api/tenant/scoping").json()
    assert (body["netbox_tenant_slug"], body["tenant_id"]) == ("acme", "acme")


def test_scoping_lets_a_global_admin_read_any_tenant(keep_tenant_cache):
    c, hub, holder = _build(_two_tenants())
    hub.state.system_state["active_tenant"] = "other"
    holder.current = _global_admin()
    assert c.get("/api/tenant/scoping?tenant=acme").json()["proxmox_tag"] == "tenant-acme"
    assert c.get("/api/tenant/scoping").json()["tenant_id"] == "other"


def test_scoping_401_no_session(keep_tenant_cache):
    c, hub, holder = _build(_two_tenants())
    assert c.get("/api/tenant/scoping").status_code == 401


def test_scoping_gives_a_multi_tenant_user_the_tenant_it_picks(keep_tenant_cache):
    c, hub, holder = _build(_two_tenants())
    holder.current = _sess(role="tenant_admin", tenants=["acme", "other"], tenant_id="acme",
                           user_id="tadm-both")
    assert c.get("/api/tenant/scoping?tenant=other").json()["proxmox_tag"] == "tenant-other"
    assert c.get("/api/tenant/scoping").json()["proxmox_tag"] == "tenant-acme"


@pytest.fixture
def hub_get_tenant(monkeypatch):
    """The hub's own get_tenant in place of the fake's exact lookup: it also
    ignores surrounding spaces, so a legacy twin's record is one lookup away."""
    monkeypatch.setattr(_State, "get_tenant", StateManager.get_tenant)


def _twin_records():
    """Legacy twins "ACME" and " ACME " (saved before tenant ids had to be
    unique ignoring case and spaces), each with its own scope."""
    return {"ACME": {"netbox_tenant_slug": "acme", "proxmox_tag": "tenant-acme"},
            " ACME ": {"netbox_tenant_slug": "acme-legacy", "proxmox_tag": "tenant-acme-legacy"}}


@pytest.mark.parametrize("grant, query, slug", [
    ("ACME", "", "acme"),             # each twin's exact id reads its own record
    (" ACME ", "", "acme-legacy"),
    (" ACME", "", ""),                # another spelling names neither twin
    ("acme", "", ""),
    (" ACME", "?tenant=ACME", ""),    # nor does naming one in the query help
])
def test_scoping_never_gives_a_grant_a_legacy_twins_record(keep_tenant_cache, hub_get_tenant,
                                                          grant, query, slug):
    c, hub, holder = _build(_twin_records())
    access.refresh_tenant_caches(hub.state.tenant_state)
    holder.current = _plain_cs_user(grant)
    body = c.get("/api/tenant/scoping" + query).json()
    assert (body["netbox_tenant_slug"], body["tenant_id"]) == (slug, grant)


def test_scoping_never_gives_the_built_in_default_a_legacy_twins_record(keep_tenant_cache,
                                                                         hub_get_tenant):
    # The built-in Admin tenant ("default") has no record of its own here.
    c, hub, holder = _build({" default ": {"netbox_tenant_slug": "legacy"}})
    access.refresh_tenant_caches(hub.state.tenant_state)
    holder.current = _tenant_admin("default")
    assert c.get("/api/tenant/scoping").json() == {
        "netbox_tenant_slug": "", "proxmox_tag": "", "ldap_base_dn": "", "tenant_id": "default"}
