"""A stored tenant tag (a record's, spoke's or host's) belongs to a user when
it is one of the user's tenants compared as ``same_tenant`` compares:
case-insensitively, the way the hub's scope filters already decide it (fleet
rule 6.1). Each gate below used a raw ``in`` before, so a tenant admin
assigned "Straße" was refused a resource tagged "STRASSE"."""
import asyncio
from types import SimpleNamespace

import pytest

import access


def _tenant_admin(*tenants, primary=None):
    """A tenant-admin session assigned ``tenants`` (primary: the first)."""
    return {"user": {"user_id": "u", "tenants": list(tenants),
                     "tenant_id": primary or tenants[0],
                     "permissions": {"role": "tenant_admin"}}}


def _hub(bindings):
    """A hub whose spokes are bound to tenants as in ``bindings``."""
    return SimpleNamespace(state=SimpleNamespace(
        get_spoke_tenant=lambda sid: bindings.get(sid, "")))


@pytest.fixture(autouse=True)
def _shared(monkeypatch):
    # A fixed shared tenant, so "strict" can be checked against it.
    monkeypatch.setattr(access, "_SHARED_TENANT_ID", "shared-co")


def test_tenant_among_is_case_insensitive_and_strict():
    assert access.tenant_among("STRASSE", ["Straße"])
    assert access.tenant_among(" acme ", ["ACME"])
    # Blank never matches, not even a blank in the list.
    assert not access.tenant_among("", ["", "acme"])
    assert not access.tenant_among(None, ["acme"])
    assert not access.tenant_among("acme", None)
    # The shared tenant counts only when it is in the list.
    assert not access.tenant_among("shared-co", ["acme"])
    assert access.tenant_among("SHARED-CO", ["shared-co"])


def test_read_and_write_scope_own_tenant_in_any_spelling():
    sess = _tenant_admin("Straße")
    assert access.read_scope(sess, "STRASSE") == "full"
    assert access.write_scope(sess, "STRASSE") == "full"
    assert access.read_scope(sess, "other") == "deny"
    assert access.write_scope(sess, "other") == "deny"


def test_spoke_and_hypervisor_ownership_in_any_spelling():
    hub = _hub({"s1": "ACME", "s2": "other"})
    sess = _tenant_admin("acme")
    assert access.spoke_visible_to_session(sess, "ACME")
    assert access.can_bind_spoke(hub, sess, "s1")
    assert access.hypervisor_owned_by_caller(hub, sess, "s1")
    # Another tenant's spoke stays out of reach.
    assert not access.spoke_visible_to_session(sess, "other")
    assert not access.can_bind_spoke(hub, sess, "s2")
    assert not access.hypervisor_owned_by_caller(hub, sess, "s2")


def test_tenant_console_opt_in_on_own_bound_host_in_any_spelling():
    class _Store:
        async def get_hypervisors_config(self, tenant):
            """Every hypervisor has tenant console switched on."""
            return {"tenant_console_enabled": True}

    hub = _hub({"s1": "ACME", "s2": "other"})
    hub.simulations_store = _Store()
    sess = _tenant_admin("acme")
    assert asyncio.run(access.tenant_admin_console_allowed(hub, sess, "s1"))
    assert not asyncio.run(access.tenant_admin_console_allowed(hub, sess, "s2"))


def test_effective_tenant_resolves_to_the_users_own_spelling():
    sess = _tenant_admin("Alpha", "Straße", primary="Alpha")
    # A different capitalisation of an owned tenant selects it, in the user's
    # own spelling, so exact-key reads that follow still find its data.
    assert access.session_effective_tenant(sess, "STRASSE") == "Straße"
    assert access.session_effective_tenant(sess, "Straße") == "Straße"
    # A tenant the user doesn't own falls back to their primary tenant.
    assert access.session_effective_tenant(sess, "Other") == "Alpha"


def _keep_tenant_cache(monkeypatch):
    """Restore access's cached tenant data after a test reloads it."""
    for name in ("_SHARED_TENANT_ID", "_GROUP_MEMBERS", "_AMBIGUOUS_TENANT_IDS"):
        monkeypatch.setattr(access, name, getattr(access, name, None), raising=False)


def _state(tenants):
    """A real StateManager holding ``tenants`` (never saved)."""
    from state.manager import StateManager
    s = StateManager()
    s.tenant_state = {"tenants": tenants}
    return s


def test_tenants_differing_only_by_case_never_match_each_other(monkeypatch):
    # "ACME" and "acme" were both saved before tenant ids were kept unique.
    _keep_tenant_cache(monkeypatch)
    access.refresh_shared_tenant(SimpleNamespace(state=SimpleNamespace(
        tenant_state={"tenants": {"ACME": {}, "acme": {}, "other": {}}})))
    # Each is still its own tenant, by its exact spelling ...
    assert access.same_tenant("ACME", "ACME")
    assert access.tenant_among("acme", ["acme"])
    # ... but neither, nor a third spelling (spaces included), stands in for
    # the other.
    assert not access.same_tenant("ACME", " ACME ")
    assert not access.same_tenant("ACME", "acme")
    assert not access.tenant_among("ACME", ["acme"])
    assert not access.tenant_among("Acme", ["acme"])
    assert not access.tenant_slug_matches("ACME", "acme")
    assert access.write_scope(_tenant_admin("acme"), "ACME") == "deny"
    hub = _hub({"s1": "ACME", "s2": "acme"})
    assert not access.can_bind_spoke(hub, _tenant_admin("acme"), "s1")
    assert access.can_bind_spoke(hub, _tenant_admin("acme"), "s2")
    # Every other tenant still compares in any case.
    assert access.same_tenant("OTHER", "other")


def test_update_tenant_merges_another_spelling_into_the_stored_tenant():
    s = _state({"ACME": {"name": "Acme", "quotas": {"vm": 5}}})
    assert s.tenant_key(" acme ") == "ACME"
    s.update_tenant("acme", {"description": "d"})
    assert s.tenant_state["tenants"] == {
        "ACME": {"name": "Acme", "quotas": {"vm": 5}, "description": "d"}}
    # A new id is still created, under its own spelling.
    assert s.tenant_key("Beta") is None
    s.update_tenant("Beta", {})
    assert "Beta" in s.tenant_state["tenants"]


def test_tenant_key_refuses_to_guess_between_case_variants():
    s = _state({"ACME": {}, "acme": {}})
    # The exact spelling still names its own tenant ...
    assert s.tenant_key("acme") == "acme"
    s.update_tenant("ACME", {"x": 1})
    assert s.tenant_state["tenants"] == {"ACME": {"x": 1}, "acme": {}}
    # ... but a third spelling matches both, so it is refused, not guessed.
    with pytest.raises(ValueError):
        s.tenant_key("Acme")
    with pytest.raises(ValueError):
        s.update_tenant("Acme", {"x": 2})
    assert "Acme" not in s.tenant_state["tenants"]


def test_every_spelling_of_the_built_in_default_names_it():
    """The built-in Admin tenant ("default") exists before its record is
    stored, so another spelling merges into "default" instead of creating a
    tenant the access checks cannot tell from Admin."""
    s = _state({})
    assert s.tenant_key("Default") == "default"
    s.update_tenant(" DEFAULT ", {"name": "Admin"})
    assert s.tenant_state["tenants"] == {"default": {"name": "Admin"}}


def test_group_sync_updates_the_stored_spelling_of_a_netbox_group(monkeypatch, tmp_path):
    """A group stored as "group:ACME-GRP" is the NetBox group "acme-grp": it is
    updated in place, not pruned and re-created without its local fields."""
    import main
    _keep_tenant_cache(monkeypatch)
    state = _state({"group:ACME-GRP": {"is_tenant_group": True, "quotas": {"vm": 3}}})
    state.system_path = str(tmp_path / "system.json")

    async def _reply(spoke_id, command, payload, timeout=None):
        """NetBox's answer: one tenant group, slug in lower case."""
        return {"payload": {"data": {"status": "SUCCESS", "groups": [
            {"slug": "acme-grp", "name": "Acme group", "tenant_slugs": ["acme"], "id": 7}]}}}

    hub = SimpleNamespace(state=state, request_response=_reply)
    asyncio.run(main.LabManagerHub._sync_tenant_groups(hub, "nb-1"))
    tenants = state.tenant_state["tenants"]
    assert list(tenants) == ["group:ACME-GRP"]
    assert tenants["group:ACME-GRP"]["member_tenant_slugs"] == ["acme"]
    assert tenants["group:ACME-GRP"]["quotas"] == {"vm": 3}


def test_group_sync_does_not_prune_a_shared_dpa_owner(monkeypatch, tmp_path):
    """An offline console's possible DPA owner remains a live tenant."""
    import console_dpa_guard
    import main
    _keep_tenant_cache(monkeypatch)
    state = _state({"group:old": {"is_tenant_group": True}})
    state.system_path = str(tmp_path / "system.json")

    async def reply(*args, **kwargs):
        return {"payload": {"data": {"status": "SUCCESS", "groups": []}}}

    hub = SimpleNamespace(state=state, request_response=reply)
    console_dpa_guard.guard_for(hub).remember("offline-console", "group:old")
    asyncio.run(main.LabManagerHub._sync_tenant_groups(hub, "nb-1"))
    assert "group:old" in state.tenant_state["tenants"]


def _reports_client(user, monkeypatch):
    """The report routes for ``user``, with one report stored for "DXP"."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from simulations import email_report
    from simulations.routes import register_simulations_routes
    sent = []

    async def _send(hub, tenant, rep):
        """Record a test send instead of mailing it."""
        sent.append(tenant)

    monkeypatch.setattr(email_report, "send_now", _send)
    state = SimpleNamespace(
        system_state={"global_config": {"email_reports": [
            {"id": "r1", "name": "Weekly", "tenant": "DXP", "recipients": [], "enabled": False}]}},
        tenant_state={"tenants": {"DXP": {"name": "DXP Labs"}, "other": {"name": "Other"}}},
        _mark_dirty=lambda: None)
    hub = SimpleNamespace(state=state, simulations_cache={}, active_connections=set(),
                          simulations_store=None)
    app = FastAPI()
    register_simulations_routes(app, hub, session_user_fn=lambda req: user,
                                resolve_tenant_fn=lambda req: None,
                                is_admin_fn=access.is_admin)
    return TestClient(app), state, sent


def _report_user(tenant):
    """A non-admin session whose tenant is ``tenant``."""
    return {"user": {"user_id": "u-" + tenant, "tenant_id": tenant, "tenants": [tenant],
                     "permissions": {}}}


def test_reports_listed_in_any_case_may_be_edited_sent_and_deleted(monkeypatch):
    """A "dxp" user is listed the "DXP" report and offered "DXP" as its
    dashboard, so editing, test-sending and deleting it are allowed too."""
    c, state, sent = _reports_client(_report_user("dxp"), monkeypatch)
    assert [r["id"] for r in c.get("/api/reports/list").json()["reports"]] == ["r1"]
    assert [t["id"] for t in c.get("/api/reports/tenants").json()["tenants"]] == ["DXP"]
    assert c.post("/api/reports/r1/test").status_code == 200 and sent == ["DXP"]
    assert c.put("/api/reports/r1", json={"name": "Renamed"}).status_code == 200
    assert c.delete("/api/reports/r1").json() == {"removed": True}
    assert state.system_state["global_config"]["email_reports"] == []


def test_another_tenants_report_stays_hidden_and_locked(monkeypatch):
    """Another tenant's user is neither listed the report nor allowed to touch it."""
    c, state, sent = _reports_client(_report_user("other"), monkeypatch)
    assert c.get("/api/reports/list").json()["reports"] == []
    assert [t["id"] for t in c.get("/api/reports/tenants").json()["tenants"]] == ["other"]
    for r in (c.put("/api/reports/r1", json={"name": "x"}), c.delete("/api/reports/r1"),
              c.post("/api/reports/r1/test")):
        assert r.status_code == 403
    assert sent == [] and len(state.system_state["global_config"]["email_reports"]) == 1


def test_offline_alert_covers_a_spoke_bound_in_another_case():
    """A spoke tagged "DXP" is tenant "dxp"'s, so its outage is evaluated for
    that tenant; another tenant's spoke is not, and an unbound one still is."""
    import alert_engine as ae
    from display_names import node_name
    seen = []

    class _Engine:
        """Records each evaluated alert key."""
        async def evaluate(self, tenant, source, key, bad, msg, severity=None, extra=None):
            seen.append(key)

    md = {"s1": {"tenant_id": "DXP", "module_type": "nw", "display_name": "dxp-nw"},
          "s2": {"tenant_id": "other", "module_type": "nw", "display_name": "other-nw"},
          "s3": {"module_type": "nw", "display_name": "unbound-nw"}}
    engine = _Engine()
    engine.hub = SimpleNamespace(
        get_active_spoke_alerts=lambda: [{"spoke_id": s, "tier": "error"} for s in md],
        state=SimpleNamespace(system_state={"module_metadata": md}),
        spoke_module_types={}, _primary_key=lambda sid: sid)
    asyncio.run(ae._eval_tenant(engine, None, "dxp", {"spoke_offline"}))
    assert seen == [node_name(engine.hub.state.system_state, s) for s in ("s1", "s3")]


def test_a_stored_Default_is_not_the_built_in_admin_tenant(monkeypatch):
    # A legacy "Default" record differs from the built-in Admin tenant
    # "default" (which exists without a record) only by case.
    _keep_tenant_cache(monkeypatch)
    s = _state({"Default": {}, "other": {}})
    access.refresh_shared_tenant(SimpleNamespace(state=s))
    # Each keeps its exact spelling: the record gets no Admin scope ...
    assert not access.same_tenant("Default", "default")
    assert access.tenant_scope_ids("Default") == {"Default"}
    assert access.tenant_scope_ids("default") == {"", "default"}
    # ... and a third spelling names neither.
    assert s.tenant_key("default") == "default"
    assert s.tenant_key("Default") == "Default"
    with pytest.raises(ValueError):
        s.tenant_key("DEFAULT")


def test_tenants_differing_only_by_surrounding_spaces_are_told_apart(monkeypatch):
    # "ACME" and " ACME " were both saved before tenant ids were kept unique.
    _keep_tenant_cache(monkeypatch)
    s = _state({"ACME": {"n": 1}, " ACME ": {"n": 2}})
    s.system_state["users"] = {"u": {"tenants": ["ACME", " ACME "]}}
    access.refresh_shared_tenant(SimpleNamespace(state=s))
    assert not access.same_tenant("ACME", " ACME ")
    assert not access.tenant_among(" ACME ", ["ACME"])
    with pytest.raises(ValueError):
        s.tenant_key("acme")
    # A member of one is refused the other by the module-tenant resolver.
    assert access.resolve_module_tenant(False, [" ACME "], "ACME")[1] == 403
    assert access.resolve_module_tenant(False, ["ACME"], "ACME") == ("ACME", None, None)
    # Reads and deletes by the exact id reach that record, never its twin.
    assert s.get_tenant(" ACME ") == {"n": 2}
    assert s.get_tenant("ACME") == {"n": 1}
    assert s.delete_tenant(" ACME ") == ["u"]
    assert s.tenant_state["tenants"] == {"ACME": {"n": 1}}
    assert s.system_state["users"]["u"]["tenants"] == ["ACME"]


def test_a_blank_tenant_id_names_no_tenant():
    s = _state({"acme": {}})
    for blank in ("", "  ", None):
        with pytest.raises(ValueError):
            s.update_tenant(blank, {})
        with pytest.raises(ValueError):
            s.assign_user_to_tenant("u", blank)
    assert s.tenant_state["tenants"] == {"acme": {}}
    assert "u" not in s.system_state.get("users", {})
    # A blank-id record saved before that stays editable by its exact id, so
    # the single-shared sweep can still clear its flag.
    legacy = _state({" ": {"shared": True}})
    legacy.update_tenant(" ", {"shared": False})
    assert legacy.tenant_state["tenants"] == {" ": {"shared": False}}


def test_a_blank_tenant_selection_is_the_shared_tenant_alone():
    # No selection is an unscoped programmatic call; a selection of only
    # spaces (a legacy blank grant or record) fails closed instead of
    # widening to the whole fleet.
    assert access.tenant_scope_ids(None) is None
    assert access.tenant_scope_ids("") is None
    assert access.tenant_scope_ids("  ") == {"shared-co"}
    assert not access.in_tenant_scope("acme", access.tenant_scope_ids("  "))


def test_a_blank_tenant_flagged_shared_is_not_the_shared_tenant(monkeypatch):
    # A legacy record whose id is only spaces, flagged shared, names no
    # tenant. As the shared tenant it canonicalised to "" and put every
    # unassigned record in every tenant's scope.
    _keep_tenant_cache(monkeypatch)
    hub = SimpleNamespace(state=_state({"  ": {"shared": True}, "acme": {},
                                        "shared-co": {"shared": True}}))
    assert access.refresh_shared_tenant(hub) == "shared-co"
    scope = access.tenant_scope_ids("acme")
    assert access.in_tenant_scope("shared-co", scope)
    assert not access.in_tenant_scope("", scope)
    # Only the blank record flagged: there is no shared tenant.
    hub.state.tenant_state["tenants"]["shared-co"]["shared"] = False
    assert access.refresh_shared_tenant(hub) is None
    assert not access.in_tenant_scope("", access.tenant_scope_ids("acme"))
    # A blank shared id cached some other way still adds nothing.
    monkeypatch.setattr(access, "_SHARED_TENANT_ID", "  ")
    assert access.tenant_scope_ids("acme") == {"acme"}



def test_every_tenant_write_refreshes_the_tenant_caches(monkeypatch):
    """StateManager rebuilds access's tenant caches whenever it writes a
    tenant, so a write path with no refresh of its own (the tenant sync loop,
    POST /setup/sync-tenants) can't leave them stale."""
    _keep_tenant_cache(monkeypatch)
    s = _state({"acme": {}})
    # A tenant newly flagged shared is the shared tenant at once ...
    s.update_tenant("shr", {"shared": True})
    assert access.shared_tenant_id() == "shr"
    # ... and once it is deleted there is none.
    s.delete_tenant("shr")
    assert access.shared_tenant_id() is None


def test_a_tenant_created_beside_a_deleted_twin_is_told_apart_at_once(monkeypatch):
    # "ACME" was deleted while a twin survived, so records may still carry it.
    _keep_tenant_cache(monkeypatch)
    s = _state({})
    s.tenant_state["retired_twin_ids"] = ["ACME"]
    access.refresh_tenant_caches(s.tenant_state)
    assert access.same_tenant("ACME", "acme")
    # Creating "acme" makes the two ids twins again, whichever path created it.
    s.update_tenant("acme", {})
    assert not access.same_tenant("ACME", "acme")


def _count_rebuilds(monkeypatch):
    """Count each access.refresh_tenant_caches rebuild; every one still runs."""
    rebuilds = []
    real = access.refresh_tenant_caches

    def _refresh(tenant_state):
        """Record one rebuild, then rebuild."""
        rebuilds.append(1)
        return real(tenant_state)
    monkeypatch.setattr(access, "refresh_tenant_caches", _refresh)
    return rebuilds


def test_a_batch_of_tenant_writes_refreshes_the_tenant_caches_once_at_its_end(monkeypatch):
    """Writes inside batch_tenant_writes leave the refresh to the outermost
    block, which rebuilds the caches once at its end, even when it raised;
    a write outside a batch still refreshes at once."""
    _keep_tenant_cache(monkeypatch)
    rebuilds = _count_rebuilds(monkeypatch)
    s = _state({})
    s.tenant_state["retired_twin_ids"] = ["ACME"]
    access.refresh_tenant_caches(s.tenant_state)
    rebuilds.clear()
    with pytest.raises(RuntimeError):
        with s.batch_tenant_writes():
            with s.batch_tenant_writes():
                s.update_tenant("shr", {"shared": True})
            s.update_tenant("acme", {})
            assert rebuilds == []
            raise RuntimeError("a loop failing part-way")
    # One rebuild holds both writes made before the error.
    assert len(rebuilds) == 1
    assert access.shared_tenant_id() == "shr"
    assert not access.same_tenant("ACME", "acme")
    s.update_tenant("shr", {"shared": False})
    assert len(rebuilds) == 2 and access.shared_tenant_id() is None


def test_a_tenant_sync_cycle_rebuilds_the_tenant_caches_once_per_loop(monkeypatch, tmp_path):
    """The 5-minute NetBox sync writes every tenant, then every tenant group.
    Each loop rebuilds the tenant caches once, not once per tenant (about
    1.1 s a cycle at 500 tenants), and they hold every write afterwards."""
    import main
    _keep_tenant_cache(monkeypatch)
    rebuilds = _count_rebuilds(monkeypatch)
    # 300 NetBox tenants, "acme" among them beside a deleted twin "ACME";
    # group "emea" lists t1, and t7 names the group itself.
    s = _state({})
    s.system_path = str(tmp_path / "system.json")
    s.tenant_state["retired_twin_ids"] = ["ACME"]
    tenants = [{"slug": f"t{i}", "name": f"T{i}", "id": i} for i in range(299)]
    tenants[7]["group_slug"] = "emea"
    tenants.append({"slug": "acme", "name": "Acme", "id": 999})
    replies = {"NETBOX_GET_TENANTS": {"status": "SUCCESS", "tenants": tenants},
               "NETBOX_GET_TENANT_GROUPS": {"status": "SUCCESS", "groups": [
                   {"slug": "emea", "name": "EMEA", "tenant_slugs": ["t1"], "id": 1}]}}

    async def _reply(spoke_id, command, payload, timeout=None):
        """The NetBox spoke's answer to each sync command."""
        return {"payload": {"data": replies[command]}}

    async def _sleep(seconds):
        """Skip the start-up wait; stop the loop at its 5-minute wait."""
        if seconds == 300:
            raise asyncio.CancelledError

    hub = SimpleNamespace(state=s, request_response=_reply,
                          get_spoke_by_type=lambda module_type: "nb-1")
    hub._sync_tenant_groups = lambda spoke_id: main.LabManagerHub._sync_tenant_groups(hub, spoke_id)
    access.refresh_tenant_caches(s.tenant_state)
    assert access.same_tenant("ACME", "acme")
    rebuilds.clear()
    monkeypatch.setattr(asyncio, "sleep", _sleep)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(main.LabManagerHub.run_tenant_sync_loop(hub))
    # One rebuild per loop, plus the group sync's closing refresh_shared_tenant.
    assert len(rebuilds) == 3
    assert len(s.tenant_state["tenants"]) == 301
    assert not access.same_tenant("ACME", "acme")
    assert access.tenant_in("t1", "group:emea") and access.tenant_in("t7", "group:emea")
    assert not access.tenant_in("t2", "group:emea")


def test_loading_the_tenants_rebuilds_the_tenant_caches(tmp_path, monkeypatch):
    from state.manager import StateManager
    _keep_tenant_cache(monkeypatch)
    s = _state({"shr": {"shared": True}, "ACME": {}, "acme": {}})
    s.system_path = str(tmp_path / "system.json")
    s.tenants_path = str(tmp_path / "tenants.json")
    s.save_state()
    # The caches as a fresh process has them, before its state is loaded.
    monkeypatch.setattr(access, "_SHARED_TENANT_ID", None)
    monkeypatch.setattr(access, "_AMBIGUOUS_TENANT_IDS", frozenset())
    loaded = StateManager()
    loaded.system_path, loaded.tenants_path = s.system_path, s.tenants_path
    loaded.load_state()
    assert access.shared_tenant_id() == "shr"
    assert not access.same_tenant("ACME", "acme")


def test_several_slots_for_one_tenant_are_refused_not_picked_by_order():
    slots = {"ACME": 1, "acme": 2, "other": 3}
    # The only slot that names a tenant, in any spelling, is its slot ...
    assert access.tenant_key_in(slots, "OTHER") == "other"
    assert access.tenant_key_in(slots, "other") == "other"
    assert access.tenant_key_in(slots, "") is None
    # ... but two slots name "acme", so neither is picked, whatever the
    # spelling, the exact one included.
    assert sorted(access.tenant_keys_in(slots, "Acme")) == ["ACME", "acme"]
    for spelling in ("Acme", "acme", "ACME", " acme "):
        with pytest.raises(ValueError, match="2 entries"):
            access.tenant_key_in(slots, spelling)


def test_legacy_twins_each_keep_their_own_slot(monkeypatch):
    # Tenants "ACME" and "acme" stored side by side (legacy twins) are matched
    # by exact spelling only, so each slot is one twin's, not a duplicate.
    monkeypatch.setattr(access, "_AMBIGUOUS_TENANT_IDS", frozenset({"acme"}))
    slots = {"ACME": 1, "acme": 2}
    assert access.tenant_key_in(slots, "ACME") == "ACME"
    assert access.tenant_key_in(slots, "acme") == "acme"
    assert access.tenant_key_in(slots, "Acme") is None
