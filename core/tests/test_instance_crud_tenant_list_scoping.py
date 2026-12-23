"""_instance_crud list tenant scoping — GET /setup/<product>?tenant=<id>.

The list endpoint only applied its tenant filter to NON-admins, so an admin
viewing a tenant-scoped surface saw every tenant's entries. That surfaced on the
NW Scan tab: selecting a tenant with no nw agent still listed another tenant's
scan-credential sets, inviting a scan configured with credentials that the
executor then (correctly) refuses to use.

``?tenant=`` is an opt-in narrowing applied to every caller, admins included:
that tenant's own entries plus shared ones. Omitting it preserves the previous
behavior exactly, so the other products sharing _instance_crud are unaffected.
"""
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import routes.nw as nw

SHARED = "tenant-shared"


def test_scan_scope_does_not_expand_private_group_credentials(monkeypatch):
    """A group-wide scan must not load a child's private stored login."""
    monkeypatch.setattr(nw.access, "_GROUP_MEMBERS", {"group:parent": {"child"}})
    private = {"tenant_id": "child", "vault_credential": {"bucket": "child", "name": "login"}}
    assert nw._scan_credential_binding_allowed(private)
    assert not nw._scan_credential_scope_allowed(private, "group:parent")
    c, hub = _build()
    hub.state.system_state["global_config"]["nw_scan_credentials"] = [
        dict(private, id="child-login"), {"id": "shared-login", "tenant_id": SHARED},
    ]
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=group:parent")) == ["shared-login"]


def test_reassigned_shared_tenant_does_not_grant_old_bucket(monkeypatch):
    """A literal old shared bucket is private after the shared tenant changes."""
    monkeypatch.setattr(nw.access, "_SHARED_TENANT_ID", "public")
    monkeypatch.setattr(nw.access, "shared_tenant_id", lambda: "public")
    forged = {"tenant_id": "public", "vault_credential": {"bucket": "shared", "name": "login"}}
    assert not nw._scan_credential_binding_allowed(forged)
    assert not nw._scan_credential_scope_allowed({"tenant_id": "shared"}, "acme")
    c, hub = _build(is_admin=False, own_tenants=["acme"])
    hub.state.system_state["global_config"]["nw_scan_credentials"] = [
        dict(forged, id="forged"), {"id": "old", "tenant_id": "shared"},
        {"id": "current", "tenant_id": "public"},
    ]
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=acme")) == ["current"]


class _State:
    def __init__(self):
        self.system_state = {"global_config": {}}
        self.tenant_state = {"tenants": {}}

    def get_spoke_tenant(self, sid):
        return None

    def _mark_dirty(self):
        pass


class _Hub:
    _CMD_UNAUTHENTICATED = "unauthenticated"

    def __init__(self):
        self.state = _State()
        self.spoke_module_types = {}
        self.active_connections = {}

    def _primary_key(self, sid):
        return sid


def _build(is_admin=True, own_tenants=(), primary="", tenant_admin=None):
    """A client on the nw routes for one session: a Global Admin, else a
    tenant admin (or, with ``tenant_admin=False``, a plain member) of
    ``own_tenants`` / ``primary``."""
    hub = _Hub()
    app = FastAPI()
    app.state.hub = hub
    sess = {"user": {"user_id": "u", "tenants": list(own_tenants), "tenant_id": primary,
                     "permissions": {"admin": is_admin}}}
    if tenant_admin is None:
        tenant_admin = not is_admin
    ctx = SimpleNamespace(
        _session_user=lambda req: sess,
        _is_admin=lambda s: is_admin,
        _is_tenant_admin=lambda s: tenant_admin,
        _filter_nw=lambda *a, **k: [],
    )
    nw.register(app, hub, ctx)
    return TestClient(app), hub


def _seed(hub):
    hub.state.system_state["global_config"]["nw_scan_credentials"] = [
        {"id": "c-admin", "name": "Admin - Aruba", "tenant_id": "tenant-admin"},
        {"id": "c-lrb", "name": "Admin - LRB", "tenant_id": "tenant-lrb"},
        {"id": "c-shared", "name": "Shared", "tenant_id": SHARED},
        {"id": "c-none", "name": "Unassigned", "tenant_id": ""},
    ]


@pytest.fixture(autouse=True)
def _shared_tenant(monkeypatch):
    # Both the module-level cache (read by access.tenant_is_shared, which backs
    # spoke_visible_to_session) and the accessor must agree, or the admin and
    # non-admin paths disagree about which tenant is shared.
    monkeypatch.setattr(nw.access, "_SHARED_TENANT_ID", SHARED)
    monkeypatch.setattr(nw.access, "shared_tenant_id", lambda: SHARED)


def _ids(resp):
    return sorted(i["id"] for i in resp.json()["instances"])


def test_admin_crud_retains_masked_vault_reference_but_public_alias_omits_it():
    """Admin edit preselection survives without exposing secret values or public refs."""
    c, hub = _build()
    ref = {"bucket": "tenant-admin", "name": "login"}
    hub.state.system_state["global_config"]["nw_scan_credentials"] = [{
        "id": "login", "tenant_id": "tenant-admin", "vault_credential": ref,
        "password": "secret-canary",
    }]
    legacy = c.get("/setup/nw-scan-credentials?tenant=tenant-admin")
    public = c.get("/api/nw/scan-credentials?tenant=tenant-admin")
    assert legacy.json()["instances"][0]["vault_credential"] == ref
    assert "vault_credential" not in public.json()["instances"][0]
    assert "secret-canary" not in legacy.text + public.text


def test_admin_without_tenant_param_sees_everything():
    """Unchanged legacy behavior — other products rely on this."""
    c, hub = _build()
    _seed(hub)
    assert _ids(c.get("/setup/nw-scan-credentials")) == [
        "c-admin", "c-lrb", "c-none", "c-shared"]


def test_admin_with_tenant_param_sees_only_that_tenant_plus_shared():
    """THE REGRESSION: selecting tenant-admin must not list LRB's credentials."""
    c, hub = _build()
    _seed(hub)
    got = _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-admin"))
    assert got == ["c-admin", "c-shared"]
    assert "c-lrb" not in got


def test_tenant_param_excludes_unassigned_instances():
    """An unassigned instance is admin-only by the shared-tenant invariant."""
    c, hub = _build()
    _seed(hub)
    assert "c-none" not in _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-admin"))


def test_tenant_default_shows_admin_own_plus_shared_not_all_tenants():
    """'default' is the Global-Admin scope: the admin's OWN sets (unassigned /
    'default'-tagged) + shared — NOT every tenant's. A Global Admin on the ADMIN
    (default) tenant must not see, e.g., LRB's scan-credential sets; they select
    that tenant to see them."""
    c, hub = _build()
    _seed(hub)
    got = _ids(c.get("/setup/nw-scan-credentials?tenant=default"))
    assert got == ["c-none", "c-shared"]
    assert "c-lrb" not in got
    assert "c-admin" not in got


def test_tenant_with_no_credentials_gets_empty_list():
    c, hub = _build()
    _seed(hub)
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-empty")) == ["c-shared"]


def test_non_admin_visibility_filter_still_applies_without_param():
    """Pre-existing non-admin scoping is untouched."""
    c, hub = _build(is_admin=False, own_tenants=["tenant-admin"])
    _seed(hub)
    got = _ids(c.get("/setup/nw-scan-credentials"))
    assert got == ["c-admin", "c-shared"]


def test_non_admin_cannot_widen_scope_with_tenant_param():
    """The param narrows; it never re-admits another tenant's entries."""
    c, hub = _build(is_admin=False, own_tenants=["tenant-admin"])
    _seed(hub)
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-lrb")) == ["c-shared"]


def test_non_admin_tenant_default_keeps_own_visibility_scope():
    """'default' is an admin-only scope. A non-admin who somehow passes it must
    NOT have their own-tenant entries dropped (the admin-own {"", "default"}
    scope would otherwise hide them) — their visibility filter still governs."""
    c, hub = _build(is_admin=False, own_tenants=["tenant-admin"])
    _seed(hub)
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=default")) == [
        "c-admin", "c-shared"]


def test_no_shared_tenant_configured_does_not_admit_unassigned(monkeypatch):
    """An empty shared-tenant id must not match the unassigned ("") entries."""
    monkeypatch.setattr(nw.access, "_SHARED_TENANT_ID", "")
    monkeypatch.setattr(nw.access, "shared_tenant_id", lambda: "")
    c, hub = _build()
    _seed(hub)
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-admin")) == ["c-admin"]


def test_vault_sets_come_from_the_tenants_own_bucket_never_a_case_twins(monkeypatch):
    """The viewed tenant's vault bucket matches in any case, but with legacy
    tenants "acme" and "ACME" both stored, tenant ids compare by exact spelling
    (access._AMBIGUOUS_TENANT_IDS), so each lists only its own bucket's logins."""
    c, hub = _build()
    login = {"mode": "hub", "type": "login"}
    secrets = {"ACME": {"upper": login}}
    hub.state.system_state["global_config"]["cred_vault"] = {"secrets": secrets}
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=acme")) == ["vault:ACME:upper"]
    secrets["acme"] = {"lower": login}
    monkeypatch.setattr(nw.access, "_AMBIGUOUS_TENANT_IDS",
                        nw.access._case_collisions({"acme": {}, "ACME": {}}))
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=acme")) == ["vault:acme:lower"]
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=ACME")) == ["vault:ACME:upper"]


@pytest.mark.parametrize("spelling", ["acme", "ACME", "Acme"])
def test_no_vault_sets_when_several_buckets_name_the_tenant(spelling):
    """Buckets "ACME" and "acme" with no legacy twin tenants (saved before
    buckets matched in any case) both name tenant acme: neither bucket's
    logins are offered, even for the exact spelling, rather than one of them.
    The stored sets are still listed, and ``vault_error`` says why and how a
    Global Admin clears it."""
    c, hub = _build()
    _seed(hub)
    login = {"mode": "hub", "type": "login"}
    hub.state.system_state["global_config"]["cred_vault"] = {"secrets": {
        "ACME": {"upper": login}, "acme": {"lower": login}}}
    r = c.get(f"/setup/nw-scan-credentials?tenant={spelling}")
    assert r.status_code == 200, r.text
    assert _ids(r) == ["c-shared"]
    assert "Move a secret out" in r.json()["vault_error"]


def _vault(hub, secrets):
    """Store Credential Vault buckets of hub-mode logins: {bucket: [names]}."""
    login = {"mode": "hub", "type": "login"}
    hub.state.system_state["global_config"]["cred_vault"] = {"secrets": {
        b: {n: login for n in names} for b, names in secrets.items()}}


@pytest.mark.parametrize("other", ["tenant-lrb"])
def test_non_admin_gets_no_vault_logins_of_a_tenant_not_their_own(other):
    """Naming another tenant (or the shared one, without being a member) lists
    none of its vault logins: their names are that tenant's labels, and the
    caller may not scan it (_nw_caller_tenant). Their own still list."""
    c, hub = _build(is_admin=False, own_tenants=["tenant-admin"])
    _seed(hub)
    _vault(hub, {"tenant-admin": ["mine"], other: ["theirs"]})
    assert _ids(c.get(f"/setup/nw-scan-credentials?tenant={other}")) == ["c-shared"]
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-admin")) == [
        "c-admin", "c-shared", "vault:tenant-admin:mine"]


@pytest.mark.parametrize("tenant", ["tenant-admin", "tenant-lrb", SHARED, ""])
def test_shared_vault_logins_are_selectable_without_membership(monkeypatch, tenant):
    """A shared hub-mode login is an explicit scan-use grant, not a secret read."""
    monkeypatch.setattr(nw.access, "has_nw_access", lambda sess: True)
    c, hub = _build(is_admin=False, own_tenants=["tenant-admin"])
    _seed(hub)
    _vault(hub, {SHARED: ["common"], "tenant-lrb": ["private"]})
    response = c.get(f"/api/nw/scan-credentials?tenant={tenant}")
    assert "vault:tenant-shared:common" in _ids(response)
    assert "vault:tenant-lrb:private" not in _ids(response)


def test_scan_credential_list_never_returns_inline_or_nested_secrets():
    """Only public metadata and secret-set flags leave the list endpoint."""
    c, hub = _build()
    hub.state.system_state["global_config"]["nw_scan_credentials"] = [{
        "id": "shared", "name": "Shared", "tenant_id": SHARED,
        "password": "test-password-canary", "enable_secret": "test-enable-canary",
        "snmp_community": "test-snmp-canary",
        "extra": {"password": "test-nested-canary"},
    }]
    response = c.get("/setup/nw-scan-credentials")
    assert "canary" not in response.text
    row = response.json()["instances"][0]
    assert row["password_set"] and row["enable_secret_set"] and row["snmp_community_set"]
    assert "extra" not in row


def test_setup_table_lists_only_records_it_can_edit():
    """Setup edits and deletes rows by id, so a vault entry is not one of them."""
    c, hub = _build()
    _seed(hub)
    _vault(hub, {SHARED: ["common"]})
    assert _ids(c.get("/setup/nw-scan-credentials")) == ["c-admin", "c-lrb", "c-none", "c-shared"]
    assert "vault:tenant-shared:common" in _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-lrb"))
    assert "vault:tenant-shared:common" in _ids(c.get("/api/nw/scan-credentials"))


_ALIAS_SHARED = ["c-shared", "vault:tenant-shared:common"]
_ALIAS_ADMIN_SCOPE = ["c-none", *_ALIAS_SHARED, "vault:default:global"]
_ALIAS_OWN = ["c-admin", *_ALIAS_SHARED]


@pytest.mark.parametrize("caller, query, expected", [
    # A Global Admin naming no tenant is on the Admin tenant, not on all of them.
    ("global", "", _ALIAS_ADMIN_SCOPE),
    ("global", "?tenant=", _ALIAS_ADMIN_SCOPE),
    ("global", "?tenant=%20", _ALIAS_ADMIN_SCOPE),
    ("global", "?tenant=default", _ALIAS_ADMIN_SCOPE),
    ("global", "?tenant=Default", _ALIAS_ADMIN_SCOPE),
    ("global", "?tenant=tenant-lrb", ["c-lrb", *_ALIAS_SHARED, "vault:tenant-lrb:private"]),
    ("global", f"?tenant={SHARED}", _ALIAS_SHARED),
    # A tenant's own callers never leave their tenant and the shared one.
    ("tenant-admin", "", _ALIAS_OWN),
    ("tenant-admin", "?tenant=default", _ALIAS_OWN),
    ("tenant-admin", "?tenant=tenant-admin", [*_ALIAS_OWN, "vault:tenant-admin:mine"]),
    ("tenant-admin", "?tenant=tenant-lrb", _ALIAS_SHARED),
    ("member", "", _ALIAS_OWN),
    ("member", "?tenant=default", _ALIAS_OWN),
    ("member", "?tenant=tenant-admin", _ALIAS_OWN),
    ("member", "?tenant=tenant-lrb", _ALIAS_SHARED),
])
def test_nw_alias_lists_one_tenant_for_every_caller_and_param(monkeypatch, caller, query, expected):
    """GET /api/nw/scan-credentials never lists every tenant's sets at once."""
    monkeypatch.setattr(nw.access, "has_nw_access", lambda sess: True)
    if caller == "global":
        c, hub = _build()
    else:
        c, hub = _build(is_admin=False, own_tenants=["tenant-admin"],
                        tenant_admin=caller == "tenant-admin")
    _seed(hub)
    _vault(hub, {SHARED: ["common"], "tenant-lrb": ["private"],
                 "tenant-admin": ["mine"], "default": ["global"]})
    assert _ids(c.get("/api/nw/scan-credentials" + query)) == sorted(expected)
    if caller == "global" and not query:
        assert _ids(c.get("/setup/nw-scan-credentials")) == [
            "c-admin", "c-lrb", "c-none", "c-shared"], "the Setup table still lists every set"


def test_setup_edit_round_trip_keeps_the_agent_and_hidden_secrets():
    """The Setup form sends back what it was shown: secrets blank, agent as listed."""
    c, hub = _build()
    gc = hub.state.system_state["global_config"]
    gc["nw_scan_credentials"] = [{
        "id": "login", "name": "Old", "tenant_id": "tenant-lrb", "spoke_id": "nw-1",
        "username": "admin", "password": "p-canary", "snmp_community": "s-canary"}]
    row = c.get("/setup/nw-scan-credentials").json()["instances"][0]
    assert row["spoke_id"] == "nw-1" and row["password_set"] is True
    assert "spoke_id" not in c.get(
        "/api/nw/scan-credentials?tenant=tenant-lrb").json()["instances"][0]
    r = c.put("/setup/nw-scan-credentials/login", json={"config": {
        "name": "New", "spoke_id": row["spoke_id"], "username": "admin",
        "password": "", "enable_secret": "", "snmp_community": None}})
    assert r.status_code == 200, r.text
    assert "canary" not in r.text
    saved = gc["nw_scan_credentials"][0]
    assert (saved["name"], saved["spoke_id"], saved["password"]) == ("New", "nw-1", "p-canary")
    assert saved["snmp_community"] is None, "an explicit null clears a secret"


def test_shared_set_cannot_refer_to_private_vault_bucket():
    """Tagging a private reference shared does not make it available to tenants."""
    c, hub = _build(is_admin=False, own_tenants=["tenant-admin"])
    hub.state.system_state["global_config"]["nw_scan_credentials"] = [{
        "id": "forged", "name": "Do not expose", "tenant_id": SHARED,
        "vault_credential": {"bucket": "tenant-lrb", "name": "private"},
    }]
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-admin")) == []
    assert not nw._scan_credential_binding_allowed(
        hub.state.system_state["global_config"]["nw_scan_credentials"][0])


def test_admin_can_repair_invalid_shared_binding_without_granting_scan_use(monkeypatch):
    """A revoked shared binding remains editable, but never selectable or usable."""
    monkeypatch.setattr(nw.access, "_SHARED_TENANT_ID", "public")
    monkeypatch.setattr(nw.access, "shared_tenant_id", lambda: "public")
    c, hub = _build()
    ref = {"bucket": "shared", "name": "old-login"}
    record = {"id": "repair", "tenant_id": "public", "vault_credential": ref,
              "password": "invalid-binding-canary"}
    hub.state.system_state["global_config"]["nw_scan_credentials"] = [record]
    legacy = c.get("/setup/nw-scan-credentials?tenant=public")
    public = c.get("/api/nw/scan-credentials?tenant=public")
    assert legacy.json()["instances"][0]["vault_credential"] == ref
    assert _ids(public) == []
    assert not nw._scan_credential_binding_allowed(record)
    assert "canary" not in legacy.text + public.text


def test_public_scan_credential_alias_requires_network_access():
    """The tenant-usable API alias is not an unrestricted credential directory."""
    c, hub = _build(is_admin=False, own_tenants=["tenant-admin"])
    _seed(hub)
    assert c.get("/api/nw/scan-credentials").status_code == 403
    admin, hub = _build()
    _seed(hub)
    assert _ids(admin.get("/api/nw/scan-credentials?tenant=tenant-admin")) == [
        "c-admin", "c-shared"]


def test_non_admin_gets_no_vault_error_of_another_tenant():
    """Another tenant's bucket conflict (which names its buckets) stays hidden."""
    c, hub = _build(is_admin=False, own_tenants=["tenant-admin"])
    _seed(hub)
    _vault(hub, {"TENANT-LRB": ["upper"], "tenant-lrb": ["lower"]})
    r = c.get("/setup/nw-scan-credentials?tenant=tenant-lrb")
    assert r.status_code == 200, r.text
    assert "vault_error" not in r.json()


def test_non_admin_with_only_a_primary_tenant_gets_its_vault_logins():
    """A session with no tenants list falls back to its primary tenant_id, as
    the scan and scan-config routes do."""
    c, hub = _build(is_admin=False, primary="tenant-admin")
    _vault(hub, {"tenant-admin": ["mine"], "tenant-lrb": ["theirs"]})
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-admin")) == [
        "vault:tenant-admin:mine"]
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-lrb")) == []


def test_non_admin_with_only_a_primary_tenant_gets_its_stored_sets_too():
    """The primary tenant counts for the stored sets as for the vault logins:
    the list and the scan read one tenant set (nw._nw_scan_tenants). The list
    showed such a session its vault logins but not its stored sets, and the
    scan used neither."""
    c, hub = _build(is_admin=False, primary="tenant-admin")
    _seed(hub)
    _vault(hub, {"tenant-admin": ["mine"], "tenant-lrb": ["theirs"]})
    assert _ids(c.get("/setup/nw-scan-credentials")) == ["c-admin", "c-shared"]
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-admin")) == [
        "c-admin", "c-shared", "vault:tenant-admin:mine"]
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-lrb")) == ["c-shared"]


@pytest.mark.parametrize("role", ["admin", "tenant_admin", "member"])
def test_vault_logins_list_only_for_a_caller_who_may_scan_the_tenant(role):
    """The vault logins, and vault_error, list only for a caller who may scan
    the tenant, as /api/nw/tenant-config and POST /setup/nw-scan/run allow:
    an admin, or a tenant admin of it. A plain member of the tenant gets its
    stored sets alone."""
    c, hub = _build(is_admin=role == "admin", own_tenants=["tenant-admin"],
                    tenant_admin=role == "tenant_admin")
    _seed(hub)
    _vault(hub, {"tenant-admin": ["mine"]})
    vault = [] if role == "member" else ["vault:tenant-admin:mine"]
    assert _ids(c.get("/setup/nw-scan-credentials?tenant=tenant-admin")) == [
        "c-admin", "c-shared"] + vault
    _vault(hub, {"TENANT-ADMIN": ["upper"], "tenant-admin": ["lower"]})
    r = c.get("/setup/nw-scan-credentials?tenant=tenant-admin")
    assert r.status_code == 200, r.text
    assert ("vault_error" in r.json()) is (role != "member")
