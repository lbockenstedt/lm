"""Network Devices (nw) hub-route tenant scoping — Stage 4.

Exercises the REAL ``routes.nw.register`` route closures against a fake hub
whose ``request_response`` simulates per-tenant nw spokes (Stage 1 spoke-side
tenant filter) + an IPAM spoke for prefix resolution. The nw routes are
registered directly on a minimal FastAPI app with a hand-built ctx (the same
closures ``api.create_app`` builds), so the ``nw`` module-right middleware
gate, the route closures, and the ``NwCacheMixin`` integration all run without
mounting the simulations routes (which use 3.10+-only annotations and so
cannot run under the local 3.9 interpreter). Locks in:

  * GET /api/nw/devices — admin sees all; non-admin sees own + shared only
    (other-tenant rows never surface); the hub config is the authoritative
    visibility gate (a stale/leaky spoke row is dropped).
  * GET /api/nw/devices offline — the single global cache is served
    tenant-filtered (``nw_cache_get_fleet_filtered``), never whole to a
    non-admin (the leak regression).
  * GET /api/nw/{id}/{endpoint} — own-tenant device: ``full`` scope, no IP
    filter (returns all rows); shared device: ``filtered`` scope, ``_filter_nw``
    narrows to the viewer's in-prefix rows; other-tenant device: 403; unknown:
    404. The relay resolves the spoke from the record's ``spoke_id``
    (per-tenant), not the single global resolver.
  * POST /api/nw/{id}/config — admin-only; relays to the record's spoke.
"""
import asyncio
import ipaddress
import time

import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from types import SimpleNamespace

import api as api_mod
import access as access_mod
import cred_vault
import credential_rotation
from nw_cache import NwCacheMixin
from warm_cache import WarmCacheMixin


# ── Fakes ────────────────────────────────────────────────────────────────────

class _NwState:
    def __init__(self, data_dir, system_state, tenant_state=None):
        self.data_dir = data_dir
        self.system_state = system_state
        self.tenant_state = tenant_state or {"tenants": {}}

    def ensure_admin_lockout(self):
        return False

    def save_state(self):
        pass

    def _mark_dirty(self):
        pass

    async def _flush_if_dirty(self):
        pass

    def get_global_config(self):
        return self.system_state.get("global_config", {})

    def get_tenant(self, tid):
        return (self.tenant_state.get("tenants") or {}).get(tid)


class _NwHub(NwCacheMixin, WarmCacheMixin):
    """Fake hub: NwCacheMixin + WarmCacheMixin (real caches) + the registry + relay methods the
    nw routes touch. ``request_response`` simulates per-tenant nw spokes
    (applying the Stage 1 spoke-side tenant filter) + an IPAM spoke returning
    the acme tenant's prefixes for subnet filtering. The two ``get_nw_spoke_*``
    resolvers are faithful copies of ``hub_spoke_registry`` so the routes
    resolve per-tenant spokes without importing ``main`` (which needs a Fernet
    key at import time)."""

    def __init__(self, data_dir, system_state, tenant_state, spokes,
                 metadata, spoke_fleet, canned_rows, cache_dir):
        self.cache_dir = cache_dir
        self.state = _NwState(data_dir, system_state, tenant_state)
        self.nw_cache_init()
        self.warm_cache_init()
        self.active_connections = set(spokes) | {"ipam-spoke"}
        self.approved_modules = {s: True for s in self.active_connections}
        self.spoke_module_types = {s: "nw" for s in spokes}
        self.spoke_module_types["ipam-spoke"] = "ipam"
        self._metadata = metadata
        self._spoke_fleet = spoke_fleet          # {spoke_id: [fleet rows]}
        self._canned_rows = canned_rows          # {NW_GET cmd: [rows]}
        self.calls = []

    # ── registry ──
    def _primary_key(self, sid):
        return sid

    def get_spoke_by_type(self, t):
        if t == "ipam":
            return "ipam-spoke"
        nw = [s for s, m in self.spoke_module_types.items() if m == t]
        return nw[0] if nw else None

    def get_all_spokes_by_type(self, t):
        if t == "ipam":
            return ["ipam-spoke"] if "ipam-spoke" in self.active_connections else []
        return [s for s, m in self.spoke_module_types.items() if m == t]

    def get_nw_spoke_for_tenant(self, tenant_id=None):
        # Faithful copy of hub_spoke_registry.get_nw_spoke_for_tenant.
        if not tenant_id or tenant_id == "default":
            return self.get_spoke_by_type("nw")
        cands = [sid for sid in (self.get_all_spokes_by_type("nw") or [])
                 if sid in self.active_connections
                 and self.approved_modules.get(sid, False)]
        if not cands:
            return None
        md = self.state.system_state.get("module_metadata", {})
        bound = [sid for sid in cands if md.get(sid, {}).get("tenant_id") == tenant_id]
        return bound[0] if bound else None

    def get_nw_spoke_for_shared(self):
        # Faithful copy of hub_spoke_registry.get_nw_spoke_for_shared.
        sid = access_mod.shared_tenant_id()
        return self.get_nw_spoke_for_tenant(sid) if sid else self.get_spoke_by_type("nw")

    # ── relay ──
    async def request_response(self, spoke_id, cmd, data, timeout=30.0):
        self.calls.append((spoke_id, cmd, data))
        if cmd == "NW_LIST_DEVICES":
            tenant = (data or {}).get("tenant")
            rows = list(self._spoke_fleet.get(spoke_id, []))
            if tenant:
                shared = access_mod.shared_tenant_id()
                rows = [r for r in rows
                        if r.get("tenant_id") == tenant
                        or (bool(shared) and r.get("tenant_id") == shared)]
            return {"payload": {"data": {"status": "SUCCESS", "data": rows}}}
        if cmd == "NETBOX_GET_PREFIXES":
            # acme tenant's prefixes — 10.0.0.0/24 is in-tenant.
            return {"payload": {"data": {"prefixes": [{"prefix": "10.0.0.0/24"}]}}}
        if cmd.startswith("NW_GET"):
            return {"payload": {"data": {"status": "SUCCESS",
                                        "data": list(self._canned_rows.get(cmd, []))}}}
        if cmd == "NW_RUN_CONFIG":
            return {"payload": {"data": {"status": "SUCCESS",
                                         "applied": [], "errors": []}}}
        return {"payload": {"data": {"status": "SUCCESS"}}}


def _ensure_loop():
    try:
        asyncio.get_event_loop()
    except RuntimeError:
        asyncio.set_event_loop(asyncio.new_event_loop())


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    api_mod._sessions.clear()
    api_mod._login_attempts.clear()
    api_mod._login_ip_attempts.clear()
    # No shared tenant unless a test opts in.
    monkeypatch.setattr(access_mod, "_SHARED_TENANT_ID", None)
    monkeypatch.setattr(access_mod, "shared_tenant_id", lambda: access_mod._SHARED_TENANT_ID)


def _mint(hub, uid, tenants, rights=("nw",), role=None, admin=False):
    perms = {}
    if admin:
        perms = {"role": "admin", "admin": True}
    elif role:
        perms = {"role": role}
        perms.update({r: True for r in rights})
    else:
        perms = {r: True for r in rights}
    user_data = {"user_id": uid, "auth_type": "local", "permissions": perms,
                 "tenants": list(tenants),
                 "tenant_id": tenants[0] if tenants else None, "protected": False}
    return api_mod._record_session(hub, user_data)


# The fleet: per-tenant nw spokes each holding their tenant's devices. acme
# spoke holds acme-sw; othercorp spoke holds other-sw; the shared spoke holds
# shared-sw. Each device record's spoke_id points at its owning spoke.
_ACME_SW = {"id": "acme-sw", "name": "acme", "object_type": "cx_switch",
            "address": "10.0.0.2", "tenant_id": "acme", "spoke_id": "nw-acme"}
_OTHER_SW = {"id": "other-sw", "name": "other", "object_type": "cx_switch",
             "address": "10.0.0.3", "tenant_id": "othercorp", "spoke_id": "nw-other"}
_SHARED_SW = {"id": "shared-sw", "name": "shared", "object_type": "cx_switch",
              "address": "10.0.0.4", "tenant_id": "shared", "spoke_id": "nw-shared"}

# Fleet rows as the spoke's list_devices would return them (with tenant_id +
# shared flags from Stage 1).
_R_ACME = {**{k: v for k, v in _ACME_SW.items() if k != "spoke_id"},
           "transport": "rest", "reachable": True, "latency_ms": 1, "shared": False}
_R_OTHER = {**{k: v for k, v in _OTHER_SW.items() if k != "spoke_id"},
            "transport": "rest", "reachable": True, "latency_ms": 1, "shared": False}
_R_SHARED = {**{k: v for k, v in _SHARED_SW.items() if k != "spoke_id"},
             "transport": "rest", "reachable": True, "latency_ms": 1, "shared": True}

# Per-device ARP rows (the live datum). 10.0.0.x is in acme's 10.0.0.0/24;
# 192.168.1.x is out-of-prefix (a shared-device row a non-admin should NOT see).
_ARP_ACME = [{"ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:01", "interface": "1"},
             {"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:02", "interface": "2"}]


def _build(monkeypatch, tmp_path, shared=False, gc_extra=None):
    """Construct the FakeHub + a minimal FastAPI app with the nw routes
    registered directly (bypassing ``create_app``, which mounts 3.10+-only
    simulations routes). ``shared=True`` registers a shared tenant (so shared
    devices are visible to every tenant) and wires the shared spoke +
    module_metadata binding."""
    from routes import nw as nw_routes

    spokes = ["nw-acme", "nw-other"]
    spoke_fleet = {"nw-acme": [_R_ACME], "nw-other": [_R_OTHER]}
    metadata = {"nw-acme": {"tenant_id": "acme"}, "nw-other": {"tenant_id": "othercorp"}}
    nw_devices = [_ACME_SW, _OTHER_SW]
    tenant_state = {"tenants": {
        "acme": {"netbox_tenant_slug": "acme"},
        "othercorp": {"netbox_tenant_slug": "othercorp"},
        "beta": {"netbox_tenant_slug": "beta"},   # no nw spoke of its own
    }}
    if shared:
        monkeypatch.setattr(access_mod, "_SHARED_TENANT_ID", "shared")
        spokes.append("nw-shared")
        spoke_fleet["nw-shared"] = [_R_SHARED]
        metadata["nw-shared"] = {"tenant_id": "shared"}
        nw_devices.append(_SHARED_SW)
        tenant_state["tenants"]["shared"] = {"shared": True,
                                             "netbox_tenant_slug": "shared"}
    system_state = {
        "global_config": {"nw_devices": nw_devices, **(gc_extra or {})},
        "module_metadata": metadata,
        "subnet_filter_modules": {"nw": True},   # enable the nw subnet filter
    }
    _ensure_loop()
    hub = _NwHub(str(tmp_path), system_state, tenant_state, spokes, metadata,
                spoke_fleet,
                {"NW_GET_ARP": _ARP_ACME, "NW_GET_DEVICE_INFO": [{"model": "X"}]},
                str(tmp_path))

    # The closures create_app builds — the nw routes close over these.
    _sessions = api_mod._sessions

    def _session_user(request):
        return access_mod.session_user(_sessions, request)

    def _is_admin(sess):
        return access_mod.is_admin(sess)

    def _is_tenant_admin(sess):
        return access_mod.is_tenant_admin(sess)

    async def _filter_nw(request, data, endpoint, explicit_tenant=None, **_kw):
        return await access_mod.filter_nw(hub, _sessions, request, data,
                                          endpoint, explicit_tenant)

    app = FastAPI()
    app.state.hub = hub

    # Faithful copy of the /api/nw/* middleware gate (api.py:1093,1162):
    # authenticated session required, then admin OR the nw module right.
    # Then, on every path, the hub-wide ?tenant= gate at the end of api.py's
    # auth middleware: a non-admin's ?tenant= must be spelt exactly as in
    # their tenants list, so no test here claims a GET the hub refuses. The
    # Global-Admin-only /setup/* gate is left out on purpose, so the tests
    # can pin the non-admin guards of the /setup/nw-scan routes.
    @app.middleware("http")
    async def _nw_gate(request, call_next):
        path = request.url.path
        sess = _session_user(request)
        if path.startswith("/api/nw/"):
            if not sess:
                return JSONResponse(status_code=401,
                                    content={"detail": "Authentication required"})
            if not (_is_admin(sess) or access_mod.has_nw_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Network Devices access required"})
        tenant = request.query_params.get("tenant")
        if tenant and not access_mod.check_tenant_access(sess, tenant):
            return JSONResponse(status_code=403,
                                content={"detail": f"Not authorized for tenant '{tenant}'"})
        return await call_next(request)

    ctx = SimpleNamespace(_session_user=_session_user, _is_admin=_is_admin,
                          _is_tenant_admin=_is_tenant_admin, _filter_nw=_filter_nw)
    nw_routes.register(app, hub, ctx)
    return TestClient(app), hub


# ── GET /api/nw/devices ─────────────────────────────────────────────────────

def test_list_admin_sees_all_devices(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.get("/api/nw/devices", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    ids = {d["id"] for d in r.json()["data"]}
    assert ids == {"acme-sw", "other-sw", "shared-sw"}


def test_list_admin_acting_as_tenant_scopes_to_that_tenant(monkeypatch, tmp_path):
    """Tenant selector: a Global Admin with an explicit ``?tenant=acme`` sees
    ONLY acme's devices — NOT othercorp's, and not the shared ones either
    (acme has its own nw spoke). A tenant without its own nw spoke (beta)
    still sees the shared devices."""
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.get("/api/nw/devices?tenant=acme", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    ids = {d["id"] for d in r.json()["data"]}
    assert ids == {"acme-sw"}   # NOT other-sw, NOT shared-sw
    r = c.get("/api/nw/devices?tenant=beta", cookies={"lm_session": tok})
    assert {d["id"] for d in r.json()["data"]} == {"shared-sw"}


def test_list_admin_acting_as_a_legacy_case_twin_sees_only_its_own(monkeypatch, tmp_path):
    """With legacy tenants "acme" and "ACME" both stored, tenant ids compare by
    exact spelling (access._AMBIGUOUS_TENANT_IDS), so selecting one never lists
    the other's device; a lone tenant still matches in any case."""
    c, hub = _build(monkeypatch, tmp_path,
                    gc_extra={"nw_devices": [_ACME_SW, {**_OTHER_SW, "tenant_id": "ACME"}]})
    tok = _mint(hub, "admin", tenants=[], admin=True)
    hub.state.tenant_state["tenants"]["ACME"] = {"netbox_tenant_slug": "acme-upper"}
    monkeypatch.setattr(access_mod, "_AMBIGUOUS_TENANT_IDS",
                        access_mod._case_collisions(hub.state.tenant_state["tenants"]))

    def ids(tenant):
        """Device ids listed with ?tenant=<tenant>."""
        r = c.get(f"/api/nw/devices?tenant={tenant}", cookies={"lm_session": tok})
        assert r.status_code == 200, r.text
        return {d["id"] for d in r.json()["data"]}

    assert ids("acme") == {"acme-sw"}
    assert ids("ACME") == {"other-sw"}


def test_list_admin_acting_as_only_spaces_sees_no_unassigned_device(monkeypatch, tmp_path):
    """An acting tenant of only spaces names no tenant: it matches no
    unassigned device (those belong to the ADMIN scope, ?tenant=default)."""
    c, hub = _build(monkeypatch, tmp_path,
                    gc_extra={"nw_devices": [_ACME_SW, {**_OTHER_SW, "tenant_id": ""}]})
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.get("/api/nw/devices?tenant=%20%20", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    assert r.json()["data"] == []


def test_list_admin_default_tenant_is_scoped_not_global(monkeypatch, tmp_path):
    """``default`` is the built-in ADMIN tenant with its own scanner/devices. A
    Global Admin who selects it (``?tenant=default``) sees the default tenant's
    own devices (plus shared) — never every other tenant's, and no
    "select a tenant" dead end. (An unscoped admin call still sees the whole
    fleet: see test_list_admin_sees_all_devices.)"""
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.get("/api/nw/devices?tenant=default", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    body = r.json()
    assert not body.get("select_tenant")
    ids = {d["id"] for d in body["data"]}
    assert "acme-sw" not in ids and "other-sw" not in ids


def test_list_admin_acting_as_empty_tenant_is_empty_not_fleet(monkeypatch, tmp_path):
    """Acting-as a tenant with no devices (and no shared tenant) yields an
    EMPTY list — the always-gate must not fall through to the unfiltered
    fleet when the scoped visible set is empty."""
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.get("/api/nw/devices?tenant=nobody", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    assert r.json()["data"] == []


def test_list_offline_cache_admin_acting_as_tenant_scoped(monkeypatch, tmp_path):
    """Offline cache path also honors the selector: an admin acting-as acme is
    served the whole-fleet cache TENANT-FILTERED to acme only (acme has its
    own nw spoke, so the shared devices are hidden)."""
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    asyncio.get_event_loop().run_until_complete(
        hub.nw_cache_set_fleet({"status": "SUCCESS",
                                "data": [_R_ACME, _R_OTHER, _R_SHARED]}))
    hub.active_connections = {"ipam-spoke"}
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.get("/api/nw/devices?tenant=acme", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    ids = {d["id"] for d in r.json()["data"]}
    assert ids == {"acme-sw"}   # NOT other-sw, NOT shared-sw


def test_list_non_admin_sees_own_plus_shared_only(monkeypatch, tmp_path):
    """An acme user (own nw spoke) sees acme only; a beta user (no own nw
    spoke) sees the shared devices; othercorp's device never surfaces."""
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    tok = _mint(hub, "acme-user", tenants=["acme"], rights=("nw",))
    r = c.get("/api/nw/devices", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    ids = {d["id"] for d in r.json()["data"]}
    assert ids == {"acme-sw"}     # NOT other-sw, NOT shared-sw
    tok = _mint(hub, "beta-user", tenants=["beta"], rights=("nw",))
    r = c.get("/api/nw/devices", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    assert {d["id"] for d in r.json()["data"]} == {"shared-sw"}


def test_list_non_admin_no_shared_tenant_excludes_shared(monkeypatch, tmp_path):
    """No shared tenant configured → an acme user sees acme only (the shared
    device isn't visible under any tenant filter)."""
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "acme-user", tenants=["acme"], rights=("nw",))
    r = c.get("/api/nw/devices", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    ids = {d["id"] for d in r.json()["data"]}
    assert ids == {"acme-sw"}


def test_list_authoritative_gate_drops_leaky_spoke_row(monkeypatch, tmp_path):
    """Defense-in-depth: if a spoke returns a row that passes its OWN
    tenant filter (same tenant_id) but is NOT in the reader's visible config
    set, the hub's authoritative visibility gate drops it — the spoke-side
    filter alone is not trusted (a stale/rogue spoke row can't surface a
    device the reader can't see)."""
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    # A ghost acme-tenant row on the acme spoke: passes the spoke-side tenant
    # filter (tenant_id == acme) but is absent from the hub config (nw_devices).
    ghost = {**_R_ACME, "id": "ghost-sw"}
    hub._spoke_fleet["nw-acme"].append(ghost)
    tok = _mint(hub, "acme-user", tenants=["acme"], rights=("nw",))
    r = c.get("/api/nw/devices", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    ids = {d["id"] for d in r.json()["data"]}
    assert ids == {"acme-sw"}   # ghost-sw dropped by the config visibility gate


def test_list_offline_cache_filtered_for_non_admin_no_leak(monkeypatch, tmp_path):
    """Spokes offline + a whole-fleet cache populated → a non-admin is served
    the cache TENANT-FILTERED (own + shared only), never the whole cache (the
    cross-tenant leak this Stage closes)."""
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    # Populate the global cache with the WHOLE fleet (as an admin fetch would).
    asyncio.get_event_loop().run_until_complete(
        hub.nw_cache_set_fleet({"status": "SUCCESS",
                                "data": [_R_ACME, _R_OTHER, _R_SHARED]}))
    # Take every nw spoke offline (keep ipam up for prefix resolution paths).
    hub.active_connections = {"ipam-spoke"}
    tok = _mint(hub, "acme-user", tenants=["acme"], rights=("nw",))
    r = c.get("/api/nw/devices", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("stale") is True
    ids = {d["id"] for d in body["data"]}
    assert ids == {"acme-sw"}   # NOT other-sw (no leak), NOT shared-sw (own spoke)


def test_list_offline_cache_admin_sees_all(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    asyncio.get_event_loop().run_until_complete(
        hub.nw_cache_set_fleet({"status": "SUCCESS",
                                "data": [_R_ACME, _R_OTHER, _R_SHARED]}))
    hub.active_connections = {"ipam-spoke"}
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.get("/api/nw/devices", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    ids = {d["id"] for d in r.json()["data"]}
    assert ids == {"acme-sw", "other-sw", "shared-sw"}


def test_list_no_spoke_no_cache_is_503(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    hub.active_connections = {"ipam-spoke"}   # no nw spoke, empty cache
    tok = _mint(hub, "acme-user", tenants=["acme"], rights=("nw",))
    r = c.get("/api/nw/devices", cookies={"lm_session": tok})
    assert r.status_code == 503


# ── GET /api/nw/{device_id}/{endpoint} ───────────────────────────────────────

def test_get_device_other_tenant_is_403(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "acme-user", tenants=["acme"], rights=("nw",))
    r = c.get("/api/nw/other-sw/arp", cookies={"lm_session": tok})
    assert r.status_code == 403


def test_get_device_unknown_is_404(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "acme-user", tenants=["acme"], rights=("nw",))
    r = c.get("/api/nw/nope/arp", cookies={"lm_session": tok})
    assert r.status_code == 404


def test_get_device_own_tenant_relays_to_record_spoke(monkeypatch, tmp_path):
    """The relay resolves the spoke from the device record's spoke_id
    (nw-acme), not the single global resolver. own-tenant → full scope → no
    IP filter → the whole ARP table (incl. the out-of-prefix row) is returned."""
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "acme-user", tenants=["acme"], rights=("nw",))
    r = c.get("/api/nw/acme-sw/arp", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    ips = {row["ip"] for row in r.json()["data"]}
    assert ips == {"10.0.0.5", "192.168.1.5"}   # full scope: no filter
    # Relayed to the record's spoke (nw-acme), with the tenant passed through.
    relay_calls = [cl for cl in hub.calls if cl[1] == "NW_GET_ARP"]
    assert relay_calls and relay_calls[0][0] == "nw-acme"
    assert relay_calls[0][2].get("tenant") == "acme"


def test_get_device_dedicated_ignores_explicit_tenant_filter(monkeypatch, tmp_path):
    """A DEDICATED (single-tenant) device is never subnet-filtered — even under
    an explicit ``?tenant=`` (admin acting-as). Its whole dataset belongs to
    that tenant, so the out-of-prefix 192.168.1.5 row is kept, not dropped.
    Regression: a dedicated gateway whose owning tenant has no/non-covering
    NetBox prefixes must not fail closed to an empty view."""
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "acme-user", tenants=["acme"], rights=("nw",))
    r = c.get("/api/nw/acme-sw/arp?tenant=acme", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    ips = {row["ip"] for row in r.json()["data"]}
    assert ips == {"10.0.0.5", "192.168.1.5"}   # dedicated: filter bypassed


def test_get_device_shared_relays_to_shared_spoke(monkeypatch, tmp_path):
    """A shared device resolves to the shared-tenant spoke and is visible to a
    non-admin (shared-tenant-flag invariant)."""
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    tok = _mint(hub, "beta-user", tenants=["beta"], rights=("nw",))
    r = c.get("/api/nw/shared-sw/arp", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    relay_calls = [cl for cl in hub.calls if cl[1] == "NW_GET_ARP"]
    assert relay_calls and relay_calls[0][0] == "nw-shared"


def test_get_device_shared_scope_applies_subnet_filter(monkeypatch, tmp_path):
    """A shared device is ``filtered`` scope → _filter_nw narrows the ARP
    table to the viewer's in-prefix rows (10.0.0.0/24); the out-of-prefix
    192.168.1.x row (another tenant's subnet on shared infra) is dropped."""
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    tok = _mint(hub, "beta-user", tenants=["beta"], rights=("nw",))
    r = c.get("/api/nw/shared-sw/arp", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    ips = {row["ip"] for row in r.json()["data"]}
    assert ips == {"10.0.0.5"}   # filtered to acme's prefixes; 192.168.1.5 dropped


def test_get_device_shared_is_403_for_tenant_with_own_nw_spoke(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    tok = _mint(hub, "acme-user", tenants=["acme"], rights=("nw",))
    r = c.get("/api/nw/shared-sw/arp", cookies={"lm_session": tok})
    assert r.status_code == 403
    assert not [cl for cl in hub.calls if cl[1] == "NW_GET_ARP"]


def test_get_device_offline_serves_filtered_cache(monkeypatch, tmp_path):
    """Spoke offline → the cached per-device envelope is served (stale),
    scope-filtered: a shared device's cached ARP is narrowed to the viewer's
    in-prefix rows (not the whole cached table)."""
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    asyncio.get_event_loop().run_until_complete(
        hub.nw_cache_set_device("shared-sw", "arp",
                                {"status": "SUCCESS", "data": _ARP_ACME}))
    hub.active_connections = {"ipam-spoke"}   # nw spokes offline
    tok = _mint(hub, "beta-user", tenants=["beta"], rights=("nw",))
    r = c.get("/api/nw/shared-sw/arp", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("stale") is True
    ips = {row["ip"] for row in body["data"]}
    assert ips == {"10.0.0.5"}   # filtered; 192.168.1.5 dropped from the cache too


# ── POST /api/nw/{device_id}/config ──────────────────────────────────────────

def test_run_config_admin_relays_to_record_spoke(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/api/nw/acme-sw/config", json={"commands": ["show version"]},
               cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    cfg_calls = [cl for cl in hub.calls if cl[1] == "NW_RUN_CONFIG"]
    assert cfg_calls and cfg_calls[0][0] == "nw-acme"


def test_run_config_non_admin_is_403(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "acme-user", tenants=["acme"], rights=("nw",))
    r = c.post("/api/nw/acme-sw/config", json={"commands": ["show version"]},
               cookies={"lm_session": tok})
    assert r.status_code == 403


def test_run_config_tenant_admin_own_device_allowed(monkeypatch, tmp_path):
    """A tenant admin may configure a device DEDICATED to its own tenant."""
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    r = c.post("/api/nw/acme-sw/config", json={"commands": ["show version"]},
               cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    cfg_calls = [cl for cl in hub.calls if cl[1] == "NW_RUN_CONFIG"]
    assert cfg_calls and cfg_calls[0][0] == "nw-acme"


def test_run_config_tenant_admin_other_tenant_is_403(monkeypatch, tmp_path):
    """A tenant admin may NOT configure another tenant's device."""
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    r = c.post("/api/nw/other-sw/config", json={"commands": ["show version"]},
               cookies={"lm_session": tok})
    assert r.status_code == 403


# ── POST /api/nw/{device_id}/poll ────────────────────────────────────────────

def test_poll_tenant_admin_own_device_allowed(monkeypatch, tmp_path):
    """A tenant admin may Poll Now a device it can see (own tenant)."""
    c, hub = _build(monkeypatch, tmp_path, shared=False)

    async def _poll(device_id):
        return {"status": "SUCCESS", "device_id": device_id}
    hub.poll_nw_device = _poll

    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    r = c.post("/api/nw/acme-sw/poll", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text


def test_poll_tenant_admin_other_tenant_is_403(monkeypatch, tmp_path):
    """A tenant admin may NOT Poll Now another tenant's device."""
    c, hub = _build(monkeypatch, tmp_path, shared=False)

    async def _poll(device_id):  # must never be reached
        raise AssertionError("poll_nw_device should not run when access is denied")
    hub.poll_nw_device = _poll

    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    r = c.post("/api/nw/other-sw/poll", cookies={"lm_session": tok})
    assert r.status_code == 403


def test_poll_non_admin_view_user_is_403(monkeypatch, tmp_path):
    """A plain nw view user (no edit) still cannot Poll — read_scope allows it
    only for own/shared; a view user with tenant acme CAN poll own devices, so
    use an out-of-tenant device to assert the deny path stays 403."""
    c, hub = _build(monkeypatch, tmp_path, shared=False)

    async def _poll(device_id):
        raise AssertionError("poll_nw_device should not run when access is denied")
    hub.poll_nw_device = _poll

    tok = _mint(hub, "other-user", tenants=["othercorp"], rights=("nw",))
    r = c.post("/api/nw/acme-sw/poll", cookies={"lm_session": tok})
    assert r.status_code == 403

# ── Per-tenant NW config: /api/nw/tenant-config + poll overlay ───────────────
# The tenant Scan tab reads/writes its OWN tenant's scan config, poll jitter/
# caps, and recurring-scan schedule via these routes. Overrides live under
# global_config.nw_tenant_cfg[tenant] and never touch the global admin config.

def _noop_push(hub):
    """Give the fake hub the send_to_spoke used by _nw_push_fleet (POST
    re-pushes the tenant's spoke). Records the pushed payloads."""
    hub.pushed = []

    async def _send(msg):
        hub.pushed.append(msg)
    hub.send_to_spoke = _send


def test_tenant_config_get_tenant_admin_own_tenant(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    r = c.get("/api/nw/tenant-config", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["tenant_id"] == "acme"
    assert "scan" in body and "poll" in body and "scan_schedule" in body
    # No override yet → acme has its own nw spoke, so it is scheduled to
    # discover + add automatically; poll knobs not overridden.
    assert body["scan_schedule"] == {"enabled": True, "interval_seconds": 21600,
                                     "dry_run": False, "auto": True}
    assert body["scan"]["auto_add"] is True
    assert body["poll"]["overridden"] == {
        "default_interval": False, "jitter_frac": False,
        "max_per_tick": False, "max_concurrency": False}


def test_tenant_config_get_other_tenant_forbidden(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    r = c.get("/api/nw/tenant-config?tenant=othercorp", cookies={"lm_session": tok})
    assert r.status_code == 403


def test_tenant_config_post_scan_persists_without_clobbering_global(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    _noop_push(hub)
    gc = hub.state.system_state["global_config"]
    gc["nw_scan"] = {"enabled": True, "max_targets": 99}  # global admin config
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    r = c.post("/api/nw/tenant-config",
               json={"scan": {"crawl": True, "max_targets": 256,
                              "credential_ids": ["cred-1"]}},
               cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    # Persisted under the tenant override, NOT the global config.
    ov = gc["nw_tenant_cfg"]["acme"]["scan"]
    assert ov["crawl"] is True and ov["max_targets"] == 256
    assert gc["nw_scan"] == {"enabled": True, "max_targets": 99}  # untouched
    # Effective config for acme now reflects the override.
    assert r.json()["scan"]["max_targets"] == 256


def test_tenant_config_post_poll_overlay_takes_effect(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    _noop_push(hub)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    r = c.post("/api/nw/tenant-config",
               json={"poll": {"jitter_frac": 0.3, "max_per_tick": 10}},
               cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    eff = access_mod.nw_poll_cfg_for_tenant(hub, "acme")
    assert eff["poll_jitter_frac"] == 0.3
    assert eff["max_poll_per_tick"] == 10
    # Re-push happened for acme's bound spoke.
    assert hub.pushed  # UPDATE_CONFIG fanned to the tenant's spoke


def test_tenant_config_post_poll_null_clears_override(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    _noop_push(hub)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    c.post("/api/nw/tenant-config", json={"poll": {"jitter_frac": 0.3}},
           cookies={"lm_session": tok})
    r = c.post("/api/nw/tenant-config", json={"poll": {"jitter_frac": None}},
               cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    ov = hub.state.system_state["global_config"]["nw_tenant_cfg"]["acme"].get("poll", {})
    assert "jitter_frac" not in ov  # cleared → inherits global


def test_tenant_config_scan_schedule_interval_floored_1h(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    _noop_push(hub)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    # 60s requested → floored to 3600 (1h). 0 stays off.
    r = c.post("/api/nw/tenant-config",
               json={"scan_schedule": {"enabled": True, "interval_seconds": 60}},
               cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    assert r.json()["scan_schedule"]["interval_seconds"] == 3600
    r2 = c.post("/api/nw/tenant-config",
                json={"scan_schedule": {"interval_seconds": 0}},
                cookies={"lm_session": tok})
    assert r2.json()["scan_schedule"]["interval_seconds"] == 0


def test_list_offline_marks_rows_unknown(monkeypatch, tmp_path):
    """Spoke offline → the cached rows still carry their last up/down, which is
    now UNKNOWABLE (the prober is gone). The route flips every served row to
    reachable=None (the UI's yellow 'unknown' badge) instead of a stale green,
    without mutating the shared cache."""
    c, hub = _build(monkeypatch, tmp_path, shared=True)
    asyncio.get_event_loop().run_until_complete(
        hub.nw_cache_set_fleet({"status": "SUCCESS",
                                "data": [_R_ACME, _R_OTHER, _R_SHARED]}))
    hub.active_connections = {"ipam-spoke"}   # every nw spoke offline
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.get("/api/nw/devices", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("stale") is True
    assert all(d.get("reachable") is None for d in body["data"])
    assert all(d.get("latency_ms") is None for d in body["data"])
    # The shared cache is untouched (rows still carry their real reachability).
    cached = hub.nw_cache_get_fleet()["devices"]["data"]
    assert any(d.get("reachable") is True for d in cached)


def test_scan_schedule_off_without_own_spoke_and_explicit_opt_out(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    _noop_push(hub)
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.get("/api/nw/tenant-config?tenant=othercorp-nospoke", cookies={"lm_session": tok})
    assert r.json()["scan_schedule"]["enabled"] is False
    r = c.post("/api/nw/tenant-config", cookies={"lm_session": tok},
               json={"tenant": "acme", "scan_schedule": {"enabled": False}})
    assert r.json()["scan_schedule"]["enabled"] is False
    assert r.json()["scan_schedule"]["auto"] is False


def test_migration_clears_old_preview_defaults(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, gc_extra={
        "nw_scan": {"auto_add": False},
        "nw_tenant_cfg": {"acme": {"scan_schedule": {"enabled": True, "interval_seconds": 3600,
                                                     "dry_run": True},
                                   "scan": {"auto_add": False}}}})
    gc = hub.state.system_state["global_config"]
    assert gc["nw_scan_autodiscover_v1"] is True
    assert "auto_add" not in gc["nw_scan"]
    assert gc["nw_tenant_cfg"]["acme"]["scan_schedule"] == {"enabled": True, "interval_seconds": 3600}
    assert "auto_add" not in gc["nw_tenant_cfg"]["acme"]["scan"]


def test_list_cache_drops_devices_removed_from_hub_config(monkeypatch, tmp_path):
    """A cached fleet snapshot taken before a device was removed from the hub
    config (e.g. a scan-added device of another tenant) must not keep serving
    it: the cached path applies the same config gate as the live path."""
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    ghost = {**_R_OTHER, "id": "ghost-sw"}
    asyncio.get_event_loop().run_until_complete(
        hub.nw_cache_set_fleet({"status": "SUCCESS", "data": [_R_ACME, _R_OTHER, ghost]}))
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.get("/api/nw/devices", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    assert {d["id"] for d in r.json()["data"]} == {"acme-sw", "other-sw"}


def test_scan_schedules_narrow_to_selected_tenant(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, shared=False)
    tok = _mint(hub, "admin", tenants=[], admin=True)
    every = {s["tenant_id"] for s in c.get("/api/nw/scan-schedules",
                                          cookies={"lm_session": tok}).json()["schedules"]}
    assert {"acme", "othercorp"} <= every
    r = c.get("/api/nw/scan-schedules?tenant=acme", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    assert [s["tenant_id"] for s in r.json()["schedules"]] == ["acme"]


# ── several vault buckets naming one tenant ─────────────────────────────────

def _two_acme_buckets(**extra):
    """global_config with vault buckets "ACME" and "acme" (saved before buckets
    matched in any case): both name tenant acme, so which holds its logins is
    unknown."""
    login = {"mode": "hub", "type": "login"}
    return {"cred_vault": {"secrets": {"ACME": {"upper": dict(login)},
                                       "acme": {"lower": dict(login)}}}, **extra}


def _scan_stubs(monkeypatch, hub):
    """Answer the scan's NetBox, ping and NW_SCAN calls (every pinged host is up)."""
    async def prefixes(_hub, _tid):
        return ["10.0.0.0/29"]
    monkeypatch.setattr(access_mod, "fetch_tenant_prefixes", prefixes)

    async def rr(spoke_id, cmd, data, timeout=30.0):
        hub.calls.append((spoke_id, cmd, data))
        if cmd == "NW_PING_SWEEP":
            return {"payload": {"data": {"status": "SUCCESS", "alive": list(data["targets"])}}}
        return {"payload": {"data": {"status": "SUCCESS", "reachable": []}}}
    hub.request_response = rr
    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant",
                 "get_cppm_spoke_for_tenant"):
        setattr(hub, name, lambda *_a, **_k: None)


def _add_second_acme_scanner(hub):
    """Make a second approved scanner available to the same tenant."""
    hub.spoke_module_types["nw-acme-2"] = "nw"
    hub.active_connections.add("nw-acme-2")
    hub.approved_modules["nw-acme-2"] = True
    hub.state.system_state["module_metadata"]["nw-acme-2"] = {"tenant_id": "acme"}


def test_distributed_scan_uses_only_tenant_agents_and_honors_explicit_pin(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path)
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)
    tok = _mint(hub, "admin", tenants=[], admin=True)
    body = {"tenant": "acme", "dry_run": True, "distributed": True,
            "targets": ["10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13"],
            "ip_sources": ["explicit"]}
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json=body)
    assert r.status_code == 200, r.text
    scans = [(sid, d["targets"]) for sid, cmd, d in hub.calls
             if cmd == "NW_SCAN" and not d.get("options", {}).get("pinged")]
    assert {sid for sid, _ in scans} == {"nw-acme", "nw-acme-2"}
    assert sorted(ip for _, ips in scans for ip in ips) == sorted(body["targets"])
    assert r.json()["distributed"] is True
    hub.calls.clear()
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok},
               json={**body, "spoke_id": "nw-acme"})
    assert r.status_code == 200, r.text
    assert {sid for sid, cmd, _ in hub.calls if cmd == "NW_SCAN"} == {"nw-acme"}
    assert r.json()["distributed"] is False


def test_distributed_scan_does_not_retry_ambiguous_credential_attempt(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path, gc_extra={"nw_scan_credentials": [
        {"id": "c1", "name": "login", "tenant_id": "acme", "username": "u"}]})
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)

    async def rr(sid, cmd, data, timeout=30.0):
        hub.calls.append((sid, cmd, data))
        if cmd == "NW_PING_SWEEP":
            result = {"status": "SUCCESS", "alive": []}
        elif "10.0.0.12" in data["targets"]:
            assert data["credentials"]
            raise TimeoutError("scan response lost")
        else:
            result = {"status": "SUCCESS", "scanned": len(data["targets"]), "reachable": []}
        return {"payload": {"data": result}}

    hub.request_response = rr
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": True, "distributed": True, "credential_ids": ["c1"],
        "targets": ["10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13"],
        "ip_sources": ["explicit"]})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "partial"
    assert r.json()["reason"] == "1 scan batch(es) failed"
    assert r.json()["sources"]["failed_batches"] == 1
    failed_attempts = [sid for sid, cmd, data in hub.calls
                       if cmd == "NW_SCAN" and "10.0.0.12" in data["targets"]]
    assert len(failed_attempts) == 1


def test_distributed_scan_retries_when_agent_leaves_tenant(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path)
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)

    async def rr(sid, cmd, data, timeout=30.0):
        hub.calls.append((sid, cmd, data))
        if cmd == "NW_PING_SWEEP":
            if sid == "nw-acme-2":
                hub.state.system_state["module_metadata"][sid]["tenant_id"] = "othercorp"
            result = {"status": "SUCCESS", "alive": []}
        else:
            result = {"status": "SUCCESS", "scanned": len(data["targets"]), "reachable": []}
        return {"payload": {"data": result}}

    hub.request_response = rr
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": True, "distributed": True,
        "targets": ["10.0.0.10", "10.0.0.11"], "ip_sources": ["explicit"]})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "ok"
    assert {sid for sid, cmd, _ in hub.calls if cmd == "NW_SCAN"} == {"nw-acme"}
    assert sum(a["batches"] for a in r.json()["scan_agents"]) == 2


def test_distributed_scan_does_not_retry_incomplete_agent_result(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path)
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)

    async def rr(sid, cmd, data, timeout=30.0):
        hub.calls.append((sid, cmd, data))
        if cmd == "NW_PING_SWEEP":
            result = {"status": "SUCCESS", "alive": []}
        else:
            result = {"status": "PARTIAL" if sid == "nw-acme-2" else "SUCCESS",
                      "scanned": len(data["targets"]), "reachable": []}
        return {"payload": {"data": result}}

    hub.request_response = rr
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": True, "distributed": True,
        "targets": ["10.0.0.10", "10.0.0.11"], "ip_sources": ["explicit"]})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "partial"
    scans = [(sid, data["targets"]) for sid, cmd, data in hub.calls if cmd == "NW_SCAN"]
    failed_targets = next(targets for sid, targets in scans if sid == "nw-acme-2")
    assert sum(targets == failed_targets for _, targets in scans) == 1


def test_distributed_scan_attributes_password_evidence_to_the_scanner(monkeypatch, tmp_path):
    """A scanner's result cannot prove password evidence for another scanner."""
    from routes import nw as nw_routes

    c, hub = _build(monkeypatch, tmp_path)
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)
    observed = []

    async def observe(_hub, _tenant, sid, results, _creds, _context, **kwargs):
        observed.append((sid, {r["address"] for r in results}, set(kwargs["scanned_addresses"])))

    monkeypatch.setattr(nw_routes, "_observe_scan_password", observe)

    async def rr(sid, cmd, data, timeout=30.0):
        hub.calls.append((sid, cmd, data))
        if cmd == "NW_PING_SWEEP":
            result = {"status": "SUCCESS", "alive": []}
        else:
            result = {"status": "SUCCESS", "scanned": len(data["targets"]),
                      "reachable": [{"address": ip} for ip in data["targets"]]}
        return {"payload": {"data": result}}

    hub.request_response = rr
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": True, "distributed": True,
        "targets": ["10.0.0.10", "10.0.0.11"], "ip_sources": ["explicit"]})
    assert r.status_code == 200, r.text
    scans = {sid: set(data["targets"]) for sid, cmd, data in hub.calls if cmd == "NW_SCAN"}
    assert {sid: addresses for sid, addresses, _ in observed} == scans
    assert all(addresses == {"10.0.0.10", "10.0.0.11"} for _, _, addresses in observed)


def test_failed_distributed_scan_invalidates_each_owners_password_evidence(monkeypatch, tmp_path):
    """A failed scan must not leave the second agent's old evidence current."""
    from routes import nw as nw_routes

    devices = [
        {**_ACME_SW, "address": "10.0.0.10"},
        {**_ACME_SW, "id": "second", "address": "10.0.0.11", "spoke_id": "nw-acme-2"},
    ]
    c, hub = _build(monkeypatch, tmp_path, gc_extra={"nw_devices": devices})
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)
    observed = []

    async def observe(_hub, _tenant, sid, results, _creds, _context, **kwargs):
        observed.append((sid, results, set(kwargs["scanned_addresses"])))

    async def rr(sid, cmd, data, timeout=30.0):
        if cmd == "NW_PING_SWEEP":
            return {"payload": {"data": {"status": "SUCCESS", "alive": []}}}
        raise TimeoutError("scan response lost")

    monkeypatch.setattr(nw_routes, "_observe_scan_password", observe)
    hub.request_response = rr
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": True, "distributed": True,
        "targets": ["10.0.0.10", "10.0.0.11"], "ip_sources": ["explicit"]})
    assert r.status_code == 500, r.text
    assert {sid for sid, _, _ in observed} == {"nw-acme", "nw-acme-2"}
    assert all(not results and addresses == {"10.0.0.10", "10.0.0.11"}
               for _, results, addresses in observed)


def test_distributed_scan_stops_before_credentials_if_exclusions_change(monkeypatch, tmp_path):
    """A new exclusion during ping must stop credential-bearing dispatch."""
    c, hub = _build(monkeypatch, tmp_path)
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)

    async def rr(sid, cmd, data, timeout=30.0):
        hub.calls.append((sid, cmd, data))
        if cmd == "NW_PING_SWEEP":
            hub.state.system_state["global_config"]["nw_tenant_cfg"] = {
                "acme": {"scan": {"exclusions": [{"cidr": "10.0.0.0/24", "reason": ""}]}}}
            return {"payload": {"data": {"status": "SUCCESS", "alive": []}}}
        raise AssertionError("NW_SCAN must not be sent after exclusions change")

    hub.request_response = rr
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": True, "distributed": True,
        "targets": ["10.0.0.10", "10.0.0.11"], "ip_sources": ["explicit"]})
    assert r.status_code == 500, r.text
    assert not any(cmd == "NW_SCAN" for _, cmd, _ in hub.calls)


def test_ping_only_probe_rechecks_exclusions_after_loading_credentials(monkeypatch, tmp_path):
    """Credential loading must not race a new exclusion into a follow-up probe."""
    from routes import monitoring

    c, hub = _build(monkeypatch, tmp_path)
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)
    calls = 0

    def snmp_sets(_hub, _tenant):
        nonlocal calls
        calls += 1
        if calls == 2:
            hub.state.system_state["global_config"]["nw_tenant_cfg"] = {
                "acme": {"scan": {"exclusions": [{"cidr": "10.0.0.0/24", "reason": ""}]}}}
        return []

    monkeypatch.setattr(monitoring, "vault_snmp_scan_sets", snmp_sets)
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": True, "distributed": True,
        "targets": ["10.0.0.10", "10.0.0.11"], "ip_sources": ["explicit"]})
    assert r.status_code == 503, r.text
    assert calls >= 2
    assert not any(cmd == "NW_SCAN" and data.get("options", {}).get("pinged")
                   for _, cmd, data in hub.calls)


def test_distributed_scan_aborts_if_agent_changes_tenant_before_commit(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path)
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)
    original = access_mod.foreign_tenant_ips
    checks = 0

    async def foreign(*args, **kwargs):
        nonlocal checks
        checks += 1
        result = await original(*args, **kwargs)
        if checks == 2:
            hub.state.system_state["module_metadata"]["nw-acme-2"]["tenant_id"] = "othercorp"
        return result

    monkeypatch.setattr(access_mod, "foreign_tenant_ips", foreign)
    before = list(hub.state.system_state["global_config"].get("nw_devices") or [])
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": False, "distributed": True,
        "targets": ["10.0.0.10", "10.0.0.11"], "ip_sources": ["explicit"]})
    assert r.status_code == 503, r.text
    assert hub.state.system_state["global_config"].get("nw_devices") == before


def test_distributed_scan_aborts_if_exclusions_change_before_commit(monkeypatch, tmp_path):
    """Do not persist results after an exclusion changes during ownership lookup."""
    c, hub = _build(monkeypatch, tmp_path)
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)
    original = access_mod.foreign_tenant_ips
    checks = 0

    async def foreign(*args, **kwargs):
        nonlocal checks
        checks += 1
        result = await original(*args, **kwargs)
        if checks == 2:
            hub.state.system_state["global_config"]["nw_tenant_cfg"] = {
                "acme": {"scan": {"exclusions": [{"cidr": "10.0.0.0/24", "reason": ""}]}}}
        return result

    monkeypatch.setattr(access_mod, "foreign_tenant_ips", foreign)
    before = list(hub.state.system_state["global_config"].get("nw_devices") or [])
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": False, "distributed": True,
        "targets": ["10.0.0.10", "10.0.0.11"], "ip_sources": ["explicit"]})
    assert r.status_code == 503, r.text
    assert hub.state.system_state["global_config"].get("nw_devices") == before


def test_distributed_scan_adds_each_device_to_its_scanning_agent(monkeypatch, tmp_path):
    from routes import nw as nw_routes

    c, hub = _build(monkeypatch, tmp_path, gc_extra={"nw_scan_credentials": [
        {"id": "c1", "name": "login", "tenant_id": "acme", "username": "u"}]})
    _add_second_acme_scanner(hub)
    _scan_stubs(monkeypatch, hub)
    _noop_push(hub)
    monkeypatch.setattr(nw_routes, "_nw_spawn_refresh", lambda *_args, **_kwargs: None)

    async def rr(sid, cmd, data, timeout=30.0):
        hub.calls.append((sid, cmd, data))
        if cmd == "NW_PING_SWEEP":
            result = {"status": "SUCCESS", "alive": []}
        else:
            result = {"status": "SUCCESS", "scanned": len(data["targets"]),
                      "reachable": [], "identified": [
                          {"address": ip, "hostname": "switch-" + ip,
                           "object_type": "cx_switch", "method": "ssh", "credential_id": "c1"}
                          for ip in data["targets"]]}
        return {"payload": {"data": result}}

    hub.request_response = rr
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": False, "distributed": True, "credential_ids": ["c1"],
        "targets": ["10.0.0.10", "10.0.0.11"], "ip_sources": ["explicit"]})
    assert r.status_code == 200, r.text
    assigned = {ip: sid for sid, cmd, data in hub.calls if cmd == "NW_SCAN"
                for ip in data["targets"]}
    assert {d["address"]: d["spoke_id"] for d in r.json()["added"]} == assigned
    assert set(assigned.values()) == {"nw-acme", "nw-acme-2"}


def test_distributed_setting_is_tenant_scoped_and_off_by_default(monkeypatch, tmp_path):
    c, hub = _build(monkeypatch, tmp_path)
    _noop_push(hub)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    assert c.get("/api/nw/tenant-config", cookies={"lm_session": tok}).json()["scan"]["distributed"] is False
    r = c.post("/api/nw/tenant-config", cookies={"lm_session": tok},
               json={"scan": {"distributed": True}})
    assert r.status_code == 200, r.text
    assert c.get("/api/nw/tenant-config", cookies={"lm_session": tok}).json()["scan"]["distributed"] is True
    assert "othercorp" not in hub.state.system_state["global_config"].get("nw_tenant_cfg", {})


def test_scan_needing_vault_logins_is_refused_while_two_buckets_name_the_tenant(monkeypatch, tmp_path):
    """With no set picked, or a vault login picked, the scan needs acme's vault
    logins: it is refused with the remedy instead of silently running as a
    discovery-only pass, and nothing reaches the spoke."""
    c, hub = _build(monkeypatch, tmp_path, gc_extra=_two_acme_buckets())
    _scan_stubs(monkeypatch, hub)
    tok = _mint(hub, "admin", tenants=[], admin=True)
    for picked in ([], ["vault:acme:lower"]):
        r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
            "tenant": "acme", "dry_run": True, "credential_ids": picked})
        assert r.status_code == 409, r.text
        assert "Move a secret out" in r.json()["detail"]
    res = asyncio.run(hub.run_nw_scheduled_scan("acme"))
    assert res["status"] == "error" and "Move a secret out" in res["reason"]
    assert hub.calls == []


def test_scan_with_only_stored_sets_picked_ignores_the_bucket_conflict(monkeypatch, tmp_path):
    """A scan that picks only stored sets needs no vault login, so it runs."""
    c, hub = _build(monkeypatch, tmp_path, gc_extra=_two_acme_buckets(nw_scan_credentials=[
        {"id": "c-acme", "name": "acme login", "tenant_id": "acme", "username": "u"}]))
    _scan_stubs(monkeypatch, hub)
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": True, "credential_ids": ["c-acme"],
        "targets": ["10.0.0.2"], "ip_sources": ["explicit"]})
    assert r.status_code == 200, r.text
    scan = next(d for _s, cmd, d in hub.calls if cmd == "NW_SCAN")
    assert [x["id"] for x in scan["credentials"]] == ["c-acme"]


def test_scan_schedules_flag_a_run_the_bucket_conflict_refuses(monkeypatch, tmp_path):
    """The schedule row carries the bucket conflict (and why), not
    discovery-only; a schedule that picks only stored sets is not flagged."""
    c, hub = _build(monkeypatch, tmp_path, gc_extra=_two_acme_buckets(
        nw_tenant_cfg={"othercorp": {"scan": {"credential_ids": ["c-other"]}}}))
    hub.state.system_state["global_config"]["cred_vault"]["secrets"].update(
        {"OtherCorp": {}, "othercorp": {}})
    tok = _mint(hub, "admin", tenants=[], admin=True)
    rows = {s["tenant_id"]: s for s in c.get(
        "/api/nw/scan-schedules", cookies={"lm_session": tok}).json()["schedules"]}
    assert "Move a secret out" in rows["acme"]["vault_error"]
    assert rows["acme"]["discovery_only"] is False
    assert rows["othercorp"]["vault_error"] == ""


def test_scan_schedules_report_the_bucket_conflict_of_a_schedule_that_cannot_run(monkeypatch, tmp_path):
    """The conflict is a configuration error, not a run's outcome: a disabled
    schedule (acme) and an enabled one with no nw agent (beta) carry it too,
    are not called discovery-only, and the list still answers."""
    c, hub = _build(monkeypatch, tmp_path, gc_extra=_two_acme_buckets(nw_tenant_cfg={
        "acme": {"scan_schedule": {"enabled": False}},
        "beta": {"scan_schedule": {"enabled": True}}}))
    hub.state.system_state["global_config"]["cred_vault"]["secrets"].update(
        {"BETA": {}, "beta": {}})
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.get("/api/nw/scan-schedules", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    rows = {s["tenant_id"]: s for s in r.json()["schedules"]}
    assert rows["acme"]["enabled"] is False and rows["beta"]["enabled"] is True
    for tid in ("acme", "beta"):
        assert "Move a secret out" in rows[tid]["vault_error"]
        assert rows[tid]["discovery_only"] is False


# ── a tenant named in any case, and a primary-tenant-only session (#2028) ───

def _mint_primary(hub, uid, tenant, role="tenant_admin"):
    """A session with an empty tenants list and only a primary tenant_id,
    which access._session_tenants falls back to. No login path builds one
    today (login, OIDC, API tokens and impersonation all set tenant_id to
    the first of the tenants list); the tests using it pin that the NW
    paths read one tenant set, so they cannot disagree if one ever does."""
    user_data = {"user_id": uid, "auth_type": "local",
                 "permissions": {"role": role, "nw": True},
                 "tenants": [], "tenant_id": tenant, "protected": False}
    return api_mod._record_session(hub, user_data)


def _acme_set(**extra):
    """global_config with acme's stored scan credential set c-acme."""
    return {"nw_scan_credentials": [{"id": "c-acme", "name": "acme login",
                                     "tenant_id": "acme", "username": "u"}], **extra}


def _answer_scan(hub, result):
    """Have NW_SCAN return ``result``; every other call keeps its _scan_stubs
    answer."""
    inner = hub.request_response

    async def rr(spoke_id, cmd, data, timeout=30.0):
        """Answer NW_SCAN with ``result`` and record it; pass the rest on."""
        if cmd != "NW_SCAN":
            return await inner(spoke_id, cmd, data, timeout)
        hub.calls.append((spoke_id, cmd, data))
        return {"payload": {"data": {"status": "SUCCESS", "scanned": 1, **result}}}
    hub.request_response = rr


@pytest.mark.parametrize("own_conflict", [False, True])
@pytest.mark.parametrize("stored_own", [False, True])
def test_tenant_scanner_can_select_shared_vault_login_without_reading_secret(
        monkeypatch, tmp_path, own_conflict, stored_own):
    """Shared login labels are public to NW users; values go only to the agent."""
    c, hub = _build(monkeypatch, tmp_path, shared=True, gc_extra={
        "cred_vault": {"secrets": {
            "shared": {"common-login": {"mode": "hub", "type": "login"}},
            "othercorp": {"private-login": {"mode": "hub", "type": "login"}},
        }},
    })
    if own_conflict:
        hub.state.system_state["global_config"]["cred_vault"]["secrets"].update({
            "ACME": {"private": {"mode": "hub", "type": "login"}},
            " Acme ": {"private": {"mode": "hub", "type": "login"}},
        })
    if stored_own:
        hub.state.system_state["global_config"]["nw_scan_credentials"] = [{
            "id": "stored-own", "name": "Own scanner login", "tenant_id": "acme",
            "username": "scanner",
        }]
    _scan_stubs(monkeypatch, hub)
    reads = []

    async def secret(_hub, bucket, name):
        """Resolve a test-only canary through the ordinary vault overlay."""
        reads.append((bucket, name))
        return {"username": "scanner", "password": "shared-scan-test-canary"}

    monkeypatch.setattr(cred_vault, "automation_get", secret)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    response = c.get("/api/nw/scan-credentials?tenant=acme", cookies={"lm_session": tok})
    assert response.status_code == 200, response.text
    assert [row["id"] for row in response.json()["instances"]] == (
        (["stored-own"] if stored_own else []) +
        ["vault:shared:common-login"] if own_conflict else
        (["stored-own"] if stored_own else []) +
        ["current_password:acme", "vault:shared:common-login"])
    assert reads == []
    assert all("vault_credential" not in row for row in response.json()["instances"])
    assert "private-login" not in response.text and "canary" not in response.text
    scan = c.post("/api/nw/scan", cookies={"lm_session": tok}, json={
        "tenant": "acme", "credential_ids": ["vault:shared:common-login"] +
        (["stored-own"] if stored_own else []),
        "targets": ["10.0.0.10"], "ip_sources": ["explicit"], "dry_run": True,
    })
    assert scan.status_code == 200, scan.text
    assert reads == [("shared", "common-login")]
    payload = next(data for _sid, command, data in hub.calls if command == "NW_SCAN")
    assert next(c for c in payload["credentials"] if c["id"] == "vault:shared:common-login")[
        "password"] == "shared-scan-test-canary"
    assert "canary" not in scan.text


def test_nw_member_can_list_shared_login_but_cannot_initiate_scan(monkeypatch, tmp_path):
    """Scan-use permission remains admin/tenant-admin, distinct from viewing labels."""
    c, hub = _build(monkeypatch, tmp_path, shared=True, gc_extra={
        "cred_vault": {"secrets": {"shared": {
            "common-login": {"mode": "hub", "type": "login"},
        }}},
    })
    tok = _mint(hub, "acme-member", tenants=["acme"])
    response = c.get("/api/nw/scan-credentials?tenant=acme", cookies={"lm_session": tok})
    assert response.status_code == 200, response.text
    assert [row["id"] for row in response.json()["instances"]] == ["vault:shared:common-login"]
    assert c.post("/api/nw/scan", cookies={"lm_session": tok}, json={}).status_code == 403
    assert hub.calls == []


def test_explicit_own_login_does_not_depend_on_conflicting_shared_bucket(monkeypatch, tmp_path):
    """Selected own and shared vault scopes are independently usable."""
    c, hub = _build(monkeypatch, tmp_path, shared=True, gc_extra={
        "cred_vault": {"secrets": {
            "acme": {"login": {"mode": "hub", "type": "login"}},
            "SHARED": {"login": {"mode": "hub", "type": "login"}},
            " Shared ": {"login": {"mode": "hub", "type": "login"}},
        }},
    })
    _scan_stubs(monkeypatch, hub)
    reads = []

    async def secret(_hub, bucket, name):
        """Record only the explicitly selected own-bucket resolution."""
        reads.append((bucket, name))
        return {"username": "scanner", "password": "own-scan-test-canary"}

    monkeypatch.setattr(cred_vault, "automation_get", secret)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    listed = c.get("/api/nw/scan-credentials?tenant=acme", cookies={"lm_session": tok})
    assert "vault:acme:login" in [row["id"] for row in listed.json()["instances"]]
    assert listed.json().get("vault_error") and reads == []
    scan = c.post("/api/nw/scan", cookies={"lm_session": tok}, json={
        "tenant": "acme", "credential_ids": ["vault:acme:login"],
        "targets": ["10.0.0.10"], "ip_sources": ["explicit"], "dry_run": True,
    })
    assert scan.status_code == 200, scan.text
    assert reads == [("acme", "login")] and "canary" not in scan.text


_OWN, _SHARED, _STORED, _CURRENT = (
    "vault:acme:login", "vault:shared:login", "stored", "current_password:acme")


@pytest.mark.parametrize("shared_state", ["ok", "conflict", "missing"])
@pytest.mark.parametrize("own_state", ["ok", "conflict", "missing"])
@pytest.mark.parametrize("picked,needs_own,needs_shared", [
    ([], True, False),
    ([_STORED], False, False),
    ([_OWN], True, False),
    ([_SHARED], False, True),
    ([_OWN, _SHARED], True, True),
    ([_STORED, _SHARED], False, True),
    ([_STORED, _OWN], True, False),
    ([_CURRENT], True, False),
    ([_CURRENT, _SHARED], True, True),
])
def test_only_the_picked_vault_scopes_can_refuse_a_scan(
        monkeypatch, tmp_path, picked, needs_own, needs_shared, own_state, shared_state):
    """The picked ids alone decide which buckets a scan and its schedule read:
    a conflict elsewhere never refuses it, and no unpicked login is resolved."""
    login = {"login": {"mode": "hub", "type": "login"}}
    spellings = {"ok": 1, "conflict": 2, "missing": 0}
    secrets = {name: dict(login) for name in
               ["acme", " ACME "][:spellings[own_state]]
               + ["shared", " SHARED "][:spellings[shared_state]]}
    c, hub = _build(monkeypatch, tmp_path, shared=True, gc_extra={
        "cred_vault": {"secrets": secrets},
        "nw_scan_credentials": [{"id": _STORED, "name": "Stored", "tenant_id": "acme",
                                 "username": "u", "password": "p"}],
        "nw_tenant_cfg": {"acme": {"scan": {"credential_ids": picked}}}})
    _scan_stubs(monkeypatch, hub)
    reads = []

    async def secret(_hub, bucket, name):
        """Record each vault read."""
        reads.append(bucket)
        return {"username": "u", "password": "p"}

    monkeypatch.setattr(cred_vault, "automation_get", secret)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    conflict = ((needs_own and own_state == "conflict")
                or (needs_shared and shared_state == "conflict"))
    rows = c.get("/api/nw/scan-schedules?tenant=acme", cookies={"lm_session": tok}).json()
    assert [bool(r["vault_error"]) for r in rows["schedules"]] == [conflict]
    r = c.post("/api/nw/scan", cookies={"lm_session": tok}, json={
        "tenant": "acme", "credential_ids": picked, "dry_run": True,
        "targets": ["10.0.0.10"], "ip_sources": ["explicit"]})
    if conflict:
        assert r.status_code == 409, r.text
        assert reads == [] and not [x for x in hub.calls if x[1] == "NW_SCAN"]
        return
    if _CURRENT in picked:
        # Current Password also needs a verified password and an own agent.
        assert "conflict" not in r.text and "unavailable; contact" not in r.text
        return
    assert r.status_code == 200, r.text
    expected = {b for b, state, wanted in (("acme", own_state, not picked or _OWN in picked),
                                           ("shared", shared_state, _SHARED in picked))
                if wanted and state == "ok"}
    assert set(reads) == expected


@pytest.mark.parametrize("scanned,tag,bucket,used", [
    ("acme", "acme", "acme", True),
    ("acme", "acme", "othercorp", False),       # another tenant's private bucket
    ("acme", "shared", "othercorp", False),     # the shared tag grants no private bucket
    ("acme", "shared", "shared", True),
    ("acme", "acme", "shared", True),
    ("acme", "acme", "group:west", True),       # acme is a member of the group
    ("othercorp", "othercorp", "group:west", False),
    ("group:west", "group:west", "acme", False),  # a group does not reach its members
    ("acme", "acme", "__admin__", True),        # Setup's "Global Admin > login" choice
    ("acme", "shared", "__admin__", True),
    ("default", "default", "__admin__", True),
    ("default", "", "__admin__", True),
    ("default", "", "default", True),
    ("default", "", "othercorp", False),
    ("acme", "", "__admin__", False),           # unassigned sets are Admin's only
    ("acme", "othercorp", "__admin__", False),
])
def test_stored_set_uses_only_the_buckets_its_tenant_may(
        monkeypatch, tmp_path, scanned, tag, bucket, used):
    """A stored set is listed and scanned with, picked or by default, only
    for its own scope, and never with another tenant's private bucket."""
    monkeypatch.setattr(access_mod, "_GROUP_MEMBERS", {"group:west": {"acme"}})
    c, hub = _build(monkeypatch, tmp_path, shared=True, gc_extra={
        "nw_tenant_cfg": {scanned: {"scan_schedule": {"enabled": True}}},
        "nw_scan_credentials": [{"id": "set", "name": "Set", "tenant_id": tag,
                                 "vault_credential": {"bucket": bucket, "name": "login"}}]})
    _scan_stubs(monkeypatch, hub)
    reads = []

    async def secret(_hub, read_bucket, name):
        """Record each vault read."""
        reads.append(read_bucket)
        return {"username": "u", "password": "p"}

    monkeypatch.setattr(cred_vault, "automation_get", secret)
    cookies = {"lm_session": _mint(hub, "admin", tenants=[], admin=True)}
    listed = c.get(f"/api/nw/scan-credentials?tenant={scanned}", cookies=cookies).json()
    assert ("set" in [row["id"] for row in listed["instances"]]) is used
    for picked in (["set"], []):
        reads.clear()
        r = c.post("/api/nw/scan", cookies=cookies, json={
            "tenant": scanned, "credential_ids": picked, "dry_run": True,
            "spoke_id": "nw-shared", "targets": ["10.0.0.10"], "ip_sources": ["explicit"]})
        assert r.status_code == 200, r.text
        assert reads == ([bucket] if used else [])


@pytest.mark.parametrize("owner,bucket", [
    ("acme", "acme"), ("shared", "shared"), ("othercorp", "othercorp"),
    ("group:west", "group:west"), ("", "acme"), ("", "shared"),
    ("acme", "shared"), ("shared", "acme"), ("shared", "malformed"),
])
@pytest.mark.parametrize("scanned", ["acme", "shared", "default"])
def test_current_password_set_is_used_only_for_the_tenant_that_owns_it(
        monkeypatch, tmp_path, owner, bucket, scanned):
    """Every place that offers or uses a stored Current Password set, for each
    owner: the credential list (each caller, with and without ?tenant=), manual
    scans (picked and try-all), the schedule list and a scheduled scan. Only
    its owner's scans may use it, even when the owner is the shared tenant."""
    monkeypatch.setattr(access_mod, "_GROUP_MEMBERS", {"group:west": {"acme"}})
    ref = ({"bucket": "acme", "source": "unknown"} if bucket == "malformed"
           else {"bucket": bucket, "source": "current_password"})
    c, hub = _build(monkeypatch, tmp_path, shared=True, gc_extra={
        "nw_tenant_cfg": {scanned: {"scan": {"credential_ids": ["set"], "spoke_id": "nw-acme"
                                             if scanned == "acme" else "nw-shared"}}},
        "nw_scan_credentials": [{"id": "set", "name": "Private name", "tenant_id": owner,
                                 "username": "u", "vault_credential": ref}]})
    hub.state.tenant_state["tenants"].setdefault("default", {})
    _scan_stubs(monkeypatch, hub)
    reads = []

    async def current(_hub, tenant):
        """Record whose Current Password a scan asks for."""
        reads.append(tenant)
        return {"password": "p"}

    async def observe(*_args, **_kwargs):
        """Leave rotation evidence to its own tests."""

    monkeypatch.setattr(credential_rotation, "current_credential", current)
    monkeypatch.setattr(credential_rotation, "observe_scan", observe)
    used = owner == bucket == scanned
    admin = {"lm_session": _mint(hub, "admin", tenants=[], admin=True)}
    tenant_admin = {"lm_session": _mint(hub, "ta", tenants=[scanned], role="tenant_admin")}
    member = {"lm_session": _mint(hub, "member", tenants=[scanned])}

    def listed(path, cookies):
        """Whether a credential list offers the set."""
        r = c.get(path, cookies=cookies)
        assert r.status_code == 200, r.text
        return "set" in [row["id"] for row in r.json()["instances"]]

    alias = "/api/nw/scan-credentials"
    for cookies in (admin, tenant_admin, member):
        assert listed(f"{alias}?tenant={scanned}", cookies) is used
    for cookies in (tenant_admin, member):
        assert listed(alias, cookies) is used
    assert listed(alias, admin) is False
    assert listed("/setup/nw-scan-credentials", admin) is True  # still there to repair

    schedule = c.get(f"/api/nw/scan-schedules?tenant={scanned}", cookies=admin).json()
    assert [r["credential_names"] for r in schedule["schedules"]] == [
        ["Private name" if used else "Unavailable login"]]

    for cookies in (admin, tenant_admin):
        for picked in (["set"], []):
            r = c.post("/api/nw/scan", cookies=cookies, json={
                "tenant": scanned, "credential_ids": picked, "dry_run": True,
                "targets": ["10.0.0.10"], "ip_sources": ["explicit"]})
            assert r.status_code == 200, r.text
            assert set(reads) == ({scanned} if used else set())
            reads.clear()
    asyncio.run(hub.run_nw_scheduled_scan(scanned, targets=["10.0.0.10"], dry_run=True))
    assert set(reads) == ({scanned} if used else set())
    sent = [d["credentials"] for _s, cmd, d in hub.calls
            if cmd == "NW_SCAN" and not (d.get("options") or {}).get("pinged")]
    assert len(sent) == 5 and all(bool(creds) is used for creds in sent)


@pytest.mark.parametrize("ref,state", [
    (None, "absent"), ("", "absent"), ({}, "absent"), ({"bucket": "", "name": " "}, "absent"),
    ({"bucket": "acme", "name": "login"}, "valid"),
    ({"bucket": "acme", "name": ""}, "broken"), ({"bucket": "acme"}, "broken"),
    ({"name": "login"}, "broken"), ({"bucket": "acme", "name": 7}, "broken"),
    ("login", "broken"), ({"source": ""}, "broken"),
    ({"bucket": "acme", "source": "unknown"}, "broken"),
    ({"bucket": "acme", "source": "current_password", "name": "x"}, "broken"),
])
@pytest.mark.parametrize("inline", ["", "inline-pw"])
def test_a_broken_vault_reference_is_kept_apart_from_having_none(
        monkeypatch, tmp_path, ref, state, inline):
    """A set with no reference scans with its inline secret and a valid one
    with the vault's; a broken one is offered nowhere but Setup, never scanned
    with, and does not claim to hold a secret it has not got."""
    c, hub = _build(monkeypatch, tmp_path, shared=True, gc_extra={
        "nw_tenant_cfg": {"acme": {"scan": {"credential_ids": []}}},
        "nw_scan_credentials": [{"id": "set", "name": "Set", "tenant_id": "acme",
                                 "username": "u", "password": inline, "vault_credential": ref}]})
    _scan_stubs(monkeypatch, hub)

    async def secret(_hub, _bucket, _name):
        """Resolve the valid reference."""
        return {"password": "vault-pw"}

    monkeypatch.setattr(cred_vault, "automation_get", secret)
    cookies = {"lm_session": _mint(hub, "admin", tenants=[], admin=True)}
    public, setup = (
        [row for row in c.get(path, cookies=cookies).json()["instances"] if row["id"] == "set"]
        for path in ("/api/nw/scan-credentials?tenant=acme", "/setup/nw-scan-credentials"))
    assert len(public) == (0 if state == "broken" else 1) and len(setup) == 1
    assert all(r["password_set"] is (state == "valid" or bool(inline)) for r in public + setup)
    schedule = c.get("/api/nw/scan-schedules?tenant=acme", cookies=cookies).json()["schedules"][0]
    assert schedule["discovery_only"] is (state == "broken")
    for picked in (["set"], []):
        hub.calls.clear()
        r = c.post("/api/nw/scan", cookies=cookies, json={
            "tenant": "acme", "credential_ids": picked, "dry_run": True,
            "targets": ["10.0.0.10"], "ip_sources": ["explicit"]})
        assert r.status_code == 200, r.text
        sent = next(d for _s, cmd, d in hub.calls
                    if cmd == "NW_SCAN" and not (d.get("options") or {}).get("pinged"))
        assert [x["password"] for x in sent["credentials"]] == (
            [] if state == "broken" else ["vault-pw" if state == "valid" else inline])


def test_current_password_list_covers_each_of_the_callers_tenants(monkeypatch, tmp_path):
    """With no ?tenant=, a caller of several tenants is offered each one's own
    Current Password set, and never the shared tenant's."""
    c, hub = _build(monkeypatch, tmp_path, shared=True, gc_extra={"nw_scan_credentials": [
        {"id": t, "name": t, "tenant_id": t,
         "vault_credential": {"bucket": t, "source": "current_password"}}
        for t in ("acme", "beta", "othercorp", "shared")]})
    tok = _mint(hub, "ta", tenants=["acme", "beta"], role="tenant_admin")
    for query, ids in (("", {"acme", "beta"}), ("?tenant=acme", {"acme"})):
        r = c.get("/api/nw/scan-credentials" + query, cookies={"lm_session": tok})
        # Leave out the ready-made "Current" row listed when a tenant is named.
        assert {row["id"] for row in r.json()["instances"]
                if not row["id"].startswith("current_password:")} == ids


@pytest.mark.parametrize("scanned,bucket,used", [
    ("acme", "acme", True), ("acme", "group:west", True), ("default", "__admin__", True),
    ("acme", "__admin__", False), ("othercorp", "group:west", False), ("group:west", "acme", False),
])
def test_vault_snmp_communities_ride_along_with_every_scan(
        monkeypatch, tmp_path, scanned, bucket, used):
    """A tenant group's communities reach its members' scans, and the Global
    Admin slot's reach the Admin tenant's, as the supernet sweep uses them."""
    monkeypatch.setattr(access_mod, "_GROUP_MEMBERS", {"group:west": {"acme"}})
    c, hub = _build(monkeypatch, tmp_path, shared=True, gc_extra={
        "cred_vault": {"secrets": {bucket: {"ro": {"mode": "hub", "type": "snmp"}}}}})
    _scan_stubs(monkeypatch, hub)

    async def secret(_hub, _bucket, _name):
        """Resolve a community."""
        return {"snmp_community": "public"}

    monkeypatch.setattr(cred_vault, "automation_get", secret)
    r = c.post("/api/nw/scan", cookies={
        "lm_session": _mint(hub, "admin", tenants=[], admin=True)}, json={
        "tenant": scanned, "dry_run": True, "spoke_id": "nw-shared",
        "targets": ["10.0.0.10"], "ip_sources": ["explicit"]})
    assert r.status_code == 200, r.text
    sent = next(d for _s, cmd, d in hub.calls if cmd == "NW_SCAN")["credentials"]
    assert [x["id"] for x in sent] == ([f"snmp:{bucket}:ro"] if used else [])


def test_scan_schedules_narrow_to_the_selected_tenant_in_any_case(monkeypatch, tmp_path):
    """A Global Admin's ?tenant= names a tenant in any case (fleet rule 6.1).
    A tenant admin's reaches the list only spelt as their tenants list has
    it: the hub's ?tenant= gate refuses any other spelling first."""
    c, hub = _build(monkeypatch, tmp_path)
    admin = _mint(hub, "admin", tenants=[], admin=True)
    for tenant, listed in (("ACME", ["acme"]), ("OTHERCORP", ["othercorp"])):
        r = c.get(f"/api/nw/scan-schedules?tenant={tenant}", cookies={"lm_session": admin})
        assert r.status_code == 200, r.text
        assert [s["tenant_id"] for s in r.json()["schedules"]] == listed
    ta = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    r = c.get("/api/nw/scan-schedules?tenant=acme", cookies={"lm_session": ta})
    assert r.status_code == 200, r.text
    assert [s["tenant_id"] for s in r.json()["schedules"]] == ["acme"]
    for other in ("ACME", "othercorp"):
        r = c.get(f"/api/nw/scan-schedules?tenant={other}", cookies={"lm_session": ta})
        assert r.status_code == 403, r.text


def test_tenant_config_takes_the_callers_own_tenant_in_any_case(monkeypatch, tmp_path):
    """A tenant admin naming their own tenant in another case in the body
    saves it, keyed as their session spells it; another tenant is still 403.
    A ?tenant= in another case never reaches the route: the hub's ?tenant=
    gate refuses it, so the GET reads only the session's spelling."""
    c, hub = _build(monkeypatch, tmp_path)
    _noop_push(hub)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    r = c.get("/api/nw/tenant-config?tenant=ACME", cookies={"lm_session": tok})
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == "Not authorized for tenant 'ACME'"
    r = c.post("/api/nw/tenant-config", cookies={"lm_session": tok},
               json={"tenant": "ACME", "scan": {"max_targets": 256}})
    assert r.status_code == 200, r.text
    assert r.json()["tenant_id"] == "acme"
    cfg = hub.state.system_state["global_config"]["nw_tenant_cfg"]
    assert cfg["acme"]["scan"]["max_targets"] == 256 and "ACME" not in cfg
    for other in ("othercorp", "OTHERCORP"):
        r = c.get(f"/api/nw/tenant-config?tenant={other}", cookies={"lm_session": tok})
        assert r.status_code == 403, r.text
        r = c.post("/api/nw/tenant-config", cookies={"lm_session": tok},
                   json={"tenant": other, "scan": {"max_targets": 1}})
        assert r.status_code == 403, r.text
    assert set(cfg) == {"acme"}


def test_scan_run_takes_the_callers_own_tenant_in_any_case(monkeypatch, tmp_path):
    """POST /setup/nw-scan/run: a tenant admin naming their own tenant in
    another case scans it, on its agent with its set; another tenant is 403
    and nothing reaches a spoke."""
    c, hub = _build(monkeypatch, tmp_path, gc_extra=_acme_set())
    _scan_stubs(monkeypatch, hub)
    tok = _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")
    body = {"dry_run": True, "credential_ids": ["c-acme"],
            "targets": ["10.0.0.2"], "ip_sources": ["explicit"]}
    for other in ("othercorp", "OTHERCORP"):
        r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok},
                   json={**body, "tenant": other})
        assert r.status_code == 403, r.text
        assert r.json()["detail"] == "You may only scan your own tenant"
    assert hub.calls == []
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={**body, "tenant": "ACME"})
    assert r.status_code == 200, r.text
    assert r.json()["tenant"] == "acme"
    spoke, scan = next((s, d) for s, cmd, d in hub.calls if cmd == "NW_SCAN")
    assert spoke == "nw-acme"
    assert [x["id"] for x in scan["credentials"]] == ["c-acme"]


def test_a_primary_tenant_only_session_scans_with_its_own_sets(monkeypatch, tmp_path):
    """A session with only a primary tenant_id scans with its tenant's stored
    set and vault login. The run route's tenant check already let it scan
    its primary tenant, but the set filter (spoke_visible_to_session) read
    only the tenants list, so it dropped both and ran a discovery-only pass.
    Both now read one tenant set (_nw_scan_tenants), as the credential list
    does (test_instance_crud_tenant_list_scoping)."""
    login = {"mode": "hub", "type": "login"}
    c, hub = _build(monkeypatch, tmp_path, gc_extra=_acme_set(
        cred_vault={"secrets": {"acme": {"lower": dict(login)}}}))
    _scan_stubs(monkeypatch, hub)

    async def secret(_hub, bucket, name):
        """A stand-in vault read, so the overlay needs no real vault."""
        return {"username": "vu", "password": "vp"}
    monkeypatch.setattr(cred_vault, "automation_get", secret)
    tok = _mint_primary(hub, "acme-admin", "acme")
    picked = ["c-acme", "vault:acme:lower"]
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": True, "credential_ids": picked,
        "targets": ["10.0.0.2"], "ip_sources": ["explicit"]})
    assert r.status_code == 200, r.text
    assert r.json()["discovery_only"] is False
    scan = next(d for _s, cmd, d in hub.calls if cmd == "NW_SCAN")
    assert sorted(x["id"] for x in scan["credentials"]) == picked


def test_scan_schedules_list_a_primary_tenant_only_tenant_admins_tenant(monkeypatch, tmp_path):
    """The schedule list reads the tenants _nw_caller_tenant lets a tenant
    admin configure, a primary tenant included; it read only the tenants
    list. With no ?tenant= the hub's gate does not apply; a ?tenant= from
    such a session is refused there (the gate reads the tenants list)."""
    c, hub = _build(monkeypatch, tmp_path)
    tok = _mint_primary(hub, "acme-admin", "acme")
    r = c.get("/api/nw/scan-schedules", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    assert [s["tenant_id"] for s in r.json()["schedules"]] == ["acme"]
    r = c.get("/api/nw/tenant-config", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    assert r.json()["tenant_id"] == "acme"


def test_scan_does_not_add_again_a_device_tagged_with_the_tenant_in_another_case(monkeypatch, tmp_path):
    """A fleet device tagged "ACME" (its spoke's spelling) is acme's: a scan
    of acme that identifies it reports it as in the fleet, not as a device
    to add under "acme"."""
    c, hub = _build(monkeypatch, tmp_path, gc_extra=_acme_set())
    hub.state.system_state["global_config"]["nw_devices"].append(
        {"id": "acme-core", "name": "core", "object_type": "cx_switch",
         "address": "10.0.0.5", "tenant_id": "ACME", "spoke_id": "nw-acme"})
    _scan_stubs(monkeypatch, hub)
    _answer_scan(hub, {"identified": [
        {"address": "10.0.0.5", "hostname": "edge", "object_type": "cx_switch",
         "credential_id": "c-acme", "method": "ssh"}]})
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": True, "credential_ids": ["c-acme"],
        "targets": ["10.0.0.5"], "ip_sources": ["explicit"]})
    assert r.status_code == 200, r.text
    assert [d["address"] for d in r.json()["identified"]] == ["10.0.0.5"]
    assert r.json()["preview"] == []


def test_scan_updates_a_monitor_only_host_recorded_in_another_case(monkeypatch, tmp_path):
    """A monitor-only SNMP host recorded under "ACME" is acme's: a scan of
    acme that reaches it again updates that row rather than adding a second
    one, and another tenant's row at the same address is kept."""
    c, hub = _build(monkeypatch, tmp_path)
    gc = hub.state.system_state["global_config"]
    gc["nw_monitor_neighbors"] = [
        {"tenant_id": "ACME", "name": "old", "address": "10.0.0.6", "type": "switch",
         "snmp_ok": True, "snmp_secret": "old"},
        {"tenant_id": "othercorp", "name": "theirs", "address": "10.0.0.6", "type": "switch",
         "snmp_ok": True, "snmp_secret": "theirs"}]
    _scan_stubs(monkeypatch, hub)
    _answer_scan(hub, {"reachable": [
        {"address": "10.0.0.6", "reachable": True, "snmp_ok": True,
         "snmp_credential_id": "vault:acme:snmp", "hostname": "tor1"}]})
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = c.post("/setup/nw-scan/run", cookies={"lm_session": tok}, json={
        "tenant": "acme", "dry_run": True, "targets": ["10.0.0.6"],
        "ip_sources": ["explicit"]})
    assert r.status_code == 200, r.text
    rows = sorted((n["tenant_id"], n["name"]) for n in gc["nw_monitor_neighbors"])
    assert rows == [("acme", "tor1"), ("othercorp", "theirs")]


# ── background sweep: gateway pass, then ping-first host sweep ─────────────

def test_sweep_adds_answering_gateway_24s_then_pings_before_probing(monkeypatch, tmp_path):
    _client, hub = _build(monkeypatch, tmp_path)

    netbox = ["10.9.0.0/22", "10.9.2.0/24"]  # 10.9.2.0/24 already in NetBox

    async def prefixes(_hub, _tid):
        return list(netbox)
    monkeypatch.setattr(access_mod, "fetch_tenant_prefixes", prefixes)
    monkeypatch.setattr(access_mod, "tenant_prefix_snapshot_available", lambda *_args: True)
    alive = {"10.9.1.254", "10.9.3.7"}

    async def rr(spoke_id, cmd, data, timeout=30.0):
        hub.calls.append((spoke_id, cmd, data))
        if cmd == "NW_PING_SWEEP":
            return {"payload": {"data": {"status": "SUCCESS",
                                         "alive": [t for t in data["targets"] if t in alive]}}}
        if cmd == "NETBOX_ALLOCATE_PREFIX":
            netbox.append(data["requested_prefix"])
        return {"payload": {"data": {"status": "SUCCESS", "reachable": []}}}
    hub.request_response = rr
    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant",
                 "get_cppm_spoke_for_tenant"):
        setattr(hub, name, lambda *_a, **_k: None)

    # Tick 1: gateway pass pings .1/.254 of the 3 unknown /24s, adds 10.9.1.0/24.
    assert asyncio.run(hub.run_nw_sweep_step("acme", force=True))["added"] == 1
    pinged = hub.calls[0][2]["targets"]
    assert sorted(pinged) == ["10.9.0.1", "10.9.0.254", "10.9.1.1",
                              "10.9.1.254", "10.9.3.1", "10.9.3.254"]
    nb = [d for _s, c, d in hub.calls if c == "NETBOX_ALLOCATE_PREFIX"]
    assert [(d["requested_prefix"], d["parent_prefix"], d["tenant"]) for d in nb] == [
        ("10.9.1.0/24", "10.9.0.0/22", "acme")]

    # Tick 2: pass done -> host sweep pings, then port-probes only 10.9.3.7.
    hub.calls.clear()
    asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    cmds = [c for _s, c, _d in hub.calls]
    assert cmds == ["NW_PING_SWEEP", "NW_SCAN"]
    assert hub.calls[1][2]["targets"] == ["10.9.3.7"]
    opts = hub.calls[1][2]["options"]
    assert opts["pinged"] is True and opts["try_snmp"] is True
    assert {22, 80, 443}.issubset(opts["tcp_ports"])


def test_scheduled_scan_checks_known_ips_and_pushes_every_responder(monkeypatch, tmp_path):
    _client, hub = _build(monkeypatch, tmp_path)

    async def prefixes(_hub, _tid):
        return ["10.0.0.0/29"]
    monkeypatch.setattr(access_mod, "fetch_tenant_prefixes", prefixes)
    hub.state.system_state["global_config"]["nw_seen_hosts"] = {
        "acme": {"10.8.0.9": {"address": "10.8.0.9", "last_seen": 1.0}}}

    async def rr(spoke_id, cmd, data, timeout=30.0):
        hub.calls.append((spoke_id, cmd, data))
        if cmd == "NETBOX_GET_IPS":
            return {"payload": {"data": {"status": "SUCCESS", "ip_addresses": [
                {"address": "10.7.0.5/24"}, {"address": "10.0.0.2/24"}]}}}
        if cmd == "NW_PING_SWEEP":
            return {"payload": {"data": {"status": "SUCCESS", "alive": [
                t for t in data["targets"] if t in ("10.7.0.5", "10.0.0.2", "10.0.0.6")]}}}
        if cmd == "NW_SCAN" and data["options"].get("pinged"):
            return {"payload": {"data": {"status": "SUCCESS", "reachable": [
                {"address": "10.7.0.5", "reachable": True, "snmp_ok": True,
                 "hostname": "pdu-a", "profile": {"sys_descr": "Rack PDU"}}]}}}
        if cmd == "NW_SCAN":
            return {"payload": {"data": {"status": "SUCCESS", "scanned": len(data["targets"]),
                                         "reachable": [{"address": "10.0.0.3",
                                                        "open_ports": [80], "reachable": True}]}}}
        return {"payload": {"data": {"status": "SUCCESS"}}}
    hub.request_response = rr
    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant",
                 "get_cppm_spoke_for_tenant"):
        setattr(hub, name, lambda *_a, **_k: None)
    hub.get_spoke_by_type = lambda t: "ipam-spoke" if t == "ipam" else "nw-acme"

    async def run():
        await hub.run_nw_scheduled_scan("acme")
        for _ in range(5):
            await asyncio.sleep(0)
    asyncio.run(run())

    scan = next(d for _s, c, d in hub.calls if c == "NW_SCAN")
    # Known hosts first (NetBox IPs, then registry), then the leaf prefix.
    assert scan["targets"][:3] == ["10.7.0.5", "10.0.0.2", "10.8.0.9"]
    probe = [d for _s, c, d in hub.calls if c == "NW_SCAN"][-1]
    assert probe["options"]["pinged"] and probe["targets"] == ["10.7.0.5", "10.0.0.6"]
    (push,) = [d for _s, c, d in hub.calls if c == "NETBOX_SYNC_DEVICES"]
    assert push["source"] == "Network Sweep" and push["replace"] is False
    rows = {r["ip"]: r for r in push["devices"]}
    assert set(rows) == {"10.0.0.3", "10.0.0.6", "10.7.0.5"}  # 10.0.0.2 is fleet
    assert rows["10.7.0.5"]["profile"] == {"sys_descr": "Rack PDU"}
    seen = hub.state.system_state["global_config"]["nw_seen_hosts"]["acme"]
    assert "10.8.0.9" not in seen  # unseen for > 37 days: pruned
    assert seen["10.7.0.5"]["hostname"] == "pdu-a"


def test_foreign_exclusion_precedes_relocation(monkeypatch, tmp_path):
    """An agent move does not grant permission to probe a foreign subnet."""
    _client, hub = _build(monkeypatch, tmp_path)

    async def prefixes(_hub, _tid):
        return ["10.0.0.0/29"]
    monkeypatch.setattr(access_mod, "fetch_tenant_prefixes", prefixes)
    calls = []

    async def foreign(_hub, _tid, ips, own_vrf_only=False):
        calls.append(own_vrf_only)
        return {ip for ip in ips if ip in ("10.0.0.3", "10.0.0.5")}
    monkeypatch.setattr(access_mod, "foreign_tenant_ips", foreign)
    monkeypatch.setattr(access_mod, "spoke_owner_tenant", lambda _h, sid: "acme")
    # othercorp's switch at 10.0.0.3 is unanchored: its agent moved to acme.
    hub.nw_relocatable = lambda d, t: d.get("id") == "other-sw" and t == "acme"

    async def rr(spoke_id, cmd, data, timeout=30.0):
        hub.calls.append((spoke_id, cmd, data))
        return {"payload": {"data": {"status": "SUCCESS", "scanned": 0, "alive": []}}}
    hub.request_response = rr
    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant",
                 "get_cppm_spoke_for_tenant"):
        setattr(hub, name, lambda *_a, **_k: None)
    hub.get_spoke_by_type = lambda t: "ipam-spoke" if t == "ipam" else "nw-acme"

    asyncio.run(hub.run_nw_scheduled_scan("acme"))
    scan = next(d for _s, c, d in hub.calls if c == "NW_SCAN")
    assert calls[0] is True
    assert not {"10.0.0.3", "10.0.0.5"}.intersection(scan["targets"])


def test_nw_exclusions_saved_atomically_and_enforced(monkeypatch, tmp_path):
    """Invalid, stale and foreign edits do not undo saved address protections."""
    client, hub = _build(monkeypatch, tmp_path)
    _noop_push(hub)
    cookies = {"lm_session": _mint(hub, "acme-admin", tenants=["acme"], role="tenant_admin")}
    url = "/api/nw/tenant-config"
    rules = [{"cidr": "192.0.2.0/25", "reason": "Reserved"}, {"cidr": "192.0.2.200"}]
    response = client.post(url, json={"scan": {"exclusions": rules}}, cookies=cookies)
    assert response.status_code == 200
    saved = response.json()["scan"]["exclusions"]
    assert saved == [rules[0], {"cidr": "192.0.2.200/32", "reason": ""}]
    # Reject malformed replacements instead of quietly broadening access.
    for invalid in (None, "bad", [{"cidr": "192.0.2.9/24"}], [{"cidr": "::1"}]):
        assert client.post(url, json={"scan": {"exclusions": invalid}}, cookies=cookies).status_code == 400
    assert client.post(url, json={"tenant": "othercorp", "scan": {"exclusions": []}},
                       cookies=cookies).status_code == 403
    assert client.post(url, json={"scan": {"exclusions": [], "previous_exclusions": []}},
                       cookies=cookies).status_code == 409
    assert client.get(url, cookies=cookies).json()["scan"]["exclusions"] == saved
    # No agent call, even for explicit targets.
    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant", "get_cppm_spoke_for_tenant"):
        setattr(hub, name, lambda *_a, **_k: None)
    hub.calls.clear()
    result = asyncio.run(hub.run_nw_scheduled_scan("acme", targets=["192.0.2.1", "192.0.2.200"]))
    assert result["sources"]["excluded"] == 2
    assert not any(cmd in ("NW_SCAN", "NW_PING_SWEEP") for _, cmd, _ in hub.calls)


def test_sweep_on_shared_agent_never_records_another_tenants_hosts(monkeypatch, tmp_path):
    _client, hub = _build(monkeypatch, tmp_path)

    async def prefixes(_hub, _tid):
        return ["10.9.0.0/22", "10.9.0.0/24", "10.9.1.0/24", "10.9.2.0/24"]
    monkeypatch.setattr(access_mod, "fetch_tenant_prefixes", prefixes)
    monkeypatch.setattr(access_mod, "tenant_prefix_snapshot_available", lambda *_args: True)
    monkeypatch.setattr(access_mod, "spoke_owner_tenant", lambda *_a: None)

    async def foreign(_hub, _tid, ips, **_k):
        return {ip for ip in ips if ip == "10.9.3.8"}
    monkeypatch.setattr(access_mod, "foreign_tenant_ips", foreign)

    async def rr(spoke_id, cmd, data, timeout=30.0):
        hub.calls.append((spoke_id, cmd, data))
        if cmd == "NW_PING_SWEEP":
            return {"payload": {"data": {"status": "SUCCESS", "alive": [
                t for t in data["targets"] if t in ("10.9.3.7", "10.9.3.8")]}}}
        return {"payload": {"data": {"status": "SUCCESS", "reachable": [
            {"address": t, "reachable": True} for t in data.get("targets") or []]}}}
    hub.request_response = rr
    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant",
                 "get_cppm_spoke_for_tenant"):
        setattr(hub, name, lambda *_a, **_k: None)

    async def run():
        await hub.run_nw_sweep_step("acme", force=True)  # gateway pass
        await hub.run_nw_sweep_step("acme", force=True)  # host sweep
        for _ in range(5):
            await asyncio.sleep(0)
    asyncio.run(run())
    gc = hub.state.system_state["global_config"]
    seen = gc["nw_seen_hosts"]["acme"]
    assert "10.9.3.7" in seen and "10.9.3.8" not in seen
    assert all("10.9.3.8" not in data.get("targets", []) for _, _, data in hub.calls)
    found = {d["address"] for d in gc["nw_sweep"]["acme"]["discovered"]}
    assert "10.9.3.7" in found and "10.9.3.8" not in found


def test_sweep_skips_space_the_directed_scan_covers(monkeypatch, tmp_path):
    _client, hub = _build(monkeypatch, tmp_path)

    async def prefixes(_hub, _tid):
        return ["10.9.0.0/22", "10.9.0.0/24", "10.9.1.0/24"]  # leaves: .0 and .1
    monkeypatch.setattr(access_mod, "fetch_tenant_prefixes", prefixes)
    monkeypatch.setattr(access_mod, "tenant_prefix_snapshot_available", lambda *_args: True)
    gc = hub.state.system_state["global_config"]
    gc["nw_scan"] = {"subnets": ["10.9.2.0/24"]}                 # saved scan subnet
    gc["nw_seen_hosts"] = {"acme": {"10.9.3.9": {"address": "10.9.3.9", "last_seen": time.time()}}}

    async def rr(spoke_id, cmd, data, timeout=30.0):
        hub.calls.append((spoke_id, cmd, data))
        if cmd == "NW_PING_SWEEP":
            return {"payload": {"data": {"status": "SUCCESS", "alive": [
                t for t in data["targets"] if t == "10.9.3.7"]}}}
        return {"payload": {"data": {"status": "SUCCESS", "reachable": [
            {"address": t, "reachable": True} for t in data.get("targets") or []]}}}
    hub.request_response = rr
    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant",
                 "get_cppm_spoke_for_tenant"):
        setattr(hub, name, lambda *_a, **_k: None)

    async def run():
        await hub.run_nw_sweep_step("acme", force=True)  # gateway pass
        hub.calls.clear()
        await hub.run_nw_sweep_step("acme", force=True)  # host sweep
    asyncio.run(run())
    pinged = next(d for _s, c, d in hub.calls if c == "NW_PING_SWEEP")["targets"]
    assert pinged and all(t.startswith("10.9.3.") for t in pinged)
    assert "10.9.3.9" not in pinged

    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = _client.get("/api/nw/sweep?tenant=acme", cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["found"] == 1 and body["running"] is False and "discovered" not in body
    # Progress is saved by address, so a restart resumes after the last host swept.
    assert body["health"] == "stopped" and body["last_ip"] == "10.9.3.254"


def test_sweep_pings_8192_hosts_per_tick_in_spoke_sized_chunks(monkeypatch, tmp_path):
    _client, hub = _build(monkeypatch, tmp_path)

    async def prefixes(_hub, _tid):
        return ["10.9.0.0/16", "10.9.255.0/24"]
    monkeypatch.setattr(access_mod, "fetch_tenant_prefixes", prefixes)

    async def rr(spoke_id, cmd, data, timeout=30.0):
        hub.calls.append((spoke_id, cmd, data))
        if cmd == "NW_PING_SWEEP":
            return {"payload": {"data": {"status": "SUCCESS", "alive": [
                t for t in data["targets"] if t == "10.9.20.5"]}}}
        return {"payload": {"data": {"status": "SUCCESS", "reachable": []}}}
    hub.request_response = rr
    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant",
                 "get_cppm_spoke_for_tenant"):
        setattr(hub, name, lambda *_a, **_k: None)
    gc = hub.state.system_state["global_config"]
    gc["nw_gw_sweep"] = {"acme": {"cursor": 0, "cycle_done_at": time.time()}}  # gateway pass done

    asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    pings = [d["targets"] for _s, c, d in hub.calls if c == "NW_PING_SWEEP"]
    assert [len(p) for p in pings] == [2048, 2048, 2048, 2048]
    assert pings[0][0] == "10.9.0.1" and pings[-1][-1] == "10.9.32.0"
    probe = next(d for _s, c, d in hub.calls if c == "NW_SCAN")
    assert probe["targets"] == ["10.9.20.5"]
    assert gc["nw_sweep"]["acme"]["last_ip"] == "10.9.32.0"


def _sweep_hub(monkeypatch, tmp_path, alive, gateway_done=True,
               scan_reply=None, prefix_list=("10.9.0.0/16", "10.9.255.0/24")):
    """A hub with tenant acme's /16 supernet; NW_PING_SWEEP answers with ``alive(targets)``."""
    _client, hub = _build(monkeypatch, tmp_path)
    scan_reply = scan_reply or {"status": "SUCCESS", "reachable": []}

    async def prefixes(_hub, _tid):
        return list(prefix_list)
    monkeypatch.setattr(access_mod, "fetch_tenant_prefixes", prefixes)
    monkeypatch.setattr(access_mod, "tenant_prefix_snapshot_available", lambda *_args: True)

    async def rr(spoke_id, cmd, data, timeout=30.0):
        hub.calls.append((spoke_id, cmd, data))
        if cmd == "NW_PING_SWEEP":
            return {"payload": {"data": {"status": "SUCCESS", "alive": alive(data["targets"])}}}
        return {"payload": {"data": scan_reply}}
    hub.request_response = rr
    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant",
                 "get_cppm_spoke_for_tenant"):
        setattr(hub, name, lambda *_a, **_k: None)
    gc = hub.state.system_state["global_config"]
    if gateway_done:
        gc["nw_gw_sweep"] = {"acme": {"cursor": 0, "cycle_done_at": time.time()}}
    return hub, gc


def test_excluded_subnet_never_reaches_gateway_or_host_sweep(monkeypatch, tmp_path):
    """A saved exclusion applies before contact and to cached and unsolicited replies."""
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: ["10.9.1.1"], gateway_done=False)
    gc["nw_tenant_cfg"] = {"ACME": {"scan": {"exclusions": [{"cidr": "10.9.1.0/24"}]}}}
    gc["nw_sweep"] = {"acme": {"discovered": [{"address": "10.9.1.1"}]}}
    assert asyncio.run(hub.run_nw_sweep_step("acme", force=True))["added"] == 0
    assert asyncio.run(hub.run_nw_sweep_step("acme", force=True))["status"] == "ok"
    assert not gc["nw_sweep"]["acme"]["discovered"]
    assert not any(cmd == "NW_SCAN" for _, cmd, _ in hub.calls)
    sent = [ip for _, cmd, data in hub.calls if cmd == "NW_PING_SWEEP" for ip in data["targets"]]
    assert "10.9.2.1" in sent and not any(ip.startswith("10.9.1.") for ip in sent)


def test_gateway_never_allocates_partial_exclusions(monkeypatch, tmp_path):
    """A gateway outside a denied subrange must not allocate the containing /24."""
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: ["10.9.1.1"],
                         gateway_done=False, prefix_list=("10.9.0.0/22", "10.9.0.0/24"))
    gc["nw_tenant_cfg"] = {"acme": {"scan": {"exclusions": [{"cidr": "10.9.1.128/25"}]}}}
    result = asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert result["added"] == 0
    assert not any(cmd == "NETBOX_ALLOCATE_PREFIX" for _, cmd, _ in hub.calls)


def test_gateway_rejects_foreign_nested_prefix(monkeypatch, tmp_path):
    """The host ownership decision also applies to the whole allocated prefix."""
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: ["10.9.1.1"],
                         gateway_done=False, prefix_list=("10.9.0.0/22", "10.9.0.0/24"))
    async def networks(_hub, require_complete=False):
        return {"acme": [ipaddress.ip_network("10.9.0.0/22")],
                "other": [ipaddress.ip_network("10.9.1.128/25")]}
    monkeypatch.setattr(access_mod, "_tenant_networks", networks)
    result = asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert result["added"] == 0
    assert not any(cmd == "NETBOX_ALLOCATE_PREFIX" for _, cmd, _ in hub.calls)


def test_gateway_defers_allocation_when_prefix_ownership_is_unknown(monkeypatch, tmp_path):
    """A missing foreign ownership snapshot must not authorize a /24."""
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: ["10.9.1.1"],
                         gateway_done=False, prefix_list=("10.9.0.0/22", "10.9.0.0/24"))
    monkeypatch.setattr(access_mod, "tenant_prefix_snapshot_available", lambda *_args: False)
    result = asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert result["status"] == "error"
    assert "ownership unavailable" in result["reason"]
    assert gc["nw_gw_sweep"]["acme"]["cursor"] == 0
    assert not any(cmd in {"NW_PING_SWEEP", "NETBOX_ALLOCATE_PREFIX"} for _, cmd, _ in hub.calls)


def test_gateway_ignores_unsolicited_foreign_ping_reply(monkeypatch, tmp_path):
    """A spoke cannot turn a filtered gateway into an allocation via its reply."""
    hub, _gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: ["10.9.1.1"],
                          gateway_done=False, prefix_list=("10.9.0.0/22", "10.9.0.0/24"))

    async def networks(_hub, require_complete=False):
        return {"acme": [ipaddress.ip_network("10.9.0.0/22")],
                "other": [ipaddress.ip_network("10.9.1.0/24")]}

    monkeypatch.setattr(access_mod, "_tenant_networks", networks)
    result = asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert result["added"] == 0
    assert not any(cmd == "NETBOX_ALLOCATE_PREFIX" for _, cmd, _ in hub.calls)


def test_gateway_defers_if_ownership_becomes_unknown_after_ping(monkeypatch, tmp_path):
    """A snapshot invalidated during a ping cannot authorize allocation."""
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: ["10.9.1.1"],
                         gateway_done=False, prefix_list=("10.9.0.0/22", "10.9.0.0/24"))
    calls = 0

    async def networks(_hub, require_complete=False):
        nonlocal calls
        if require_complete:
            calls += 1
            if calls > 1:
                raise access_mod.PrefixSnapshotUnavailable("invalidated")
        return {"acme": [ipaddress.ip_network("10.9.0.0/22")]}

    monkeypatch.setattr(access_mod, "_tenant_networks", networks)
    result = asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert result["status"] == "error"
    assert gc["nw_gw_sweep"]["acme"]["cursor"] == 0
    assert any(cmd == "NW_PING_SWEEP" for _, cmd, _ in hub.calls)
    assert not any(cmd == "NETBOX_ALLOCATE_PREFIX" for _, cmd, _ in hub.calls)


def test_gateway_all_answered_guard_uses_original_batch_size(monkeypatch, tmp_path):
    """A wide sweep remains guarded when exclusions leave fewer than 32 blocks."""
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: targets,
                         gateway_done=False, prefix_list=("10.9.0.0/16",))
    gc["nw_tenant_cfg"] = {"acme": {"scan": {"exclusions": [
        {"cidr": "10.9.0.0/17"}, {"cidr": "10.9.128.0/18"},
        {"cidr": "10.9.192.0/19"}, {"cidr": "10.9.224.0/20"}]}}}
    result = asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert result["added"] == 0
    assert "ignored as not real" in gc["nw_gw_sweep"]["acme"]["last_error"]
    assert not any(cmd == "NETBOX_ALLOCATE_PREFIX" for _, cmd, _ in hub.calls)


def test_sweep_probes_at_most_1024_responders_and_resumes_after_the_last(monkeypatch, tmp_path):
    # Every address answers (a proxy-ARP network), in reverse order.
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: list(reversed(targets)))
    asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    probe = next(d for _s, c, d in hub.calls if c == "NW_SCAN")
    assert len(probe["targets"]) == 1024
    assert probe["targets"][0] == "10.9.0.1" and probe["targets"][-1] == "10.9.4.0"
    assert gc["nw_sweep"]["acme"]["last_ip"] == "10.9.4.0"


def test_sweep_records_a_gateway_pass_tick_and_a_bad_saved_position(monkeypatch, tmp_path):
    # The gateway pass is still running: the host sweep says so instead of going stale.
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: [], gateway_done=False)
    asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert gc["nw_sweep"]["acme"]["last_status"] == "gateway"
    # A failure before the ping (here a corrupt saved address) is recorded as an error.
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: [])
    gc.setdefault("nw_sweep", {})["acme"] = {"last_ip": "not-an-ip"}
    asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert gc["nw_sweep"]["acme"]["last_status"] == "error"


def test_sweep_retries_a_batch_whose_scan_failed(monkeypatch, tmp_path):
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: targets[:1],
                         scan_reply={"status": "ERROR", "message": "spoke busy"})
    gc.setdefault("nw_sweep", {})["acme"] = {"last_ip": "10.9.0.9"}
    asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    st = gc["nw_sweep"]["acme"]
    assert st["last_status"] == "error" and "spoke busy" in st["last_error"]
    assert st["last_ip"] == "10.9.0.9"           # not advanced: the batch is retried


def test_sweep_reports_missing_prefixes_as_an_error_not_idle(monkeypatch, tmp_path):
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: [], prefix_list=())
    asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert gc["nw_sweep"]["acme"]["last_status"] == "error"


def test_sweep_of_a_tenant_without_a_netbox_mapping_is_idle_not_an_error(monkeypatch, tmp_path):
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: [], prefix_list=())
    monkeypatch.setattr(access_mod, "netbox_tenant_scope", lambda _hub, _tid: {})
    asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert gc["nw_sweep"]["acme"]["last_status"] == "no-supernets"


def test_sweep_stops_and_reports_a_failed_gateway_ping(monkeypatch, tmp_path):
    # The first ping (the gateway pass) fails; later host pings would answer.
    pings = []

    def ping_fails(targets):
        pings.append(targets)
        if len(pings) == 1:
            raise RuntimeError("spoke busy")
        return targets[:1]
    hub, gc = _sweep_hub(monkeypatch, tmp_path, ping_fails, gateway_done=False)
    asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert gc["nw_sweep"]["acme"]["last_status"] == "error"
    assert not [c for _s, c, _d in hub.calls if c == "NW_SCAN"]   # no host batch ran


def test_reenabled_sweep_waits_for_its_first_tick_instead_of_stalled(monkeypatch, tmp_path):
    _client, hub = _build(monkeypatch, tmp_path)
    gc = hub.state.system_state["global_config"]
    gc["nw_sweep"] = {"acme": {"last_status": "ok", "last_run_at": time.time() - 86400}}
    tok = _mint(hub, "admin", tenants=[], admin=True)
    r = _client.post("/api/nw/sweep", json={"tenant": "acme", "enabled": True},
                     cookies={"lm_session": tok})
    assert r.status_code == 200, r.text
    body = _client.get("/api/nw/sweep?tenant=acme", cookies={"lm_session": tok}).json()
    assert body["health"] == "waiting"


def test_enabled_sweep_the_loop_never_reaches_turns_stalled(monkeypatch, tmp_path):
    _client, hub = _build(monkeypatch, tmp_path)
    gc = hub.state.system_state["global_config"]
    gc["nw_tenant_cfg"] = {"acme": {"sweep": {"enabled": True}}}
    tok = _mint(hub, "admin", tenants=[], admin=True)

    def health():
        return _client.get("/api/nw/sweep?tenant=acme", cookies={"lm_session": tok}).json()["health"]
    assert health() == "waiting"
    # Two hours on and the loop still has not ticked it.
    gc["nw_sweep"]["acme"]["waiting_since"] -= 7200
    assert health() == "stalled"


def test_scheduled_scan_resumes_leaf_hosts_cut_off_by_the_cap(monkeypatch, tmp_path):
    _client, hub = _build(monkeypatch, tmp_path)
    from routes import nw as nw_routes
    monkeypatch.setattr(nw_routes, "_NW_SCAN_MAX_TOTAL", 4)

    async def prefixes(_hub, _tid):
        return ["10.0.0.0/29"]                       # hosts .1 - .6
    monkeypatch.setattr(access_mod, "fetch_tenant_prefixes", prefixes)

    async def rr(spoke_id, cmd, data, timeout=30.0):
        hub.calls.append((spoke_id, cmd, data))
        if cmd == "NW_SCAN":
            return {"payload": {"data": {"status": "SUCCESS", "reachable": []}}}
        return {"payload": {"data": {"status": "SUCCESS", "alive": []}}}
    hub.request_response = rr
    for name in ("get_dns_spoke_for_tenant", "get_dhcp_spoke_for_tenant",
                 "get_cppm_spoke_for_tenant"):
        setattr(hub, name, lambda *_a, **_k: None)
    hub.get_spoke_by_type = lambda t: "ipam-spoke" if t == "ipam" else "nw-acme"

    def scanned():
        hub.calls.clear()
        asyncio.run(hub.run_nw_scheduled_scan("acme"))
        return next(d for _s, c, d in hub.calls if c == "NW_SCAN")["targets"]
    assert scanned() == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
    # The next scan starts with the two hosts the cap left out.
    assert scanned() == ["10.0.0.5", "10.0.0.6", "10.0.0.1", "10.0.0.2"]


def test_sweep_reports_a_gateway_pass_that_raises(monkeypatch, tmp_path):
    from routes import nw as nw_routes
    hub, gc = _sweep_hub(monkeypatch, tmp_path, lambda targets: targets, gateway_done=False)

    def corrupt_cursor(*_a, **_k):
        raise ValueError("bad gateway cursor")
    monkeypatch.setattr(nw_routes, "gateway_take", corrupt_cursor)
    asyncio.run(hub.run_nw_sweep_step("acme", force=True))
    assert gc["nw_sweep"]["acme"]["last_status"] == "error"
    assert "bad gateway cursor" in gc["nw_sweep"]["acme"]["last_error"]
