"""Warm-cache regression tests for ``/api/console/ports`` (``routes/console.py``).

Pre-fix, the console port list fetched CONSOLE_LIST_PORTS live from each spoke
every request with NO hub-side cache. So while a console host rebooted (spoke
disconnected) — or right after a hub restart, before the spoke re-answered — the
page blanked: the device names/aliases/fingerprint the spoke had persisted were
invisible until it reconnected.

The route now mirrors the pxmx/netbox warm cache: every successful live fetch
persists the raw per-spoke port list (keyed by spoke_id) via ``hub.warm_set``; a
spoke-down / failed fetch serves the last-known list marked ``stale`` instead of
dropping the console. Fully DISCONNECTED spokes (not in the live list) that still
have a cached list are surfaced stale too. These lock in:

* a live fetch persists the raw port list under the spoke_id key;
* a spoke-down with a warm snapshot serves it stale (no error) — names survive;
* a fully-disconnected spoke's cached ports still appear (hub-reboot warm start);
* a spoke-down with NO snapshot falls back to the error map (unchanged).
"""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import access
from routes import console


# ── Fakes ────────────────────────────────────────────────────────────────────

class _State:
    def __init__(self, tenants=None, names=None):
        self._tenants = tenants or {}
        self._names = names or {}

    def get_spoke_tenant(self, sid):
        return self._tenants.get(sid, "")

    def get_module_name(self, sid):
        return self._names.get(sid, sid)


class _Hub:
    """Minimal hub: in-memory warm cache + canned CONSOLE_LIST_PORTS replies."""

    def __init__(self, ports_by_spoke=None, connected=None, fail=None):
        self.state = _State(names={s: s for s in (connected or [])})
        self._ports = ports_by_spoke or {}
        self._connected = list(connected or [])
        self._fail = set(fail or [])
        self.warm_cache = {}                 # {ns: {key: {"data": ...}}}
        self._console_creds_seeded = set(self._connected)  # skip cred seeding
        self._rr_calls = []                  # CONSOLE_LIST_PORTS live-poll audit
        self._scheduled = []                 # background-refresh schedule audit

    # warm cache surface (mirrors WarmCacheMixin)
    def warm_get(self, namespace, key="_"):
        entry = self.warm_cache.get(namespace, {}).get(str(key))
        return entry.get("data") if isinstance(entry, dict) else None

    def warm_fetched_at(self, namespace, key="_"):
        entry = self.warm_cache.get(namespace, {}).get(str(key))
        ts = entry.get("fetched_at") if isinstance(entry, dict) else None
        return ts if isinstance(ts, (int, float)) else None

    async def warm_set(self, namespace, key, data):
        import time as _t
        self.warm_cache.setdefault(namespace, {})[str(key)] = {
            "data": data, "fetched_at": _t.time()}

    def schedule_console_ports_refresh(self, sids):
        self._scheduled.extend(sids)

    def get_all_spokes_by_type(self, kind):
        return list(self._connected) if kind == "console" else []

    async def request_response(self, sid, cmd, payload, timeout=15.0,
                               signing_secret=None):
        self._rr_calls.append((sid, cmd))
        if sid in self._fail:
            raise RuntimeError(f"{sid} unreachable")
        return {"payload": {"data": {"status": "SUCCESS",
                                     "ports": self._ports.get(sid, [])}}}


class _FakeAccess:
    """Neutral access shim: filter off, nothing shared, admin sees all."""

    ADMIN_TENANT_ID = "default"
    _GROUP_MEMBERS = {}
    same_tenant = staticmethod(access.same_tenant)

    @staticmethod
    def _norm_tenant_id(t):
        return "" if t is None else str(t).strip().casefold()

    @staticmethod
    def filter_enabled(hub, module):
        return False

    @staticmethod
    def tenant_is_shared(t):
        return False

    @staticmethod
    def spoke_visible_to_session(sess, eff):
        return True

    @staticmethod
    async def resolve_prefixes_for_tenant(hub, scope):
        return []

    @staticmethod
    def shared_slice_prefixes(hub, tenant_id, prefixes, module=""):
        return prefixes

    @staticmethod
    def tenant_shared_access(hub, tenant_id):
        return (getattr(hub, "shared_access", None) or {}).get(tenant_id, "auto")

    @staticmethod
    def filter_record_by_prefixes(record, prefixes, fields):
        return record


def _ctx():
    return SimpleNamespace(
        _session_user=lambda request: {"user": {"tenant_id": ""}},
        _is_admin=lambda sess: True,
        _has_console_write_access=lambda *a, **k: True,
        _has_console_access=lambda *a, **k: True,
        _resolve_tenant=lambda request, explicit=None: None,
    )


@pytest.fixture(autouse=True)
def _stub_access(monkeypatch, tmp_path):
    monkeypatch.setattr(console, "access", _FakeAccess)
    def guard_for(hub):
        if not hasattr(hub, "_console_dpa_guard"):
            hub._console_dpa_guard = console.console_dpa_guard.ConsoleDpaGuard(
                tmp_path / str(id(hub)) / "owners.json")
        return hub._console_dpa_guard
    monkeypatch.setattr(console.console_dpa_guard, "guard_for", guard_for)


def _build(hub):
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, _ctx())
    return TestClient(app)


def _port(pid, alias="", hostname=""):
    return {"port_id": pid, "device": f"/dev/{pid}", "alias": alias,
            "probe": {"identity": {"hostname": hostname}}}


def test_console_diagnostics_admin_scope():
    """Diagnostics remains available to an unscoped administrator."""
    hub = _Hub()
    hub.state.system_state = {"global_config": {}}
    response = _build(hub).get("/api/console/diagnostics")
    assert response.status_code == 200
    assert response.json()["consoles"] == []


@pytest.mark.parametrize("reply", [
    "error", "missing", "malformed", "duplicate", "bad-envelope", "bad-tenant", "spoke-error",
    "outer-error", "payload-error",
])
@pytest.mark.parametrize(("path", "command"), [
    ("/api/console/settings", "CONSOLE_SET_ALIAS"), ("/api/console/open", "CONSOLE_OPEN"),
])
def test_port_action_never_inherits_owner_when_port_lookup_fails(monkeypatch, reply, path, command):
    """A missing live port must not fall back to the console's tenant."""
    monkeypatch.setattr(_FakeAccess, "spoke_visible_to_session",
                        staticmethod(lambda sess, tenant: tenant == "tenant-a"))
    hub = _Hub(connected=["con-1"])
    hub.state._tenants["con-1"] = "tenant-a"

    async def request_response(sid, cmd, payload, timeout=15.0):
        hub._rr_calls.append((sid, cmd))
        if cmd == "CONSOLE_LIST_PORTS":
            if reply == "error":
                raise TimeoutError("console unavailable")
            if reply == "bad-envelope":
                return {"payload": []}
            if reply == "spoke-error":
                return {"status": "ERROR", "ports": [{"port_id": "p1"}]}
            if reply == "outer-error":
                return {"status": "ERROR", "payload": {"data": {"ports": [{"port_id": "p1"}]}}}
            if reply == "payload-error":
                return {"payload": {"status": "ERROR", "data": {"ports": [{"port_id": "p1"}]}}}
            ports = {"missing": [], "malformed": "invalid",
                     "duplicate": [{"port_id": "p1"}, {"port_id": "p1", "tenant_id": "tenant-b"}],
                     "bad-tenant": [{"port_id": "p1", "tenant_id": False}]}
            return {"ports": ports[reply]}
        return {"status": "SUCCESS"}

    hub.request_response = request_response
    hub.register_console_session = lambda *args: None
    hub.unregister_console_session = lambda *args: None
    app = FastAPI()
    app.state.hub = hub
    ctx = _ctx()
    ctx._is_admin = lambda sess: False
    ctx._session_user = lambda request: {"user": {"tenant_id": "tenant-a"}}
    console.register(app, hub, ctx)
    response = TestClient(app).post(path, json={
        "spoke_id": "con-1", "port_id": "p1", "alias": "test",
    })
    assert response.status_code in (404, 502, 503)
    assert ("con-1", command) not in hub._rr_calls


@pytest.mark.parametrize(("override", "expected"), [("", 200), ("tenant-b", 403)])
@pytest.mark.parametrize(("path", "command"), [
    ("/api/console/settings", "CONSOLE_SET_ALIAS"), ("/api/console/open", "CONSOLE_OPEN"),
])
def test_port_action_uses_live_tenant_override(monkeypatch, override, expected, path, command):
    """Only a live unassigned port may inherit its console's tenant."""
    monkeypatch.setattr(_FakeAccess, "spoke_visible_to_session",
                        staticmethod(lambda sess, tenant: tenant == "tenant-a"))
    hub = _Hub(connected=["con-1"], ports_by_spoke={
        "con-1": [{"port_id": "p1", "tenant_id": override}],
    })
    hub.state._tenants["con-1"] = "tenant-a"
    hub.register_console_session = lambda *args: None
    hub.unregister_console_session = lambda *args: None
    app = FastAPI()
    app.state.hub = hub
    ctx = _ctx()
    ctx._is_admin = lambda sess: False
    ctx._session_user = lambda request: {"user": {"tenant_id": "tenant-a"}}
    console.register(app, hub, ctx)
    response = TestClient(app).post(path, json={
        "spoke_id": "con-1", "port_id": "p1", "alias": "test",
    })
    assert response.status_code == expected
    assert (("con-1", command) in hub._rr_calls) == (expected == 200)


# ── Tests ────────────────────────────────────────────────────────────────────

def test_live_fetch_persists_to_warm_cache():
    hub = _Hub(connected=["con-1"],
               ports_by_spoke={"con-1": [_port("ttyUSB0", "core-sw", "core-sw01")]})
    c = _build(hub)
    r = c.get("/api/console/ports")
    assert r.status_code == 200
    body = r.json()
    assert len(body["ports"]) == 1
    assert body["ports"][0]["alias"] == "core-sw"
    assert body["ports"][0].get("stale") is not True
    # raw list persisted under the spoke_id key
    assert hub.warm_get("console_ports", "con-1") == [
        _port("ttyUSB0", "core-sw", "core-sw01")]


def test_spoke_down_serves_warm_snapshot_stale():
    """Spoke disconnected mid-life, but a prior fetch left a snapshot → serve it
    stale instead of blanking the console (names survive)."""
    hub = _Hub(connected=["con-1"], fail=["con-1"])
    hub.warm_cache["console_ports"] = {
        "con-1": {"data": [_port("ttyUSB0", "carried-over", "sw01")]}}
    c = _build(hub)
    r = c.get("/api/console/ports")
    assert r.status_code == 200
    body = r.json()
    assert len(body["ports"]) == 1
    assert body["ports"][0]["alias"] == "carried-over"
    assert body["ports"][0]["stale"] is True
    assert "con-1" in body["stale_spokes"]
    assert body["errors"] == {}          # cached → not an error


def test_disconnected_spoke_cached_ports_warm_start():
    """Hub reboot while the console host is also down: the spoke isn't in the
    live list at all, but its cached ports still surface (stale)."""
    hub = _Hub(connected=[])             # nothing connected
    hub.state = _State(names={"con-9": "rack-console"})
    hub.warm_cache["console_ports"] = {
        "con-9": {"data": [_port("ttyUSB0", "edge", "edge01")]}}
    c = _build(hub)
    r = c.get("/api/console/ports")
    assert r.status_code == 200
    body = r.json()
    assert len(body["ports"]) == 1
    assert body["ports"][0]["stale"] is True
    assert "con-9" in body["consoles"]
    assert "con-9" in body["stale_spokes"]


def test_admin_gets_every_connected_console_for_dpa():
    """A console server with no visible port (no ports at all here) must still
    be listed by name so an admin can enable DPA on it."""
    hub = _Hub(connected=["con-1", "con-3"],
               ports_by_spoke={"con-1": [_port("ttyUSB0", "sw", "sw01")]})
    hub.state = _State(names={"con-1": "mipbe-con01", "con-3": "mipbe-con03"})
    body = _build(hub).get("/api/console/ports").json()
    assert body["dpa_consoles"] == [{"spoke_id": "con-1", "name": "mipbe-con01"},
                                    {"spoke_id": "con-3", "name": "mipbe-con03"}]


def test_nonadmin_gets_no_dpa_console_list(monkeypatch):
    hub = _Hub(connected=["con-1"], ports_by_spoke={"con-1": [_port("ttyUSB0")]})
    ctx = _ctx()
    ctx._is_admin = lambda sess: False
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, ctx)
    body = TestClient(app).get("/api/console/ports").json()
    assert "dpa_consoles" not in body


def test_spoke_down_no_cache_falls_back_to_error():
    hub = _Hub(connected=["con-1"], fail=["con-1"])
    c = _build(hub)
    r = c.get("/api/console/ports")
    assert r.status_code == 200
    body = r.json()
    assert body["ports"] == []
    assert "con-1" in body["errors"]
    assert body["stale_spokes"] == []


def test_fresh_cache_served_without_live_poll():
    """The core of the caching change: a connected spoke whose warm entry is
    FRESH (refreshed by the background loop) is served straight from RAM — the
    request path must NOT live-poll CONSOLE_LIST_PORTS, and the ports are not
    stale."""
    import time as _t
    hub = _Hub(connected=["con-1"])
    hub.warm_cache["console_ports"] = {
        "con-1": {"data": [_port("ttyUSB0", "cached-live", "sw01")],
                  "fetched_at": _t.time()}}                # fresh
    c = _build(hub)
    r = c.get("/api/console/ports")
    assert r.status_code == 200
    body = r.json()
    assert len(body["ports"]) == 1
    assert body["ports"][0]["alias"] == "cached-live"
    assert body["ports"][0].get("stale") is not True
    assert body["stale_spokes"] == []
    assert hub._rr_calls == []              # served from cache — no live poll
    assert hub._scheduled == []             # fresh — no background refresh needed


def test_aging_cache_served_and_refreshed_in_background():
    """An entry older than the stale window is still served instantly (marked
    stale) and a background refresh is scheduled — never a blocking live poll on
    the request path."""
    import time as _t
    hub = _Hub(connected=["con-1"])
    hub.warm_cache["console_ports"] = {
        "con-1": {"data": [_port("ttyUSB0", "aging", "sw01")],
                  "fetched_at": _t.time() - 999}}          # well past stale window
    c = _build(hub)
    r = c.get("/api/console/ports")
    assert r.status_code == 200
    body = r.json()
    assert len(body["ports"]) == 1
    assert body["ports"][0]["stale"] is True
    assert "con-1" in body["stale_spokes"]
    assert hub._rr_calls == []              # still no blocking live poll
    assert "con-1" in hub._scheduled        # refreshed in the background instead


def test_tenant_view_omits_other_tenants_stale_and_failing_servers():
    """Under ?tenant=dxp, another tenant's offline/failing console servers must
    not be named in stale_spokes/errors (their ports are already hidden)."""
    import time as _t
    hub = _Hub(connected=["con-dxp", "con-ra", "con-ra-down"], fail=["con-ra-down"])
    hub.state = _State(tenants={"con-dxp": "dxp", "con-ra": "ra", "con-ra-down": "ra"})
    old = _t.time() - 999
    hub.warm_cache["console_ports"] = {
        "con-dxp": {"data": [_port("ttyUSB0", "dxp-sw")], "fetched_at": old},
        "con-ra": {"data": [_port("ttyUSB0", "ra-sw")], "fetched_at": old}}
    ctx = _ctx()
    ctx._resolve_tenant = lambda request, explicit=None: explicit
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, ctx)
    body = TestClient(app).get("/api/console/ports?tenant=dxp").json()
    assert [p["alias"] for p in body["ports"]] == ["dxp-sw"]
    assert body["stale_spokes"] == ["con-dxp"]
    assert body["errors"] == {}


class _SharedMaskAccess(_FakeAccess):
    """Console subnet filter on; every shared device IP is in every tenant's
    prefixes, so only the own-console rule can hide a shared port."""

    @staticmethod
    def filter_enabled(hub, module):
        return True

    @staticmethod
    def tenant_is_shared(t):
        return t == "shared"

    @staticmethod
    async def resolve_prefixes_for_tenant(hub, scope):
        return ["172.21.0.0/16"]


def test_tenant_with_own_console_gets_no_shared_ports(monkeypatch):
    """Shared is only shared, not a mix: a tenant with its own console agent
    sees only its own ports, never shared ports routed to it by device IP; a
    tenant without one still gets the shared ports its prefixes cover."""
    monkeypatch.setattr(console, "access", _SharedMaskAccess)
    shared_port = _port("ttyUSB0", "core-sw", "core-sw")
    shared_port["probe"]["identity"]["ip"] = "172.21.4.10"
    hub = _Hub(connected=["con-shared", "con-dxp"],
               ports_by_spoke={"con-shared": [shared_port],
                               "con-dxp": [_port("ttyUSB1", "dxp-sw", "dxp-sw")]})
    hub.state = _State(tenants={"con-shared": "shared", "con-dxp": "dxp"})
    ctx = _ctx()
    ctx._resolve_tenant = lambda request, explicit=None: explicit
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, ctx)
    c = TestClient(app)

    dxp = c.get("/api/console/ports?tenant=dxp").json()
    assert [(p["spoke_id"], p["port_id"]) for p in dxp["ports"]] == [("con-dxp", "ttyUSB1")]

    ra = c.get("/api/console/ports?tenant=ra").json()
    assert [(p["spoke_id"], p["port_id"]) for p in ra["ports"]] == [("con-shared", "ttyUSB0")]


def test_console_shared_ports_follow_shared_access_mode(monkeypatch):
    """The tenant's "Access to shared tenant" mode governs shared console
    ports like every other module: ``deny`` hides them from a tenant with no
    console of its own, ``allow`` keeps them for a tenant that has one."""
    monkeypatch.setattr(console, "access", _SharedMaskAccess)
    shared_port = _port("ttyUSB0", "core-sw", "core-sw")
    shared_port["probe"]["identity"]["ip"] = "172.21.4.10"
    hub = _Hub(connected=["con-shared", "con-dxp"],
               ports_by_spoke={"con-shared": [shared_port],
                               "con-dxp": [_port("ttyUSB1", "dxp-sw", "dxp-sw")]})
    hub.state = _State(tenants={"con-shared": "shared", "con-dxp": "dxp"})
    hub.shared_access = {"dxp": "allow", "ra": "deny"}
    ctx = _ctx()
    ctx._resolve_tenant = lambda request, explicit=None: explicit
    app = FastAPI()
    app.state.hub = hub
    console.register(app, hub, ctx)
    c = TestClient(app)

    dxp = c.get("/api/console/ports?tenant=dxp").json()
    assert sorted((p["spoke_id"], p["port_id"]) for p in dxp["ports"]) == [
        ("con-dxp", "ttyUSB1"), ("con-shared", "ttyUSB0")]

    ra = c.get("/api/console/ports?tenant=ra").json()
    assert ra["ports"] == []
