"""CS module → L1 Switches (Virtual Switch Board): the per-tenant
"Configure L1 Switches" gate and the nw-spoke relay routes.

Three levels:
- Store: ``_DEFAULT_HUB_CONFIG`` seeds ``configure_l1_switches="off"`` and the
  toggle's GET-merge-set-PUT persists per tenant (real SimulationsStore).
- Routes: gate 403s, write-scope 403s, body validation 400s (2+ unique ports,
  svlan_start int >= 1, no ISL, tap not colliding), device resolution (id /
  name, L1 default, foreign 403, shared allowed, unknown 404, unassigned never
  visible), spoke resolution (record spoke, tenant resolver, 503 when none),
  and the relay itself (SUCCESS passthrough, ERROR -> 502, unknown command ->
  a clear "update the nw spoke" message, timeout -> 504, transport -> 502).
- WebUI wiring + syntax: the main.js submenu / nav filter / refresh hooks, the
  index.html module tag, the sim-views.js dispatcher + Setup card + SIM_ROUTES
  entries, the l1-switches.js module registration + guards, and ``node
  --check`` / a module import on every changed JS file.
"""
import asyncio
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from messaging.control_plane import _KEEPALIVE_CMDS  # noqa: E402
from simulations.routes import register_simulations_routes  # noqa: E402
from simulations.store import SimulationsStore, _DEFAULT_HUB_CONFIG  # noqa: E402
from webui_src import WEBUI  # noqa: E402

NODE = shutil.which("node")
SRC = Path(__file__).resolve().parents[1] / "src"
VIEW = WEBUI / "js" / "views" / "l1-switches.js"


# ── Store level ───────────────────────────────────────────────────────────────

async def test_default_hub_config_seeds_l1_gate_off(tmp_path):
    """A fresh tenant's hub-config seeds the gate off (default False)."""
    s = SimulationsStore(str(tmp_path))
    hc = await s.get_hub_config("new-tenant")
    assert _DEFAULT_HUB_CONFIG["configure_l1_switches"] == "off"
    assert hc["hub_config"]["configure_l1_switches"] == "off"


async def test_l1_gate_toggles_and_persists_per_tenant(tmp_path):
    """The GET-merge-set-PUT shape persists the gate; one tenant's gate never
    bleeds into another's (the store is keyed by tenant)."""
    s = SimulationsStore(str(tmp_path))
    hc = await s.get_hub_config("t1")
    cfg = dict(hc["hub_config"])
    cfg["configure_l1_switches"] = "on"
    await s.set_hub_config("t1", hc["hub_config_enabled"], cfg)
    # Stored wins; a reload from the same dir sees it (persistence).
    s2 = SimulationsStore(str(tmp_path))
    assert (await s2.get_hub_config("t1"))["hub_config"]["configure_l1_switches"] == "on"
    # tenantB never written — still the default, not t1's "on".
    assert (await s2.get_hub_config("tB"))["hub_config"]["configure_l1_switches"] == "off"
    # Reset restores the factory default.
    r = await s2.reset_hub_config("t1")
    assert r["hub_config"]["configure_l1_switches"] == "off"


# ── Route fixtures ────────────────────────────────────────────────────────────

class _FakeStore:
    """Dict-backed stand-in for SimulationsStore. The real store is lock-bound
    to one event loop, which TestClient's portal does not share across
    instances; the store's own semantics are covered by the async tests above
    and test_simulations_store_defaults.py. Same read/merge/write shape."""

    def __init__(self):
        self._hc = {}  # tenant -> (hub_config_enabled, cfg)

    async def get_hub_config(self, tenant_id):
        enabled, cfg = self._hc.get(tenant_id, (False, {}))
        merged = dict(_DEFAULT_HUB_CONFIG)
        merged.update(cfg)
        return {"hub_config_enabled": enabled, "hub_config": merged}

    async def set_hub_config(self, tenant_id, enabled, hub_config):
        self._hc[tenant_id] = (bool(enabled), dict(hub_config))


class _State:
    def __init__(self, nw_devices):
        self.system_state = {
            "global_config": {"nw_devices": list(nw_devices)},
            "module_metadata": {},
            "approved_modules": {},
        }
        self.tenant_state = {"tenants": {}}
        self.labels = {}

    def get_approved_modules(self):
        return self.system_state["approved_modules"]

    def get_spoke_tenant(self, sid):
        return None

    def get_tenant(self, tid):
        return None

    def set_module_name(self, sid, label):
        self.labels[sid] = label

    def _mark_dirty(self):
        pass


class _Hub:
    """Fake hub with exactly what the L1/VSB routes touch: the fleet, the
    spoke resolvers, the store, and a recording request_response."""

    def __init__(self, nw_devices, tenant_spokes=None, shared_spoke=None):
        self.state = _State(nw_devices)
        self.active_connections = {}
        self.simulations_store = _FakeStore()
        self.calls = []          # (spoke_id, cmd, payload) per relay
        self.reply = None        # canned request_response result
        self.reply_exc = None    # or an exception to raise instead
        self._tenant_spokes = tenant_spokes or {}
        self._shared_spoke = shared_spoke
        # Every spoke the fleet or the resolvers reference is "connected".
        for d in nw_devices:
            sid = (d or {}).get("spoke_id")
            if sid:
                self.active_connections[sid] = object()
        for sid in list(self._tenant_spokes.values()) + ([shared_spoke] if shared_spoke else []):
            if sid:
                self.active_connections[sid] = object()

    def _primary_key(self, sid):
        return sid

    def get_nw_spoke_for_tenant(self, tenant_id=None):
        return self._tenant_spokes.get(tenant_id)

    def get_nw_spoke_for_shared(self):
        return self._shared_spoke

    async def request_response(self, spoke_id, cmd, payload, timeout=None):
        self.calls.append((spoke_id, cmd, payload))
        if self.reply_exc is not None:
            raise self.reply_exc
        return self.reply


def _devices():
    """A small fleet: tenant A's L1 switch + gateway, tenant B's L1 switch,
    and a shared-tenant L1 switch."""
    return [
        {"id": "sw-a", "name": "lab-sw-a", "object_type": "l1_switch",
         "tenant_id": "A", "spoke_id": "nw-a"},
        {"id": "gw-a", "name": "lab-gw-a", "object_type": "gateway",
         "tenant_id": "A", "spoke_id": "nw-a"},
        {"id": "sw-b", "name": "lab-sw-b", "object_type": "l1_switch",
         "tenant_id": "B", "spoke_id": "nw-b"},
        {"id": "sw-shared", "name": "lab-sw-shared", "object_type": "l1_switch",
         "tenant_id": "shared", "spoke_id": "nw-shared"},
    ]


def _client(nw_devices=None, admin=True, user_tenants=None,
            tenant_spokes=None, shared_spoke=None, gate_on=False):
    """A TestClient over the real cs routes with a fake hub holding ``nw_devices``.

    ``gate_on`` pre-seeds the tenant's Configure L1 Switches gate (loop-safe:
    the fake store has no locks), for tests that need the gate on without
    going through the toggle route."""
    app = FastAPI()
    hub = _Hub(_devices() if nw_devices is None else nw_devices,
               tenant_spokes={"A": "nw-a", "B": "nw-b"} if tenant_spokes is None else tenant_spokes,
               shared_spoke="nw-shared" if shared_spoke is None else shared_spoke)
    if gate_on:
        hub.simulations_store._hc["A"] = (False, {"configure_l1_switches": "on"})
    perms = {"admin": True} if admin else {}
    sess = {"user": {"tenants": user_tenants or [], "permissions": perms}}
    register_simulations_routes(
        app, hub,
        session_user_fn=lambda req: sess,
        resolve_tenant_fn=lambda req: None,
        is_admin_fn=lambda u: admin,
        check_tenant_access_fn=None,
        sessions=None,
        has_cs_access_fn=lambda u: True,
    )
    return TestClient(app), hub


def _enable(client, tenant="A"):
    """Turn the tenant's gate on through the real toggle route."""
    r = client.post(f"/sim/api/{tenant}/toggle-l1-config?tenant_id={tenant}",
                    json={"enabled": True})
    assert r.status_code == 200, r.text
    return r


def _relay_ok(hub, **extra):
    """A canned SUCCESS relay reply carrying ``show virtual-switchboard`` output."""
    hub.reply = {"payload": {"data": dict({"status": "SUCCESS",
                                           "output": "VSB: 2 ports, svlan 1..2"},
                                          **extra)}}


# ── Gate + toggle routes ──────────────────────────────────────────────────────

def test_l1_config_get_reports_gate_default_off():
    c, _ = _client()
    r = c.get("/sim/api/A/l1-config?tenant_id=A")
    assert r.status_code == 200, r.text
    assert r.json() == {"configure_l1_switches": False}


def test_toggle_l1_config_persists_and_flips_get():
    c, hub = _client()
    r = _enable(c)
    assert r.json() == {"saved": True, "configure_l1_switches": "on"}
    # The store holds the on/off string the hub-config shape uses.
    stored = hub.simulations_store._hc["A"][1]
    assert stored["configure_l1_switches"] == "on"
    assert c.get("/sim/api/A/l1-config?tenant_id=A").json() == {"configure_l1_switches": True}
    # Turning it off again round-trips.
    r = c.post("/sim/api/A/toggle-l1-config?tenant_id=A", json={"enabled": False})
    assert r.json() == {"saved": True, "configure_l1_switches": "off"}
    assert c.get("/sim/api/A/l1-config?tenant_id=A").json() == {"configure_l1_switches": False}


def test_toggle_l1_config_requires_full_write_scope():
    """A view-tier user (no edit right) may read the gate but never flip it."""
    c, _ = _client(admin=False, user_tenants=["A"])
    assert c.get("/sim/api/A/l1-config?tenant_id=A").status_code == 200
    r = c.post("/sim/api/A/toggle-l1-config?tenant_id=A", json={"enabled": True})
    assert r.status_code == 403
    assert "write access" in r.json()["detail"]


def test_toggle_l1_config_rejects_non_bool_body():
    c, _ = _client()
    # Missing flag, wrong type, and bad JSON are all 400 — never a silent off.
    assert c.post("/sim/api/A/toggle-l1-config?tenant_id=A", json={}).status_code == 400
    assert c.post("/sim/api/A/toggle-l1-config?tenant_id=A",
                  json={"enabled": "yes"}).status_code == 400
    assert c.post("/sim/api/A/toggle-l1-config?tenant_id=A",
                  content=b"not json",
                  headers={"Content-Type": "application/json"}).status_code == 400


# ── VSB gate + validation ─────────────────────────────────────────────────────

def test_vsb_routes_403_while_gate_off():
    c, _ = _client()
    r = c.get("/sim/api/A/vsb/status?tenant_id=A")
    assert r.status_code == 403
    assert "Configure L1 Switches is disabled" in r.json()["detail"]
    assert c.post("/sim/api/A/vsb/connect?tenant_id=A",
                  json={"ports": ["1/0/1", "1/0/2"]}).status_code == 403
    assert c.post("/sim/api/A/vsb/disconnect?tenant_id=A",
                  json={"ports": ["1/0/1"]}).status_code == 403


def test_vsb_connect_validation_400s():
    c, _ = _client()
    _enable(c)
    base = "/sim/api/A/vsb/connect?tenant_id=A"
    # Fewer than 2 unique ports (list, empty, and a deduped string).
    assert c.post(base, json={"ports": ["1/0/1"]}).status_code == 400
    assert c.post(base, json={"ports": []}).status_code == 400
    assert c.post(base, json={"ports": "1/0/1, 1/0/1"}).status_code == 400
    # Missing ports entirely.
    assert c.post(base, json={}).status_code == 400
    # SVLAN start must be an int >= 1 (bools are not numbers).
    assert c.post(base, json={"ports": ["1/0/1", "1/0/2"], "svlan_start": 0}).status_code == 400
    assert c.post(base, json={"ports": ["1/0/1", "1/0/2"], "svlan_start": -3}).status_code == 400
    assert c.post(base, json={"ports": ["1/0/1", "1/0/2"], "svlan_start": "abc"}).status_code == 400
    assert c.post(base, json={"ports": ["1/0/1", "1/0/2"], "svlan_start": True}).status_code == 400
    # No ISL: a truthy isl is refused, not ignored.
    r = c.post(base, json={"ports": ["1/0/1", "1/0/2"], "isl": True})
    assert r.status_code == 400 and "ISL" in r.json()["detail"]
    # The tap port must differ from the connected ports.
    r = c.post(base, json={"ports": ["1/0/1", "1/0/2"], "tap_port": "1/0/1"})
    assert r.status_code == 400 and "tap_port" in r.json()["detail"]
    # Bad JSON body.
    assert c.post(base, content=b"nope",
                  headers={"Content-Type": "application/json"}).status_code == 400


def test_vsb_disconnect_requires_at_least_one_port():
    c, hub = _client()
    _enable(c)
    _relay_ok(hub)
    base = "/sim/api/A/vsb/disconnect?tenant_id=A"
    assert c.post(base, json={"ports": []}).status_code == 400
    assert c.post(base, json={}).status_code == 400
    assert c.post(base, json={"ports": ["1/0/1"]}).status_code == 200


def test_vsb_write_routes_need_full_write_scope():
    """Gate on, but a view-tier user still cannot mutate the board — the 403
    names the write scope, not the gate."""
    c, _ = _client(admin=False, user_tenants=["A"], gate_on=True)
    r = c.post("/sim/api/A/vsb/connect?tenant_id=A",
               json={"ports": ["1/0/1", "1/0/2"]})
    assert r.status_code == 403 and "write access" in r.json()["detail"]
    r = c.post("/sim/api/A/vsb/disconnect?tenant_id=A",
               json={"ports": ["1/0/1"]})
    assert r.status_code == 403 and "write access" in r.json()["detail"]
    # The same user CAN read the status (no write scope on reads).
    assert c.get("/sim/api/A/vsb/status?tenant_id=A").status_code != 403


# ── Device resolution ─────────────────────────────────────────────────────────

def test_vsb_unknown_device_404_and_foreign_device_403():
    c, _ = _client()
    _enable(c)
    # Unknown id AND unknown name are both 404.
    assert c.get("/sim/api/A/vsb/status?tenant_id=A&switch=nope").status_code == 404
    assert c.get("/sim/api/A/vsb/status?tenant_id=A&switch=lab-sw-nope").status_code == 404
    # Another tenant's L1 switch (by id and by name) is 403, never a relay.
    assert c.get("/sim/api/A/vsb/status?tenant_id=A&switch=sw-b").status_code == 403
    assert c.get("/sim/api/A/vsb/status?tenant_id=A&switch=lab-sw-b").status_code == 403


def test_vsb_shared_device_allowed_and_unassigned_never_visible():
    c, hub = _client()
    _enable(c)
    _relay_ok(hub)
    # The shared-tenant L1 switch is reachable from tenant A.
    r = c.get("/sim/api/A/vsb/status?tenant_id=A&switch=sw-shared")
    assert r.status_code == 200, r.text
    assert hub.calls[-1][0] == "nw-shared"
    # A fleet with only an unassigned device: no default target -> 404.
    c2, _ = _client(nw_devices=[{"id": "gw-x", "name": "x", "object_type": "gateway",
                                 "tenant_id": "", "spoke_id": ""}])
    _enable(c2)
    assert c2.get("/sim/api/A/vsb/status?tenant_id=A").status_code == 404


def test_vsb_default_device_prefers_the_tenant_l1_switch():
    c, hub = _client()
    _enable(c)
    _relay_ok(hub)
    # Tenant A has an L1 switch AND a gateway; the default targets the L1 one.
    r = c.get("/sim/api/A/vsb/status?tenant_id=A")
    assert r.status_code == 200, r.text
    sid, cmd, payload = hub.calls[-1]
    assert (sid, cmd, payload["device"]) == ("nw-a", "NW_VSB_STATUS", "sw-a")


def test_vsb_tenant_match_is_case_insensitive():
    c, hub = _client()
    _enable(c, tenant="A")
    _relay_ok(hub)
    # The device is tagged "a"; the request names "A" — same tenant.
    hub.state.system_state["global_config"]["nw_devices"] = [
        {"id": "sw-a", "name": "lab-sw-a", "object_type": "l1_switch",
         "tenant_id": "a", "spoke_id": "nw-a"}]
    r = c.get("/sim/api/A/vsb/status?tenant_id=A&switch=sw-a")
    assert r.status_code == 200, r.text


# ── Spoke resolution + relay ──────────────────────────────────────────────────

def test_vsb_spoke_falls_back_to_the_tenant_resolver():
    c, hub = _client()
    _enable(c)
    _relay_ok(hub)
    # The record's spoke_id is unset -> the tenant-bound resolver runs.
    hub.state.system_state["global_config"]["nw_devices"] = [
        {"id": "sw-a2", "name": "lab-sw-a2", "object_type": "l1_switch",
         "tenant_id": "A", "spoke_id": ""}]
    r = c.get("/sim/api/A/vsb/status?tenant_id=A")
    assert r.status_code == 200, r.text
    assert hub.calls[-1][0] == "nw-a"


def test_vsb_no_connected_spoke_503():
    c, hub = _client(tenant_spokes={}, shared_spoke=None)
    _enable(c)
    # The record's spoke is disconnected and no resolver spoke exists.
    hub.state.system_state["global_config"]["nw_devices"] = [
        {"id": "sw-a3", "name": "lab-sw-a3", "object_type": "l1_switch",
         "tenant_id": "A", "spoke_id": "nw-dead"}]
    r = c.get("/sim/api/A/vsb/status?tenant_id=A")
    assert r.status_code == 503
    assert "nw" in r.json()["detail"].lower()


def test_vsb_connect_relay_payload():
    c, hub = _client()
    _enable(c)
    _relay_ok(hub)
    r = c.post("/sim/api/A/vsb/connect?tenant_id=A", json={
        "switch": "lab-sw-a", "ports": "1/0/1, 1/0/2", "svlan_start": "3",
        "tap_port": "1/0/9", "oobm": True})
    assert r.status_code == 200, r.text
    assert r.json()["output"] == "VSB: 2 ports, svlan 1..2"
    sid, cmd, payload = hub.calls[-1]
    assert sid == "nw-a" and cmd == "NW_VSB_CONNECT"
    assert payload["ports"] == ["1/0/1", "1/0/2"]     # string form split + trimmed
    assert payload["svlan_start"] == 3                  # numeric string coerced
    assert payload["tap_port"] == "1/0/9"
    assert payload["oobm"] is True
    assert payload["device"] == "sw-a" and payload["tenant"] == "A"


def test_vsb_disconnect_relay_payload():
    c, hub = _client()
    _enable(c)
    _relay_ok(hub)
    r = c.post("/sim/api/A/vsb/disconnect?tenant_id=A",
               json={"ports": ["1/0/1"]})
    assert r.status_code == 200, r.text
    sid, cmd, payload = hub.calls[-1]
    assert (sid, cmd, payload["ports"]) == ("nw-a", "NW_VSB_DISCONNECT", ["1/0/1"])
    assert payload["tenant"] == "A"


def test_vsb_spoke_error_envelope_is_502_not_success():
    c, hub = _client()
    _enable(c)
    hub.reply = {"payload": {"data": {"status": "ERROR", "message": "switch refused the config"}}}
    r = c.get("/sim/api/A/vsb/status?tenant_id=A")
    assert r.status_code == 502
    assert r.json()["detail"] == "switch refused the config"


def test_vsb_unknown_command_names_the_spoke_update():
    c, hub = _client()
    _enable(c)
    hub.reply = {"payload": {"data": {"status": "ERROR",
                                      "message": "Unknown command: NW_VSB_CONNECT"}}}
    r = c.post("/sim/api/A/vsb/connect?tenant_id=A",
               json={"ports": ["1/0/1", "1/0/2"]})
    assert r.status_code == 502
    assert "update the nw spoke" in r.json()["detail"]


def test_vsb_spoke_timeout_is_504():
    c, hub = _client()
    _enable(c)
    hub.reply = {"payload": {"data": {"status": "ERROR",
                                      "message": "Timed out waiting for spoke response"}}}
    r = c.get("/sim/api/A/vsb/status?tenant_id=A")
    assert r.status_code == 504


def test_vsb_transport_failure_is_502():
    c, hub = _client()
    _enable(c)
    hub.reply_exc = RuntimeError("connection reset")
    r = c.get("/sim/api/A/vsb/status?tenant_id=A")
    assert r.status_code == 502
    assert "connection reset" in r.json()["detail"]


def test_keepalive_commands_list_the_vsb_relay():
    """The VSB commands are live-SSH round-trips, so the spoke must emit
    keepalives for them instead of hard-failing at the base window."""
    assert {"NW_VSB_STATUS", "NW_VSB_CONNECT", "NW_VSB_DISCONNECT"} <= _KEEPALIVE_CMDS


def test_changed_python_files_compile():
    """py_compile coverage for every Python file this change touched."""
    for rel in ("simulations/routes.py", "simulations/store.py",
                "messaging/control_plane.py"):
        py_compile.compile(str(SRC / rel), doraise=True)


# ── WebUI wiring (source level) ───────────────────────────────────────────────

def _read(p):
    return p.read_text(encoding="utf-8")


def test_main_js_wires_the_l1_submenu_and_flag():
    src = _read(WEBUI / "main.js")
    # The submenu entry sits in the cs list.
    m = re.search(r"cs: \[[^\]]*\]", src)
    assert m and "'L1 Switches'" in m.group(0)
    # The nav filter hides it while the per-tenant gate is off.
    assert "if (viewId === 'cs' && m === 'L1 Switches' && !_lmCsL1Enabled) return false;" in src
    # The flag state + refresh hook (ratchet-safe: let/function, no window.x =).
    assert "let _lmCsL1Enabled = false;" in src
    assert "async function _refreshCsL1Flag(" in src
    # updateStatus polls it; setTenant forces it (quiet) before re-rendering.
    assert "_refreshCsL1Flag();" in src
    assert "await _refreshCsL1Flag(true, true);" in src
    # The bounce off a gated tab that disappeared.
    assert "currentSubView === 'L1 Switches'" in src


def test_index_html_loads_the_l1_module():
    src = _read(WEBUI / "index.html")
    assert 'js/views/l1-switches.js?v=__WEBUI_VERSION__' in src


def test_sim_views_js_dispatches_and_cards_the_toggle():
    src = _read(WEBUI / "sim-views.js")
    # The dispatcher case hands the pane to the ES module (guarded).
    assert "case 'L1 Switches': await csRenderL1Switches(force); break;" in src
    assert "lmViews.l1switches" in src
    # The Setup card reads the gate and saves it through the toggle route.
    assert "async function csL1SwitchesCard()" in src
    assert "id=\"cs-l1-toggle\"" in src
    assert "csFetch('/' + csTenant() + '/l1-config')" in src
    assert "async function csSaveL1Config(cb)" in src
    assert "toggle-l1-config" in src
    # Wired with addEventListener (no new inline handler) + the nav nudge.
    assert "function _csWireL1Toggle()" in src
    assert "addEventListener('change'" in src
    assert "_refreshCsL1Flag(true)" in src
    # SIM_ROUTES lists both csFetch call sites.
    assert re.search(r"csL1SwitchesCard:\s*\{ m: 'GET',\s*p: '/\{tenant\}/l1-config',\s*api: 'cs_get_l1_config' \}", src)
    assert re.search(r"csSaveL1Config:\s*\{ m: 'POST',\s*p: '/\{tenant\}/toggle-l1-config',\s*api: 'cs_toggle_l1_config' \}", src)


def test_l1_switches_module_shape():
    src = _read(VIEW)
    # ES-module conventions: safeHtml + delegate, registered on lmViews.
    assert "import { safeHtml } from '../core/safe-html.js';" in src
    assert "import { delegate } from '../core/view.js';" in src
    assert "lmViews.l1switches = renderL1Switches;" in src
    # Stale-render guard: navigation or a tenant switch aborts the paint.
    assert "currentView !== 'cs'" in src
    assert "currentSubView !== 'L1 Switches'" in src
    assert "currentTenant" in src
    # Every fetch checks r.ok and surfaces the server's detail.
    assert "r.ok" in src and "body.detail" in src
    # The three relay routes + the gate read.
    for path in ("/l1-config", "/vsb/status", "/vsb/connect", "/vsb/disconnect"):
        assert path in src
    # The contract is visible in the UI: 2+ ports, SVLAN from 1, tap, OOBM, no ISL.
    assert "No ISL" in src
    assert "OOBM management" in src
    assert "l1Connect" in src and "l1Disconnect" in src and "l1Refresh" in src
    # Ratchet-clean: no inline on*= handler, no escapeHtml(, no window.x =.
    assert not re.search(r"\son[a-z]+\s*=\s*[\"']", src)
    assert "escapeHtml(" not in src
    assert not re.search(r"^\s*window\.\w+\s*=[^=]", src, re.M)
    # Names, not UUIDs: every action control carries a title= tooltip.
    assert src.count("title=") >= 6


@pytest.mark.skipif(not NODE, reason="node not installed")
@pytest.mark.parametrize("rel", ["main.js", "sim-views.js", "js/views/l1-switches.js"])
def test_webui_js_syntax(rel):
    """node --check on every JS file this change touched."""
    subprocess.run([NODE, "--check", str(WEBUI / rel)], check=True)


@pytest.mark.skipif(not NODE, reason="node not installed")
def test_l1_switches_module_imports_and_registers_under_node():
    """The ES module parses and registers its entry point (lmViews.l1switches),
    like the other js/views/ modules — the classic router reaches it only
    through the registry."""
    js = ("globalThis.lmViews = {};\n"
          f"await import({json.dumps(VIEW.as_uri())});\n"
          "console.log(JSON.stringify({reg: typeof lmViews.l1switches}));")
    out = subprocess.run([NODE, "--input-type=module", "-e", js],
                         capture_output=True, text=True, check=True)
    assert json.loads(out.stdout) == {"reg": "function"}