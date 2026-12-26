"""``routes/os_updates.py`` — admin gating + the auto-check schedule endpoints.

Pins the new "auto-check every N hours" feature (OS Updates view): a
GET/POST pair at ``/api/os-updates/auto-check`` that reads/writes the hub's
``osu_autocheck_config()`` / ``osu_set_autocheck_config()`` (HubOsUpdatesMixin,
see ``test_hub_os_updates.py`` for the mixin-level contract). This module only
exercises the route wiring: admin gating, request/response shape, and that a
bad interval is rejected the same way the mixin clamps it.
"""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from routes import os_updates as os_updates_routes  # noqa: E402


class _FakeHub:
    """Just enough of HubOsUpdatesMixin's surface for the route layer."""

    def __init__(self):
        self._cfg = {"enabled": True, "interval_hours": 6.0}
        self._snapshot = {"nodes": [], "totals": {}}
        self.checked = []
        self._clear_maint = None  # a canned clear-maintenance reply, for the 409 test

    def osu_autocheck_config(self):
        return dict(self._cfg)

    def osu_set_autocheck_config(self, enabled, interval_hours):
        try:
            hours = float(interval_hours)
        except (TypeError, ValueError):
            hours = 6.0
        hours = max(1.0, hours)
        self._cfg = {"enabled": bool(enabled), "interval_hours": hours}
        return dict(self._cfg)

    def osu_snapshot(self, only=None):
        if only is None:
            return self._snapshot
        return {**self._snapshot, "nodes": [n for n in self._snapshot["nodes"]
                                            if f"{n['kind']}:{n['id']}" in only]}

    def osu_snapshot_config(self):
        return dict(getattr(self, "_snap_cfg", {"enabled": True, "keep": 2}))

    def osu_set_snapshot_config(self, enabled, keep):
        if not 1 <= int(keep) <= 20:
            raise ValueError("keep must be between 1 and 20")
        self._snap_cfg = {"enabled": bool(enabled), "keep": int(keep)}
        return self.osu_snapshot_config()

    def osu_tenant_node_keys(self, tenants):
        return {"spoke:mine"} if "t1" in tenants else set()

    async def osu_check_fleet(self, refresh=True):
        self.checked.append(refresh)
        return self._snapshot

    async def osu_apply_fleet(self, node_keys=None, actor="", packages=None,
                              security_only=False):
        self.applied = {"nodes": node_keys, "packages": packages,
                        "security_only": security_only}
        return {"status": "SUCCESS", "queued": 1}

    def osu_cancel_run(self, actor=""):
        return {"status": "ERROR", "message": "no update run in progress"}

    def osu_autopatch_config(self):
        return {"security_only": getattr(self, "_sec", True),
                "nodes": sorted(getattr(self, "_nodes", set())),
                "exclude": getattr(self, "_exclude", []),
                "reboot_nodes": sorted(getattr(self, "_reboot", set())),
                "window": getattr(self, "_window", None)}

    def osu_set_autopatch_exclude(self, patterns):
        self._exclude = patterns
        return self.osu_autopatch_config()

    def osu_set_autopatch_security_only(self, on):
        self._sec = on
        return self.osu_autopatch_config()

    def osu_set_autopatch_node(self, key, on):
        self._nodes = getattr(self, "_nodes", set())
        self._reboot = getattr(self, "_reboot", set())
        (self._nodes.add if on else self._nodes.discard)(key)
        (self._reboot.add if on else self._reboot.discard)(key)
        return self.osu_autopatch_config()

    def osu_set_autopatch_window(self, window):
        import hub_os_updates
        self._window = hub_os_updates._parse_window(window)
        return self.osu_autopatch_config()

    def osu_set_autoreboot_node(self, key, on):
        if key not in getattr(self, "_nodes", set()):
            raise ValueError(f"{key}: approve it for auto-patch first")
        (self._reboot.add if on else self._reboot.discard)(key)
        return self.osu_autopatch_config()

    def osu_pending_reboots(self, only=None):
        return {"in_window": True, "window": {}, "nodes": [{"key": "hub:hub"}]}

    async def osu_fix_access(self, key, username, password, actor=""):
        self.fixed = (key, username, password)
        return {"status": "SUCCESS", "message": "updates enabled"}

    async def osu_reboot_node(self, key, actor=""):
        self.rebooted = key
        return {"status": "SUCCESS", "message": "reboot scheduled in 1 minute"}

    async def osu_clear_maintenance(self, key, actor=""):
        self.cleared = (key, actor)
        if self._clear_maint is not None:
            return self._clear_maint
        return {"status": "SUCCESS", "message": "maintenance mode cleared"}


def _client(is_admin=True, tenant_admin=False):
    app = FastAPI()
    hub = _FakeHub()
    ctx = SimpleNamespace(
        _session_user=lambda req: {"username": "ta", "user": {"tenants": ["t1"]}},
        _is_admin=lambda s: is_admin,
        _is_tenant_admin=lambda s: tenant_admin,
    )
    os_updates_routes.register(app, hub, ctx)
    return TestClient(app), hub


def test_autocheck_get_returns_current_config():
    c, _ = _client()
    r = c.get("/api/os-updates/auto-check")
    assert r.status_code == 200
    assert r.json() == {"enabled": True, "interval_hours": 6.0}


def test_autocheck_post_updates_config():
    c, hub = _client()
    r = c.post("/api/os-updates/auto-check", json={"enabled": False, "interval_hours": 12})
    assert r.status_code == 200
    assert r.json() == {"enabled": False, "interval_hours": 12.0}
    assert hub.osu_autocheck_config() == {"enabled": False, "interval_hours": 12.0}


def test_autocheck_post_defaults_enabled_true_when_omitted():
    c, hub = _client()
    r = c.post("/api/os-updates/auto-check", json={"interval_hours": 3})
    assert r.status_code == 200
    assert r.json()["enabled"] is True


def test_autocheck_post_clamps_bad_interval_via_mixin():
    c, _ = _client()
    r = c.post("/api/os-updates/auto-check", json={"enabled": True, "interval_hours": 0})
    assert r.status_code == 200
    assert r.json()["interval_hours"] == 1.0


def test_autocheck_get_requires_admin():
    c, _ = _client(is_admin=False)
    r = c.get("/api/os-updates/auto-check")
    assert r.status_code == 403


def test_autocheck_post_requires_admin():
    c, _ = _client(is_admin=False)
    r = c.post("/api/os-updates/auto-check", json={"enabled": True, "interval_hours": 6})
    assert r.status_code == 403


def test_manual_check_still_works_alongside_autocheck_route():
    c, hub = _client()
    r = c.post("/api/os-updates/check", json={"refresh": True})
    assert r.status_code == 200
    assert hub.checked == [True]


def test_apply_passes_packages_and_security_only():
    c, hub = _client()
    r = c.post("/api/os-updates/apply", json={
        "nodes": ["spoke:a"], "packages": {"agent:b": ["openssl"]}, "security_only": True})
    assert r.status_code == 200
    assert hub.applied == {"nodes": ["spoke:a"], "packages": {"agent:b": ["openssl"]},
                           "security_only": True}


def test_apply_rejects_malformed_packages():
    c, _ = _client()
    assert c.post("/api/os-updates/apply", json={"packages": ["openssl"]}).status_code == 400
    assert c.post("/api/os-updates/apply",
                  json={"packages": {"spoke:a": "openssl"}}).status_code == 400


def test_cancel_without_a_run_is_409():
    c, _ = _client()
    assert c.post("/api/os-updates/cancel", json={}).status_code == 409


def test_reboot_requires_node_and_admin():
    c, hub = _client()
    assert c.post("/api/os-updates/reboot", json={}).status_code == 400
    r = c.post("/api/os-updates/reboot", json={"node": "hub:hub"})
    assert r.status_code == 200 and hub.rebooted == "hub:hub"
    c, _ = _client(is_admin=False)
    assert c.post("/api/os-updates/reboot", json={"node": "hub:hub"}).status_code == 403


def test_clear_maintenance_is_global_admin_only():
    """Clearing a node's maintenance mode is an HA operation: Global Admin only —
    a plain user and a Tenant Admin are both refused before the hub is touched."""
    c, hub = _client()
    r = c.post("/api/os-updates/clear-maintenance", json={"node": "agent:pve1"})
    assert r.status_code == 200 and r.json()["status"] == "SUCCESS"
    assert hub.cleared == ("agent:pve1", "ta")
    c, hub = _client(is_admin=False)
    assert c.post("/api/os-updates/clear-maintenance",
                  json={"node": "agent:pve1"}).status_code == 403
    assert not hasattr(hub, "cleared")
    c, hub = _client(is_admin=False, tenant_admin=True)
    assert c.post("/api/os-updates/clear-maintenance",
                  json={"node": "spoke:mine"}).status_code == 403
    assert not hasattr(hub, "cleared")


def test_clear_maintenance_requires_a_node_key():
    c, hub = _client()
    assert c.post("/api/os-updates/clear-maintenance", json={}).status_code == 400
    assert c.post("/api/os-updates/clear-maintenance", json={"node": 7}).status_code == 400
    assert c.post("/api/os-updates/clear-maintenance").status_code == 400
    assert not hasattr(hub, "cleared")


def test_clear_maintenance_refusal_is_409():
    """A refusal (a run in progress, an unverified disable) comes back as a 409
    carrying the hub's message for the toast."""
    c, hub = _client()
    hub._clear_maint = {"status": "ERROR", "message": "an update run is in progress"}
    r = c.post("/api/os-updates/clear-maintenance", json={"node": "agent:pve1"})
    assert r.status_code == 409 and r.json()["detail"] == "an update run is in progress"


def test_autopatch_per_node_roundtrip():
    c, hub = _client()
    assert c.get("/api/os-updates/auto-patch").json() == {"security_only": True, "nodes": [],
                                                          "exclude": [], "reboot_nodes": [],
                                                          "window": None,
                                                          "snapshot": {"enabled": True, "keep": 2}}
    c.post("/api/os-updates/auto-patch", json={"node": "spoke:s1", "enabled": True})
    r = c.post("/api/os-updates/auto-patch", json={"security_only": False})
    assert r.json() == {"security_only": False, "nodes": ["spoke:s1"], "exclude": [],
                        "reboot_nodes": ["spoke:s1"], "window": None,
                        "snapshot": {"enabled": True, "keep": 2}}
    r = c.post("/api/os-updates/auto-patch", json={"node": "spoke:s1", "auto_reboot": False})
    assert r.json()["nodes"] == ["spoke:s1"] and r.json()["reboot_nodes"] == []
    assert c.post("/api/os-updates/auto-patch",
                  json={"node": "spoke:nope", "auto_reboot": True}).status_code == 409
    r = c.post("/api/os-updates/auto-patch", json={"exclude": ["linux-image-*"]})
    assert r.json()["exclude"] == ["linux-image-*"]
    assert c.post("/api/os-updates/auto-patch", json={"exclude": "vim"}).status_code == 400
    r = c.post("/api/os-updates/auto-patch", json={"node": "spoke:s1", "enabled": False})
    assert r.json()["nodes"] == []
    assert c.post("/api/os-updates/auto-patch", json={"node": ""}).status_code == 400
    w = {"start": "22:00", "end": "04:00", "tz": "America/Chicago"}
    assert c.post("/api/os-updates/auto-patch", json={"window": w}).json()["window"] == w
    for bad in ("x", {"start": "9am"}, {"tz": "Nowhere/Land"}):
        assert c.post("/api/os-updates/auto-patch", json={"window": bad}).status_code == 400


def test_prepatch_snapshot_setting_is_global_admin_only():
    c, _ = _client()
    r = c.post("/api/os-updates/auto-patch", json={"snapshot": {"enabled": False, "keep": 4}})
    assert r.json()["snapshot"] == {"enabled": False, "keep": 4}
    assert c.post("/api/os-updates/auto-patch",
                  json={"snapshot": {"keep": 0}}).status_code == 400
    c, _ = _tenant_client()
    assert c.post("/api/os-updates/auto-patch",
                  json={"snapshot": {"enabled": False}}).status_code == 403


def test_fix_access_requires_a_password_and_relays_it():
    c, hub = _client()
    assert c.post("/api/os-updates/fix-access", json={"node": "spoke:s1"}).status_code == 400
    r = c.post("/api/os-updates/fix-access",
               json={"node": "spoke:s1", "username": "root", "password": "pw"})
    assert r.status_code == 200 and hub.fixed == ("spoke:s1", "root", "pw")


def test_autopatch_and_fix_access_are_admin_only():
    c, _ = _client(is_admin=False)
    assert c.get("/api/os-updates/auto-patch").status_code == 403
    assert c.post("/api/os-updates/fix-access",
                  json={"node": "x", "password": "pw"}).status_code == 403


def test_pending_reboots_is_admin_only():
    c, _ = _client()
    assert c.get("/api/os-updates/pending-reboots").json()["nodes"] == [{"key": "hub:hub"}]
    c, _ = _client(is_admin=False)
    assert c.get("/api/os-updates/pending-reboots").status_code == 403


def _tenant_client():
    c, hub = _client(is_admin=False, tenant_admin=True)
    hub._snapshot = {"nodes": [
        {"kind": "hub", "id": "hub", "eligible": True, "count": 3},
        {"kind": "spoke", "id": "mine", "eligible": True, "count": 2},
        {"kind": "spoke", "id": "other", "eligible": True, "count": 1}], "totals": {}}
    return c, hub


def test_global_admin_sees_every_node():
    _, tenant_hub = _tenant_client()
    c, hub = _client()
    hub._snapshot = tenant_hub._snapshot
    assert len(c.get("/api/os-updates").json()["nodes"]) == 3


def test_tenant_admin_sees_and_patches_only_their_nodes():
    c, hub = _tenant_client()
    assert [n["id"] for n in c.get("/api/os-updates").json()["nodes"]] == ["mine"]
    assert c.post("/api/os-updates/apply", json={}).status_code == 200
    assert hub.applied["nodes"] == ["spoke:mine"]
    assert c.post("/api/os-updates/apply", json={"nodes": ["spoke:other"]}).status_code == 403
    assert c.post("/api/os-updates/reboot", json={"node": "hub:hub"}).status_code == 403
    assert c.post("/api/os-updates/auto-patch",
                  json={"node": "spoke:mine", "enabled": True}).status_code == 200
    assert c.post("/api/os-updates/auto-patch",
                  json={"node": "spoke:other", "enabled": True}).status_code == 403
    assert c.post("/api/os-updates/auto-patch",
                  json={"window": {"start": "02:00", "end": "04:00"}}).status_code == 403
    assert c.post("/api/os-updates/auto-check", json={"enabled": False}).status_code == 403


@pytest.mark.parametrize("endpoint, body", [
    ("apply", {"nodes": ["spoke:mine"]}),
    ("reboot", {"node": "spoke:mine"}),
])
def test_tenant_scope_is_rechecked_after_request_body(endpoint, body):
    """A node reassigned while the body is read cannot be patched or rebooted."""
    c, hub = _client(is_admin=False, tenant_admin=True)
    scopes = iter([{"spoke:mine"}, set()])
    hub.osu_tenant_node_keys = lambda _tenants: next(scopes)
    assert c.post(f"/api/os-updates/{endpoint}", json=body).status_code == 403
    assert not hasattr(hub, "applied")
    assert not hasattr(hub, "rebooted")
