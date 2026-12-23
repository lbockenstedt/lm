"""HubOsUpdatesMixin — fleet inventory + snapshot merge behaviour.

Pins the fix for a real user-reported bug: the OS Updates panel showed "no
nodes reporting" even though spokes/agents were connected and reporting in
over the control plane. Root cause: ``osu_snapshot()`` only ever returned
whatever ``osu_check_fleet()`` had cached in ``self._os_update_state`` — an
in-memory, never-persisted dict that starts empty on every hub boot/restart
and stays empty until an operator explicitly clicks "Check for updates". A
node that's connected but never probed was silently ABSENT from the list
rather than shown with a "not checked yet" status.

``osu_snapshot()`` now merges the live target list (``_osu_targets()`` —
active_connections + agent_info + hub) with whatever's cached: a live node
with no cached check result gets a synthetic ``checked: False`` /
``reason: "not checked yet"`` entry instead of vanishing.
"""
import asyncio
import logging
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from hub_os_updates import (  # noqa: E402
    HubOsUpdatesMixin, _CATCHUP_DELAY_S, _CATCHUP_PER_PASS, _CATCHUP_RETRY_S,
    _CATCHUP_STAGGER_S, _MAINT_SAFETY_FEATURE, _REBOOT_DRAINED, _REBOOT_NOT_STARTED,
    _maybe_delivered)
import os_update  # noqa: E402


@pytest.fixture(autouse=True)
def _hub_host_not_eligible(monkeypatch):
    """The "hub" node checks THIS machine via os_update.check_updates. Pin it
    so results don't depend on the test host (a Linux CI runner has apt and
    isn't root, so it would count as an extra blocked node)."""
    monkeypatch.setattr(os_update, "check_updates",
                        lambda refresh=True: {"eligible": False, "reason": "test host"})


class _FakeState:
    def __init__(self, module_metadata=None):
        self.system_state = {"module_metadata": module_metadata or {}}

    def _mark_dirty(self):
        pass

    def get_spoke_tenant(self, module_id):
        return self.system_state["module_metadata"].get(module_id, {}).get("tenant_id")


class _FakeHub(HubOsUpdatesMixin):
    """Minimal hub: active_connections + agent_info + module_metadata, plus a
    canned request_response so _osu_check_one can probe without real I/O."""

    def __init__(self, connections=None, agent_info=None, module_metadata=None,
                responses=None):
        self.state = _FakeState(module_metadata)
        self.active_connections = connections or {}
        self.agent_info = agent_info or {}
        self._responses = responses or {}  # spoke_id/agent_id -> canned payload

    async def request_response(self, target, cmd, data, timeout=None):
        key = (data or {}).get("agent_id") or target
        payload = self._responses.get(key)
        if payload is None:
            raise RuntimeError("no canned response")
        return {"payload": {"data": payload}}


# ── _osu_targets ──────────────────────────────────────────────────────────

def test_tenant_node_keys_are_their_spokes_and_agents_never_the_hub():
    hub = _FakeHub(
        connections={"s1": object(), "s2": object()},
        agent_info={"a1": {"spoke_id": "s1", "hostname": "pve1"},
                    "a2": {"spoke_id": "s2", "hostname": "pve2"}},
        module_metadata={"s1": {"display_name": "one", "tenant_id": "t1"},
                         "s2": {"display_name": "two", "tenant_id": "t2"}})
    assert hub.osu_tenant_node_keys({"t1"}) == {"spoke:s1", "agent:a1"}


def test_tenant_node_keys_ignore_id_case_and_never_match_an_unassigned_node():
    hub = _FakeHub(
        connections={"s1": object(), "s2": object()}, agent_info={},
        module_metadata={"s1": {"display_name": "one", "tenant_id": "Acme"},
                         "s2": {"display_name": "two"}})
    assert hub.osu_tenant_node_keys({"acme"}) == {"spoke:s1"}
    assert hub.osu_tenant_node_keys({""}) == set()


def test_hosted_role_uses_connected_same_tenant_parent_only():
    """A role must not compete for its parent's package lock or hide another tenant."""
    hub = _FakeHub(connections={"base": object(), "role": object()},
                   module_metadata={"base": {"module_type": "agent", "tenant_id": "Acme"},
                                    "role": {"module_type": "console", "tenant_id": "acme"}})
    hub.spoke_parent_map = {"role": "raw-base"}
    hub._primary_key = lambda key: "base" if key == "raw-base" else key
    assert [t["id"] for t in hub._osu_targets()] == ["base", "hub"]
    hub.state.system_state["module_metadata"]["base"]["tenant_id"] = "other"
    assert {t["id"] for t in hub._osu_targets()} == {"base", "role", "hub"}
    hub.state.system_state["module_metadata"]["base"]["tenant_id"] = "acme"
    del hub.active_connections["base"]
    assert [t["id"] for t in hub._osu_targets()] == ["role", "hub"]


def test_targets_skip_an_agent_on_a_spoke_host():
    hub = _FakeHub(
        connections={"spoke-1": object()},
        agent_info={"agent-1": {"spoke_id": "spoke-1", "hostname": "MIPBE-SVCS01.lab.local"},
                    "agent-2": {"spoke_id": "spoke-1", "hostname": "other"}},
        module_metadata={"spoke-1": {"display_name": "mipbe-svcs01", "module_type": "netbox"}})
    assert [t["id"] for t in hub._osu_targets()] == ["spoke-1", "agent-2", "hub"]


def test_targets_leave_out_synthetic_spokes_and_their_hostnames():
    # A Test Data Feed spoke replays a production name but has no OS; its name
    # must not hide the real agent on that host either.
    hub = _FakeHub(
        connections={"spoke-1": object(), "feed-1": object()},
        agent_info={"agent-1": {"spoke_id": "spoke-1", "hostname": "pve1"}},
        module_metadata={"spoke-1": {"display_name": "svcs01"},
                         "feed-1": {"display_name": "pve1"}})
    hub.synthetic_spokes = {"feed-1"}
    assert [t["id"] for t in hub._osu_targets()] == ["spoke-1", "agent-1", "hub"]


def test_targets_include_connected_spokes_agents_and_hub():
    hub = _FakeHub(
        connections={"spoke-1": object()},
        agent_info={"agent-1": {"spoke_id": "spoke-1", "hostname": "host-1"}},
        module_metadata={"spoke-1": {"display_name": "Spoke One", "module_type": "pxmx"}})
    targets = hub._osu_targets()
    keys = {(t["kind"], t["id"]) for t in targets}
    assert ("spoke", "spoke-1") in keys
    assert ("agent", "agent-1") in keys
    assert ("hub", "hub") in keys
    spoke_t = next(t for t in targets if t["kind"] == "spoke")
    assert spoke_t["label"] == "Spoke One"
    assert spoke_t["module_type"] == "pxmx"


def test_agent_without_owning_spoke_is_skipped():
    hub = _FakeHub(agent_info={"orphan-agent": {}})
    targets = hub._osu_targets()
    assert not any(t["kind"] == "agent" for t in targets)


# ── osu_snapshot merge behaviour (the bug fix) ──────────────────────────────

def test_connected_node_never_checked_appears_as_not_checked_yet():
    hub = _FakeHub(connections={"spoke-1": object()},
                   module_metadata={"spoke-1": {"display_name": "Spoke One"}})
    snap = hub.osu_snapshot()
    node = next(n for n in snap["nodes"] if n["kind"] == "spoke")
    assert node["checked"] is False
    assert node["reason"] == "not checked yet"
    assert node["count"] == 0
    assert snap["totals"]["not_checked"] >= 1


def test_hub_always_appears_even_before_any_check():
    hub = _FakeHub()
    snap = hub.osu_snapshot()
    assert any(n["kind"] == "hub" for n in snap["nodes"])
    hub_node = next(n for n in snap["nodes"] if n["kind"] == "hub")
    assert hub_node["checked"] is False


@pytest.mark.asyncio
async def test_after_check_fleet_node_shows_checked_true_with_real_data():
    hub = _FakeHub(
        connections={"spoke-1": object()},
        module_metadata={"spoke-1": {"display_name": "Spoke One"}},
        responses={"spoke-1": {"eligible": True, "count": 3, "security_count": 1}})
    await hub.osu_check_fleet(refresh=False)
    snap = hub.osu_snapshot()
    node = next(n for n in snap["nodes"] if n["kind"] == "spoke")
    assert node["checked"] is True
    assert node["count"] == 3
    assert node["eligible"] is True
    assert snap["totals"]["not_checked"] == 0 or all(
        n["kind"] != "spoke" for n in snap["nodes"] if not n.get("checked"))


@pytest.mark.asyncio
async def test_disconnected_node_drops_out_of_snapshot_after_recheck():
    """A node checked once, then disconnected before the next osu_snapshot()
    call, is no longer a live target -- it must not linger with stale data."""
    hub = _FakeHub(
        connections={"spoke-1": object()},
        module_metadata={"spoke-1": {"display_name": "Spoke One"}},
        responses={"spoke-1": {"eligible": True, "count": 2}})
    await hub.osu_check_fleet(refresh=False)
    assert any(n["kind"] == "spoke" for n in hub.osu_snapshot()["nodes"])
    del hub.active_connections["spoke-1"]
    snap = hub.osu_snapshot()
    assert not any(n["kind"] == "spoke" for n in snap["nodes"])


@pytest.mark.asyncio
async def test_check_while_a_node_is_offline_keeps_its_last_result():
    """A check right after a hub restart (fleet not reconnected yet) must not
    wipe the cached results of the nodes that haven't come back."""
    hub = _FakeHub(
        connections={"spoke-1": object(), "spoke-2": object()},
        responses={"spoke-1": {"eligible": True, "count": 2},
                   "spoke-2": {"eligible": True, "count": 4}})
    await hub.osu_check_fleet(refresh=False)
    del hub.active_connections["spoke-2"]
    await hub.osu_check_fleet(refresh=False)
    assert "spoke:spoke-2" in hub._osu_state()["nodes"]
    hub.active_connections["spoke-2"] = object()
    by_id = {n["id"]: n for n in hub.osu_snapshot()["nodes"]}
    assert by_id["spoke-2"]["count"] == 4


@pytest.mark.asyncio
async def test_mixed_fleet_some_checked_some_not():
    hub = _FakeHub(
        connections={"spoke-1": object(), "spoke-2": object()},
        module_metadata={"spoke-1": {"display_name": "Spoke One"},
                         "spoke-2": {"display_name": "Spoke Two"}},
        responses={"spoke-1": {"eligible": True, "count": 5}})
    # Only probe spoke-1 by pre-seeding state directly (simulate a check that
    # ran before spoke-2 connected).
    await hub.osu_check_fleet(refresh=False)
    # Reconnect a brand-new spoke-3 after the check ran.
    hub.active_connections["spoke-3"] = object()
    hub.state.system_state["module_metadata"]["spoke-3"] = {"display_name": "Spoke Three"}
    snap = hub.osu_snapshot()
    by_id = {n["id"]: n for n in snap["nodes"]}
    assert by_id["spoke-1"]["checked"] is True
    assert by_id["spoke-3"]["checked"] is False
    assert snap["totals"]["not_checked"] == 1


def test_targets_skip_appliance_spokes():
    hub = _FakeHub(
        connections={"nw-1": object(), "fw-1": object(), "px-1": object()},
        module_metadata={"nw-1": {"module_type": "nw"}, "fw-1": {"module_type": "firewall"},
                         "px-1": {"module_type": "pxmx"}})
    assert [t["id"] for t in hub._osu_targets()] == ["px-1", "hub"]


@pytest.mark.asyncio
async def test_error_envelope_is_unreachable_not_unmanaged():
    hub = _FakeHub(
        connections={"spoke-1": object()},
        responses={"spoke-1": {"status": "ERROR", "message": "Timed out waiting for spoke response"}})
    await hub.osu_check_fleet(refresh=False)
    node = next(n for n in hub.osu_snapshot()["nodes"] if n["kind"] == "spoke")
    assert node["unreachable"] is True
    assert "Timed out" in node["reason"]


@pytest.mark.asyncio
async def test_failed_listing_preserves_legacy_repair_controls():
    hub = _FakeHub(connections={"spoke-1": object()}, responses={"spoke-1": {
        "status": "ERROR", "eligible": True, "message": "listing failed",
        "apply_blocker": "no helper", "features": ["fix_access"], "reboot_required": True,
    }})
    await hub.osu_check_fleet(refresh=False)
    node = next(n for n in hub.osu_snapshot()["nodes"] if n["kind"] == "spoke")
    assert node["check_failed"] is True and node["eligible"] is None
    assert node["apply_blocker"] == "no helper" and "fix_access" in node["features"]
    assert node["reboot_required"] is True
    calls = []

    async def relay(target, cmd, data, timeout=None):
        calls.append((target, cmd))
        return {"payload": {"data": {"status": "ERROR", "message": "test response"}}}

    hub.request_response = relay
    result = await hub.osu_fix_access("spoke:spoke-1", "root", "test", actor="admin")
    assert calls == [("spoke-1", "OS_FIX_ACCESS")]
    assert result == {"status": "ERROR", "message": "test response"}


@pytest.mark.asyncio
@pytest.mark.parametrize("eligible,features,blocker", [
    (False, ["fix_access"], "no helper"),
    (True, "fix_access", "no helper"),
    (True, ["fix_access"], ["no helper"]),
])
async def test_failed_listing_rejects_unusable_repair_metadata(eligible, features, blocker):
    hub = _FakeHub(connections={"spoke-1": object()}, responses={"spoke-1": {
        "status": "ERROR", "eligible": eligible, "features": features, "apply_blocker": blocker,
        "reboot_required": "true",
    }})
    row = await hub._osu_check_one(next(t for t in hub._osu_targets() if t["kind"] == "spoke"), False)
    assert row["check_failed"] and not row["_strict_ok"] and not row["reboot_required"]
    assert not (row["apply_blocker"] and "fix_access" in row["features"])


@pytest.mark.asyncio
async def test_unmanaged_nodes_are_hidden_and_counted():
    hub = _FakeHub(
        connections={"spoke-1": object(), "spoke-2": object()},
        responses={"spoke-1": {"eligible": False, "reason": "not Debian"},
                   "spoke-2": {"eligible": True, "count": 1}})
    await hub.osu_check_fleet(refresh=False)
    snap = hub.osu_snapshot()
    ids = {n["id"] for n in snap["nodes"]}
    assert "spoke-1" not in ids and "spoke-2" in ids
    # hub (test host, ineligible) + spoke-1
    assert snap["totals"]["unmanaged"] == 2
    assert hub.osu_snapshot(only={"spoke:spoke-2"})["totals"]["unmanaged"] == 0


# ── auto-check schedule (WebUI-configurable) ────────────────────────────────

def test_autocheck_config_defaults_enabled_six_hours_when_unset():
    hub = _FakeHub()
    cfg = hub.osu_autocheck_config()
    assert cfg == {"enabled": True, "interval_hours": 6.0}


def test_seed_defaults_writes_config_once_and_never_overwrites():
    hub = _FakeHub()
    hub.seed_os_updates_check_defaults()
    stored = hub.state.system_state["global_config"]["os_updates_check"]
    assert stored == {"enabled": True, "interval_hours": 6.0}
    # An operator explicitly disabling it must survive a re-seed (e.g. hub
    # restart) — seeding is a ONE-TIME thing, never an overwrite.
    hub.osu_set_autocheck_config(False, 12)
    hub.seed_os_updates_check_defaults()
    assert hub.osu_autocheck_config() == {"enabled": False, "interval_hours": 12.0}


def test_set_autocheck_config_persists_and_reads_back():
    hub = _FakeHub()
    cfg = hub.osu_set_autocheck_config(True, 4)
    assert cfg == {"enabled": True, "interval_hours": 4.0}
    assert hub.osu_autocheck_config() == {"enabled": True, "interval_hours": 4.0}


def test_set_autocheck_config_clamps_bad_interval_to_minimum_one_hour():
    hub = _FakeHub()
    assert hub.osu_set_autocheck_config(True, 0)["interval_hours"] == 1.0
    assert hub.osu_set_autocheck_config(True, -5)["interval_hours"] == 1.0
    assert hub.osu_set_autocheck_config(True, "garbage")["interval_hours"] == 6.0


@pytest.mark.asyncio
async def test_autocheck_loop_runs_check_when_enabled(monkeypatch):
    hub = _FakeHub(connections={"spoke-1": object()},
                   module_metadata={"spoke-1": {"display_name": "Spoke One"}},
                   responses={"spoke-1": {"eligible": True, "count": 1}})
    hub.osu_set_autocheck_config(True, 1)  # 1h -> loop would sleep 3600s normally
    calls = []

    import hub_os_updates as hou
    monkeypatch.setattr(hou.asyncio, "sleep", _check_loop_sleep(calls, 2))
    with pytest.raises(asyncio.CancelledError):
        await hub.run_os_updates_check_loop()
    # The body ran once before the loop was cancelled on its 2nd sleep.
    assert hub._osu_state()["checked_at"] > 0


@pytest.mark.asyncio
async def test_autocheck_loop_skips_body_when_disabled(monkeypatch):
    hub = _FakeHub(connections={"spoke-1": object()},
                   module_metadata={"spoke-1": {"display_name": "Spoke One"}},
                   responses={"spoke-1": {"eligible": True, "count": 1}})
    hub.osu_set_autocheck_config(False, 6)
    calls = []

    import hub_os_updates as hou
    monkeypatch.setattr(hou.asyncio, "sleep", _check_loop_sleep(calls, 2))
    with pytest.raises(asyncio.CancelledError):
        await hub.run_os_updates_check_loop()
    # Disabled -> body never ran -> checked_at stays at its initial 0.0.
    assert hub._osu_state()["checked_at"] == 0.0
    # Disabled cycles use the short 300s re-check delay, not interval_hours*3600.
    assert 300.0 in calls


# ── selective apply / cancel / reboot / persistence ──────────────────────────

class _RecordingHub(_FakeHub):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.sent = []

    async def request_response(self, target, cmd, data, timeout=None):
        self.sent.append((target, cmd, dict(data or {})))
        if cmd.endswith("CHECK"):
            return await super().request_response(target, cmd, data, timeout)
        return {"payload": {"data": {"status": "SUCCESS", "message": ""}}}


_PKGS = [{"package": "openssl", "security": True},
         {"package": "curl", "security": False}]


def _checked_hub(features=("packages", "reboot"), blocker=""):
    hub = _RecordingHub(
        connections={"spoke-1": object()},
        agent_info={"guid-123": {"spoke_id": "spoke-1", "agent_id": "pve-host-1",
                                 "hostname": "pve1"}},
        module_metadata={"spoke-1": {"display_name": "Spoke One"}},
        responses={k: {"eligible": True, "count": 2, "packages": _PKGS,
                       "features": list(features), "apply_blocker": blocker,
                       "reboot_required": True}
                   for k in ("spoke-1", "pve-host-1")})
    return hub


async def _drain():
    for _ in range(20):
        await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_guid_keyed_agent_is_relayed_by_its_raw_agent_id():
    hub = _checked_hub()
    await hub.osu_check_fleet(refresh=False)
    checks = [s for s in hub.sent if s[1] == "AGENT_OS_UPDATE_CHECK"]
    assert checks and checks[0][2]["agent_id"] == "pve-host-1"
    node = next(n for n in hub.osu_snapshot()["nodes"] if n["kind"] == "agent")
    assert node["id"] == "guid-123" and node["count"] == 2


@pytest.mark.asyncio
async def test_apply_selected_packages_uses_the_package_command():
    hub = _checked_hub()
    await hub.osu_check_fleet(refresh=False)
    hub.sent.clear()
    r = await hub.osu_apply_fleet(packages={"agent:guid-123": ["openssl"]},
                                  node_keys=["spoke:spoke-1"])
    assert r == {"status": "SUCCESS", "queued": 2}
    await _drain()
    applies = [s for s in hub.sent if "APPLY" in s[1]]
    assert ("spoke-1", "OS_UPDATE_APPLY", {}) in applies
    assert ("spoke-1", "AGENT_OS_UPDATE_APPLY_PACKAGES",
            {"agent_id": "pve-host-1", "packages": ["openssl"]}) in applies
    assert hub._osu_state()["run"]["status"] == "finished"


@pytest.mark.asyncio
async def test_security_only_sends_only_security_packages():
    hub = _checked_hub()
    await hub.osu_check_fleet(refresh=False)
    hub.sent.clear()
    await hub.osu_apply_fleet(node_keys=["spoke:spoke-1"], security_only=True)
    await _drain()
    assert ("spoke-1", "OS_UPDATE_APPLY_PACKAGES", {"packages": ["openssl"]}) in hub.sent


@pytest.mark.asyncio
async def test_bad_selections_are_refused_before_anything_runs():
    hub = _checked_hub(features=())
    await hub.osu_check_fleet(refresh=False)
    hub.sent.clear()
    r = await hub.osu_apply_fleet(packages={"spoke:spoke-1": ["openssl"]})
    assert r["status"] == "ERROR" and "LM update" in r["message"]
    hub = _checked_hub()
    await hub.osu_check_fleet(refresh=False)
    hub.sent.clear()
    r = await hub.osu_apply_fleet(packages={"spoke:spoke-1": ["not-pending"]})
    assert r["status"] == "ERROR" and "not pending" in r["message"]
    r = await hub.osu_apply_fleet(node_keys=["spoke:nope"])
    assert r["status"] == "ERROR"
    assert not hub.sent and hub._osu_state()["run"] is None


@pytest.mark.asyncio
async def test_blocked_nodes_are_excluded_from_apply_all():
    hub = _checked_hub(blocker="no helper")
    await hub.osu_check_fleet(refresh=False)
    r = await hub.osu_apply_fleet()
    assert r["status"] == "ERROR"
    assert hub.osu_snapshot()["totals"]["blocked"] == 2


@pytest.mark.asyncio
async def test_cancel_skips_queued_nodes():
    hub = _checked_hub()
    await hub.osu_check_fleet(refresh=False)
    await hub.osu_apply_fleet()
    assert hub.osu_cancel_run("me")["status"] == "SUCCESS"
    await _drain()
    run = hub._osu_state()["run"]
    assert run["status"] == "cancelled"
    assert all(i["status"] == "skipped" for i in run["items"])
    assert hub.osu_cancel_run("me")["status"] == "ERROR"


@pytest.mark.asyncio
async def test_reboot_is_explicit_feature_gated_and_relayed_by_name():
    hub = _checked_hub()
    await hub.osu_check_fleet(refresh=False)
    r = await hub.osu_reboot_node("agent:guid-123", actor="me")
    assert r["status"] == "SUCCESS"
    assert ("spoke-1", "AGENT_OS_REBOOT", {"agent_id": "pve-host-1"}) in hub.sent
    old = _checked_hub(features=())
    await old.osu_check_fleet(refresh=False)
    r = await old.osu_reboot_node("spoke:spoke-1")
    assert r["status"] == "ERROR" and "LM update" in r["message"]
    assert not any(s[1] == "OS_REBOOT" for s in old.sent)


@pytest.mark.asyncio
async def test_state_persists_and_an_inflight_run_loads_as_interrupted(tmp_path):
    hub = _checked_hub()
    hub.cache_dir = str(tmp_path)
    await hub.osu_check_fleet(refresh=False)
    st = hub._osu_state()
    st["run"] = {"status": "running", "done": 0, "total": 3, "current": "x",
                 "items": [{"key": "a", "status": "applying"},
                           {"key": "b", "status": "queued"},
                           {"key": "c", "status": "rebooting"}]}
    await hub._osu_file().flush_now()
    fresh = _checked_hub()
    fresh.cache_dir = str(tmp_path)
    fresh.osu_load_state()
    run = fresh._osu_state()["run"]
    assert run["status"] == "interrupted"
    # A node cut off mid-reboot is interrupted too, never left "rebooting" in a run that is over.
    assert [i["status"] for i in run["items"]] == ["interrupted", "skipped", "interrupted"]
    assert "rebooting" in run["items"][2]["message"] and "updating" in run["items"][0]["message"]
    node = next(n for n in fresh.osu_snapshot()["nodes"] if n["kind"] == "spoke")
    assert node["checked"] is True and node["count"] == 2


@pytest.mark.asyncio
async def test_a_run_saved_before_reboot_state_keeps_flagging_a_bad_reboot(tmp_path):
    """The auto_reboot texts the earlier code wrote map to the state the page badges on; texts that
    report no problem, and items that already have a state, are left alone."""
    texts = {
        "failed: no route — maintenance mode cleared": "failed",
        "failed: Timed out waiting for spoke response — maintenance mode cleared": "unconfirmed",
        "failed: maintenance mode: busy": "not_started",
        # The earlier code never turned maintenance mode off after an enable with no answer.
        "failed: maintenance mode: Timed out waiting for spoke response": "drained",
        "failed: maintenance mode: Spoke s1 connection closed/blocked mid-send: boom": "drained",
        "failed: maintenance mode: Spoke s1 is not connected": "not_started",
        "failed: guests did not move off in time (vm1) — not rebooted, maintenance mode cleared":
            "not_started",
        "failed: guests did not move off in time (vm1) — not rebooted, maintenance mode NOT cleared: x":
            "drained",
        "failed: did not come back within 20 min — left in maintenance mode, rest of the run stopped":
            "drained",
        "rebooted, but maintenance mode NOT cleared: x": "drained",
        "failed: node can't be rebooted from LM (needs an LM update)": "not_started",
        "not rebooted: the Proxmox agent needs an update before it can reboot safely": "not_started",
        "scheduled": None, "rebooted (cluster maintenance mode)": None, "not needed": None,
    }
    hub = _checked_hub()
    hub.cache_dir = str(tmp_path)
    items = [{"key": f"n{i}", "status": "done", "auto_reboot": t} for i, t in enumerate(texts)]
    items.append({"key": "kept", "status": "done", "auto_reboot": "failed: x", "reboot_state": "ok"})
    hub._osu_state()["run"] = {"status": "finished", "items": items}
    await hub._osu_file().flush_now()
    fresh = _checked_hub()
    fresh.cache_dir = str(tmp_path)
    fresh.osu_load_state()
    got = fresh._osu_state()["run"]["items"]
    assert [i.get("reboot_state") for i in got[:-1]] == list(texts.values())
    assert got[-1]["reboot_state"] == "ok"


# ── auto-patch ───────────────────────────────────────────────────────────────

def _hub_with(nodes):
    hub = _RecordingHub()
    hub._osu_state()["nodes"] = {}
    hub.osu_snapshot = lambda: {"nodes": nodes}
    hub.osu_set_autopatch_window({"start": "00:00", "end": "00:00"})  # any time
    applied = []

    async def _apply(node_keys=None, actor="", packages=None, security_only=False,
                     reboot_after=None, until=None):
        applied.append((node_keys, actor, security_only))
        hub.applied_packages = packages
        hub.reboot_after = reboot_after
        hub.until = until
        return {"status": "SUCCESS", "queued": len(node_keys)}
    hub.osu_apply_fleet = _apply
    return hub, applied


def _node(kind, nid, count=2, security=1, blocker="", features=("packages",), packages=()):
    return {"kind": kind, "id": nid, "label": nid, "eligible": True, "count": count,
            "security_count": security, "apply_blocker": blocker,
            "features": list(features),
            "packages": [{"package": name, "security": sec} for name, sec in packages]}


def test_new_nodes_are_enrolled_in_autopatch_and_reboot():
    hub = _FakeHub()
    hub._osu_enroll_new_nodes(["hub:hub", "spoke:s1"])  # first run: just remember the fleet
    assert hub.osu_autopatch_config()["nodes"] == []
    hub.osu_set_autopatch_node("spoke:s1", True)
    hub.osu_set_autopatch_node("spoke:s1", False)  # operator opted out
    hub._osu_enroll_new_nodes(["hub:hub", "spoke:s1", "agent:a1"])
    cfg = hub.osu_autopatch_config()
    assert cfg["nodes"] == ["agent:a1"]
    assert cfg["reboot_nodes"] == ["agent:a1"]


def test_autopatch_has_no_nodes_by_default():
    assert _FakeHub().osu_autopatch_config() == {
        "security_only": True, "nodes": [], "exclude": [], "reboot_nodes": [],
        "window": {"start": "01:00", "end": "05:00", "tz": "UTC"}}


def test_autopatch_nodes_are_approved_one_at_a_time():
    hub = _FakeHub()
    hub.osu_set_autopatch_node("spoke:s1", True)
    hub.osu_set_autopatch_node("agent:a1", True)
    hub.osu_set_autopatch_node("spoke:s1", False)
    hub.osu_set_autopatch_security_only(False)
    hub.osu_set_autopatch_exclude([" linux-image-* ", "", "docker-ce"])
    assert hub.osu_autopatch_config() == {"security_only": False, "nodes": ["agent:a1"],
                                          "exclude": ["docker-ce", "linux-image-*"],
                                          "reboot_nodes": ["agent:a1"],
                                          "window": {"start": "01:00", "end": "05:00", "tz": "UTC"}}


def test_autoreboot_is_on_by_default_and_per_node():
    hub = _FakeHub(connections={"spoke-1": object(), "spoke-2": object()})
    hub.osu_set_autopatch_node("spoke:spoke-1", True)
    hub.osu_set_autopatch_node("spoke:spoke-2", True)
    hub.osu_set_autoreboot_node("spoke:spoke-2", False)
    # Re-approving an already approved node keeps the operator's choice.
    hub.osu_set_autopatch_node("spoke:spoke-2", True)
    flags = {n["id"]: n["auto_reboot"] for n in hub.osu_snapshot()["nodes"]}
    assert flags == {"spoke-1": True, "spoke-2": False, "hub": False}
    hub.osu_set_autopatch_node("spoke:spoke-1", False)
    assert hub.osu_autopatch_config()["reboot_nodes"] == []
    with pytest.raises(ValueError):
        hub.osu_set_autoreboot_node("spoke:spoke-1", True)


@pytest.mark.asyncio
async def test_autopatch_asks_to_reboot_only_autoreboot_nodes():
    hub, applied = _hub_with([_node("spoke", "s1"), _node("spoke", "s2")])
    hub.osu_set_autopatch_node("spoke:s1", True)
    hub.osu_set_autopatch_node("spoke:s2", True)
    hub.osu_set_autoreboot_node("spoke:s2", False)
    await hub.osu_autopatch()
    assert hub.reboot_after == ["spoke:s1"]


def _autoreboot_hub(applied):
    """Hub whose apply/reboot are recorded in order; ``applied`` maps a node
    id to how many packages its apply installs."""
    nodes = [_node("spoke", "s1", features=("reboot",)), _node("spoke", "s2", features=("reboot",)),
             _node("hub", "hub", features=("reboot",))]
    hub = _RecordingHub()
    hub.osu_snapshot = lambda: {"nodes": nodes}
    events = []

    async def _apply_one(n):
        events.append(("apply", n["id"]))
        return {"status": "SUCCESS", "applied": applied[n["id"]], "reboot_required": False}

    async def _reboot(n, actor):
        events.append(("reboot", n["id"], actor))
        return {"status": "SUCCESS"}

    async def _no_check(refresh=False):
        return None
    hub._osu_apply_one, hub._osu_reboot, hub.osu_check_fleet = _apply_one, _reboot, _no_check
    return hub, events


@pytest.mark.asyncio
async def test_autoreboot_reboots_spokes_before_patching_the_hub_and_the_hub_last():
    hub, events = _autoreboot_hub({"s1": 3, "s2": 0, "hub": 1})
    await hub.osu_apply_fleet(node_keys=["hub:hub", "spoke:s1", "spoke:s2"], actor="auto-patch",
                              reboot_after=["spoke:s1", "spoke:s2", "hub:hub"])
    await _drain()
    # s2 installed nothing, so it is not rebooted.
    assert events == [("apply", "s1"), ("apply", "s2"), ("reboot", "s1", "auto-reboot"),
                      ("apply", "hub"), ("reboot", "hub", "auto-reboot")]
    items = {i["key"]: i.get("auto_reboot") for i in hub._osu_state()["run"]["items"]}
    assert items == {"spoke:s1": "scheduled", "spoke:s2": None, "hub:hub": "scheduled"}
    states = {i["key"]: i.get("reboot_state") for i in hub._osu_state()["run"]["items"]}
    assert states == {"spoke:s1": "ok", "spoke:s2": None, "hub:hub": "ok"}


@pytest.mark.asyncio
async def test_reboot_by_hand_ends_the_failed_auto_reboot_mark():
    """After a failed auto-reboot, a Reboot click that fails changes nothing and one that goes
    through clears the node's "reboot failed" mark, so the page stops flagging it for good."""
    hub, _ = _autoreboot_hub({"s1": 3, "s2": 0, "hub": 0})
    up = [False]

    async def _reboot(n, actor):
        return {"status": "SUCCESS"} if up[0] else {"status": "ERROR", "message": "no route"}
    hub._osu_reboot = _reboot
    await hub.osu_apply_fleet(node_keys=["spoke:s1"], reboot_after=["spoke:s1"])
    await _drain()
    item = hub._osu_state()["run"]["items"][0]
    assert (item["reboot_state"], item["auto_reboot"]) == ("failed", "failed: no route")
    assert (await hub.osu_reboot_node("spoke:s1", actor="me"))["status"] == "ERROR"
    assert item["reboot_state"] == "failed"
    up[0] = True
    assert (await hub.osu_reboot_node("spoke:s1", actor="me"))["status"] == "SUCCESS"
    assert (item["reboot_state"], item["auto_reboot"]) == ("ok", "scheduled by hand")


@pytest.mark.asyncio
async def test_an_unanswered_reboot_stays_flagged_until_a_reboot_by_hand_goes_through():
    hub, _ = _autoreboot_hub({"s1": 3, "s2": 0, "hub": 0})
    up = [False]

    async def _reboot(n, actor):
        if up[0]:
            return {"status": "SUCCESS"}
        return {"status": "ERROR", "state": "unconfirmed",
                "message": "Timed out waiting for spoke response"}
    hub._osu_reboot = _reboot
    await hub.osu_apply_fleet(node_keys=["spoke:s1"], reboot_after=["spoke:s1"])
    await _drain()
    item = hub._osu_state()["run"]["items"][0]
    assert item["reboot_state"] == "unconfirmed"
    up[0] = True
    assert (await hub.osu_reboot_node("spoke:s1", actor="me"))["status"] == "SUCCESS"
    assert (item["reboot_state"], item["auto_reboot"]) == ("ok", "scheduled by hand")


@pytest.mark.asyncio
@pytest.mark.parametrize("kind, outcome, expected", [
    ("spoke", {"payload": {"data": {"status": "SUCCESS"}}}, "ok"),
    ("spoke", ConnectionError("Spoke s1 is not connected"), "not_started"),
    ("spoke", ConnectionError("Spoke s1 connection closed/blocked mid-send: boom"), "unconfirmed"),
    ("spoke", ConnectionError("Spoke s1 connection closed/blocked mid-send: Spoke s1 is not connected"),
     "unconfirmed"),
    ("spoke", RuntimeError("Spoke s1 is not connected"), "unconfirmed"),
    ("agent", ConnectionError("Spoke s1 is not connected"), "not_started"),
    ("agent", ConnectionError("Spoke other is not connected"), "unconfirmed"),
    ("spoke", {"status": "ERROR", "message": "Timed out waiting for spoke response"}, "unconfirmed"),
    ("spoke", {"status": "ERROR", "message": "Timed out waiting for spoke response",
               "updating": True, "draining": True}, "not_started"),
    ("agent", {"payload": {"data": {"status": "ERROR", "message": "Agent response timeout"}}},
     "unconfirmed"),
    ("spoke", {"payload": {"data": {"status": "ERROR", "message": "ssh refused"}}}, "failed"),
    ("spoke", RuntimeError("boom"), "unconfirmed"),
    ("spoke", ConnectionError("socket reset"), "unconfirmed"),
    ("spoke", "garbage", "unconfirmed"),
    ("spoke", {"payload": {"data": {"message": "no status"}}}, "unconfirmed"),
    ("spoke", {"payload": {"data": {"status": "WEIRD"}}}, "unconfirmed"),
    ("spoke", {"status": "ERROR", "message": "pmxcfs busy", "draining": True}, "failed"),
    # A non-dict payload.data is unwrapped to a string or list: not a clear ERROR, so unconfirmed.
    ("spoke", {"payload": {"data": "pending"}}, "unconfirmed"),
    ("spoke", {"payload": {"data": ["pending"]}}, "unconfirmed"),
    ("agent", {"payload": {"data": "pending"}}, "unconfirmed"),
    ("agent", {"payload": {"data": ["pending"]}}, "unconfirmed"),
    ("hub", {"status": "ERROR", "message": "timed out"}, "failed"),
])
async def test_reboot_command_says_whether_it_was_never_sent_unanswered_or_refused(
        monkeypatch, kind, outcome, expected):
    """request_response raises ConnectionError "not connected" when nothing went out (never
    rebooted) but "closed/blocked mid-send" when the frame may have gone out; it answers a timeout
    with a plain ERROR reply (the command may have run: check the node) and an updating spoke with
    the same text plus ``draining`` (it skipped the send: nothing went out). A reply from the
    spoke itself is a clear failure, and a local hub reboot cannot "time out"."""
    hub = _checked_hub()

    async def _request(target, cmd, data, timeout=None):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome
    hub.request_response = _request
    if kind == "hub":
        import os_update
        monkeypatch.setattr(os_update, "reboot_node", lambda: outcome)
    node = {"kind": kind, "id": "s1", "label": "S1", "spoke_id": "s1", "agent_id": "a1"}
    res = await hub._osu_reboot(node, "me")
    assert res["state"] == expected
    assert (res["status"] == "SUCCESS") == (expected == "ok")


@pytest.mark.asyncio
async def test_no_reboot_without_reboot_after_or_when_cancelled():
    hub, events = _autoreboot_hub({"s1": 3, "s2": 3, "hub": 1})
    await hub.osu_apply_fleet(node_keys=["spoke:s1"])
    await _drain()
    assert events == [("apply", "s1")]
    hub, events = _autoreboot_hub({"s1": 3, "s2": 3, "hub": 1})
    await hub.osu_apply_fleet(node_keys=["spoke:s1", "spoke:s2"], reboot_after=["spoke:s1"])
    hub.osu_cancel_run("me")
    await _drain()
    assert not any(e[0] == "reboot" for e in events)


def test_snapshot_flags_approved_nodes():
    hub = _FakeHub(connections={"spoke-1": object(), "spoke-2": object()})
    hub.osu_set_autopatch_node("spoke:spoke-1", True)
    flags = {n["id"]: n["auto_patch"] for n in hub.osu_snapshot()["nodes"]}
    assert flags == {"spoke-1": True, "spoke-2": False, "hub": False}


@pytest.mark.asyncio
async def test_autopatch_with_no_approved_nodes_does_nothing():
    hub, applied = _hub_with([_node("spoke", "s1")])
    assert (await hub.osu_autopatch())["status"] == "SKIPPED"
    assert not applied


@pytest.mark.asyncio
async def test_autopatch_only_patches_approved_nodes():
    hub, applied = _hub_with([
        _node("spoke", "s1"),
        _node("spoke", "not-approved"),
        _node("spoke", "s2", security=0),
        _node("agent", "a1", blocker="no helper"),
        _node("agent", "old", features=()),
        _node("hub", "hub"),
    ])
    for k in ("spoke:s1", "spoke:s2", "agent:a1", "agent:old", "hub:hub"):
        hub.osu_set_autopatch_node(k, True)
    await hub.osu_autopatch()
    assert applied == [(["spoke:s1", "hub:hub"], "auto-patch", True)]


@pytest.mark.asyncio
async def test_autopatch_all_updates():
    hub, applied = _hub_with([_node("spoke", "s2", security=0)])
    hub.osu_set_autopatch_node("spoke:s2", True)
    hub.osu_set_autopatch_security_only(False)
    await hub.osu_autopatch()
    assert applied == [(["spoke:s2"], "auto-patch", False)]


@pytest.mark.asyncio
async def test_autopatch_never_installs_excluded_packages():
    pending = [("linux-image-amd64", True), ("openssl", True), ("docker-ce", False), ("vim", False)]
    hub, applied = _hub_with([
        _node("spoke", "s1", count=4, security=2, packages=pending),
        _node("spoke", "only-kernel", count=1, packages=[("linux-image-amd64", True)]),
        _node("agent", "old", features=(), packages=pending),
    ])
    for k in ("spoke:s1", "spoke:only-kernel", "agent:old"):
        hub.osu_set_autopatch_node(k, True)
    hub.osu_set_autopatch_security_only(False)
    hub.osu_set_autopatch_exclude(["linux-image-*", "docker-ce"])
    await hub.osu_autopatch()
    assert applied == [(["spoke:s1"], "auto-patch", False)]
    assert hub.applied_packages == {"spoke:s1": ["openssl", "vim"]}


@pytest.mark.asyncio
async def test_autopatch_exclude_with_security_only():
    pending = [("linux-image-amd64", True), ("openssl", True), ("vim", False)]
    hub, applied = _hub_with([_node("spoke", "s1", count=3, security=2, packages=pending)])
    hub.osu_set_autopatch_node("spoke:s1", True)
    hub.osu_set_autopatch_exclude(["linux-image-*"])
    await hub.osu_autopatch()
    assert hub.applied_packages == {"spoke:s1": ["openssl"]}


@pytest.mark.asyncio
async def test_autopatch_waits_for_a_running_run():
    hub, applied = _hub_with([_node("spoke", "s1")])
    hub.osu_set_autopatch_node("spoke:s1", True)
    hub._osu_state()["run"] = {"status": "running"}
    assert (await hub.osu_autopatch())["status"] == "SKIPPED"
    assert not applied


@pytest.mark.asyncio
async def test_scheduled_check_only_checks(monkeypatch):
    hub = _FakeHub()
    ran = []

    async def _check(refresh=True):
        ran.append("check")

    async def _autopatch():
        ran.append("autopatch")
    hub.osu_check_fleet = _check
    hub.osu_autopatch = _autopatch
    calls = []

    import hub_os_updates as hou
    monkeypatch.setattr(hou.asyncio, "sleep", _check_loop_sleep(calls, 2))
    with pytest.raises(asyncio.CancelledError):
        await hub.run_os_updates_check_loop()
    assert ran == ["check"]


@pytest.mark.asyncio
async def test_autopatch_tick_checks_then_patches_only_when_due(monkeypatch):
    hub, applied = _hub_with([_node("spoke", "s1")])
    ran = []

    async def _check(refresh=True):
        ran.append("check")
    hub.osu_check_fleet = _check
    ticks = []

    async def _fake_sleep(_secs):
        ticks.append(_secs)
        if len(ticks) >= 3:
            raise asyncio.CancelledError()

    import hub_os_updates as hou
    monkeypatch.setattr(hou.asyncio, "sleep", _fake_sleep)
    with pytest.raises(asyncio.CancelledError):
        await hub.run_os_updates_autopatch_loop()
    assert ran == [] and not applied  # nothing approved yet
    hub.osu_set_autopatch_node("spoke:s1", True)
    ticks.clear()
    with pytest.raises(asyncio.CancelledError):
        await hub.run_os_updates_autopatch_loop()
    # Two ticks inside the same window: one check + one run.
    assert ran == ["check"] and len(applied) == 1


# ── fix access ───────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_fix_access_relays_login_to_a_blocked_agent():
    hub = _checked_hub(features=("packages", "reboot", "fix_access"), blocker="no helper")
    await hub.osu_check_fleet(refresh=False)
    hub.sent.clear()
    r = await hub.osu_fix_access("agent:guid-123", "root", "pw", actor="admin")
    assert r["status"] == "SUCCESS"
    assert ("spoke-1", "AGENT_OS_FIX_ACCESS",
            {"agent_id": "pve-host-1", "username": "root", "password": "pw"}) in hub.sent


@pytest.mark.asyncio
async def test_fix_access_refuses_unblocked_or_old_nodes():
    hub = _checked_hub(features=("packages", "reboot", "fix_access"))
    await hub.osu_check_fleet(refresh=False)
    assert (await hub.osu_fix_access("spoke:spoke-1", "root", "pw"))["status"] == "ERROR"
    hub = _checked_hub(blocker="no helper")
    await hub.osu_check_fleet(refresh=False)
    r = await hub.osu_fix_access("spoke:spoke-1", "root", "pw")
    assert r["status"] == "ERROR" and "LM update" in r["message"]


@pytest.mark.asyncio
async def test_autopatch_runs_at_most_once_per_window():
    hub, applied = _hub_with([_node("spoke", "s1")])
    hub.osu_set_autopatch_node("spoke:s1", True)
    await hub.osu_autopatch()
    # A hub restart re-runs the loop body straight away — no second run.
    assert (await hub.osu_autopatch())["status"] == "SKIPPED"
    assert len(applied) == 1


def _ts(text, tz="UTC"):
    from datetime import datetime
    from zoneinfo import ZoneInfo
    return datetime.strptime(text, "%Y-%m-%d %H:%M").replace(tzinfo=ZoneInfo(tz)).timestamp()


@pytest.mark.parametrize("start,end,tz,now,expected", [
    ("01:00", "05:00", "UTC", "2026-11-02 03:00", ("2026-11-02 01:00", "2026-11-02 05:00")),
    ("01:00", "05:00", "UTC", "2026-11-02 05:00", None),
    ("01:00", "05:00", "UTC", "2026-11-02 00:59", None),
    # across midnight, both sides of it
    ("22:00", "04:00", "UTC", "2026-11-02 23:30", ("2026-11-02 22:00", "2026-11-03 04:00")),
    ("22:00", "04:00", "UTC", "2026-11-03 01:00", ("2026-11-02 22:00", "2026-11-03 04:00")),
    ("22:00", "04:00", "UTC", "2026-11-03 12:00", None),
    # start == end: any time
    ("02:00", "02:00", "UTC", "2026-11-03 01:59", ("2026-11-02 02:00", "2026-11-03 02:00")),
])
def test_window_bounds(start, end, tz, now, expected):
    import hub_os_updates as hou
    got = hou.window_bounds({"start": start, "end": end, "tz": tz}, _ts(now))
    assert got == (None if expected is None else tuple(_ts(t) for t in expected))


def test_window_is_in_the_configured_timezone():
    import hub_os_updates as hou
    w = {"start": "01:00", "end": "05:00", "tz": "America/Chicago"}
    assert hou.window_bounds(w, _ts("2026-11-02 03:00", "America/Chicago"))
    assert hou.window_bounds(w, _ts("2026-11-02 03:00")) is None  # 21:00 in Chicago


def test_bad_window_is_refused():
    hub = _FakeHub()
    for bad in ({"start": "25:00"}, {"end": "x"}, {"tz": "Mars/Base"}):
        with pytest.raises(ValueError):
            hub.osu_set_autopatch_window(bad)


@pytest.mark.asyncio
async def test_autopatch_waits_for_the_window(monkeypatch):
    import hub_os_updates as hou
    hub, applied = _hub_with([_node("spoke", "s1")])
    hub.osu_set_autopatch_node("spoke:s1", True)
    hub.osu_set_autopatch_window({"start": "01:00", "end": "05:00", "tz": "UTC"})
    monkeypatch.setattr(hou.time, "time", lambda: _ts("2026-11-02 12:00"))
    r = await hub.osu_autopatch()
    assert r["status"] == "SKIPPED" and "maintenance window" in r["message"]
    monkeypatch.setattr(hou.time, "time", lambda: _ts("2026-11-02 01:05"))
    await hub.osu_autopatch()
    assert len(applied) == 1 and hub.until == _ts("2026-11-02 05:00")


@pytest.mark.asyncio
async def test_run_starts_no_node_after_the_window_closes():
    hub, events = _autoreboot_hub({"s1": 1, "s2": 1, "hub": 1})
    await hub.osu_apply_fleet(node_keys=["spoke:s1", "spoke:s2"], until=1.0)
    await _drain()
    assert events == []
    assert {i["message"] for i in hub._osu_state()["run"]["items"]} == {"maintenance window ended"}


# ── auto-reboot of a clustered Proxmox node ─────────────────────────────────

def _cluster_hub(monkeypatch, guests_polls, back_after=1, reboot_required=True, *, ready=False):
    """Two clustered pxmx agents. ``guests_polls`` is what successive
    maintenance status calls report as HA guests still on the node; the node
    answers a check without a pending reboot after ``back_after`` polls."""
    import hub_os_updates as hou
    for name in ("_MAINT_POLL_S", "_REBOOT_GRACE_S"):
        monkeypatch.setattr(hou, name, 0)
    feats = ("reboot", "maintenance", "maintenance-preflight-v1", "maintenance-safety-v2")
    nodes = [{**_node("agent", a, features=feats), "spoke_id": "sp", "agent_id": a,
              "pve_cluster": {"name": "lab", "node": a, "nodes": 2}} for a in ("pve1", "pve2")]
    hub, events = _autoreboot_hub({"pve1": 1, "pve2": 1})
    if ready:
        hub._osu_cluster_readiness = lambda _node, _mode: {"state": "ready"}
    hub.state.system_state["module_metadata"]["sp"] = {"tenant_id": "tenant-a"}
    hub.osu_snapshot = lambda: {"nodes": nodes}
    hub._osu_targets = lambda: [{**n, "spoke_module_type": "hypervisor"} for n in nodes]
    async def _preflight(_node, _run):
        return "1" * 32, lambda: None

    hub._osu_preflight_cluster = _preflight
    apply_one = hub._osu_apply_one

    async def _apply(n):
        d = await apply_one(n)
        return {**d, "reboot_required": reboot_required}
    hub._osu_apply_one = _apply
    polls = list(guests_polls)

    async def _maint(n, action):
        if action.startswith("preflight-"):
            return {"status": "SUCCESS", "preflight": "ready", "cluster": "lab",
                    "node": n["id"], "nodes": ["pve1", "pve2"], "maintenance_safety_v2": True}
        if action.startswith("enable-preflight:"):
            action = "enable"
        events.append(("maint", n["id"], action))
        guests = polls.pop(0) if action != "disable" and polls else []
        return {"status": "SUCCESS", "maintenance": action != "disable",
                "ha_guests": guests, "local_guests": [], "draining": False, "busy": False,
                "maintenance_safety_v2": True, "maintenance_intent_pending": action != "disable"}
    hub._osu_maintenance = _maint
    checks = {"n": 0}

    async def _check(t, refresh):
        checks["n"] += 1
        return {"eligible": True, "reboot_required": checks["n"] < back_after}
    hub._osu_check_one = _check
    return hub, events


@pytest.mark.asyncio
async def test_cluster_patch_waits_for_every_agent_preflight(monkeypatch):
    """No host enters maintenance or patches while a cluster lock wait is running."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    release = asyncio.Event()
    maint = hub._osu_maintenance

    async def preflight(n, action):
        if action.startswith("preflight-"):
            events.append(("preflight", n["id"], action.split(":")[0]))
            return {"status": "SUCCESS", "preflight": "ready" if release.is_set() else "running",
                    "cluster": "lab", "node": n["id"], "nodes": ["pve1", "pve2"],
                    "maintenance_safety_v2": True}
        return await maint(n, action)

    hub._osu_maintenance = preflight
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(5):
        await _drain()
    assert {event[1] for event in events if event[0] == "preflight"} == {"pve1", "pve2"}
    assert not any(event[0] in ("apply", "maint", "reboot") for event in events)
    release.set()
    for _ in range(10):
        await _drain()
    operations = [event for event in events if event[0] != "preflight"]
    assert operations == [("maint", "pve1", "enable"), ("apply", "pve1"),
                          ("reboot", "pve1", "auto-reboot"), ("maint", "pve1", "disable")]


# ── clustered reboot: safety-v2 state gate (manual Reboot and patch roll) ────

_MISSING = object()  # a field the reply leaves out entirely
# Each gap is (field, value). A missing, None, non-bool or string value never proves a clear state.
_MALFORMED_FIELDS = [
    ("maintenance", _MISSING), ("maintenance", None), ("maintenance", 1), ("maintenance", "true"),
    ("busy", _MISSING), ("busy", None), ("busy", 0), ("busy", "false"),
    ("maintenance_safety_v2", _MISSING), ("maintenance_safety_v2", False),
    ("maintenance_safety_v2", "true"),
    # Ownership: a clustered enable/status must prove the SDK intent is held (strictly True).
    ("maintenance_intent_pending", False), ("maintenance_intent_pending", _MISSING),
    ("maintenance_intent_pending", None), ("maintenance_intent_pending", 0),
    ("maintenance_intent_pending", "true"),
]


def _maint_reply(*, maintenance=True, draining=False, guests=(), busy=False):
    """A well-typed SUCCESS maintenance reply from a safety-v2 clustered agent that holds its own
    intent (``maintenance_intent_pending`` True, as the SDK keeps it until a verified disable)."""
    return {"status": "SUCCESS", "maintenance": maintenance, "draining": draining,
            "ha_guests": list(guests), "local_guests": [], "busy": busy,
            "maintenance_safety_v2": True, "maintenance_intent_pending": True}


def _with_field(reply, field, value):
    """``reply`` with one field replaced by ``value``, or removed when ``value`` is _MISSING."""
    out = dict(reply)
    if value is _MISSING:
        out.pop(field)
    else:
        out[field] = value
    return out


def _script_maint(hub, events, enable, statuses, *, gate=None):
    """Replace the maintenance call on ``hub``: ``enable`` answers the enable, ``statuses`` answer
    successive status calls (the last one repeats), and disable answers a clean reply. ``gate`` is
    an ``(held, release)`` pair of events: the second status call sets ``held`` and waits for
    ``release`` before it answers, so a test can observe the node while it is still drained."""
    queue = list(statuses)
    calls = {"status": 0}

    async def _maint(n, action):
        """Return scripted states, holding the second status until released."""
        events.append(("maint", n["id"], action))
        if action == "enable":
            return dict(enable)
        if action == "disable":
            return {**_maint_reply(maintenance=False), "maintenance_intent_pending": False}
        calls["status"] += 1
        if gate and calls["status"] == 2:
            gate[0].set()
            await gate[1].wait()
        return dict(queue.pop(0) if len(queue) > 1 else queue[0])
    hub._osu_maintenance = _maint


def _cluster_reboot_hub(monkeypatch, enable, statuses, *, gate=None):
    """The two-node cluster hub from ``_cluster_hub`` with a scripted maintenance call for pve1."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    _script_maint(hub, events, enable, statuses, gate=gate)

    async def _no_snapshot(n, run, item):
        """Let the entry-state test reach maintenance without snapshot I/O."""
        return True
    hub._osu_prepatch_snapshot = _no_snapshot
    return hub, events


async def _reboot_pve1(hub, patch):
    """Run the clustered reboot step for pve1: a manual Reboot (no apply_item), or a patch-roll
    item that is applied and then rebooted (``patch`` True)."""
    run = {"current": "", "reboot_after": ["agent:pve1"]}
    item = {"key": "agent:pve1", "status": "queued"} if patch else None
    node = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"},
            "features": ["reboot", "maintenance"]}
    return await hub._osu_cluster_reboot_steps(node, run, "auto-reboot", {"reboot": False},
                                               apply_item=item)


@pytest.mark.asyncio
@pytest.mark.parametrize("patch", [False, True])
@pytest.mark.parametrize("field, value", _MALFORMED_FIELDS)
async def test_clustered_malformed_enable_reply_never_reboots(monkeypatch, patch, field, value):
    """A clustered enable reply with a missing or malformed maintenance, busy or safety-v2 field
    stops the run: no status poll, no reboot, no disable, and the node stays drained."""
    enable = _with_field(_maint_reply(), field, value)
    hub, events = _cluster_reboot_hub(monkeypatch, enable, [_maint_reply()])
    text, stop, state = await _reboot_pve1(hub, patch)
    assert events == [("maint", "pve1", "enable")]
    assert "malformed reply" in text and "not rebooted" in text
    assert stop is True and state == "drained"


@pytest.mark.asyncio
@pytest.mark.parametrize("patch", [False, True])
@pytest.mark.parametrize("field, value", _MALFORMED_FIELDS)
async def test_clustered_malformed_status_reply_stops_a_pending_drain(monkeypatch, patch, field, value):
    """A well-typed pending drain (maintenance False, draining True) whose next status reply has a
    missing or malformed field is stopped: no reboot, no disable, and the node stays drained."""
    enable = _maint_reply(maintenance=False, draining=True)
    status = _with_field(_maint_reply(), field, value)
    hub, events = _cluster_reboot_hub(monkeypatch, enable, [status])
    text, stop, state = await _reboot_pve1(hub, patch)
    assert ("maint", "pve1", "status") in events
    assert not any(e[0] in ("reboot", "apply") for e in events)
    assert ("maint", "pve1", "disable") not in events
    assert "malformed reply" in text and "not rebooted" in text
    assert stop is True and state == "drained"


@pytest.mark.asyncio
@pytest.mark.parametrize("patch", [False, True])
@pytest.mark.parametrize("pending", [{"maintenance": False}, {"busy": True}],
                         ids=["maintenance-false", "busy-true"])
async def test_clustered_pending_state_waits_then_reboots_once(monkeypatch, patch, pending):
    """maintenance False or busy True is a valid pending state, not a clearance: the node is polled
    while it is held, and is not applied or rebooted until a later ready reply, then reboots once."""
    held, release = asyncio.Event(), asyncio.Event()
    # The enable reserves a pending intent; the drain must not require it to be False.
    enable = {**_maint_reply(**pending), "maintenance_intent_pending": True}
    hub, events = _cluster_reboot_hub(monkeypatch, enable, [_maint_reply(**pending), _maint_reply()],
                                      gate=(held, release))
    task = asyncio.ensure_future(_reboot_pve1(hub, patch))
    await asyncio.wait_for(held.wait(), 5)
    # The second status is held: the pending reply was seen, but nothing has been applied or rebooted.
    assert not any(e[0] in ("reboot", "apply") for e in events)
    assert ("maint", "pve1", "disable") not in events
    release.set()
    text, stop, state = await task
    assert events.count(("reboot", "pve1", "auto-reboot")) == 1
    assert ("maint", "pve1", "disable") in events
    assert text == "rebooted (cluster maintenance mode)" and stop is False and state == "ok"


@pytest.mark.asyncio
async def test_cluster_drain_status_does_not_claim_unverified_movement(monkeypatch):
    """Guest presence alone cannot establish that evacuation is progressing."""
    held, release = asyncio.Event(), asyncio.Event()
    waiting = _maint_reply(guests=["vm:100"])
    hub, _events = _cluster_reboot_hub(monkeypatch, waiting, [waiting, _maint_reply()],
                                       gate=(held, release))
    run = {"current": "", "reboot_after": ["agent:pve1"]}
    node = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"},
            "features": ["reboot", "maintenance"]}
    task = asyncio.create_task(hub._osu_cluster_reboot_steps(node, run, "auto-reboot", {"reboot": False}))
    try:
        await asyncio.wait_for(held.wait(), 5)
        assert run["current"] == "pve1 — waiting for evacuation (1 guest(s) remaining; movement unverified)"
    finally:
        release.set()
        await task


def _many_preflight_nodes(hub, count):
    """Make one dedicated cluster large enough to exercise queued requests."""
    nodes = [{**_node("agent", f"pve{i}", features=("maintenance-preflight-v1", "maintenance-safety-v2")),
              "spoke_id": "sp", "agent_id": f"pve{i}", "_approved_tenant": "tenant-a",
              "pve_cluster": {"name": "lab", "node": f"pve{i}", "nodes": count}}
             for i in range(count)]
    hub.osu_snapshot = lambda: {"nodes": nodes}
    hub._osu_targets = lambda: [{**n, "spoke_module_type": "hypervisor"} for n in nodes]
    return nodes


@pytest.mark.asyncio
async def test_cluster_safety_fanout_is_read_only_scoped_and_expires(monkeypatch):
    """Safety evidence is read from each owner and never survives stale scope."""
    hub, _ = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = _many_preflight_nodes(hub, 2)
    calls = []

    async def request(spoke, command, data, timeout):
        calls.append((spoke, command, data, timeout))
        if data["command"] == "PXMX_EVAC_OBSERVATION":
            return {"status": "SUCCESS", "schema": "pxmx-evac-observation-v1",
                    "node": data["target_agent_id"], "sampled_at": time.time(), "elapsed_seconds": 0.1,
                    "running_guest_count": 1, "observed_migration_count": 1,
                    "task_binding": "unbound", "progress": "unknown", "terminal": "unknown",
                    "drain_failure_detail": {"state": "failed", "code": "inventory_config_unreadable",
                                             "provenance": "historical", "observed_at": 1.0,
                                             "guest_kind": "qemu", "owner_scope": "remote"},
                    "reboot_authorized": False}
        return {"payload": {"data": {
            "status": "SUCCESS", "schema": "pxmx-safety-evidence-v1", "node": data["target_agent_id"],
            "clustered": True, "cluster_members": ["pve0", "pve1"],
            "ha_states": {"pve0": "online", "pve1": "online"},
            "maintenance_intent_pending": False, "startup_recovery_verified": True,
            "maintenance_busy": data["target_agent_id"] == "pve1", "draining": False,
            "drain_failed": False, "shutdown_pending": False, "preflight_active": False,
            "running_guests": [], "blockers": [], "sampled_at": time.time(), "elapsed_seconds": 0.1,
        }}}

    hub.request_response = request
    await hub._osu_refresh_cluster_safety()
    assert {call[2]["target_agent_id"] for call in calls} == {"pve0", "pve1"}
    assert {call[2]["command"] for call in calls} == {"PXMX_SAFETY_EVIDENCE", "PXMX_EVAC_OBSERVATION"}
    assert all(call[1] == "SPOKE_RELAY"
               and call[2]["data"] == {} and call[3] == 15.0 for call in calls)
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "not_ready"
    observation = hub._osu_cluster_observation(nodes[0])
    assert observation["progress"] == "unknown"
    assert "running_guest_count" not in observation and "observed_migration_count" not in observation
    assert observation["drain_failure_detail"] == {
        "state": "failed", "code": "inventory_config_unreadable", "provenance": "historical"}
    entry = next(iter(hub._osu_safety_cache.values()))
    entry["expires_mono"] = 0
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "unknown"
    assert hub._osu_cluster_observation(nodes[0])["state"] == "unknown"
    await hub._osu_refresh_cluster_safety()
    hub.state.system_state["module_metadata"]["sp"]["tenant_id"] = "tenant-b"
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "unknown"
    assert hub._osu_cluster_observation(nodes[0])["state"] == "unknown"


@pytest.mark.asyncio
async def test_cluster_safety_transport_error_does_not_log_untrusted_details(monkeypatch, caplog):
    hub, _ = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = _many_preflight_nodes(hub, 2)

    async def request(*args, **kwargs):
        raise RuntimeError("sensitive exception detail")

    hub.request_response = request
    await hub._osu_refresh_cluster_safety()
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "unknown"
    assert "sensitive exception detail" not in caplog.text
    assert "RuntimeError" in caplog.text


@pytest.mark.asyncio
async def test_cluster_safety_discards_tenant_change_during_probe(monkeypatch):
    """An in-flight reassignment cannot publish evidence in the old tenant scope."""
    hub, _ = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = _many_preflight_nodes(hub, 2)

    async def request(*args, **kwargs):
        hub.state.system_state["module_metadata"]["sp"]["tenant_id"] = "tenant-b"
        return {"status": "ERROR", "message": "offline"}

    hub.request_response = request
    await hub._osu_refresh_cluster_safety()
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "unknown"
    assert not hub._osu_safety_cache


@pytest.mark.asyncio
async def test_cluster_safety_refuses_duplicate_agent_ownership(monkeypatch):
    """Two reported cluster members must not be sampled from one owner."""
    hub, _ = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = _many_preflight_nodes(hub, 2)
    nodes[1]["agent_id"] = nodes[0]["agent_id"]
    calls = []

    async def request(*args, **kwargs):
        calls.append(args)
        return {}

    hub.request_response = request
    await hub._osu_refresh_cluster_safety()
    assert not calls
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "unknown"


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", [
    {"status": "ERROR", "message": "Unknown command"},
    {"status": "SUCCESS", "schema": "pxmx-safety-evidence-v1"},
    None,
])
async def test_cluster_safety_missing_or_old_agent_is_unknown(monkeypatch, reply):
    """Unsupported and incomplete evidence never becomes a readiness approval."""
    hub, _ = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = _many_preflight_nodes(hub, 2)

    async def request(*args, **kwargs):
        return reply

    hub.request_response = request
    await hub._osu_refresh_cluster_safety()
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "unknown"


@pytest.mark.asyncio
async def test_cluster_safety_discards_membership_change_during_probe(monkeypatch):
    """A changed cluster member cannot inherit an earlier safety sample."""
    hub, _ = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = _many_preflight_nodes(hub, 2)

    async def request(*args, **kwargs):
        nodes[1]["pve_cluster"]["node"] = "replacement"
        return {"status": "ERROR", "message": "offline"}

    hub.request_response = request
    await hub._osu_refresh_cluster_safety()
    assert not hub._osu_safety_cache
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "unknown"


def _safety_hub(monkeypatch):
    """A two-node cluster whose agents answer the evidence commands with clean samples. Returns
    the hub, its nodes, per-node overrides (evidence, observation) and the list of commands sent."""
    hub, _ = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = _many_preflight_nodes(hub, 2)
    evidence, movement, sent = {"pve0": {}, "pve1": {}}, {"pve0": {}, "pve1": {}}, []

    async def request(_spoke, _command, data, timeout):
        node = data["target_agent_id"]
        sent.append((data["command"], node))
        if data["command"] == "PXMX_EVAC_OBSERVATION":
            return {"status": "SUCCESS", "schema": "pxmx-evac-observation-v1", "node": node,
                    "sampled_at": time.time(), "elapsed_seconds": 0.1, "running_guest_count": 0,
                    "observed_migration_count": 0, "task_binding": "unbound", "progress": "unknown",
                    "terminal": "unknown", "drain_failure_detail": {"state": "unknown"},
                    "reboot_authorized": False, **movement[node]}
        return {"status": "SUCCESS", "schema": "pxmx-safety-evidence-v1", "node": node,
                "clustered": True, "cluster_members": ["pve0", "pve1"],
                "ha_states": {"pve0": "online", "pve1": "online"},
                "maintenance_intent_pending": False, "startup_recovery_verified": True,
                "maintenance_busy": False, "draining": False, "drain_failed": False,
                "shutdown_pending": False, "shutdown_unresolved": False, "preflight_active": False,
                "running_guests": [], "blockers": [], "sampled_at": time.time(), "elapsed_seconds": 0.1,
                **evidence[node]}

    hub.request_response = request
    return hub, nodes, evidence, movement, sent


@pytest.mark.asyncio
@pytest.mark.parametrize("source", ["evidence", "movement"])
@pytest.mark.parametrize("offset", [-3600, 3600])
async def test_a_sample_not_taken_for_this_request_is_unknown(monkeypatch, source, offset):
    """An hour-old (or future) sample from one member never counts, whatever it says."""
    hub, nodes, evidence, movement, _ = _safety_hub(monkeypatch)
    await hub._osu_refresh_cluster_safety()
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "ready"
    {"evidence": evidence, "movement": movement}[source]["pve1"].update(
        sampled_at=time.time() + offset,
        **({"maintenance_busy": True} if source == "evidence" else {"observed_migration_count": 1}))
    await hub._osu_refresh_cluster_safety()
    for mode in ("drain", "reboot"):
        verdict = hub._osu_cluster_readiness(nodes[0], mode)
        if source == "movement" and mode == "reboot":
            continue  # not in maintenance, so its own evidence already blocks a reboot
        assert verdict["state"] == "unknown" and "PVE1 is out of date" in verdict["reason"]


@pytest.mark.asyncio
async def test_a_small_clock_difference_is_tolerated(monkeypatch):
    hub, nodes, evidence, movement, _ = _safety_hub(monkeypatch)
    evidence["pve0"]["sampled_at"] = time.time() - 30
    movement["pve1"]["sampled_at"] = time.time() + 30
    await hub._osu_refresh_cluster_safety()
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "ready"


@pytest.mark.asyncio
async def test_cluster_readiness_needs_every_member_and_every_observation(monkeypatch):
    hub, nodes, evidence, movement, _ = _safety_hub(monkeypatch)
    await hub._osu_refresh_cluster_safety()
    ready = hub._osu_cluster_readiness(nodes[0], "drain")
    assert ready["state"] == "ready" and ready["checked_at"] < ready["expires_at"]
    movement["pve1"]["schema"] = "newer"
    await hub._osu_refresh_cluster_safety()
    assert hub._osu_cluster_readiness(nodes[0], "drain")["reason"] == \
        "Guest movement could not be checked on every node."
    movement["pve1"] = {"observed_migration_count": 1}
    await hub._osu_refresh_cluster_safety()
    assert hub._osu_cluster_readiness(nodes[0], "drain")["reason"] == \
        "Guests are being moved on PVE1; wait for it to finish."
    movement["pve1"] = {}
    for node in evidence:
        evidence[node]["ha_states"] = {"pve0": "maintenance", "pve1": "online"}
    await hub._osu_refresh_cluster_safety()
    assert hub._osu_cluster_readiness(nodes[0], "reboot")["state"] == "ready"
    assert hub._osu_cluster_readiness(nodes[1], "drain")["reason"] == "PVE0 is in maintenance mode."


@pytest.mark.asyncio
async def test_badge_keeps_its_state_while_a_refresh_runs(monkeypatch):
    hub, nodes, *_ = _safety_hub(monkeypatch)
    await hub._osu_refresh_cluster_safety()
    answer, seen = hub.request_response, []

    async def request(*args, **kwargs):
        seen.append(hub._osu_cluster_readiness(nodes[0], "drain")["state"])
        return await answer(*args, **kwargs)

    hub.request_response = request
    await hub._osu_refresh_cluster_safety()
    assert seen == ["ready"] * 4


@pytest.mark.asyncio
async def test_a_change_drops_evidence_and_voids_a_read_in_flight(monkeypatch):
    hub, nodes, *_ = _safety_hub(monkeypatch)
    await hub._osu_refresh_cluster_safety()
    hub.osu_cluster_safety_changed("sp", "other")
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "ready"
    hub.osu_cluster_safety_changed("sp", "lab")
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "unknown"
    answer = hub.request_response

    async def request(*args, **kwargs):
        hub.osu_cluster_safety_changed("sp", "lab")
        return await answer(*args, **kwargs)

    hub.request_response = request
    await hub._osu_refresh_cluster_safety()
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "unknown"


@pytest.mark.asyncio
async def test_safety_tick_reads_only_clusters_that_are_due(monkeypatch):
    import hub_os_updates as hou
    hub, nodes, evidence, _, sent = _safety_hub(monkeypatch)

    async def reads():
        """How many commands one tick sends."""
        sent.clear()
        await hub._osu_cluster_safety_tick()
        return len(sent)

    def age(seconds):
        """Pretend the last read was ``seconds`` ago."""
        hub._osu_safety_groups["tried"][("sp", "lab")] -= seconds

    assert await reads() == 4
    age(hou._PVE_SAFETY_ACTIVE_S)
    assert await reads() == 0
    age(hou._PVE_SAFETY_INTERVAL_S)
    evidence["pve1"]["maintenance_busy"] = True
    assert await reads() == 4
    age(hou._PVE_SAFETY_ACTIVE_S)
    assert await reads() == 4, "an active cluster is read more often"
    hub.osu_cluster_safety_changed("sp", "lab")
    assert await reads() == 4
    hub.osu_snapshot = lambda: {"nodes": []}
    assert await reads() == 0 and not hub._osu_safety_cache


@pytest.mark.asyncio
async def test_evidence_from_before_a_run_ended_is_not_used(monkeypatch):
    hub, nodes, *_ = _safety_hub(monkeypatch)
    await hub._osu_refresh_cluster_safety()
    run = hub._osu_state()["run"] = {"status": "running"}
    assert hub._osu_cluster_readiness(nodes[0], "drain")["reason"] == "An OS update run is in progress."
    run.update(status="finished", finished_at=time.time())
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "unknown"
    await asyncio.sleep(0.01)
    await hub._osu_cluster_safety_tick()
    assert hub._osu_cluster_readiness(nodes[0], "drain")["state"] == "ready"


@pytest.mark.asyncio
async def test_cluster_preflight_bounds_each_fanout(monkeypatch):
    """Start, poll and unlock requests all respect the same concurrency bound."""
    hub, _ = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = _many_preflight_nodes(hub, 12)
    names = sorted(n["id"] for n in nodes)
    active = 0
    peak = {}

    async def preflight(n, action):
        nonlocal active
        verb = action.split(":")[0]
        active += 1
        peak[verb] = max(peak.get(verb, 0), active)
        await asyncio.sleep(0)
        active -= 1
        return {"status": "SUCCESS", "preflight": "unlock-required" if verb == "preflight-start" else "ready",
                "cluster": "lab", "node": n["id"], "nodes": names, "maintenance_safety_v2": True}

    hub._osu_maintenance = preflight
    await hub._osu_preflight_cluster(nodes[0], {})
    assert peak == {"preflight-start": 8, "preflight-unlock": 8, "preflight-status": 8}


@pytest.mark.asyncio
async def test_cluster_preflight_scope_change_does_not_send_queued_requests(monkeypatch):
    """A scope change prevents queued sends and cross-tenant cancellation."""
    hub, _ = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = _many_preflight_nodes(hub, 12)
    names = sorted(n["id"] for n in nodes)
    entered, release = asyncio.Event(), asyncio.Event()
    sent = []

    async def preflight(n, action):
        verb = action.split(":")[0]
        sent.append((verb, n["id"]))
        if verb == "preflight-start":
            if sum(v == verb for v, _ in sent) == 8:
                entered.set()
            await release.wait()
        return {"status": "SUCCESS", "preflight": "ready", "cluster": "lab",
                "node": n["id"], "nodes": names, "maintenance_safety_v2": True}

    hub._osu_maintenance = preflight
    task = asyncio.create_task(hub._osu_preflight_cluster(nodes[0], {}))
    await asyncio.wait_for(entered.wait(), 5)
    hub.state.system_state["module_metadata"]["sp"]["tenant_id"] = "tenant-b"
    release.set()
    with pytest.raises(RuntimeError, match="same-tenant"):
        await task
    assert sum(verb == "preflight-start" for verb, _ in sent) == 8
    assert not any(verb == "preflight-cancel" for verb, _ in sent)
    assert not any(verb == "preflight-unlock" for verb, _ in sent)


@pytest.mark.asyncio
async def test_cluster_preflight_scope_change_during_cancel_stops_queued_sends(monkeypatch, caplog):
    """Cancellation rechecks queued peers and retains the original preflight error."""
    hub, _ = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = _many_preflight_nodes(hub, 12)
    entered, release = asyncio.Event(), asyncio.Event()
    cancelled = []

    async def preflight(n, action):
        if action.startswith("preflight-start:"):
            return {"status": "ERROR", "message": "lock read failed"}
        cancelled.append(n["id"])
        if len(cancelled) == 8:
            entered.set()
        await release.wait()
        return {"status": "SUCCESS"}

    hub._osu_maintenance = preflight
    task = asyncio.create_task(hub._osu_preflight_cluster(nodes[0], {}))
    await asyncio.wait_for(entered.wait(), 5)
    hub.state.system_state["module_metadata"]["sp"]["tenant_id"] = "tenant-b"
    release.set()
    with pytest.raises(RuntimeError, match="lock read failed"):
        await task
    assert len(cancelled) == 8
    assert "preflight cancellation unconfirmed" in caplog.text


@pytest.mark.asyncio
async def test_cluster_patch_refuses_an_outdated_peer_before_patching(monkeypatch):
    """A missing peer capability cannot silently bypass the lock check."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = hub.osu_snapshot()["nodes"]
    nodes[1]["features"] = ["reboot", "maintenance"]
    hub.osu_snapshot = lambda: {"nodes": nodes}
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(5):
        await _drain()
    assert events == []
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "failed"
    assert "updated Proxmox agent" in item["message"]


@pytest.mark.asyncio
@pytest.mark.parametrize("peer_tenant", ["tenant-b", "shared"])
async def test_cluster_preflight_refuses_other_tenant_or_shared_nodes(monkeypatch, peer_tenant):
    """Cluster-wide unlocks cannot cross a tenant boundary or use a shared spoke."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    if peer_tenant == "shared":
        hub.state.system_state["module_metadata"]["sp"]["tenant_id"] = "shared"
    else:
        hub.state.system_state["agent_config"] = {
            "pve2": {"client_simulation": {"tenant_id": peer_tenant}}}
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(5):
        await _drain()
    assert events == []
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "failed"
    assert "same-tenant" in item["message"]


def _pin_shared_cluster(hub):
    """Explicitly assign both agents on the shared spoke to the same tenant."""
    hub.state.system_state["module_metadata"]["sp"]["tenant_id"] = "shared"
    hub.state.system_state["agent_config"] = {
        node["id"]: {"client_simulation": {"tenant_id": "tenant-a", "tenant_pinned": True}}
        for node in hub.osu_snapshot()["nodes"]
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("manual_reboot", [False, True])
async def test_shared_spoke_same_tenant_cluster_uses_guarded_rolling_path(monkeypatch, manual_reboot):
    """Both manual entry points allow a fully pinned same-tenant shared cluster."""
    hub, events = _cluster_hub(monkeypatch, [[]], ready=True)
    delattr(hub, "_osu_preflight_cluster")
    _pin_shared_cluster(hub)
    if manual_reboot:
        assert (await hub.osu_reboot_node("agent:pve1", actor="alice"))["status"] == "SUCCESS"
    else:
        await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(8):
        await _drain()
    assert ("maint", "pve1", "enable") in events
    assert ("reboot", "pve1", "alice" if manual_reboot else "auto-reboot") in events
    assert ("maint", "pve1", "disable") in events
    if not manual_reboot:
        assert any(e[0] == "apply" and e[1] == "pve1" for e in events)
    assert hub._osu_state()["run"]["items"][0]["status"] == "done"


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", ["missing", "unpinned", "blank", "shared", "other",
                                   "unassigned-spoke", "non-hypervisor"])
async def test_shared_spoke_cluster_refuses_uncertain_or_mixed_scope(monkeypatch, scope):
    """Never preflight a shared cluster unless every agent is explicitly pinned to one tenant."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    _pin_shared_cluster(hub)
    config = hub.state.system_state["agent_config"]
    if scope == "missing":
        del config["pve2"]
    elif scope == "unpinned":
        config["pve2"]["client_simulation"]["tenant_pinned"] = False
    elif scope == "blank":
        config["pve2"]["client_simulation"]["tenant_id"] = "  "
    elif scope == "shared":
        config["pve2"]["client_simulation"]["tenant_id"] = "shared"
    elif scope == "other":
        config["pve2"]["client_simulation"]["tenant_id"] = "tenant-b"
    elif scope == "unassigned-spoke":
        hub.state.system_state["module_metadata"]["sp"]["tenant_id"] = ""
    else:
        nodes = hub.osu_snapshot()["nodes"]
        hub._osu_targets = lambda: [{**n, "spoke_module_type": "client-sim"} for n in nodes]
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(6):
        await _drain()
    assert events == []
    assert hub._osu_state()["run"]["items"][0]["status"] == "failed"


@pytest.mark.asyncio
@pytest.mark.parametrize("change_all", [False, True])
async def test_shared_scope_change_during_prepatch_snapshot_blocks_enable(monkeypatch, change_all):
    """A tenant change after preflight but before enable must not drain or patch the host."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    _pin_shared_cluster(hub)

    async def snapshot(_node, _run, _item):
        """Simulate an agent being reassigned during the asynchronous snapshot."""
        hub.state.system_state["agent_config"]["pve2"]["client_simulation"]["tenant_id"] = "tenant-b"
        if change_all:
            hub.state.system_state["agent_config"]["pve1"]["client_simulation"]["tenant_id"] = "tenant-b"
        return True

    hub._osu_prepatch_snapshot = snapshot
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(8):
        await _drain()
    assert events == []
    assert hub._osu_state()["run"]["items"][0]["status"] == "failed"


@pytest.mark.asyncio
@pytest.mark.parametrize("manual_reboot", [False, True])
async def test_shared_scope_change_after_approval_blocks_preflight(monkeypatch, manual_reboot):
    """Reassigning the whole cluster after approval cannot redirect the approved action."""
    hub, events = _cluster_hub(monkeypatch, [[]], ready=True)
    delattr(hub, "_osu_preflight_cluster")
    _pin_shared_cluster(hub)
    if manual_reboot:
        await hub.osu_reboot_node("agent:pve1", actor="alice")
    else:
        await hub.osu_apply_fleet(node_keys=["agent:pve1"])
    for agent in hub.state.system_state["agent_config"].values():
        agent["client_simulation"]["tenant_id"] = "tenant-b"
    for _ in range(8):
        await _drain()
    assert events == []
    assert hub._osu_state()["run"]["items"][0]["status"] == "failed"


@pytest.mark.asyncio
@pytest.mark.parametrize("manual_reboot", [False, True])
async def test_dedicated_spoke_reassignment_after_approval_blocks_preflight(monkeypatch, manual_reboot):
    """A dedicated spoke reassigned after approval cannot redirect the approved action."""
    hub, events = _cluster_hub(monkeypatch, [[]], ready=True)
    delattr(hub, "_osu_preflight_cluster")
    if manual_reboot:
        await hub.osu_reboot_node("agent:pve1", actor="alice")
    else:
        await hub.osu_apply_fleet(node_keys=["agent:pve1"])
    hub.state.system_state["module_metadata"]["sp"]["tenant_id"] = "tenant-b"
    for _ in range(8):
        await _drain()
    assert events == []
    assert hub._osu_state()["run"]["items"][0]["status"] == "failed"


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["tenant", "pin", "route", "spoke"])
async def test_shared_scope_change_stops_queued_preflight_requests(monkeypatch, change):
    """Queued preflight operations and cancellation stop if a pin or route changes."""
    hub, _ = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    nodes = _many_preflight_nodes(hub, 12)
    _pin_shared_cluster(hub)
    nodes[0]["_approved_tenant"] = "tenant-a"
    names = sorted(n["id"] for n in nodes)
    entered, release = asyncio.Event(), asyncio.Event()
    sent = []

    async def preflight(n, action):
        """Hold the first eight requests so the remaining operations queue."""
        sent.append((action.split(":")[0], n["id"]))
        if len(sent) == 8:
            entered.set()
        await release.wait()
        return {"status": "SUCCESS", "preflight": "ready", "cluster": "lab",
                "node": n["id"], "nodes": names, "maintenance_safety_v2": True}

    hub._osu_maintenance = preflight
    task = asyncio.create_task(hub._osu_preflight_cluster(nodes[0], {}))
    await asyncio.wait_for(entered.wait(), 5)
    if change == "tenant":
        hub.state.system_state["agent_config"][nodes[-1]["id"]]["client_simulation"]["tenant_id"] = "tenant-b"
    elif change == "pin":
        hub.state.system_state["agent_config"][nodes[-1]["id"]]["client_simulation"]["tenant_pinned"] = False
    elif change == "route":
        nodes[-1]["agent_id"] = "different-agent"
    else:
        hub.state.system_state["module_metadata"]["sp"]["tenant_id"] = "tenant-a"
    release.set()
    with pytest.raises(RuntimeError, match="same-tenant"):
        await task
    assert len(sent) == 8 and all(verb == "preflight-start" for verb, _ in sent)


@pytest.mark.asyncio
async def test_single_member_native_cluster_completes_preflight_with_its_nonce(monkeypatch):
    """A verified configured one-member cluster (pve_cluster.nodes == 1, native reply nodes == [local])
    is a valid preflight target. The one same-tenant safety-v2 agent completes preflight, and the
    nonce it returns is the one the caller prepares with. Only preflight requests are sent: no enable,
    status-to-disable or reboot."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    feats = ("reboot", "maintenance", "maintenance-preflight-v1", "maintenance-safety-v2")
    node = {**_node("agent", "pve1", features=feats), "spoke_id": "sp", "agent_id": "pve1",
            "_approved_tenant": "tenant-a",
            "pve_cluster": {"name": "lab", "node": "pve1", "nodes": 1}}
    hub.osu_snapshot = lambda: {"nodes": [node]}
    hub._osu_targets = lambda: [{**node, "spoke_module_type": "hypervisor"}]
    sent = []

    async def _maint(n, action):
        """Return the sole native member's ready proof for its prepared nonce."""
        sent.append(action)
        return {"status": "SUCCESS", "preflight": "ready", "cluster": "lab", "node": "pve1",
                "nodes": ["pve1"], "maintenance_safety_v2": True}
    hub._osu_maintenance = _maint
    run = {"current": ""}
    request_id, _check_scope = await hub._osu_preflight_cluster(node, run)
    assert len(request_id) == 32
    assert sent == [f"preflight-start:{request_id}"]
    assert not any(a.startswith(("enable", "disable", "reboot")) for a in sent)


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [0, False])
async def test_invalid_cluster_member_count_is_refused_before_any_request(monkeypatch, count):
    """Zero and a bool are not a real member count (only an int of at least 1 is accepted), so the
    preflight refuses before any maintenance request is sent."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    feats = ("reboot", "maintenance", "maintenance-preflight-v1", "maintenance-safety-v2")
    node = {**_node("agent", "pve1", features=feats), "spoke_id": "sp", "agent_id": "pve1",
            "pve_cluster": {"name": "lab", "node": "pve1", "nodes": count}}
    hub.osu_snapshot = lambda: {"nodes": [node]}
    sent = []

    async def _maint(n, action):
        """Record any request incorrectly sent for an invalid member count."""
        sent.append(action)
        return {"status": "SUCCESS"}
    hub._osu_maintenance = _maint
    with pytest.raises(RuntimeError, match="every cluster node needs"):
        await hub._osu_preflight_cluster(node, {"current": ""})
    assert sent == []


@pytest.mark.asyncio
async def test_cluster_preflight_peer_error_cancels_waits_without_patching(monkeypatch):
    """A failed peer lock check cancels all waits and leaves the hosts untouched."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")

    async def preflight(n, action):
        events.append((n["id"], action.split(":")[0]))
        if action.startswith("preflight-cancel:"):
            return {"status": "SUCCESS", "preflight": "cancelling"}
        if n["id"] == "pve2":
            return {"status": "ERROR", "message": "lock read failed"}
        return {"status": "SUCCESS", "preflight": "running", "cluster": "lab",
                "node": n["id"], "nodes": ["pve1", "pve2"], "maintenance_safety_v2": True}

    hub._osu_maintenance = preflight
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(5):
        await _drain()
    assert sorted(events) == [("pve1", "preflight-cancel"), ("pve1", "preflight-start"),
                              ("pve2", "preflight-cancel"), ("pve2", "preflight-start")]
    assert hub._osu_state()["run"]["items"][0]["status"] == "failed"


@pytest.mark.asyncio
@pytest.mark.parametrize("tenant_changes", [False, True])
async def test_expired_lock_grant_rechecks_tenant_ownership(monkeypatch, tenant_changes):
    """Only the still-authorized owning agent receives an expired-lock grant."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    maint = hub._osu_maintenance
    granted = []

    async def preflight(n, action):
        if action.startswith("preflight-cancel:"):
            return {"status": "SUCCESS", "preflight": "cancelling"}
        if action.startswith("preflight-unlock:"):
            granted.append(n["id"])
        if action.startswith("preflight-"):
            if tenant_changes and n["id"] == "pve2":
                hub.state.system_state["agent_config"] = {
                    "pve1": {"client_simulation": {"tenant_id": "tenant-b"}}}
            status = "unlock-required" if n["id"] == "pve1" and not granted else "ready"
            return {"status": "SUCCESS", "preflight": status, "cluster": "lab",
                    "node": n["id"], "nodes": ["pve1", "pve2"], "maintenance_safety_v2": True}
        return await maint(n, action)

    hub._osu_maintenance = preflight
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(10):
        await _drain()
    if tenant_changes:
        assert granted == [] and events == []
        assert hub._osu_state()["run"]["items"][0]["status"] == "failed"
    else:
        assert granted == ["pve1"]
        assert ("apply", "pve1") in events


@pytest.mark.asyncio
async def test_cluster_patch_failure_keeps_node_drained_and_stops_roll(monkeypatch):
    """An uncertain package operation must not race a hand-back or another node."""
    hub, events = _cluster_hub(monkeypatch, [[], []])

    async def failed_apply(n):
        events.append(("apply", n["id"]))
        return {"status": "ERROR", "message": "update timed out"}

    hub._osu_apply_one = failed_apply
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(8):
        await _drain()
    assert events == [("maint", "pve1", "enable"), ("apply", "pve1")]
    first, second = hub._osu_state()["run"]["items"]
    assert first["status"] == "failed" and first["reboot_state"] == "drained"
    assert second["status"] == "skipped"


@pytest.mark.asyncio
async def test_cluster_snapshot_failure_stops_the_roll_before_maintenance(monkeypatch):
    """A failed pre-patch snapshot on a clustered node stops the roll: that host never enters
    maintenance or is patched, and the second host is skipped and the run cancelled."""
    import hub_os_updates as hou
    hub, events = _cluster_hub(monkeypatch, [[], []])
    snapshotted = []

    async def _snapshot(n, run, item):
        snapshotted.append(n["id"])
        return False
    hub._osu_prepatch_snapshot = _snapshot
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(8):
        await _drain()
    assert snapshotted == ["pve1"]
    assert not any(e[0] in ("maint", "apply", "reboot") for e in events)
    first, second = hub._osu_state()["run"]["items"]
    assert first["auto_reboot"] == "failed: pre-patch snapshot failed"
    assert first["reboot_state"] == hou._REBOOT_NOT_STARTED
    assert second["status"] == "skipped"
    assert hub._osu_state()["run"]["cancel_requested"] is True


@pytest.mark.asyncio
async def test_cluster_node_reboots_in_maintenance_mode_one_at_a_time(monkeypatch):
    hub, events = _cluster_hub(monkeypatch, [["vm:100"], ["vm:100"], [], [], []], back_after=2)
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(10):
        await _drain()
    # pve1 is fully back and out of maintenance before pve2 is even patched.
    assert events == [
        ("maint", "pve1", "enable"), ("maint", "pve1", "status"),
        ("maint", "pve1", "status"), ("apply", "pve1"), ("reboot", "pve1", "auto-reboot"),
        ("maint", "pve1", "disable"),
        ("maint", "pve2", "enable"), ("apply", "pve2"), ("reboot", "pve2", "auto-reboot"),
        ("maint", "pve2", "disable")]
    assert {i["auto_reboot"] for i in hub._osu_state()["run"]["items"]} == \
        {"rebooted (cluster maintenance mode)"}


def _needs_reboot_after_apply(hub):
    """Make this hub's applies report a pending reboot."""
    apply_one = hub._osu_apply_one

    async def _apply(n):
        return {**await apply_one(n), "reboot_required": True}
    hub._osu_apply_one = _apply


@pytest.mark.asyncio
async def test_standalone_proxmox_host_is_never_rebooted_only_flagged():
    nodes = [{**_node("agent", "pve1", features=("reboot", "maintenance")), "agent_id": "pve1"}]
    hub, events = _autoreboot_hub({"pve1": 2})
    hub.osu_snapshot = lambda: {"nodes": nodes}
    # Packages installed but no reboot pending: nothing to flag.
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], actor="auto-patch",
                              reboot_after=["agent:pve1"])
    await _drain()
    item = hub._osu_state()["run"]["items"][0]
    assert item["auto_reboot"] == "not needed" and not item.get("reboot_state")
    hub, events = _autoreboot_hub({"pve1": 2})
    hub.osu_snapshot = lambda: {"nodes": nodes}
    _needs_reboot_after_apply(hub)
    # Auto-patch asks for a reboot of every auto-reboot node; a manual deploy asks for none.
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], actor="auto-patch",
                              reboot_after=["agent:pve1"])
    await _drain()
    item = hub._osu_state()["run"]["items"][0]
    assert events == [("apply", "pve1")]
    assert item["auto_reboot"].startswith("not rebooted: standalone Proxmox host")
    assert item["reboot_state"] == "not_started"
    hub, events = _autoreboot_hub({"pve1": 2})
    hub.osu_snapshot = lambda: {"nodes": nodes}
    _needs_reboot_after_apply(hub)
    await hub.osu_apply_fleet(node_keys=["agent:pve1"])
    await _drain()
    assert hub._osu_state()["run"]["reboot_after"] == []
    assert events == [("apply", "pve1")]


@pytest.mark.asyncio
@pytest.mark.parametrize("cs_type", ["Client-Sim", "simulation"])
async def test_client_sim_node_is_never_rebooted_even_in_a_cluster(cs_type):
    nodes = [{**_node("agent", "cs1", features=("reboot", "maintenance")), "agent_id": "cs1",
              "pve_cluster": {"name": "c"}, "spoke_module_type": cs_type}]
    hub, events = _autoreboot_hub({"cs1": 2})
    hub.osu_snapshot = lambda: {"nodes": nodes}
    _needs_reboot_after_apply(hub)
    await hub.osu_apply_fleet(node_keys=["agent:cs1"], actor="auto-patch",
                              reboot_after=["agent:cs1"])
    await _drain()
    item = hub._osu_state()["run"]["items"][0]
    assert events == [("apply", "cs1")]
    assert item["auto_reboot"].startswith("not rebooted: Client-Sim host")
    assert item["reboot_state"] == "not_started"
    hub, events = _autoreboot_hub({"cs1": 2})
    hub.osu_snapshot = lambda: {"nodes": nodes}
    await hub.osu_apply_fleet(node_keys=["agent:cs1"])
    await _drain()
    assert hub._osu_state()["run"]["reboot_after"] == []


@pytest.mark.asyncio
async def test_cluster_node_shows_as_rebooting_only_while_it_reboots(monkeypatch):
    hub, _events = _cluster_hub(monkeypatch, [[]])
    seen = []
    maint = hub._osu_maintenance

    async def _watch(n, action):
        seen.append((action, hub._osu_state()["run"]["items"][0]["status"]))
        return await maint(n, action)
    hub._osu_maintenance = _watch
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(10):
        await _drain()
    # Patched, then rebooting through maintenance mode, then done again: the patch succeeded and
    # auto_reboot says how the reboot went.
    assert seen[0] == ("enable", "rebooting")
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "done" and item["auto_reboot"] == "rebooted (cluster maintenance mode)"
    # It did reboot, so the run item no longer says one is due (the page shows it as updated).
    assert item["reboot_required"] is False


@pytest.mark.asyncio
async def test_cluster_node_without_pending_reboot_is_left_alone(monkeypatch):
    hub, events = _cluster_hub(monkeypatch, [], reboot_required=False)
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    await _drain()
    assert events == [("maint", "pve1", "enable"), ("apply", "pve1"), ("maint", "pve1", "disable")]
    assert hub._osu_state()["run"]["items"][0]["auto_reboot"] == "not needed"


@pytest.mark.asyncio
async def test_cluster_node_that_does_not_return_stops_the_run(monkeypatch):
    import hub_os_updates as hou
    monkeypatch.setattr(hou, "_REBOOT_RETURN_TIMEOUT_S", -1)
    hub, events = _cluster_hub(monkeypatch, [[]], back_after=99)
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(5):
        await _drain()
    assert ("maint", "pve1", "disable") not in events  # left in maintenance
    assert not any(e[:2] == ("apply", "pve2") for e in events)
    items = hub._osu_state()["run"]["items"]
    assert items[0]["auto_reboot"].startswith("failed: did not come back")
    assert items[1]["status"] == "skipped"


@pytest.mark.asyncio
async def test_cluster_reboot_waits_past_15_minutes_for_a_slow_ha_guest(monkeypatch):
    """An HA guest that takes 59 simulated minutes to leave must not trip the guest-migration
    deadline (60 min): the node still reboots once the guest clears. Each maintenance status
    poll advances a fake clock by one minute; only this module's ``time`` is replaced."""
    import types
    import hub_os_updates as hou
    clock = {"t": 1_000_000.0}
    monkeypatch.setattr(hou, "time", types.SimpleNamespace(time=lambda: clock["t"]))
    hub, events = _cluster_hub(monkeypatch, [["vm:100"]] * 59 + [[]])
    maint = hub._osu_maintenance

    async def _slow_poll(n, action):
        if action == "status":
            clock["t"] += 60.0  # one simulated minute per poll
        return await maint(n, action)
    hub._osu_maintenance = _slow_poll
    start = clock["t"]
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"}}
    reached = {}
    text, stop, _state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot",
                                                             reached)
    assert clock["t"] - start >= 59 * 60
    assert reached == {"reboot": True}
    assert ("reboot", "pve1", "auto-reboot") in events
    assert "failed" not in text and stop is False


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["maintenance", "drain", "reboot"])
async def test_cluster_reboot_that_fails_is_logged_at_error(monkeypatch, caplog, failure):
    """The 'entering maintenance mode' line is INFO, so every way the reboot
    can then fail must log at ERROR or the log sentinel never sees it."""
    import hub_os_updates as hou
    monkeypatch.setattr(hou, "_MAINT_MIGRATE_TIMEOUT_S", -1)
    hub, _events = _cluster_hub(monkeypatch, [["vm:100"]] if failure == "drain" else [[]])
    maint = hub._osu_maintenance

    async def _maint(n, action):
        if failure == "maintenance" and action == "enable":
            return {"status": "ERROR", "message": "pmxcfs not quorate"}
        if failure == "drain" and action == "enable":
            return {"status": "SUCCESS", "ha_guests": ["vm:100"], "local_guests": [],
                    "draining": False}
        return await maint(n, action)

    async def _failing_request(target, cmd, data, timeout=None):
        raise ConnectionError("Spoke sp is not connected")
    hub._osu_maintenance = _maint
    if failure == "reboot":
        # The real _osu_reboot, so its own ERROR line is part of what is counted.
        del hub._osu_reboot
        hub.request_response = _failing_request
    with caplog.at_level(logging.INFO, logger="Hub"):
        await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
        for _ in range(5):
            await _drain()
    assert hub._osu_state()["run"]["items"][0]["auto_reboot"].startswith("failed:")
    # One failure, one ERROR line (not one per layer that noticed it).
    assert len([r for r in caplog.records
                if r.levelno == logging.ERROR and "pve1" in r.getMessage()
                and "OS-UPDATE" in r.getMessage()]) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["drain", "reboot"])
async def test_cluster_reboot_failure_does_not_claim_maintenance_cleared_when_it_was_not(
        monkeypatch, caplog, failure):
    """If the maintenance-mode disable fails too, the node is still drained: the
    run item and the log must say so, never 'cleared'."""
    import hub_os_updates as hou
    monkeypatch.setattr(hou, "_MAINT_MIGRATE_TIMEOUT_S", -1)
    hub, _events = _cluster_hub(monkeypatch, [["vm:100"]])

    async def _maint(n, action):
        if action == "disable":
            return {"status": "ERROR", "message": "pmxcfs busy"}
        return {"status": "SUCCESS", "maintenance": True,
                "ha_guests": ["vm:100"] if failure == "drain" else [],
                "local_guests": [], "draining": False, "busy": False,
                "maintenance_safety_v2": True, "maintenance_intent_pending": action != "disable"}

    async def _bad_reboot(n, actor):
        return {"status": "ERROR", "message": "ssh refused"}
    hub._osu_maintenance = _maint
    if failure == "reboot":
        hub._osu_reboot = _bad_reboot
    with caplog.at_level(logging.INFO, logger="Hub"):
        await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
        for _ in range(5):
            await _drain()
    text = hub._osu_state()["run"]["items"][0]["auto_reboot"]
    assert "mode cleared" not in text
    if failure == "drain":
        # The drain stopped before any disable: the node is not handed back at all.
        assert "not handed back" in text and "NOT cleared" not in text
    else:
        assert "maintenance mode NOT cleared: pmxcfs busy" in text
        assert [r for r in caplog.records
                if r.levelno == logging.ERROR and "NOT cleared" in r.getMessage()]


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", [
    {"status": "SUCCESS", "local_guests": [], "draining": False},  # ha_guests absent
    {"status": "SUCCESS", "ha_guests": "vm:100", "local_guests": [], "draining": False},
    {"status": "SUCCESS", "ha_guests": [], "local_guests": None, "draining": False},
    {"status": "SUCCESS", "ha_guests": [], "local_guests": []},  # draining absent
    {"status": "SUCCESS", "ha_guests": [], "local_guests": [], "draining": "no"},
    {"status": "SUCCESS", "ha_guests": [None], "local_guests": [], "draining": False},
    {"status": "SUCCESS", "ha_guests": [], "local_guests": [""], "draining": False},
    {"status": "SUCCESS", "ha_guests": ["vm:100"], "local_guests": "x", "draining": True},
    {"status": "SUCCESS", "ha_guests": [None], "local_guests": [], "draining": True},
])
async def test_malformed_enable_reply_is_never_rebooted(monkeypatch, reply):
    """A SUCCESS enable whose guest state is missing or malformed is not proof that the drain is
    done: guests may already be migrating or stopping. Nothing is disabled or rebooted, the node
    reads as drained, and the run stops for the operator, even when a disable would succeed."""
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        events.append(("maint", n["id"], action))
        if action == "enable":
            return dict(reply)
        return {"status": "SUCCESS", "ha_guests": [], "local_guests": [], "draining": False}
    hub._osu_maintenance = _maint
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"}}
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot",
                                                            {"reboot": False})
    assert ("reboot", "pve1", "auto-reboot") not in events
    assert ("maint", "pve1", "disable") not in events
    assert text.startswith("failed: maintenance mode: malformed reply — not rebooted, "
                           "not handed back")
    assert stop is True
    assert state == "drained"


@pytest.mark.asyncio
@pytest.mark.parametrize("status_reply, cause", [
    ({"status": "ERROR", "message": "pmxcfs not quorate"}, "pmxcfs not quorate"),
    ({"status": "SUCCESS", "ha_guests": ["vm:100"], "local_guests": []}, "malformed reply"),
    ({"status": "SUCCESS", "ha_guests": [], "local_guests": "x", "draining": False},
     "malformed reply"),
])
async def test_bad_status_during_the_drain_wait_stops_waiting_and_never_reboots(
        monkeypatch, status_reply, cause):
    """An ERROR or malformed status reply while guests are draining ends the wait at once. The
    status may hide a server task still running, so no disable is sent either: the node stays
    drained, the run stops, and the operator reconciles it."""
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        events.append(("maint", n["id"], action))
        if action == "enable":
            return {"status": "SUCCESS", "maintenance": True, "ha_guests": ["vm:100"],
                    "local_guests": [], "draining": False, "busy": False,
                    "maintenance_safety_v2": True, "maintenance_intent_pending": True}
        if action == "status":
            return dict(status_reply)
        return {"status": "SUCCESS", "ha_guests": [], "local_guests": [], "draining": False}
    hub._osu_maintenance = _maint
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"}}
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot",
                                                            {"reboot": False})
    assert ("reboot", "pve1", "auto-reboot") not in events
    assert ("maint", "pve1", "disable") not in events
    assert [e for e in events if e[2] == "status"] == [("maint", "pve1", "status")]
    assert f"failed: maintenance status: {cause} — not rebooted, not handed back" in text
    assert stop is True
    assert state == "drained"


@pytest.mark.asyncio
@pytest.mark.parametrize("disable_fails", [False, True])
async def test_reboot_failure_cleanup_stops_the_run_only_when_the_hand_back_fails(
        monkeypatch, disable_fails):
    """A definitively refused reboot (the node is known to be untouched) is handed back: the run
    goes on when the disable works and stops when it does not."""
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        events.append(("maint", n["id"], action))
        if action == "disable" and disable_fails:
            return {"status": "ERROR", "message": "pmxcfs busy"}
        return {"status": "SUCCESS", "ha_guests": [], "local_guests": [], "draining": False,
                "maintenance": action != "disable", "busy": False,
                "maintenance_safety_v2": True, "maintenance_intent_pending": action != "disable"}

    async def _bad_reboot(n, actor):
        return {"status": "ERROR", "message": "ssh refused"}
    hub._osu_maintenance = _maint
    hub._osu_reboot = _bad_reboot
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"}}
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot",
                                                            {"reboot": False})
    assert ("maint", "pve1", "disable") in events
    assert text.startswith("failed:")
    assert stop is disable_fails
    assert state == ("drained" if disable_fails else "failed")


_UNIT_CLEAR = {"status": "SUCCESS", "maintenance": False, "draining": False,
               "ha_guests": [], "local_guests": [], "busy": False}


@pytest.mark.parametrize("reply, flag, expected", [
    ({**_UNIT_CLEAR, "busy": False}, False, True),
    ({k: v for k, v in _UNIT_CLEAR.items() if k != "busy"}, False, False),   # strict by default
    ({k: v for k, v in _UNIT_CLEAR.items() if k != "busy"}, True, True),     # legacy absence only
    ({**_UNIT_CLEAR, "busy": None}, True, False),                            # a present value is checked
    ({**_UNIT_CLEAR, "busy": True}, True, False),
])
def test_maint_cleared_requires_busy_false_unless_the_legacy_flag_allows_absence(reply, flag, expected):
    """The helpers are strict by default. Only the keyword flag, set for a legacy standalone target,
    accepts a missing busy field, and it never accepts a present one that is not False."""
    import hub_os_updates as hou
    assert hou._maint_cleared(reply, allow_missing_busy=flag) is expected
    assert hou._maint_disable_outcome(reply, allow_missing_busy=flag)[0] is expected


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["failed_reboot", "no_reboot_needed"])
async def test_cleanup_hand_back_without_busy_is_refused_on_a_modern_cluster(monkeypatch, route):
    """Both cleanup routes that hand a node back (a refused reboot, and a patch that needed no
    reboot) use the strict policy: a clear reply without busy leaves the node drained and stops the
    run, and the second node is never touched."""
    hub, events = _cluster_hub(monkeypatch, [[]], reboot_required=route == "failed_reboot")
    # Return an incomplete hand-back reply on either cleanup route.
    no_busy = {k: v for k, v in _MAINT_CLEAR.items() if k != "busy"}
    maint = hub._osu_maintenance

    async def _maint(n, action):
        """Simulate a successful disable without the required mutation state."""
        if action == "disable":
            events.append(("maint", n["id"], "disable"))
            return dict(no_busy)
        return await maint(n, action)
    hub._osu_maintenance = _maint
    if route == "failed_reboot":
        async def _bad_reboot(n, actor):
            """Refuse the reboot so the controller must verify cleanup."""
            return {"status": "ERROR", "message": "ssh refused"}
        hub._osu_reboot = _bad_reboot
    # Run both targets and confirm the unverified first node blocks its peer.
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(8):
        await _drain()
    assert ("maint", "pve1", "disable") in events
    assert not any(e[1] == "pve2" for e in events)
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert "maintenance mode NOT cleared" in first["auto_reboot"]
    assert "mode cleared" not in first["auto_reboot"]
    assert second["status"] == "skipped"


@pytest.mark.asyncio
@pytest.mark.parametrize("drain_fail", ["status_timeout", "status_error", "status_malformed",
                                        "deadline"])
async def test_uncertain_drain_is_never_handed_back_and_stops_the_run(monkeypatch, drain_fail):
    """A drain that ends in an ERROR or malformed status, or runs past its deadline, may still
    have a migration or server task in flight. No disable and no reboot go out, the node reads as
    drained, and the next node is skipped for the operator to reconcile."""
    import hub_os_updates as hou
    if drain_fail == "deadline":
        monkeypatch.setattr(hou, "_MAINT_MIGRATE_TIMEOUT_S", -1)
    replies = {
        "status_timeout": {"status": "ERROR", "message": "Timed out waiting for spoke response"},
        "status_error": {"status": "ERROR", "message": "pmxcfs not quorate"},
        "status_malformed": {"status": "SUCCESS", "ha_guests": ["vm:100"], "local_guests": []},
    }
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        events.append(("maint", n["id"], action))
        if action == "status" and drain_fail != "deadline":
            return dict(replies[drain_fail])
        if action == "disable":
            return {"status": "SUCCESS", "ha_guests": [], "local_guests": [], "draining": False}
        return {"status": "SUCCESS", "ha_guests": ["vm:100"], "local_guests": [],
                "draining": False}
    hub._osu_maintenance = _maint
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(8):
        await _drain()
    assert ("maint", "pve1", "disable") not in events
    assert ("reboot", "pve1", "auto-reboot") not in events
    assert not any(e[1] == "pve2" for e in events)
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert "operator reconciliation required" in first["auto_reboot"]
    assert second["status"] == "skipped"


@pytest.mark.asyncio
@pytest.mark.parametrize("where", ["enable", "drain", "reboot"])
async def test_unexpected_exception_never_triggers_a_disable(monkeypatch, where):
    """An unexpected error can strike while an enable, drain or reboot is still running on the
    agent, even before dispatch. It is never followed by a disable: the node stays drained, and
    the next node is skipped."""
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        events.append(("maint", n["id"], action))
        if action == "enable" and where == "enable":
            raise RuntimeError("enable exploded")
        if action == "status" and where == "drain":
            raise RuntimeError("status exploded")
        guests = ["vm:100"] if where == "drain" else []
        return {"status": "SUCCESS", "maintenance": True,
                "ha_guests": guests, "local_guests": [], "draining": False}

    async def _boom(n, actor):
        raise RuntimeError("reboot exploded")
    hub._osu_maintenance = _maint
    if where == "reboot":
        hub._osu_reboot = _boom
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(8):
        await _drain()
    assert ("maint", "pve1", "disable") not in events
    assert not any(e[1] == "pve2" for e in events)
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert "not handed back" in first["auto_reboot"]
    assert second["status"] == "skipped"


@pytest.mark.asyncio
async def test_bare_draining_reboot_error_keeps_its_message_and_is_not_unsent(monkeypatch):
    """A draining agent's reboot error (no ``updating``) is its real answer: the message is kept,
    and it is not reported as the hub's "nothing was sent" skip."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_reboot")  # the real one, over the faked request_response below

    async def _request(target, cmd, data, timeout=None):
        return {"status": "ERROR", "message": "pmxcfs busy", "draining": True}
    hub.request_response = _request
    res = await hub._osu_reboot({"kind": "agent", "id": "pve1", "label": "pve1",
                                 "spoke_id": "sp", "agent_id": "pve1"}, "auto-reboot")
    assert res["state"] == "failed"
    assert res["message"] == "pmxcfs busy"


@pytest.mark.asyncio
async def test_failed_post_reboot_disable_stops_the_run(monkeypatch):
    """A rebooted node whose maintenance mode will not clear is still drained, so the next node
    must not be patched or rebooted: the run stops."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    maint = hub._osu_maintenance

    async def _maint(n, action):
        if action == "disable":
            events.append(("maint", n["id"], action))
            return {"status": "ERROR", "message": "pmxcfs busy"}
        return await maint(n, action)
    hub._osu_maintenance = _maint
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(8):
        await _drain()
    assert ("reboot", "pve1", "auto-reboot") in events
    assert ("maint", "pve1", "disable") in events
    assert not any(e[1] == "pve2" for e in events)
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert second["status"] == "skipped"


@pytest.mark.asyncio
async def test_manual_deploy_to_a_cluster_node_uses_maintenance_mode(monkeypatch):
    hub, events = _cluster_hub(monkeypatch, [[]])
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], actor="alice")  # no reboot_after
    for _ in range(5):
        await _drain()
    assert events == [("maint", "pve1", "enable"), ("apply", "pve1"),
                      ("reboot", "pve1", "alice"), ("maint", "pve1", "disable")]


@pytest.mark.asyncio
@pytest.mark.parametrize("manual", [False, True])
async def test_cluster_reboot_that_raises_fails_the_item_and_never_strands_the_run(
        monkeypatch, caplog, manual):
    """An unexpected error inside the reboot cycle is a failed reboot (logged at
    ERROR, the rest of the run stops), not an exception that leaves the run
    "running" with a node stuck "rebooting"."""
    hub, _events = _cluster_hub(monkeypatch, [[]], ready=True)

    async def _boom(n, actor):
        raise RuntimeError("proxmox exploded")
    hub._osu_reboot = _boom
    with caplog.at_level(logging.ERROR, logger="Hub"):
        if manual:
            hub._osu_state()["run"] = None
            await hub.osu_reboot_node("agent:pve1", actor="alice")
        else:
            await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                                      reboot_after=["agent:pve1", "agent:pve2"])
        for _ in range(8):
            await _drain()
    run = hub._osu_state()["run"]
    first = run["items"][0]
    assert run["status"] != "running" and first["status"] in ("done", "failed")
    assert first["auto_reboot"].startswith("failed: unexpected error: proxmox exploded")
    assert "not handed back" in first["auto_reboot"]
    assert first["reboot_state"] == "drained"
    assert ("maint", "pve1", "disable") not in _events
    assert [r for r in caplog.records if "failed unexpectedly" in r.getMessage()]
    # The node may be left drained, so the next node is not touched.
    if not manual:
        assert run["items"][1]["status"] == "skipped"


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario, expected", [
    ("ok", "ok"),
    ("enable_fails", "drained"),  # a bare agent ERROR with no flag is unknown, not a proven refusal
    ("enable_times_out", "drained"),
    ("enable_mid_send", "drained"),
    ("enable_maybe", "drained"),
    ("drain_timeout", "drained"),
    ("reboot_fails", "failed"),
    ("reboot_fails_stuck", "drained"),
    ("reboot_times_out", "drained"),
    ("reboot_unsent", "not_started"),
    ("never_returns", "drained"),
    ("disable_fails", "drained"),
    ("raises", "drained"),
    ("raises_before_reboot", "drained"),
    ("raises_after_reboot", "drained"),
])
async def test_cluster_reboot_state_says_how_the_reboot_ended(monkeypatch, scenario, expected):
    """The operator's next step differs: never rebooted (look at why), reboot failed (retry it),
    or left in maintenance mode (take it out of maintenance, do not reboot again, which is also
    how a cluster node whose reboot got no answer reads: see the test below). An unexpected error
    is always "drained": it can strike while an operation still runs on the agent, so the node is
    never handed back."""
    import hub_os_updates as hou
    drain = scenario.startswith("drain_timeout")
    if drain:
        monkeypatch.setattr(hou, "_MAINT_MIGRATE_TIMEOUT_S", -1)
    if scenario == "never_returns":
        monkeypatch.setattr(hou, "_REBOOT_RETURN_TIMEOUT_S", -1)
    hub, _events = _cluster_hub(monkeypatch, [["vm:100"]] if drain else [[]],
                                back_after=99 if scenario == "never_returns" else 1)
    maint = hub._osu_maintenance
    stuck = scenario.endswith("stuck") or scenario == "disable_fails"

    async def _maint(n, action):
        if action == "enable" and scenario == "enable_fails":
            return {"status": "ERROR", "message": "pmxcfs not quorate"}
        if action == "enable" and scenario.startswith("enable_times_out"):
            return {"status": "ERROR", "message": "Timed out waiting for spoke response"}
        if action == "enable" and scenario.startswith("enable_mid_send"):
            return {"status": "ERROR", "message": "Spoke pve1 connection closed/blocked mid-send: x"}
        if action == "enable" and scenario.startswith("enable_maybe"):
            return {"status": "ERROR", "message": "HA status unreadable", "maintenance_maybe_enabled": True}
        if action == "enable" and scenario == "raises_before_reboot":
            raise RuntimeError("enable exploded")
        if action == "disable" and stuck:
            return {"status": "ERROR", "message": "pmxcfs busy"}
        return await maint(n, action)

    async def _bad_reboot(n, actor):
        if scenario.startswith("raises"):
            raise RuntimeError("proxmox exploded")
        res = {"status": "ERROR", "message": "ssh refused"}
        # _osu_reboot names the state it classified; a reply without one counts as "failed".
        if scenario in ("reboot_times_out", "reboot_unsent"):
            res["state"] = "unconfirmed" if scenario == "reboot_times_out" else "not_started"
        return res

    async def _bad_check(target, refresh):
        raise RuntimeError("check exploded")
    hub._osu_maintenance = _maint
    if scenario.startswith(("reboot_fails", "reboot_times_out", "reboot_unsent")) \
            or scenario == "raises":
        hub._osu_reboot = _bad_reboot
    if scenario == "raises_after_reboot":
        hub._osu_check_one = _bad_check
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(8):
        await _drain()
    assert hub._osu_state()["run"]["items"][0]["reboot_state"] == expected


@pytest.mark.asyncio
async def test_cluster_reboot_with_no_answer_keeps_the_node_drained_and_stops_the_run(monkeypatch):
    """The reboot command may be running, so the node is not handed back (its guests could move
    back, and the next node start, while it goes down): no disable is sent, the next node is
    skipped, and the node reads as left in maintenance mode."""
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _no_answer(n, actor):
        events.append(("reboot", n["id"], actor))
        return {"status": "ERROR", "message": "Timed out waiting for spoke response",
                "state": "unconfirmed"}
    hub._osu_reboot = _no_answer
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(8):
        await _drain()
    assert ("maint", "pve1", "disable") not in events
    assert not any(e[1] == "pve2" for e in events)
    run = hub._osu_state()["run"]
    first, second = run["items"]
    assert first["reboot_state"] == "drained"
    assert "reboot not confirmed" in first["auto_reboot"] and "left in maintenance" in first["auto_reboot"]
    assert second["status"] == "skipped"


@pytest.mark.asyncio
@pytest.mark.parametrize("enable_reply", [
    {"status": "ERROR", "message": "Timed out waiting for spoke response"},
    {"status": "ERROR", "message": "Spoke pve1 connection closed/blocked mid-send: boom"},
    {"status": "ERROR", "message": "HA status unreadable", "maintenance_maybe_enabled": True},
])
async def test_uncertain_enable_fails_closed_and_stops_the_run(monkeypatch, enable_reply):
    """An enable whose outcome is unknown may still be running on the agent, so a disable could
    race it and a reboot could go out under it. Neither is sent: the node reads as drained, the
    next node is skipped, and the text says the enable outcome is unknown."""
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        events.append(("maint", n["id"], action))
        if action == "enable":
            return dict(enable_reply)
        return {"status": "SUCCESS", "ha_guests": [], "local_guests": [], "draining": False}
    hub._osu_maintenance = _maint
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(8):
        await _drain()
    assert ("maint", "pve1", "disable") not in events
    assert ("reboot", "pve1", "auto-reboot") not in events
    assert not any(e[1] == "pve2" for e in events)
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert "enable outcome unknown" in first["auto_reboot"]
    assert "operator reconciliation required" in first["auto_reboot"]
    assert second["status"] == "skipped"


@pytest.mark.asyncio
async def test_true_updating_skip_on_enable_is_not_started_and_sends_no_disable(monkeypatch):
    """The hub skipped the enable because the spoke is updating (updating AND draining): nothing
    was sent, so the node is not started, nothing is undone, and no disable goes out. The real hub
    skip carries the proven ``maintenance_maybe_enabled: False`` (see main.py); without it the
    outcome is unknown (see the absent-flag tests below)."""
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        events.append(("maint", n["id"], action))
        if action == "enable":
            return {"status": "ERROR", "message": "Timed out waiting for spoke response",
                    "updating": True, "draining": True, "maintenance_maybe_enabled": False}
        return {"status": "SUCCESS", "ha_guests": [], "local_guests": [], "draining": False}
    hub._osu_maintenance = _maint
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(8):
        await _drain()
    assert ("maint", "pve1", "disable") not in events
    assert ("reboot", "pve1", "auto-reboot") not in events
    item = hub._osu_state()["run"]["items"][0]
    assert item["reboot_state"] == "not_started"
    assert "nothing was sent" in item["auto_reboot"] and "Timed out" not in item["auto_reboot"]


async def _direct_enable_reply(monkeypatch, reply, apply_item):
    """Run ``_osu_cluster_reboot_steps`` directly with the enable answered by ``reply``. Returns the
    run text, the stop flag, the reboot state, every recorded (kind, id, action) event and ``reached``."""
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        """Return the scripted enable outcome and record any unsafe follow-up."""
        events.append(("maint", n["id"], action))
        return dict(reply)

    async def _reboot(n, actor):
        """Record a reboot if the outcome guard wrongly permits it."""
        events.append(("reboot", n["id"], actor))
        return {"status": "SUCCESS"}
    hub._osu_maintenance = _maint
    hub._osu_reboot = _reboot
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"}}
    reached = {"reboot": False}
    text, stop, state = await hub._osu_cluster_reboot_steps(
        n, {"current": ""}, "auto-reboot", reached, apply_item=apply_item)
    return text, stop, state, events, reached


@pytest.mark.asyncio
@pytest.mark.parametrize("apply_item", [None, {}])
@pytest.mark.parametrize("flag_fields", [
    {},                                        # absent flag
    {"maintenance_maybe_enabled": None},
    {"maintenance_maybe_enabled": True},
    {"maintenance_maybe_enabled": 0},
    {"maintenance_maybe_enabled": "false"},
])
async def test_enable_error_without_exact_false_flag_is_unknown_even_without_timeout_words(
        monkeypatch, apply_item, flag_fields):
    """An enable ERROR whose flag is not exactly False is an unknown outcome, even when its text
    has no timeout wording: the enable may have reached the agent. Stops the run, reads drained,
    and sends no disable or reboot. Both the manual Reboot (apply_item None) and the patch path
    (apply_item a dict) are covered."""
    reply = {"status": "ERROR", "message": "HA status unreadable", **flag_fields}
    text, stop, state, events, reached = await _direct_enable_reply(monkeypatch, reply, apply_item)
    assert events == [("maint", "pve1", "enable")]
    assert reached["reboot"] is False
    assert "enable outcome unknown" in text
    assert stop is True
    assert state == "drained"


@pytest.mark.asyncio
@pytest.mark.parametrize("apply_item", [None, {}])
async def test_enable_error_with_exact_false_flag_is_a_definitive_refusal(monkeypatch, apply_item):
    """Only an explicit ``maintenance_maybe_enabled: False`` proves the enable never went out: the
    step is a definitive refusal (not started), not drained, and it sends nothing more."""
    reply = {"status": "ERROR", "message": "HA status unreadable", "maintenance_maybe_enabled": False}
    text, stop, state, events, reached = await _direct_enable_reply(monkeypatch, reply, apply_item)
    assert events == [("maint", "pve1", "enable")]
    assert reached["reboot"] is False
    assert "outcome unknown" not in text
    assert text.startswith("failed: maintenance mode: HA status unreadable")
    assert stop is False
    assert state == "not_started"


@pytest.mark.asyncio
@pytest.mark.parametrize("apply_item", [None, {}])
@pytest.mark.parametrize("flag_fields, expected_state, expected_stop", [
    ({}, "drained", True),                                  # returned skip, flag absent: unknown
    ({"maintenance_maybe_enabled": None}, "drained", True),  # returned skip, flag not False: unknown
    ({"maintenance_maybe_enabled": False}, "not_started", False),  # proven hub skip
])
async def test_returned_updating_draining_reply_is_a_hub_skip_only_with_exact_false(
        monkeypatch, apply_item, flag_fields, expected_state, expected_stop):
    """A returned updating/draining reply is read as the hub's own skip (nothing sent) only with the
    exact False flag. Without it the enable may have been sent by the agent, so it stays unknown."""
    reply = {"status": "ERROR", "message": "Timed out waiting for spoke response",
             "updating": True, "draining": True, **flag_fields}
    text, stop, state, events, _reached = await _direct_enable_reply(monkeypatch, reply, apply_item)
    assert events == [("maint", "pve1", "enable")]
    assert state == expected_state
    assert stop is expected_stop
    if expected_state == "not_started":
        assert "nothing was sent" in text and "Timed out" not in text
    else:
        assert "enable outcome unknown" in text


@pytest.mark.asyncio
@pytest.mark.parametrize("flag", [None, True, "false", 0])
async def test_returned_updating_draining_non_false_flag_never_sends_disable_or_reboot(monkeypatch, flag):
    """With a non-False flag the updating/draining skip is unknown, so no disable goes out after it
    and no reboot runs. The rest of the run stops and the node reads as drained."""
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        """Return an unproven updater reply without sending a maintenance command."""
        events.append(("maint", n["id"], action))
        return {"status": "ERROR", "message": "Timed out waiting for spoke response",
                "updating": True, "draining": True, "maintenance_maybe_enabled": flag}
    hub._osu_maintenance = _maint
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(8):
        await _drain()
    assert ("maint", "pve1", "disable") not in events
    assert not any(e[0] == "reboot" for e in events)
    assert not any(e[1] == "pve2" for e in events)
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert "enable outcome unknown" in first["auto_reboot"]
    assert second["status"] == "skipped"


@pytest.mark.asyncio
async def test_disable_error_with_draining_alone_keeps_the_agent_message(monkeypatch):
    """A draining agent's real disable error is not the hub's skip: draining alone must not
    replace the agent's message with "nothing was sent"."""
    hub, _events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        return {"status": "ERROR", "message": "pmxcfs busy", "draining": True}
    hub._osu_maintenance = _maint
    cleared, text = await hub._osu_leave_maintenance({"kind": "agent", "id": "pve1"})
    assert cleared is False
    assert text == "maintenance mode NOT cleared: pmxcfs busy"


_BOOT_A = "11111111-2222-3333-4444-555555555555"
_BOOT_B = "66666666-7777-8888-9999-aaaaaaaaaaaa"
_BOOT_CAP = ["reboot", "maintenance", "reboot-boot-id"]


def _boot_row(boot, *, eligible=True, features=_BOOT_CAP, reboot_required=False):
    """A check row as ``_osu_check_one`` returns it, with the internal boot ID (``None``: the key
    is absent, as from an agent that does not report one)."""
    row = {"eligible": eligible, "reboot_required": reboot_required, "features": list(features),
           "_strict_ok": eligible is True and isinstance(reboot_required, bool)}
    if boot is not None:
        row["_boot_id"] = boot
    return row


class _StepClock:
    """Stands in for the ``time`` module in hub_os_updates: each read advances one second, so the
    return timeout expires after a fixed number of polls, with no wall-clock wait."""

    def __init__(self):
        self.now = 0.0

    def time(self):
        self.now += 1.0
        return self.now

    def monotonic(self):
        return self.now

    def sleep(self, _seconds):
        return None


def _step_clock(monkeypatch, timeout_s=5.0):
    """Use a fake clock and a fixed return timeout (about ``timeout_s`` polls) for this test."""
    import hub_os_updates as hou
    monkeypatch.setattr(hou, "time", _StepClock())
    monkeypatch.setattr(hou, "_REBOOT_RETURN_TIMEOUT_S", timeout_s)


def _boot_hub(monkeypatch, reads, features=_BOOT_CAP):
    """Cluster hub whose checks of pve1 return ``reads`` in order (the last one repeats), and a
    pve1 node that advertises ``features``. Returns the hub, the events, the checks made (refresh
    flags) and the node dict."""
    _step_clock(monkeypatch)
    hub, events = _cluster_hub(monkeypatch, [[]])
    seen, queue = [], list(reads)

    async def _check(t, refresh):
        seen.append(refresh)
        return dict(queue.pop(0) if len(queue) > 1 else queue[0])
    hub._osu_check_one = _check
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"},
         "features": list(features)}
    return hub, events, seen, n


@pytest.mark.asyncio
async def test_boot_id_capable_node_clears_only_after_a_new_boot_id(monkeypatch):
    """A node that advertises reboot-boot-id is read before the reboot and clears only when its
    boot ID afterwards is valid and different. The IDs never reach the stored state."""
    hub, events, seen, n = _boot_hub(monkeypatch, [_boot_row(_BOOT_A), _boot_row(_BOOT_B)])
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot",
                                                            {"reboot": False})
    assert seen == [False, False]  # one fresh read before the reboot, one after it
    assert events.count(("reboot", "pve1", "auto-reboot")) == 1
    assert ("maint", "pve1", "disable") in events
    assert text == "rebooted (cluster maintenance mode)" and stop is False and state == "ok"
    stored = repr(hub._osu_state())
    assert _BOOT_A not in stored and _BOOT_B not in stored


@pytest.mark.asyncio
@pytest.mark.parametrize("post", [
    _boot_row(_BOOT_A),          # unchanged: the reboot did not happen
    _boot_row("not-a-boot-id"),  # malformed
    _boot_row(""),               # unreadable
    _boot_row(None),             # missing
    _boot_row(_BOOT_B.upper()),  # not canonical
    {"eligible": None, "unreachable": True, "reason": "no answer: x", "count": 0},
])
async def test_boot_id_that_does_not_change_never_clears(monkeypatch, post):
    """Without a new valid boot ID the node is never cleared: it is polled until the return
    timeout, then stays drained, and the next node is not touched."""
    hub, events, seen, n = _boot_hub(monkeypatch, [_boot_row(_BOOT_A), post])
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot",
                                                            {"reboot": False})
    assert events.count(("reboot", "pve1", "auto-reboot")) == 1
    assert ("maint", "pve1", "disable") not in events
    assert "left in maintenance mode" in text
    assert stop is True and state == "drained"
    assert len(seen) > 2  # polled again and again, not given up after one check


@pytest.mark.asyncio
@pytest.mark.parametrize("pre", [
    _boot_row(""),                                  # unreadable
    _boot_row("junk"),                              # malformed
    _boot_row(None),                                # missing
    _boot_row(_BOOT_B.upper()),                     # not canonical
    _boot_row(_BOOT_A, eligible=False),             # no longer eligible
    _boot_row(_BOOT_A, features=["reboot", "maintenance"]),  # capability lost before reboot
    {"eligible": None, "unreachable": True, "reason": "no answer: x", "count": 0},
])
async def test_unreadable_pre_reboot_id_refuses_the_reboot(monkeypatch, pre):
    """A capable node whose fresh pre-reboot read is not usable is never rebooted or disabled. It
    stays drained and the run stops, even though the read was only a check."""
    hub, events, seen, n = _boot_hub(monkeypatch, [pre, _boot_row(_BOOT_B)])
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot",
                                                            {"reboot": False})
    assert not any(e[0] == "reboot" for e in events)
    assert ("maint", "pve1", "disable") not in events
    assert "boot ID not readable before reboot" in text
    assert stop is True and state == "drained"
    assert seen == [False]  # the reboot is refused right after the pre-reboot read


@pytest.mark.asyncio
async def test_old_agent_without_the_capability_keeps_the_plain_check(monkeypatch):
    """An agent that does not advertise reboot-boot-id keeps the previous behaviour: no pre-reboot
    read, one check after the reboot, and maintenance mode cleared on a clean check."""
    old = ["reboot", "maintenance"]
    hub, events, seen, n = _boot_hub(monkeypatch, [_boot_row(None, features=old)], features=old)
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot",
                                                            {"reboot": False})
    assert seen == [False]  # only the post-reboot check
    assert ("reboot", "pve1", "auto-reboot") in events
    assert ("maint", "pve1", "disable") in events
    assert text == "rebooted (cluster maintenance mode)" and stop is False and state == "ok"


@pytest.mark.asyncio
async def test_capable_node_with_an_unchanged_boot_id_stops_the_next_host(monkeypatch):
    """Through the fleet run: a capable pve1 whose boot ID does not change is not cleared, and pve2
    is skipped."""
    _step_clock(monkeypatch)
    hub, events = _cluster_hub(monkeypatch, [[]])
    nodes = [{**_node("agent", a, features=_BOOT_CAP), "spoke_id": "sp", "agent_id": a,
              "pve_cluster": {"name": "lab", "node": a, "nodes": 2}} for a in ("pve1", "pve2")]
    hub.osu_snapshot = lambda: {"nodes": nodes}

    async def _check(t, refresh):
        return _boot_row(_BOOT_A)
    hub._osu_check_one = _check
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    # Bounded wait for the run to end: the fake clock needs no real time, only event-loop turns.
    for _ in range(1000):
        await asyncio.sleep(0)
        if hub._osu_state()["run"]["status"] != "running":
            break
    assert ("maint", "pve1", "disable") not in events
    assert not any(e[1] == "pve2" for e in events)
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert second["status"] == "skipped"


def _rolling_boot_hub(monkeypatch, reads):
    """Two-node cluster whose pve1 and pve2 advertise reboot-boot-id. pve1's checks return ``reads``
    in order (the last one repeats), so the first is the fresh pre-reboot read."""
    _step_clock(monkeypatch)
    hub, events = _cluster_hub(monkeypatch, [[], []])
    nodes = [{**_node("agent", a, features=_BOOT_CAP), "spoke_id": "sp", "agent_id": a,
              "pve_cluster": {"name": "lab", "node": a, "nodes": 2}} for a in ("pve1", "pve2")]
    hub.osu_snapshot = lambda: {"nodes": nodes}
    queue = list(reads)

    async def _check(t, refresh):
        return dict(queue.pop(0) if len(queue) > 1 else queue[0])
    hub._osu_check_one = _check
    return hub, events


async def _run_to_end(hub):
    """Let a fleet run finish on the event loop (the fake clock needs no real time)."""
    for _ in range(1000):
        await asyncio.sleep(0)
        if hub._osu_state()["run"]["status"] != "running":
            break


@pytest.mark.asyncio
async def test_rolling_apply_that_now_sees_no_reboot_stays_drained_and_stops_the_roll(monkeypatch):
    """The apply said a reboot was needed, but the fresh pre-reboot check says it is not. The
    conflict is not rebooted or handed back; the node stays drained and pve2 is skipped."""
    hub, events = _rolling_boot_hub(monkeypatch, [_boot_row(_BOOT_A, reboot_required=False)])
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    await _run_to_end(hub)
    assert not any(e[0] == "reboot" for e in events)
    assert ("maint", "pve1", "disable") not in events
    assert not any(e[1] == "pve2" for e in events)
    first, second = hub._osu_state()["run"]["items"]
    assert "reboot requirement changed" in first["auto_reboot"]
    assert "operator reconciliation required" in first["auto_reboot"]
    assert first["reboot_state"] == "drained"
    assert second["status"] == "skipped"


@pytest.mark.asyncio
async def test_rolling_apply_with_a_fresh_reboot_required_true_reboots_and_clears(monkeypatch):
    """The valid case: the apply and the fresh pre-reboot check both say a reboot is needed, so the
    node reboots, returns with a new boot ID and is handed back."""
    hub, events = _rolling_boot_hub(monkeypatch, [_boot_row(_BOOT_A, reboot_required=True),
                                                  _boot_row(_BOOT_B)])
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    await _run_to_end(hub)
    assert ("reboot", "pve1", "auto-reboot") in events
    assert ("maint", "pve1", "disable") in events
    first = hub._osu_state()["run"]["items"][0]
    assert first["auto_reboot"] == "rebooted (cluster maintenance mode)"


@pytest.mark.asyncio
async def test_check_row_keeps_the_boot_id_internal_and_real_check_reads_it(monkeypatch):
    """The real check returns the agent's boot ID under the internal key. An empty or missing
    boot_id reads as ""."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_check_one")  # the real one, over the faked request_response below

    async def _request(target, cmd, data, timeout=None):
        return {"payload": {"data": {"eligible": True, "features": _BOOT_CAP,
                                     "boot_id": _BOOT_A}}}
    hub.request_response = _request
    t = {"kind": "agent", "id": "pve1", "label": "pve1", "module_type": "pxmx",
         "spoke_id": "sp", "agent_id": "pve1"}
    row = await hub._osu_check_one(t, False)
    assert row["_boot_id"] == _BOOT_A

    async def _unreadable(target, cmd, data, timeout=None):
        return {"payload": {"data": {"eligible": True, "features": _BOOT_CAP}}}
    hub.request_response = _unreadable
    assert (await hub._osu_check_one(t, False))["_boot_id"] == ""


_BOOT_GOOD = {"status": "SUCCESS", "eligible": True, "reboot_required": False,
              "features": _BOOT_CAP, "boot_id": _BOOT_A}
_BOOT_CHANGED = {**_BOOT_GOOD, "boot_id": _BOOT_B}


def _raw_check_hub(monkeypatch, raws, features=_BOOT_CAP):
    """Cluster hub whose real ``_osu_check_one`` reads the raw replies ``raws`` in order (the last
    repeats), so the strict marker is computed from the reply exactly as the agent sends it.
    Returns the hub, the events, the checks made and the pve1 node dict."""
    _step_clock(monkeypatch)
    hub, events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_check_one")  # the real one, over the faked request_response below
    target = {"kind": "agent", "id": "pve1", "label": "pve1", "module_type": "pxmx",
              "spoke_id": "sp", "agent_id": "pve1"}
    hub._osu_targets = lambda: [target]
    # The owner of the probed agent is connected: a reply is accepted only from a live owner.
    hub.active_connections = {"sp": object()}
    seen, queue = [], list(raws)

    async def _request(t, cmd, data, timeout=None):
        seen.append(cmd)
        return dict(queue.pop(0) if len(queue) > 1 else queue[0])
    hub.request_response = _request
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"},
         "features": list(features)}
    return hub, events, seen, n


@pytest.mark.asyncio
@pytest.mark.parametrize("pre", [
    {**_BOOT_GOOD, "status": "ERROR"},                          # ERROR, yet eligible
    {k: v for k, v in _BOOT_GOOD.items() if k != "reboot_required"},  # missing reboot_required
    {**_BOOT_GOOD, "reboot_required": "no"},                    # non-boolean
    {**_BOOT_GOOD, "reboot_required": 0},                       # non-boolean (int)
    {**_BOOT_GOOD, "eligible": "yes"},                          # eligible is not True
])
async def test_unverified_pre_reboot_check_never_reboots(monkeypatch, pre):
    """A capable node whose fresh pre-reboot check is not a strict clean reply is never rebooted
    or disabled: it stays drained and the run stops, after exactly one check."""
    hub, events, seen, n = _raw_check_hub(monkeypatch, [pre, _BOOT_CHANGED])
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot",
                                                            {"reboot": False})
    assert not any(e[0] == "reboot" for e in events)
    assert ("maint", "pve1", "disable") not in events
    assert "boot ID not readable before reboot" in text
    assert stop is True and state == "drained"
    assert len(seen) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("post", [
    {**_BOOT_CHANGED, "status": "ERROR"},                       # ERROR, yet eligible, new ID
    {k: v for k, v in _BOOT_CHANGED.items() if k != "reboot_required"},  # missing
    {**_BOOT_CHANGED, "reboot_required": "no"},                 # non-boolean
    {**_BOOT_CHANGED, "reboot_required": True},                 # a reboot still pending
])
async def test_unverified_post_reboot_check_never_releases_maintenance(monkeypatch, post):
    """A changed boot ID is not enough on its own: the post-reboot check must also be a strict
    clean reply with reboot_required False. Otherwise maintenance is never disabled."""
    hub, events, seen, n = _raw_check_hub(monkeypatch, [_BOOT_GOOD, post])
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot",
                                                            {"reboot": False})
    assert events.count(("reboot", "pve1", "auto-reboot")) == 1
    assert ("maint", "pve1", "disable") not in events
    assert "left in maintenance mode" in text
    assert stop is True and state == "drained"
    assert len(seen) > 2  # polled until the return timeout, not released after one read


@pytest.mark.asyncio
async def test_strict_checks_release_a_verified_reboot_and_store_no_internal_key(monkeypatch):
    """A pending reboot is normal before the reboot (reboot_required True is fine then). After it, a
    strict clean reply with a new boot ID releases maintenance, and no internal key or boot ID is
    stored."""
    pre = {**_BOOT_GOOD, "reboot_required": True}
    hub, events, seen, n = _raw_check_hub(monkeypatch, [pre, _BOOT_CHANGED])
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot",
                                                            {"reboot": False})
    assert ("reboot", "pve1", "auto-reboot") in events
    assert ("maint", "pve1", "disable") in events
    assert text == "rebooted (cluster maintenance mode)" and stop is False and state == "ok"
    stored = repr(hub._osu_state())
    for leaked in ("_strict_ok", "_boot_id", _BOOT_A, _BOOT_B):
        assert leaked not in stored


@pytest.mark.asyncio
@pytest.mark.parametrize("raw, strict", [
    ({"status": "SUCCESS", "eligible": True, "reboot_required": False}, True),
    ({"status": "SUCCESS", "eligible": True, "reboot_required": True}, True),
    ({"status": "ERROR", "eligible": True, "reboot_required": False}, False),
    ({"status": "SUCCESS", "eligible": True}, False),
    ({"status": "SUCCESS", "eligible": True, "reboot_required": "no"}, False),
    ({"status": "SUCCESS", "eligible": "yes", "reboot_required": False}, False),
    ({"status": "success", "eligible": True, "reboot_required": False}, False),
])
async def test_real_check_marks_only_strict_replies(monkeypatch, raw, strict):
    """The internal strict marker is set only for a SUCCESS reply with eligible True and a boolean
    reboot_required; every other reply is not strict."""
    hub, events, seen, n = _raw_check_hub(monkeypatch, [raw])
    row = await hub._osu_check_one(hub._osu_targets()[0], False)
    assert row["_strict_ok"] is strict


def _real_requests_hub(monkeypatch, reboot=None, enable_error=None):
    """Real ``_osu_maintenance`` and ``_osu_reboot`` over a faked ``request_response``. Maintenance
    calls succeed with no guests held, except an enable that raises ``enable_error`` when it is
    set. The reboot request raises when ``reboot`` is an exception, else answers ``reboot``. Returns
    the hub and every (command, action, agent_id) sent."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_maintenance")
    delattr(hub, "_osu_reboot")
    sent = []

    async def _request(target, cmd, data, timeout=None):
        sent.append((cmd, data.get("action", ""), data.get("agent_id")))
        if cmd == "AGENT_OS_REBOOT":
            if isinstance(reboot, Exception):
                raise reboot
            return reboot
        if enable_error is not None and cmd == "AGENT_OS_MAINTENANCE" and data.get("action", "").startswith("enable"):
            raise enable_error
        return {"payload": {"data": {"status": "SUCCESS", "ha_guests": [], "local_guests": [],
                                     "draining": False, "busy": False,
                                     "maintenance": data.get("action", "") != "disable",
                                     "maintenance_safety_v2": True,
                                     "maintenance_intent_pending": data.get("action", "") != "disable"}}}
    hub.request_response = _request
    return hub, sent


async def _run_two_agents(hub):
    """Patch pve1 then pve2 with a reboot after each, and let the run settle."""
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(8):
        await _drain()


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", [
    RuntimeError("boom"),
    ConnectionError("Spoke sp connection closed/blocked mid-send: boom"),
    # A mid-send error can quote the pre-send text in its reason: still unsent is NOT proven.
    ConnectionError("Spoke sp connection closed/blocked mid-send: Spoke sp is not connected"),
    # Same text as the pre-send refusal, but not from the transport: still unconfirmed.
    RuntimeError("Spoke sp is not connected"),
    "garbage",
    {"payload": {"data": {"message": "no status"}}},
])
async def test_unconfirmed_reboot_never_disables_and_stops_the_run(monkeypatch, reply):
    """A remote reboot that raised (other than the exact pre-send "Spoke sp is not connected"), or
    whose reply is not a clear ERROR, may already be scheduled. No disable goes out, the node reads
    as drained, and the next node is skipped."""
    hub, sent = _real_requests_hub(monkeypatch, reboot=reply)
    await _run_two_agents(hub)
    assert ("AGENT_OS_REBOOT", "", "pve1") in sent
    assert ("AGENT_OS_MAINTENANCE", "disable", "pve1") not in sent
    assert not any(agent == "pve2" for _, _, agent in sent)
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert "reboot not confirmed" in first["auto_reboot"]
    assert second["status"] == "skipped"


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", [
    {"payload": {"data": "pending"}},
    {"payload": {"data": ["pending"]}},
])
async def test_malformed_reboot_reply_keeps_the_node_in_maintenance_and_stops_the_roll(
        monkeypatch, reply):
    """A clustered agent whose reboot reply unwraps to a non-dict (a string or list under
    payload.data) may already be rebooting. It must stay in maintenance mode (no disable), read as
    drained, and stop the roll before the next node is touched."""
    hub, sent = _real_requests_hub(monkeypatch, reboot=reply)
    await _run_two_agents(hub)
    assert any(cmd == "AGENT_OS_MAINTENANCE" and action.startswith("enable") and agent == "pve1"
               for cmd, action, agent in sent)
    assert ("AGENT_OS_REBOOT", "", "pve1") in sent
    assert ("AGENT_OS_MAINTENANCE", "disable", "pve1") not in sent
    assert not any(agent == "pve2" for _, _, agent in sent)
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert "reboot not confirmed" in first["auto_reboot"]
    assert second["status"] == "skipped"


@pytest.mark.asyncio
async def test_reboot_not_connected_is_unsent_so_the_hand_back_runs(monkeypatch):
    """The transport's exact pre-send refusal for the target spoke proves nothing was sent, so the
    node is handed back as a definite refusal and the run goes on."""
    hub, sent = _real_requests_hub(monkeypatch, reboot=ConnectionError("Spoke sp is not connected"))
    await _run_two_agents(hub)
    assert ("AGENT_OS_MAINTENANCE", "disable", "pve1") in sent
    assert hub._osu_state()["run"]["items"][0]["reboot_state"] == "not_started"


@pytest.mark.asyncio
async def test_enable_request_that_raises_drives_no_disable_or_reboot(monkeypatch):
    """A generic exception from the enable request is not proof it never ran on the agent. It is
    marked uncertain, so no disable or reboot goes out and the next node is skipped."""
    hub, sent = _real_requests_hub(monkeypatch, enable_error=RuntimeError("socket gone"))
    await _run_two_agents(hub)
    assert not any(cmd == "AGENT_OS_REBOOT" for cmd, _, _ in sent)
    assert ("AGENT_OS_MAINTENANCE", "disable", "pve1") not in sent
    assert not any(agent == "pve2" for _, _, agent in sent)
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert "enable outcome unknown" in first["auto_reboot"]
    assert second["status"] == "skipped"


@pytest.mark.asyncio
@pytest.mark.parametrize("enable_error", [
    RuntimeError("Spoke sp is not connected"),
    ConnectionError("Spoke sp connection closed/blocked mid-send: Spoke sp is not connected"),
    TimeoutError("Timed out waiting for spoke response"),
    # Subclasses with the exact pre-send text: uncertain, so the node stays drained.
    ConnectionResetError("Spoke sp is not connected"),
    BrokenPipeError("Spoke sp is not connected"),
])
async def test_enable_not_provably_unsent_stops_the_run_and_is_drained(monkeypatch, enable_error):
    """An enable that may have been sent (the exact wording from a RuntimeError, a mid-send error
    quoting that wording, or a timeout) is uncertain. The node reads as drained, no disable or
    reboot goes out, and the rest of the run stops."""
    hub, sent = _real_requests_hub(monkeypatch, enable_error=enable_error)
    await _run_two_agents(hub)
    assert not any(cmd == "AGENT_OS_REBOOT" for cmd, _, _ in sent)
    assert ("AGENT_OS_MAINTENANCE", "disable", "pve1") not in sent
    assert not any(agent == "pve2" for _, _, agent in sent)
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert "enable outcome unknown" in first["auto_reboot"]
    assert second["status"] == "skipped"


@pytest.mark.asyncio
async def test_enable_refused_before_send_reports_not_started_without_disable_or_reboot(monkeypatch):
    """The transport's exact pre-send refusal for the spoke proves the enable never went out. The
    node is reported as not started, not as drained: no disable and no reboot are sent, and the
    message says nothing was sent."""
    hub, sent = _real_requests_hub(monkeypatch, enable_error=ConnectionError("Spoke sp is not connected"))
    await _run_two_agents(hub)
    assert not any(cmd == "AGENT_OS_REBOOT" for cmd, _, _ in sent)
    assert ("AGENT_OS_MAINTENANCE", "disable", "pve1") not in sent
    assert any(cmd == "AGENT_OS_MAINTENANCE" and action.startswith("enable") and agent == "pve2"
               for cmd, action, agent in sent)
    first = hub._osu_state()["run"]["items"][0]
    assert first["reboot_state"] == "not_started"
    assert "the spoke is not connected, so nothing was sent" in first["auto_reboot"]
    assert "outcome unknown" not in first["auto_reboot"]


@pytest.mark.asyncio
@pytest.mark.parametrize("action, preflight_id, wire_action", [
    ("enable", "", "enable"),
    ("enable", "pf1", "enable-preflight:pf1"),
])
async def test_enable_refused_before_send_is_normalized_for_each_enable_wire_action(
        monkeypatch, action, preflight_id, wire_action):
    """The exact pre-send refusal for the spoke is normalized, with no ``maintenance_maybe_enabled``,
    for both a plain enable and a cluster enable-preflight. The wire action is the real one sent."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_maintenance")
    sent = []

    async def _request(target, cmd, data, timeout=None):
        sent.append(data["action"])
        raise ConnectionError("Spoke sp is not connected")
    hub.request_response = _request
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "spoke_id": "sp", "agent_id": "pve1"}
    if preflight_id:
        n["_preflight_id"] = preflight_id
    r = await hub._osu_maintenance(n, action)
    assert sent == [wire_action]
    # The pre-send refusal is proven, so it carries the explicit False the reboot path reads.
    assert r == {"status": "ERROR", "message": "the spoke is not connected, so nothing was sent",
                 "maintenance_maybe_enabled": False}


@pytest.mark.asyncio
@pytest.mark.parametrize("cluster, private_id, action, expect_marker, expect_wire", [
    # Only a prepared clustered enable, holding its own private preflight ID, is marked guarded.
    (True, "pf1", "enable", True, "enable-preflight:pf1"),
    # A standalone host is never marked, even with a private preflight ID.
    (False, "pf1", "enable", False, "enable-preflight:pf1"),
    # A direct plain enable, with no prepared ID, is never marked.
    (True, "", "enable", False, "enable"),
    # A foreign enable-preflight ID that does not match the private ID is never marked.
    (True, "pf1", "enable-preflight:other", False, "enable-preflight:other"),
    # Status and disable are never marked, even while a prepared ID is held.
    (True, "pf1", "status", False, "status"),
    (True, "pf1", "disable", False, "disable"),
])
async def test_core_payload_marks_only_the_prepared_clustered_enable(monkeypatch, cluster, private_id,
                                                                    action, expect_marker, expect_wire):
    """``_osu_maintenance`` sends ``_maintenance_guarded: True`` only for the clustered enable-preflight
    that carries its own private preflight ID. Every other request reaches the spoke unmarked."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_maintenance")
    sent = []

    async def _request(target, cmd, data, timeout=None):
        """Record the payload the core sends to the owning spoke."""
        sent.append(dict(data))
        return {"payload": {"data": {"status": "SUCCESS"}}}
    hub.request_response = _request
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "spoke_id": "sp", "agent_id": "pve1",
         "pve_cluster": {"name": "lab", "node": "pve1", "nodes": 2} if cluster else {}}
    if private_id:
        n["_preflight_id"] = private_id
    await hub._osu_maintenance(n, action)
    assert len(sent) == 1
    assert sent[0]["action"] == expect_wire
    assert ("_maintenance_guarded" in sent[0]) is expect_marker
    if expect_marker:
        assert sent[0]["_maintenance_guarded"] is True


@pytest.mark.asyncio
async def test_explicit_false_enable_failure_trumps_timeout_text_and_sends_nothing_more(monkeypatch):
    """The sender's explicit ``maintenance_maybe_enabled: False`` proves the enable never ran, so a
    timeout-worded failure is NOT an unknown outcome: the step stops with no disable, reboot or apply."""
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        """Fail the enable with timeout text and an explicit False from the sender."""
        events.append(("maint", n["id"], action))
        return {"status": "ERROR", "message": "Timed out waiting for spoke response",
                "maintenance_maybe_enabled": False}

    async def _reboot(n, actor):
        """Record any reboot attempt; there must be none."""
        events.append(("reboot", n["id"], actor))
        return {"status": "SUCCESS"}
    hub._osu_maintenance = _maint
    hub._osu_reboot = _reboot
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"}}
    reached = {"reboot": False}
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot", reached)
    assert events == [("maint", "pve1", "enable")]
    assert reached["reboot"] is False
    assert text.startswith("failed: maintenance mode:")
    assert "outcome unknown" not in text
    assert stop is False
    assert state == "not_started"


@pytest.mark.asyncio
@pytest.mark.parametrize("flag", ["no", None, 0, "false"])
async def test_malformed_explicit_maybe_enabled_flag_stays_unknown_and_stops(monkeypatch, flag):
    """Anything other than an explicit boolean False leaves the enable outcome unknown: the node is
    neither rebooted nor handed back, the run stops, and no disable or reboot is sent."""
    hub, events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        """Fail the enable with a malformed maybe-enabled value from the sender."""
        events.append(("maint", n["id"], action))
        return {"status": "ERROR", "message": "Connection reset", "maintenance_maybe_enabled": flag}

    async def _reboot(n, actor):
        """Record any reboot attempt; there must be none."""
        events.append(("reboot", n["id"], actor))
        return {"status": "SUCCESS"}
    hub._osu_maintenance = _maint
    hub._osu_reboot = _reboot
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"}}
    reached = {"reboot": False}
    text, stop, state = await hub._osu_cluster_reboot_steps(n, {"current": ""}, "auto-reboot", reached)
    assert events == [("maint", "pve1", "enable")]
    assert reached["reboot"] is False
    assert "enable outcome unknown" in text
    assert stop is True
    assert state == "drained"


@pytest.mark.asyncio
@pytest.mark.parametrize("exc", [
    ConnectionError("Spoke other is not connected"),
    RuntimeError("Spoke sp is not connected"),
    ConnectionError("Spoke sp connection closed/blocked mid-send: Spoke sp is not connected"),
    TimeoutError("Timed out waiting for spoke response"),
    RuntimeError("boom"),
    # Subclasses with the exact pre-send text are not the transport's ConnectionError: uncertain.
    ConnectionResetError("Spoke sp is not connected"),
    BrokenPipeError("Spoke sp is not connected"),
])
async def test_enable_not_provably_unsent_keeps_its_message_and_is_uncertain(monkeypatch, exc):
    """Only the exact pre-send refusal for the spoke is unsent. A wrong target, the same words in a
    RuntimeError, a mid-send error that quotes them, a timeout or a generic error keep their own
    message and stay uncertain."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_maintenance")

    async def _request(target, cmd, data, timeout=None):
        raise exc
    hub.request_response = _request
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "spoke_id": "sp", "agent_id": "pve1"}
    r = await hub._osu_maintenance(n, "enable")
    assert r["message"] == str(exc)
    assert r["maintenance_maybe_enabled"] is True


@pytest.mark.asyncio
async def test_enable_refused_for_an_identifier_containing_timeout_is_still_unsent(monkeypatch):
    """A spoke id that contains "timeout" must not make the pre-send refusal look like a possible
    delivery: the normalized message has no timeout wording, so it is not marked uncertain."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_maintenance")

    async def _request(target, cmd, data, timeout=None):
        raise ConnectionError("Spoke timeout-sp is not connected")
    hub.request_response = _request
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "spoke_id": "timeout-sp", "agent_id": "pve1"}
    r = await hub._osu_maintenance(n, "enable")
    assert r == {"status": "ERROR", "message": "the spoke is not connected, so nothing was sent",
                 "maintenance_maybe_enabled": False}
    assert r["maintenance_maybe_enabled"] is False
    assert not _maybe_delivered(r["message"])


@pytest.mark.asyncio
async def test_disable_refused_before_send_keeps_its_original_message(monkeypatch):
    """Only enables are normalized. A refused disable keeps the transport's own message and is not
    marked uncertain, as before."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_maintenance")

    async def _request(target, cmd, data, timeout=None):
        raise ConnectionError("Spoke sp is not connected")
    hub.request_response = _request
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "spoke_id": "sp", "agent_id": "pve1"}
    r = await hub._osu_maintenance(n, "disable")
    assert r == {"status": "ERROR", "message": "Spoke sp is not connected"}


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["enable", "disable", "status"])
async def test_maintenance_request_that_raises_is_marked_only_on_enable(monkeypatch, action):
    """A raised enable is marked ``maintenance_maybe_enabled``, like a timeout. A raised disable or
    status keeps the plain ERROR."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_maintenance")

    async def _request(target, cmd, data, timeout=None):
        raise RuntimeError("socket gone")
    hub.request_response = _request
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "spoke_id": "sp", "agent_id": "pve1"}
    r = await hub._osu_maintenance(n, action)
    assert r["status"] == "ERROR" and r["message"] == "socket gone"
    assert ("maintenance_maybe_enabled" in r) == (action == "enable")


@pytest.mark.asyncio
@pytest.mark.parametrize("skipped", ["enable", "reboot"])
async def test_a_request_skipped_for_an_updating_spoke_reads_as_not_sent(monkeypatch, skipped):
    """request_response answers an updating (draining) spoke at once with a real timeout's text
    plus ``draining``, sending nothing. That is "not rebooted", not a lost command, and a skipped
    maintenance request leaves nothing to undo (no disable is sent for it)."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    for name in ("_osu_maintenance", "_osu_reboot"):
        delattr(hub, name)  # the real ones, over the faked request_response below
    sent = []

    async def _request(target, cmd, data, timeout=None):
        action = data.get("action", "")
        sent.append((cmd, action))
        skip = action.startswith("enable") if skipped == "enable" else (cmd == "AGENT_OS_REBOOT")
        if skip:
            reply = {"status": "ERROR", "message": "Timed out waiting for spoke response",
                     "updating": True, "draining": True}
            if skipped == "enable":
                # The real hub skip for an enable carries the proven False (see main.py).
                reply["maintenance_maybe_enabled"] = False
            return reply
        return {"payload": {"data": {"status": "SUCCESS", "ha_guests": [], "local_guests": [],
                                     "draining": False, "busy": False,
                                     "maintenance": action != "disable",
                                     "maintenance_safety_v2": True,
                                     "maintenance_intent_pending": action != "disable"}}}
    hub.request_response = _request
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(8):
        await _drain()
    item = hub._osu_state()["run"]["items"][0]
    assert item["reboot_state"] == "not_started"
    assert "nothing was sent" in item["auto_reboot"] and "Timed out" not in item["auto_reboot"]
    assert sent == [("AGENT_OS_MAINTENANCE", f"enable-preflight:{'1' * 32}")] + (
        [] if skipped == "enable" else [("AGENT_OS_REBOOT", ""), ("AGENT_OS_MAINTENANCE", "disable")])


@pytest.mark.asyncio
@pytest.mark.parametrize("state", [None, "unknown", "not_ready"])
async def test_manual_cluster_reboot_refuses_unverified_readiness(monkeypatch, state):
    """A direct API caller cannot bypass an unknown or unsafe cluster badge."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    if state is not None:
        hub._osu_cluster_readiness = lambda _node, _mode: {"state": state}
    result = await hub.osu_reboot_node("agent:pve1", actor="alice")
    assert result["status"] == "ERROR" and "not verified" in result["message"]
    assert events == [] and hub._osu_state().get("run") is None


@pytest.mark.asyncio
async def test_manual_cluster_reboot_rereads_the_cluster_first(monkeypatch):
    """The badge's older Ready doesn't start a reboot, nor may a run that began during the read
    be overlapped."""
    hub, nodes, evidence, *_ = _safety_hub(monkeypatch)
    for node in nodes:
        node["features"] = [*node["features"], "reboot", "maintenance"]
    started = []
    hub._osu_start_cluster_reboot = lambda n, actor: started.append(n["id"]) or {"status": "SUCCESS"}
    await hub._osu_refresh_cluster_safety()
    evidence["pve1"]["maintenance_busy"] = True
    result = await hub.osu_reboot_node("agent:pve0", actor="alice")
    assert result["status"] == "ERROR"
    assert result["message"].endswith("not verified. A maintenance operation is running on PVE1.")
    evidence["pve1"].clear()
    assert (await hub.osu_reboot_node("agent:pve0", actor="alice"))["status"] == "SUCCESS"
    answer = hub.request_response

    async def request(*args, **kwargs):
        hub._osu_state()["run"] = {"status": "running"}
        return await answer(*args, **kwargs)

    hub.request_response = request
    assert (await hub.osu_reboot_node("agent:pve0", actor="alice"))["status"] == "ERROR"
    assert started == ["pve0"]


@pytest.mark.asyncio
async def test_reboot_button_on_a_cluster_node_uses_maintenance_mode(monkeypatch):
    hub, events = _cluster_hub(monkeypatch, [["vm:100"], []], ready=True)
    hub._osu_state()["run"] = None
    res = await hub.osu_reboot_node("agent:pve1", actor="alice")
    assert res["status"] == "SUCCESS"
    for _ in range(5):
        await _drain()
    assert events == [("maint", "pve1", "enable"), ("maint", "pve1", "status"),
                      ("reboot", "pve1", "alice"), ("maint", "pve1", "disable")]
    run = hub._osu_state()["run"]
    assert run["status"] == "finished"
    assert run["items"][0]["auto_reboot"] == "rebooted (cluster maintenance mode)"
    assert run["items"][0]["reboot_state"] == "ok"


# ── maintenance hand-back, next-run guard and drained reconciliation ─────────

_MAINT_CLEAR = {"status": "SUCCESS", "maintenance": False, "draining": False, "busy": False,
                "ha_guests": [], "local_guests": []}


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [
    {**_MAINT_CLEAR, "maintenance": True},                       # still in maintenance
    {k: v for k, v in _MAINT_CLEAR.items() if k != "maintenance"},  # maintenance missing
    {**_MAINT_CLEAR, "maintenance": "no"},                       # not a bool
    {**_MAINT_CLEAR, "draining": True},                          # still draining
    {k: v for k, v in _MAINT_CLEAR.items() if k != "busy"},      # modern clear without busy
    {**_MAINT_CLEAR, "busy": None},                              # busy null
    {**_MAINT_CLEAR, "busy": True},                              # a mutation still underway
    {**_MAINT_CLEAR, "busy": "no"},                              # busy not a strict bool
    {"status": "SUCCESS"},                                       # a bare SUCCESS proves nothing
])
async def test_disable_reply_that_does_not_prove_clear_stops_the_roll(monkeypatch, bad):
    """A disable that answers SUCCESS without a trusted clear state is not handed back: the node
    reads as drained with the run stopped, and the second node never enters maintenance or patches."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    maint = hub._osu_maintenance

    async def _maint(n, action):
        if action == "disable":
            events.append(("maint", n["id"], "disable"))
            return bad
        return await maint(n, action)
    hub._osu_maintenance = _maint
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"],
                              reboot_after=["agent:pve1", "agent:pve2"])
    for _ in range(10):
        await _drain()
    first, second = hub._osu_state()["run"]["items"]
    assert first["reboot_state"] == "drained"
    assert "maintenance mode NOT cleared" in first["auto_reboot"]
    assert "mode cleared" not in first["auto_reboot"] and "rebooted (cluster" not in first["auto_reboot"]
    assert not any(e[1] == "pve2" for e in events)
    assert second["status"] == "skipped"


@pytest.mark.asyncio
async def test_old_peer_without_the_safety_feature_blocks_every_enable(monkeypatch):
    """A cluster peer that lacks maintenance-safety-v2 refuses the run before any node is drained."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    delattr(hub, "_osu_preflight_cluster")
    peer = hub.osu_snapshot()["nodes"][1]
    peer["features"] = [f for f in peer["features"] if f != "maintenance-safety-v2"]
    await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(5):
        await _drain()
    assert events == []
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "failed"
    assert "connected, updated Proxmox agent" in item["message"]


@pytest.mark.asyncio
@pytest.mark.parametrize("manual", [False, True])
async def test_v1_only_cluster_peer_blocks_every_enable_before_any_mutation(monkeypatch, manual):
    """A cluster peer that advertises maintenance-safety-v1 but not v2 refuses the run before any
    request that mutates a node is sent. Its every reply is a complete SUCCESS with maintenance,
    draining and busy all clear, so only the missing v2 capability stops it. The patch roll and the
    Reboot button both refuse."""
    hub, events = _cluster_hub(monkeypatch, [[]], ready=True)
    delattr(hub, "_osu_preflight_cluster")
    peer = hub.osu_snapshot()["nodes"][1]
    peer["features"] = [f if f != "maintenance-safety-v2" else "maintenance-safety-v1"
                        for f in peer["features"]]
    assert "maintenance-safety-v1" in peer["features"]
    assert "maintenance-safety-v2" not in peer["features"]
    calls = []

    async def _maint(n, action):
        """Record every request sent to an agent and answer each one as a complete clear SUCCESS."""
        calls.append((n["id"], action))
        return {"status": "SUCCESS", "preflight": "ready", "cluster": "lab", "node": n["id"],
                "nodes": ["pve1", "pve2"], "maintenance": False, "draining": False, "busy": False}
    hub._osu_maintenance = _maint
    if manual:
        hub._osu_state()["run"] = None
        assert (await hub.osu_reboot_node("agent:pve1", actor="alice"))["status"] == "SUCCESS"
    else:
        await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(6):
        await _drain()
    assert calls == []  # no preflight, enable, patch, reboot or disable was ever sent
    assert events == []
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "failed"
    # The patch roll reports the refusal in message; the Reboot button reports it in auto_reboot.
    assert "connected, updated Proxmox agent" in (item.get("message") or item["auto_reboot"])


@pytest.mark.asyncio
@pytest.mark.parametrize("manual", [False, True])
async def test_peer_left_draining_by_an_earlier_run_blocks_every_enable(monkeypatch, manual):
    """A peer whose preflight reports a drain left by an interrupted earlier run refuses the new run,
    whether it comes from a patch roll or the Reboot button: no node enters maintenance, is patched
    or is rebooted."""
    hub, events = _cluster_hub(monkeypatch, [[]], ready=True)
    delattr(hub, "_osu_preflight_cluster")
    maint = hub._osu_maintenance

    async def _maint(n, action):
        if action.startswith("preflight-"):
            events.append(("preflight", n["id"], action.split(":")[0]))
            if n["id"] == "pve2" and not action.startswith("preflight-cancel"):
                return {"status": "ERROR", "message": "HA drain from an earlier run is still active"}
            return {"status": "SUCCESS", "preflight": "ready", "cluster": "lab",
                    "node": n["id"], "nodes": ["pve1", "pve2"], "maintenance_safety_v2": True}
        return await maint(n, action)
    hub._osu_maintenance = _maint
    if manual:
        hub._osu_state()["run"] = None
        assert (await hub.osu_reboot_node("agent:pve1", actor="alice"))["status"] == "SUCCESS"
    else:
        await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(6):
        await _drain()
    assert not any(e[0] in ("maint", "apply", "reboot") for e in events)
    assert ("preflight", "pve2", "preflight-start") in events


@pytest.mark.asyncio
async def test_manual_cluster_reboot_preflights_every_agent_before_maintenance(monkeypatch):
    """The Reboot button on a cluster node proves every peer clear through the preflight first."""
    hub, events = _cluster_hub(monkeypatch, [[]], ready=True)
    delattr(hub, "_osu_preflight_cluster")
    maint = hub._osu_maintenance

    async def _maint(n, action):
        if action.startswith("preflight-"):
            events.append(("preflight", n["id"]))
            return {"status": "SUCCESS", "preflight": "ready", "cluster": "lab",
                    "node": n["id"], "nodes": ["pve1", "pve2"], "maintenance_safety_v2": True}
        return await maint(n, action)
    hub._osu_maintenance = _maint
    hub._osu_state()["run"] = None
    assert (await hub.osu_reboot_node("agent:pve1", actor="alice"))["status"] == "SUCCESS"
    for _ in range(5):
        await _drain()
    first_op = next(i for i, e in enumerate(events) if e[0] != "preflight")
    assert events[:first_op] and all(e[0] == "preflight" for e in events[:first_op])
    assert {e[1] for e in events[:first_op]} == {"pve1", "pve2"}
    assert ("maint", "pve1", "enable") in events[first_op:]
    assert ("maint", "pve1", "disable") in events[first_op:]


@pytest.mark.asyncio
@pytest.mark.parametrize("marker", ["missing", False, "true"])
@pytest.mark.parametrize("manual", [False, True])
async def test_cached_v2_with_a_v1_only_live_preflight_refuses_before_any_mutation(monkeypatch, marker,
                                                                                  manual):
    """The snapshot still advertises maintenance-safety-v2 from an earlier check, but the live preflight
    reply lacks a true maintenance_safety_v2 marker (a v1 agent, or a malformed value). The real
    preflight refuses before any enable, apply, reboot or disable, on both the patch roll and the
    Reboot button, even though every other field of the reply is a complete clear SUCCESS."""
    hub, events = _cluster_hub(monkeypatch, [[]], ready=True)
    delattr(hub, "_osu_preflight_cluster")
    calls = []

    async def _maint(n, action):
        """Record each request and answer with a clear reply that has only the marker varied."""
        calls.append((n["id"], action))
        reply = {"status": "SUCCESS", "preflight": "ready", "cluster": "lab", "node": n["id"],
                 "nodes": ["pve1", "pve2"], "maintenance": False, "draining": False, "busy": False}
        if marker != "missing":
            reply["maintenance_safety_v2"] = marker
        return reply
    hub._osu_maintenance = _maint
    if manual:
        hub._osu_state()["run"] = None
        assert (await hub.osu_reboot_node("agent:pve1", actor="alice"))["status"] == "SUCCESS"
    else:
        await hub.osu_apply_fleet(node_keys=["agent:pve1"], reboot_after=["agent:pve1"])
    for _ in range(6):
        await _drain()
    assert calls and all(action.startswith("preflight-") for _, action in calls)
    assert events == []  # no apply, reboot or _osu_maintenance enable/disable was reached
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "failed"
    assert "maintenance preflight failed on" in (item.get("message") or item["auto_reboot"])


_LEGACY_STANDALONE = ("reboot", "maintenance")
_SAFETY_V1_STANDALONE = ("reboot", "maintenance", "maintenance-safety-v1")
_SAFETY_STANDALONE = ("reboot", "maintenance", "maintenance-safety-v2")
_STANDALONE_CLEAR = {"status": "SUCCESS", "maintenance": False, "draining": False,
                     "ha_guests": [], "local_guests": []}


@pytest.mark.asyncio
@pytest.mark.parametrize("features, disable, cleared", [
    (_LEGACY_STANDALONE, {**_STANDALONE_CLEAR, "busy": False}, True),   # good modern clear
    (_LEGACY_STANDALONE, _STANDALONE_CLEAR, True),                      # legacy clear, busy absent
    (_LEGACY_STANDALONE, {**_STANDALONE_CLEAR, "busy": None}, False),
    (_LEGACY_STANDALONE, {**_STANDALONE_CLEAR, "busy": True}, False),
    (_SAFETY_V1_STANDALONE, {**_STANDALONE_CLEAR, "busy": False}, True),  # v1 clear with busy False
    (_SAFETY_V1_STANDALONE, _STANDALONE_CLEAR, False),                  # v1: busy absent is refused
    (_SAFETY_V1_STANDALONE, {**_STANDALONE_CLEAR, "busy": None}, False),
    (_SAFETY_V1_STANDALONE, {**_STANDALONE_CLEAR, "busy": True}, False),
    (_SAFETY_STANDALONE, {**_STANDALONE_CLEAR, "busy": False}, True),   # v2 good modern clear
    (_SAFETY_STANDALONE, _STANDALONE_CLEAR, False),                     # v2 clear, busy absent
    (_SAFETY_STANDALONE, {**_STANDALONE_CLEAR, "busy": None}, False),
    (_SAFETY_STANDALONE, {**_STANDALONE_CLEAR, "busy": True}, False),
    (_LEGACY_STANDALONE, {"status": "SUCCESS"}, False),                 # bare SUCCESS: not verified
    (_SAFETY_V1_STANDALONE, {"status": "SUCCESS"}, False),
    (_SAFETY_STANDALONE, {"status": "SUCCESS"}, False),
])
async def test_standalone_manual_reboot_is_guarded_and_never_automatic(monkeypatch, features,
                                                                       disable, cleared):
    """A standalone Proxmox host has no cluster, so its Reboot button runs no cluster preflight. It
    keeps the guarded route: maintenance on, reboot, then a verified disable. Only a legacy
    standalone agent (no maintenance-safety-v1 or v2) may omit busy from its clear reply; a host that
    advertises v1 or v2 must prove busy False. A disable that does not prove clear leaves the node
    drained. Nothing reboots on its own."""
    hub, events = _cluster_hub(monkeypatch, [[]])
    standalone = {**_node("agent", "pve1", features=features),
                  "spoke_id": "sp", "agent_id": "pve1", "pve_cluster": {}}
    hub.osu_snapshot = lambda: {"nodes": [standalone]}
    preflights = []

    async def _preflight(n, run):
        preflights.append(n["id"])
        return "1" * 32
    hub._osu_preflight_cluster = _preflight
    maint = hub._osu_maintenance

    async def _maint(n, action):
        if action == "disable":
            events.append(("maint", n["id"], "disable"))
            return disable
        return {**await maint(n, action), "clustered": False}
    hub._osu_maintenance = _maint
    # Complete the explicit manual reboot without any cluster preflight.
    hub._osu_state()["run"] = None
    assert (await hub.osu_reboot_node("agent:pve1", actor="alice"))["status"] == "SUCCESS"
    for _ in range(5):
        await _drain()
    assert preflights == []
    enable = events.index(("maint", "pve1", "enable"))
    reboot = events.index(("reboot", "pve1", "alice"))
    assert enable < reboot < events.index(("maint", "pve1", "disable"))
    assert [e for e in events if e[0] == "reboot"] == [("reboot", "pve1", "alice")]
    item = hub._osu_state()["run"]["items"][0]
    if cleared:
        assert item["reboot_state"] == "ok" and item["auto_reboot"] == "rebooted (cluster maintenance mode)"
    else:
        assert item["reboot_state"] == "drained" and "NOT cleared" in item["auto_reboot"]


@pytest.mark.asyncio
@pytest.mark.parametrize("reply, starts", [
    ({"status": "SUCCESS", "clustered": False}, True),
    ({"status": "ERROR", "message": "the drain failed", "clustered": False}, True),
    ({"status": "SUCCESS", "clustered": True}, False),   # joined a cluster since the last check
    ({"status": "SUCCESS"}, False),                      # an agent too old to say
    ({"status": "ERROR", "message": "pvesh failed"}, False),
    ("run", False),                                      # a run started while the agent was asked
])
async def test_standalone_reboot_needs_the_agents_word_now(monkeypatch, reply, starts):
    """The stored "no cluster" can be old, so the agent must confirm it before the reboot."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    hub._osu_state()["run"] = None
    node = {**_node("agent", "pve1", features=_SAFETY_STANDALONE),
            "spoke_id": "sp", "agent_id": "pve1", "pve_cluster": {}}
    hub.osu_snapshot = lambda: {"nodes": [node]}
    started, asked = [], []
    hub._osu_start_cluster_reboot = lambda n, actor: started.append(n["id"]) or {"status": "SUCCESS"}

    async def _maint(n, action):
        asked.append(action)
        if reply == "run":
            hub._osu_state()["run"] = {"status": "running"}
            return {"status": "SUCCESS", "clustered": False}
        return reply
    hub._osu_maintenance = _maint
    result = await hub.osu_reboot_node("agent:pve1", actor="alice")
    assert asked == ["status"]
    assert (result["status"] == "SUCCESS") is starts and started == (["pve1"] if starts else [])


@pytest.mark.asyncio
async def test_clustered_host_without_maintenance_support_is_not_rebooted_directly(monkeypatch):
    """A clustered host whose agent can't do maintenance has no way to prove its peers are safe."""
    hub, _events = _cluster_hub(monkeypatch, [[]])
    hub._osu_state()["run"] = None
    node = {**_node("agent", "pve1", features=("reboot",)), "spoke_id": "sp", "agent_id": "pve1",
            "pve_cluster": {"name": "lab", "node": "pve1", "nodes": 2}}
    hub.osu_snapshot = lambda: {"nodes": [node]}
    sent = []

    async def _reboot(n, actor):
        sent.append(n["id"])
        return {"status": "SUCCESS"}
    hub._osu_reboot = _reboot
    assert (await hub.osu_reboot_node("agent:pve1", actor="alice"))["status"] == "ERROR"
    assert sent == [] and hub._osu_state().get("run") is None


@pytest.mark.asyncio
async def test_failed_final_refresh_is_logged_as_an_error(caplog):
    """The refresh after a run's last reboot may fail, but that failure is reported, not swallowed."""
    hub = _RecordingHub()
    hub._osu_state()["nodes"] = {}

    async def _refresh(refresh=True):
        raise RuntimeError("refresh broke")
    hub.osu_check_fleet = _refresh
    hub._osu_state()["run"] = {"status": "running", "current": "", "items": [], "reboot_after": [],
                               "cancel_requested": False, "until": None, "done": 0, "total": 0}
    with caplog.at_level(logging.ERROR, logger="Hub"):
        await hub._osu_run([])
    assert [r for r in caplog.records if r.levelno == logging.ERROR and "refresh broke" in r.getMessage()]


# A clustered disable reply with every old boolean clear; each _HANDBACK_GAPS row removes or breaks one
# of the two v2 fields, and only that gap may block the hand-back.
_HANDBACK_BASE = {"status": "SUCCESS", "maintenance": False, "draining": False, "busy": False,
                  "ha_guests": [], "local_guests": [], "maintenance_safety_v2": True,
                  "maintenance_intent_pending": False}
_HANDBACK_GAPS = [
    {k: v for k, v in _HANDBACK_BASE.items() if k != "maintenance_safety_v2"},   # marker missing
    {**_HANDBACK_BASE, "maintenance_safety_v2": False},
    {**_HANDBACK_BASE, "maintenance_safety_v2": "true"},
    {**_HANDBACK_BASE, "maintenance_safety_v2": None},
    {**_HANDBACK_BASE, "maintenance_intent_pending": True},
    {**_HANDBACK_BASE, "maintenance_intent_pending": None},
    {k: v for k, v in _HANDBACK_BASE.items() if k != "maintenance_intent_pending"},  # pending missing
]


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", _HANDBACK_GAPS)
async def test_cluster_handback_needs_a_fresh_v2_marker_and_no_pending_intent(monkeypatch, reply):
    """A clustered node is handed back only on a disable reply whose v2 marker is a true bool and whose
    pending intent is a false bool. Every old boolean is clear here, so only the marker gap blocks it."""
    hub, _events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        """Answer the disable with the gap reply."""
        return dict(reply)
    hub._osu_maintenance = _maint
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"}}
    cleared, text = await hub._osu_leave_maintenance(n)
    assert cleared is False
    assert text.startswith("maintenance mode NOT cleared")


@pytest.mark.asyncio
async def test_cluster_handback_clears_on_the_complete_v2_reading(monkeypatch):
    """The control for the gap rows: the complete v2 reading is handed back."""
    hub, _events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        """Answer the disable with the complete reading."""
        return dict(_HANDBACK_BASE)
    hub._osu_maintenance = _maint
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {"name": "lab"}}
    assert await hub._osu_leave_maintenance(n) == (True, "maintenance mode cleared")


@pytest.mark.asyncio
@pytest.mark.parametrize("features", [_LEGACY_STANDALONE, _SAFETY_V1_STANDALONE, _SAFETY_STANDALONE])
async def test_standalone_handback_never_requires_the_v2_marker(monkeypatch, features):
    """A standalone Proxmox host (no pve_cluster) keeps its busy rules and never needs the cluster
    marker: a clear reply without maintenance_safety_v2 or maintenance_intent_pending is handed back."""
    hub, _events = _cluster_hub(monkeypatch, [[]])

    async def _maint(n, action):
        """Answer the disable with a clear standalone reply that has no marker fields."""
        return {**_STANDALONE_CLEAR, "busy": False}
    hub._osu_maintenance = _maint
    n = {"kind": "agent", "id": "pve1", "label": "pve1", "pve_cluster": {}, "features": list(features)}
    assert await hub._osu_leave_maintenance(n) == (True, "maintenance mode cleared")


_V2_FEATURES = ["packages", "reboot", "maintenance", "maintenance-preflight-v1", "maintenance-safety-v2"]
_V1_FEATURES = ["packages", "reboot", "maintenance", "maintenance-preflight-v1", "maintenance-safety-v1"]
_OK_CHECK = {"status": "SUCCESS", "eligible": True, "reboot_required": False,
             "features": _V2_FEATURES}
_CLEAR_MS = {"status": "SUCCESS", "maintenance": False, "draining": False, "busy": False}
# A modern clustered reading: the old booleans plus the v2 marker and no pending intent.
_CLEAR_V2_MS = {**_CLEAR_MS, "maintenance_safety_v2": True, "maintenance_intent_pending": False}
_OLD_FAILURE = "rebooted, but maintenance mode NOT cleared: pmxcfs busy"


@pytest.mark.asyncio
@pytest.mark.parametrize("raw, expected", [
    ({**_OK_CHECK, "maintenance_status": True}, None),
    ({**_OK_CHECK, "maintenance_status": {"status": "SUCCESS", "maintenance": "no"}},
     {"status": "SUCCESS", "maintenance": "no"}),
    ({"status": "SUCCESS", "eligible": True, "reboot_required": "no", "maintenance_status": _CLEAR_MS},
     _CLEAR_MS),
    ({**_OK_CHECK}, None),
])
async def test_check_keeps_only_a_dict_maintenance_status_as_sent(monkeypatch, raw, expected):
    """A reply without a dict maintenance_status gets no normalised field, and a dict keeps its raw
    values (a string stays a string, never coerced to a bool)."""
    hub, events, seen, n = _raw_check_hub(monkeypatch, [raw])
    row = await hub._osu_check_one(hub._osu_targets()[0], False)
    assert row.get("maintenance_status") == expected


def _drained_check_hub(monkeypatch, raw):
    """A cluster hub whose last run left pve1 drained, with a fresh check that reads ``raw``."""
    hub, _events, _seen, _n = _raw_check_hub(monkeypatch, [raw])
    hub._osu_state()["run"] = {"status": "finished", "current": "", "reboot_after": ["agent:pve1"],
                               "cancel_requested": True, "until": None, "done": 1, "total": 1,
                               "items": [{"key": "agent:pve1", "label": "pve1", "status": "failed",
                                          "message": "pmxcfs busy", "cause": "pmxcfs busy",
                                          "reboot_state": "drained", "auto_reboot": _OLD_FAILURE}]}
    return hub


@pytest.mark.asyncio
@pytest.mark.parametrize("raw, verified, reboot_pending", [
    ({**_OK_CHECK, "maintenance_status": _CLEAR_V2_MS}, True, False),
    ({**_OK_CHECK, "reboot_required": True, "maintenance_status": _CLEAR_V2_MS}, True, True),
    ({**_OK_CHECK, "maintenance_status": {**_CLEAR_MS, "maintenance": True}}, False, None),
    ({**_OK_CHECK, "maintenance_status": {**_CLEAR_MS, "draining": True}}, False, None),
    ({**_OK_CHECK, "maintenance_status": {**_CLEAR_MS, "busy": True}}, False, None),
    ({**_OK_CHECK, "maintenance_status": {k: v for k, v in _CLEAR_MS.items() if k != "busy"}}, False, None),
    ({**_OK_CHECK, "maintenance_status": {**_CLEAR_MS, "status": "ERROR"}}, False, None),
    ({**_OK_CHECK, "maintenance_status": {**_CLEAR_MS, "maintenance": "no"}}, False, None),
    ({**_OK_CHECK}, False, None),                                 # old agent: no maintenance_status
    ({**_OK_CHECK, "maintenance_status": True}, False, None),
    ({"status": "ERROR", "maintenance_status": _CLEAR_MS}, False, None),  # unreachable
    ({**_OK_CHECK, "reboot_required": "no", "maintenance_status": _CLEAR_MS}, False, None),  # not strict
    ({**_OK_CHECK, "features": _V1_FEATURES, "maintenance_status": _CLEAR_V2_MS}, False, None),  # v1 only
    ({**{k: v for k, v in _OK_CHECK.items() if k != "features"},
      "maintenance_status": _CLEAR_V2_MS}, False, None),  # otherwise clear, no feature list
    # The v2 marker and pending intent are required on every clustered reading, even with all the
    # old booleans clear. Each gap leaves the old warning in place.
    ({**_OK_CHECK, "maintenance_status": {k: v for k, v in _CLEAR_V2_MS.items()
                                          if k != "maintenance_safety_v2"}}, False, None),  # marker missing
    ({**_OK_CHECK, "maintenance_status": {**_CLEAR_V2_MS, "maintenance_safety_v2": False}}, False, None),
    ({**_OK_CHECK, "maintenance_status": {**_CLEAR_V2_MS, "maintenance_safety_v2": "true"}}, False, None),
    ({**_OK_CHECK, "maintenance_status": {**_CLEAR_V2_MS, "maintenance_safety_v2": None}}, False, None),
    ({**_OK_CHECK, "maintenance_status": {**_CLEAR_V2_MS, "maintenance_intent_pending": True}}, False, None),
    ({**_OK_CHECK, "maintenance_status": {**_CLEAR_V2_MS, "maintenance_intent_pending": None}}, False, None),
    ({**_OK_CHECK, "maintenance_status": {k: v for k, v in _CLEAR_V2_MS.items()
                                          if k != "maintenance_intent_pending"}}, False, None),  # pending missing
])
async def test_fresh_check_settles_a_drained_warning_only_when_verified_clear(monkeypatch, raw,
                                                                              verified, reboot_pending):
    """Only a strict clean OS check from a peer that advertises maintenance-safety-v2, with a fully
    explicit verified-clear maintenance_status, settles the old warning. A v1-only peer cannot. The
    failed patch stays as it was; the reboot is never reported as done."""
    hub = _drained_check_hub(monkeypatch, raw)
    await HubOsUpdatesMixin.osu_check_fleet(hub, refresh=False)  # the real check; the fixture stubs it
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "failed" and item["message"] == "pmxcfs busy" and item["cause"] == "pmxcfs busy"
    if not verified:
        assert item["reboot_state"] == "drained" and item["auto_reboot"] == _OLD_FAILURE
        assert "previous_auto_reboot" not in item and "maintenance_verified_at" not in item
        return
    assert item["previous_auto_reboot"] == _OLD_FAILURE
    assert item["maintenance_verified_at"] > 0
    if reboot_pending:
        assert item["reboot_state"] == "not_started"
        assert item["auto_reboot"] == "maintenance verified clear; reboot still required"
    else:
        assert item["reboot_state"] == "maintenance_cleared"
        assert item["auto_reboot"] == "maintenance verified clear; no reboot currently required"


@pytest.mark.asyncio
@pytest.mark.parametrize("reboot_required, requested, expected", [
    (False, True, "maintenance_cleared"),   # a reboot was asked for, but none is due
    (False, False, "maintenance_cleared"),  # no reboot due and none asked for
    (True, False, "not_started"),           # a reboot is due but was not asked for
])
async def test_verified_disable_without_a_reboot_is_not_a_reboot_success(monkeypatch, reboot_required,
                                                                        requested, expected):
    """After a patch, a node whose maintenance is verified off and whose reboot was never sent must
    not read as a reboot success: it is maintenance_cleared, or not_started while a reboot is still
    due. Exactly one disable is sent, no reboot is sent, and the run goes on to the next node."""
    # Exercise both no-reboot paths through the real rolling controller.
    hub, events = _cluster_hub(monkeypatch, [[]], reboot_required=reboot_required)
    reboot_after = ["agent:pve1"] if requested else []
    await hub.osu_apply_fleet(node_keys=["agent:pve1", "agent:pve2"], reboot_after=reboot_after)
    for _ in range(8):
        await _drain()
    run = hub._osu_state()["run"]
    item = next(i for i in run["items"] if i["key"] == "agent:pve1")
    assert item["reboot_state"] == expected
    assert not any(e[0] == "reboot" for e in events)
    assert [e for e in events if e == ("maint", "pve1", "disable")] == [("maint", "pve1", "disable")]
    assert ("maint", "pve2", "enable") in events  # not stopped by pve1's cleanup
    assert next(i for i in run["items"] if i["key"] == "agent:pve2")["status"] == "done"


# ── footer "Pending Reboot" alert ────────────────────────────────────────────

def test_pending_reboots_lists_autoreboot_nodes_due_in_this_window(monkeypatch):
    import hub_os_updates as hou
    pve = {**_node("agent", "pve1", features=("packages", "maintenance")),
           "pve_cluster": {"name": "lab"}}
    hub, _ = _hub_with([_node("spoke", "s1"), _node("spoke", "keep-up"),
                        _node("spoke", "no-updates", count=0), pve])
    for k in ("spoke:s1", "spoke:keep-up", "spoke:no-updates", "agent:pve1"):
        hub.osu_set_autopatch_node(k, True)
    hub.osu_set_autoreboot_node("spoke:keep-up", False)
    hub.osu_set_autopatch_window({"start": "01:00", "end": "05:00", "tz": "UTC"})
    monkeypatch.setattr(hou.time, "time", lambda: _ts("2026-11-02 12:00"))
    assert hub.osu_pending_reboots()["in_window"] is False
    assert hub.osu_pending_reboots()["nodes"] == []
    monkeypatch.setattr(hou.time, "time", lambda: _ts("2026-11-02 01:01"))
    got = hub.osu_pending_reboots()
    assert got["in_window"] is True
    assert [(n["key"], n["note"].startswith("may")) for n in got["nodes"]] == \
        [("spoke:s1", False), ("agent:pve1", True)]
    # Once the window's run is over nothing is pending any more.
    hub._osu_state()["autopatch_at"] = _ts("2026-11-02 01:00")
    assert hub.osu_pending_reboots()["nodes"] == []


def test_pending_reboots_follows_the_running_run():
    hub, _ = _hub_with([_node("spoke", "s1"), _node("spoke", "s2")])
    hub._osu_state()["run"] = {"status": "running", "reboot_after": ["spoke:s1", "spoke:s2"],
                               "items": [{"key": "spoke:s1", "status": "done",
                                          "auto_reboot": "scheduled"},
                                         {"key": "spoke:s2", "status": "queued"}]}
    got = hub.osu_pending_reboots()
    assert got["in_window"] and [n["key"] for n in got["nodes"]] == ["spoke:s2"]


# ── pre-patch VM snapshots ────────────────────────────────────────────────────

class _VmHub(_RecordingHub):
    """A spoke that runs in Proxmox VM 101 on pve1; its agent is the PVE host."""
    fail_snapshot = False
    fail_message = "storage full"

    def warm_get(self, ns, key):
        return {"vms": [{"unique_id": "C/pve1/101", "name": "spoke1", "vmid": 101,
                         "node": "pve1", "type": "qemu", "ips": []}]}

    def get_hypervisor_spoke(self):
        return "spoke-1"

    async def request_response(self, target, cmd, data, timeout=None):
        if cmd == "PXMX_VM_ACTION" and data["action"] == "snapshot" and self.fail_snapshot:
            self.sent.append((target, cmd, dict(data)))
            return {"payload": {"data": {"status": "ERROR", "message": self.fail_message}}}
        return await super().request_response(target, cmd, data, timeout)


def _vm_hub():
    hub = _checked_hub()
    vm_hub = _VmHub(connections=hub.active_connections, agent_info=hub.agent_info,
                    module_metadata={"spoke-1": {"display_name": "Spoke One", "hostname": "spoke1",
                                                 "module_type": "hypervisor"}},
                    responses=hub._responses)
    return vm_hub


@pytest.mark.asyncio
async def test_nodes_are_linked_to_their_vm_and_pve_hosts_are_bare_metal():
    hub = _vm_hub()
    nodes = {n["kind"]: n for n in hub.osu_snapshot()["nodes"]}
    assert nodes["spoke"]["vm"]["vmid"] == 101
    assert nodes["agent"]["vm"] is None and "bare metal" in nodes["agent"]["vm_note"]


@pytest.mark.asyncio
async def test_vm_is_snapshotted_right_before_it_is_patched():
    hub = _vm_hub()
    await hub.osu_check_fleet(refresh=False)
    hub.sent.clear()
    await hub.osu_apply_fleet(node_keys=["spoke:spoke-1"])
    await _drain()
    cmds = [(s[1], s[2].get("action")) for s in hub.sent]
    assert cmds.index(("PXMX_VM_ACTION", "snapshot")) < cmds.index(("OS_UPDATE_APPLY", None))
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "done" and item["snapshot"].startswith("lm-prepatch-")


@pytest.mark.asyncio
async def test_a_failed_snapshot_means_the_node_is_not_patched(caplog):
    hub = _vm_hub()
    hub.fail_snapshot = True
    await hub.osu_check_fleet(refresh=False)
    hub.sent.clear()
    with caplog.at_level(logging.INFO, logger="Hub"):
        await hub.osu_apply_fleet(node_keys=["spoke:spoke-1"])
        await _drain()
    assert not [s for s in hub.sent if s[1] == "OS_UPDATE_APPLY"]
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "failed" and "storage full" in item["message"]
    assert item["cause"] == "pre-patch VM snapshot failed: storage full"
    # One failure, one line: an ERROR that carries the reason, no WARNING beside it.
    loud = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert [r.levelno for r in loud] == [logging.ERROR] and "storage full" in loud[0].getMessage()


@pytest.mark.asyncio
async def test_storage_that_cannot_snapshot_is_patched_with_a_warning():
    hub = _vm_hub()
    hub.fail_snapshot = True
    hub.fail_message = 'failed: {"exitstatus":"snapshotfeatureisnotavailable"}'
    await hub.osu_check_fleet(refresh=False)
    hub.sent.clear()
    await hub.osu_apply_fleet(node_keys=["spoke:spoke-1"])
    await _drain()
    assert [s for s in hub.sent if s[1] == "OS_UPDATE_APPLY"]
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "done" and "does not support snapshots" in item["warning"]


@pytest.mark.asyncio
async def test_a_spoke_that_cannot_snapshot_vms_still_patches_with_a_warning(caplog):
    # The Client-Sim spokes host a cluster's agents but answer PXMX_VM_ACTION
    # with "Unknown command": nothing to roll back to, so patch with a warning.
    hub = _vm_hub()
    hub.fail_snapshot = True
    hub.fail_message = "Unknown command: PXMX_VM_ACTION"
    await hub.osu_check_fleet(refresh=False)
    hub.sent.clear()
    with caplog.at_level(logging.INFO, logger="Hub"):
        await hub.osu_apply_fleet(node_keys=["spoke:spoke-1"])
        await _drain()
    assert [s for s in hub.sent if s[1] == "OS_UPDATE_APPLY"]
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "done" and item["snapshot"] == ""
    assert "cannot snapshot VMs" in item["warning"]
    # Exactly one WARNING for the degraded patch, and it names the peer's reply.
    loud = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert [r.levelno for r in loud] == [logging.WARNING]
    assert "Unknown command: PXMX_VM_ACTION" in loud[0].getMessage()


@pytest.mark.asyncio
async def test_os_update_log_levels_follow_the_outcome(caplog):
    # A healthy node is INFO; a failed apply is ERROR (the log sentinel opens on
    # it), and neither is a WARNING that feeds the repeated-warning backstop.
    hub = _checked_hub()
    await hub.osu_check_fleet(refresh=False)
    with caplog.at_level(logging.INFO, logger="Hub"):
        await hub.osu_apply_fleet(node_keys=["agent:guid-123"])
        await _drain()
        ok_lines = [r for r in caplog.records if "OS-UPDATE:" in r.getMessage() and "→ ok" in r.getMessage()]
        assert ok_lines and all(r.levelno == logging.INFO for r in ok_lines)

        async def _offline(target, cmd, data, timeout=None):
            raise ConnectionError("spoke not connected")
        hub.request_response = _offline
        hub.active_connections.clear()
        caplog.clear()
        await hub.osu_apply_fleet(node_keys=["agent:guid-123"])
        await _drain()
    failed = [r for r in caplog.records if "→ FAILED" in r.getMessage()]
    assert failed and all(r.levelno == logging.ERROR for r in failed)
    assert not [r for r in caplog.records if r.levelno == logging.WARNING
                and "OS-UPDATE:" in r.getMessage()]


@pytest.mark.asyncio
async def test_a_node_whose_spoke_went_offline_names_the_spoke_as_the_cause():
    hub = _checked_hub()
    await hub.osu_check_fleet(refresh=False)

    async def _offline(target, cmd, data, timeout=None):
        raise ConnectionError("spoke not connected")
    hub.request_response = _offline
    hub.active_connections.clear()
    await hub.osu_apply_fleet(node_keys=["agent:guid-123"])
    await _drain()
    item = hub._osu_state()["run"]["items"][0]
    assert item["status"] == "failed" and item["cause"] == "spoke Spoke One is offline"


@pytest.mark.asyncio
async def test_no_snapshot_when_turned_off():
    hub = _vm_hub()
    hub.osu_set_snapshot_config(False, 2)
    await hub.osu_check_fleet(refresh=False)
    hub.sent.clear()
    await hub.osu_apply_fleet(node_keys=["spoke:spoke-1"])
    await _drain()
    assert not [s for s in hub.sent if s[1] == "PXMX_VM_ACTION"]
    assert ("spoke-1", "OS_UPDATE_APPLY", {}) in hub.sent


def test_tenant_node_keys_follow_an_agents_own_pinned_tenant():
    hub = _FakeHub(
        connections={"shared": object()},
        agent_info={"a1": {"spoke_id": "shared", "hostname": "pve1"},
                    "a2": {"spoke_id": "shared", "hostname": "pve2"}},
        module_metadata={"shared": {"display_name": "shared"}})
    hub.state.system_state["agent_config"] = {
        "a1": {"client_simulation": {"tenant_id": "t1"}},
        "a2": {"client_simulation": {"tenant_id": "t2"}}}
    assert hub.osu_tenant_node_keys({"t1"}) == {"agent:a1"}


def test_snapshot_names_each_nodes_tenant_never_an_id():
    hub = _FakeHub(
        connections={"s1": object(), "s2": object(), "s3": object(), "s4": object()},
        agent_info={"a1": {"spoke_id": "s1", "hostname": "pve1"}},
        module_metadata={"s1": {"display_name": "one", "tenant_id": "t1"},
                         "s2": {"display_name": "two", "tenant_id": "default"},
                         "s3": {"display_name": "three"},
                         "s4": {"display_name": "four", "tenant_id": "T1"}})
    # get_tenant matches the id's case exactly, as the real StateManager does.
    hub.state.get_tenant = lambda tid: {"t1": {"name": "Acme"}}.get(tid)
    hub.state.tenant_state = {"tenants": {"t1": {"name": "Acme"}}}
    # The agent's own pinned tenant beats its spoke's tenant.
    hub.state.system_state["agent_config"] = {"a1": {"client_simulation": {"tenant_id": "t2"}}}
    got = {n["id"]: (n["tenant"], n["tenant_key"]) for n in hub.osu_snapshot()["nodes"]}
    # A tenant that no longer exists reads "Unknown tenant", never its id; the id
    # stays only as the (hidden, case-folded) grouping key, since names need not be unique.
    # "T1" and "t1" are one tenant: same name, same key.
    assert got == {"s1": ("Acme", "t1"), "s2": ("ADMIN", "default"), "s3": ("", ""),
                   "s4": ("Acme", "t1"), "a1": ("Unknown tenant", "t2"), "hub": ("", "")}
    assert "t2" not in {n["tenant"] for n in hub.osu_snapshot()["nodes"]}


# -- agent catch-up (LM issue 2815) -------------------------------------------
# A full scan runs once at startup, so an agent that connects later kept its cached row until the
# next full scan. These tests drive the bounded catch-up with a fake clock and held probes, never
# with real sleeps. They fail without the catch-up, the shared lock, and the route check.

_CLEAR = {"status": "SUCCESS", "maintenance": False, "draining": False, "busy": False,
          "maintenance_safety_v2": True, "maintenance_intent_pending": False}
# Loop sleeps the check loop does not count: the warm cache (120s) and the catch-up child.
_BACKGROUND_SLEEPS = {120, _CATCHUP_STAGGER_S, _CATCHUP_DELAY_S}


def _ok(eligible=True, **extra):
    """A SUCCESS OS-check reply: strict when eligible (bool reboot flag), with an installed list."""
    base = {"status": "SUCCESS", "eligible": eligible, "reboot_required": False,
            "count": 0, "installed": [], "packages": []}
    return {**base, **extra}


def _clear_reply(reboot_required):
    """A strict reply whose live maintenance state proves maintenance mode is off."""
    return _ok(reboot_required=reboot_required, features=[_MAINT_SAFETY_FEATURE],
               maintenance_status=dict(_CLEAR))


def _check_loop_sleep(calls, stop_at):
    """Fake ``asyncio.sleep`` for the check-loop tests. Background sleeps park forever, so only the
    loop's own sleeps are counted, and the loop is stopped with CancelledError on sleep ``stop_at``."""
    async def _fake(secs):
        """Stand-in for asyncio.sleep: park the background sleeps, count the rest, stop on the N-th."""
        # Park the background sleeps; they never count toward the loop's own sleeps.
        if secs in _BACKGROUND_SLEEPS:
            await asyncio.Event().wait()
        calls.append(secs)
        if len(calls) >= stop_at:
            raise asyncio.CancelledError()
    return _fake


async def _spin_until(pred, limit=1000):
    """Yield to the event loop until ``pred()`` holds. Event-driven: no wall-clock wait."""
    for _ in range(limit):
        if pred():
            return
        await asyncio.sleep(0)
    raise AssertionError("condition was never reached")


class _CatchupHub(_RecordingHub):
    """A hub with a fake monotonic clock, held agent probes, and an in-flight counter."""

    def __init__(self, *a, **k):
        """Initialise deterministic probe and retry controls."""
        super().__init__(*a, **k)
        self.clock = [1000.0]

        # An instance attribute shadows the method, so the bookkeeping reads the fake clock.
        self._osu_monotonic = lambda: self.clock[0]
        self.holds = {}  # agent_id (or spoke id) -> asyncio.Event that the probe waits on
        self.waiting = set()  # keys whose probe is currently parked on a hold
        self.inflight = 0
        self.max_inflight = 0

    def checks(self):
        """(target, data) of every OS check sent, in order."""
        return [(t, d) for t, c, d in self.sent if c.endswith("CHECK")]

    async def request_response(self, target, cmd, data, timeout=None):
        """Record the call; a held probe waits, and in-flight checks are counted."""
        self.sent.append((target, cmd, dict(data or {})))
        if not cmd.endswith("CHECK"):
            return {"payload": {"data": {"status": "SUCCESS", "message": ""}}}
        key = (data or {}).get("agent_id") or target
        self.inflight += 1
        self.max_inflight = max(self.max_inflight, self.inflight)
        try:
            if key in self.holds:
                self.waiting.add(key)
                await self.holds[key].wait()
                self.waiting.discard(key)
            return await _FakeHub.request_response(self, target, cmd, data, timeout)
        finally:
            self.inflight -= 1


def _catchup_hub(agents):
    """A hub with spoke-1 connected, plus one agent per (guid, agent_id) pair, auto-check on."""
    hub = _CatchupHub(
        connections={"spoke-1": object()},
        agent_info={g: {"spoke_id": "spoke-1", "agent_id": a, "hostname": "h-" + a}
                    for g, a in agents},
        module_metadata={"spoke-1": {"display_name": "Spoke One"}})
    hub.osu_set_autocheck_config(True, 6)
    return hub


def _startup_scan(state="completed", *, scan_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                  boot_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", age=2):
    """A boot-bound startup scan signal and its completion result."""
    return {"schema": "pxmx-os-update-scan-v1", "scan_id": scan_id, "state": state,
            "boot_id": boot_id, "started_at": 1000.0,
            "finished_at": 1001.0 if state == "completed" else None,
            "refresh": True, "age_seconds": age if state == "completed" else None,
            "refresh_state": "succeeded", "refresh_age_seconds": age}


def _startup_reply(scan, **extra):
    return _ok(**{"os_update_scan": dict(scan), "scan_state": "completed",
                  "scan_checked_at": scan["finished_at"], "boot_id": scan["boot_id"], **extra})


def _live_scan_reply(boot_id, reboot_required):
    """A completed inventory with independently verified live reboot evidence."""
    scan = _startup_scan(boot_id=boot_id)
    scan.update(refresh=False, refresh_state="unknown", refresh_age_seconds=None)
    live = {"schema": "pxmx-os-live-status-v1", "scan_id": scan["scan_id"],
            "boot_id": {"state": "verified", "value": boot_id},
            "reboot_required": {"state": "verified", "value": reboot_required},
            "maintenance": {"state": "unknown", "value": None}}
    return _startup_reply(scan, features=_BOOT_CAP, reboot_required=reboot_required,
                          live_status=live)


@pytest.mark.asyncio
async def test_rolling_reboot_uses_live_evidence_without_claiming_fresh_packages(monkeypatch):
    pre = _live_scan_reply(_BOOT_A, True)
    post = _live_scan_reply(_BOOT_B, False)
    hub, events, _, n = _raw_check_hub(monkeypatch, [pre, post])
    item = {}
    hub._osu_apply_one = lambda _: asyncio.sleep(0, result={
        "status": "SUCCESS", "reboot_required": True})
    run = {"current": "", "reboot_after": ["agent:pve1"]}
    text, stop, state = await hub._osu_cluster_reboot_steps(
        n, run, "auto-reboot", {"reboot": False}, apply_item=item)
    assert ("reboot", "pve1", "auto-reboot") in events
    assert ("maint", "pve1", "disable") in events
    assert text == "rebooted (cluster maintenance mode)" and not stop and state == "ok"
    stored = hub._osu_state()["nodes"]["agent:pve1"]
    assert stored["check_failed"] is True and stored["eligible"] is None
    assert "_reboot_evidence" not in repr(stored)


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["missing", "schema", "scan_id", "boot", "boot_unknown",
                                    "reboot_unknown", "reboot_type", "stale", "features",
                                    "eligible"])
async def test_rolling_reboot_rejects_unverified_live_evidence(monkeypatch, change):
    pre = _live_scan_reply(_BOOT_A, True)
    live = pre["live_status"]
    if change == "missing":
        del pre["live_status"]
    elif change == "schema":
        live["schema"] = "other"
    elif change == "scan_id":
        live["scan_id"] = _BOOT_B
    elif change == "boot":
        live["boot_id"]["value"] = _BOOT_B
    elif change == "boot_unknown":
        live["boot_id"]["state"] = "unknown"
    elif change == "reboot_unknown":
        live["reboot_required"]["state"] = "unknown"
    elif change == "reboot_type":
        live["reboot_required"]["value"] = 1
    elif change == "stale":
        pre["os_update_scan"]["age_seconds"] = 301
    elif change == "features":
        pre["features"] = ["reboot"]
    elif change == "eligible":
        pre["eligible"] = False
    hub, events, _, n = _raw_check_hub(monkeypatch, [pre])
    text, stop, state = await hub._osu_cluster_reboot_steps(
        n, {"current": ""}, "auto-reboot", {"reboot": False})
    assert not any(e[0] == "reboot" for e in events)
    assert ("maint", "pve1", "disable") not in events
    assert stop and state == "drained" and "boot ID not readable" in text


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["route", "owner"])
async def test_live_reboot_evidence_rejects_route_or_owner_change(change):
    hub = _catchup_hub([("guid-1", "pve-1")])
    hub.state.system_state["module_metadata"]["spoke-1"]["tenant_id"] = "Acme"
    hub._responses = {"pve-1": _live_scan_reply(_BOOT_A, True)}
    hub.holds["pve-1"] = asyncio.Event()
    target = next(t for t in hub._osu_targets() if t["id"] == "guid-1")
    task = asyncio.create_task(hub._osu_check_one(target, False))
    await _spin_until(lambda: hub.inflight == 1)
    if change == "owner":
        hub.state.system_state["module_metadata"]["spoke-1"]["tenant_id"] = "Other"
    else:
        hub.agent_info["guid-1"]["agent_id"] = "new-agent"
    hub.holds["pve-1"].set()
    row = await task
    assert row["_reboot_evidence"] is None


@pytest.mark.asyncio
async def test_unverified_live_status_after_reboot_keeps_maintenance(monkeypatch):
    pre = _live_scan_reply(_BOOT_A, True)
    post = _live_scan_reply(_BOOT_B, False)
    post["live_status"]["reboot_required"] = {
        "state": "unknown", "value": None, "error": "reboot_marker_unavailable"}
    hub, events, _, n = _raw_check_hub(monkeypatch, [pre, post])
    text, stop, state = await hub._osu_cluster_reboot_steps(
        n, {"current": ""}, "auto-reboot", {"reboot": False})
    assert ("reboot", "pve1", "auto-reboot") in events
    assert ("maint", "pve1", "disable") not in events
    assert stop and state == "drained" and "left in maintenance" in text


@pytest.mark.asyncio
async def test_live_reboot_evidence_is_not_stored_in_normal_inventory():
    hub = _catchup_hub([("guid-1", "pve-1")])
    hub._responses = {"pve-1": _live_scan_reply(_BOOT_A, True)}
    target = next(t for t in hub._osu_targets() if t["id"] == "guid-1")
    row = await hub._osu_check_one(target, False)
    assert row["_reboot_evidence"] is not None
    hub._osu_merge_results([row], full_scan=False)
    assert "_reboot_evidence" not in repr(hub._osu_state())
    assert hub._osu_state()["nodes"]["agent:guid-1"]["check_failed"] is True


@pytest.mark.asyncio
async def test_startup_scan_refreshes_a_covered_route_without_claiming_recovery():
    hub = _catchup_hub([("guid-1", "pve-1")])
    hub.state.system_state["module_metadata"]["spoke-1"]["tenant_id"] = "Acme"
    hub._responses = {"spoke-1": _ok(), "pve-1": _ok(count=7)}
    await hub._osu_catchup_agents()
    full_checked = hub._osu_state()["checked_at"]
    hub.sent.clear()
    run = {"status": "running", "items": [{"key": "agent:guid-1", "status": "rebooting",
                                             "reboot_state": "drained"}]}
    hub._osu_state()["run"] = run
    scanning = _startup_scan("scanning")
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", scanning)
    row = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
    assert row["scan_status"] == "scanning" and row["eligible"] is None and row["count"] == 0
    completed = _startup_scan()
    hub._responses["pve-1"] = _startup_reply(completed, count=3)
    before = time.time()
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", completed)
    await asyncio.gather(*hub._osu_scan_tasks.values())
    row = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
    assert row["count"] == 3 and row["eligible"] is True
    assert before - 3 <= row["checked_at"] <= time.time() - 2
    assert "_scan_token" not in row and "_boot_id" not in row
    assert hub._osu_state()["checked_at"] == full_checked
    assert run["items"][0]["reboot_state"] == "drained"
    assert "agent:guid-1" in hub._osu_cve_inventory()[0]
    assert hub.checks() == [("spoke-1", {"agent_id": "pve-1", "refresh": False})]
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", completed)
    assert len(hub.checks()) == 1
    hub.state.system_state["module_metadata"]["spoke-1"]["tenant_id"] = "Other"
    moved = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
    assert moved["checked"] is False and moved["count"] == 0
    assert "_scan_owner" not in moved
    assert "agent:guid-1" not in hub._osu_cve_inventory()[0]
    del hub._osu_scan_events
    assert "agent:guid-1" not in hub._osu_cve_inventory()[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["owner", "route", "boot", "scan_id", "state"])
async def test_startup_scan_rejects_reassignment_or_mismatched_results(change):
    hub = _catchup_hub([("guid-1", "pve-1")])
    hub.state.system_state["module_metadata"]["spoke-1"]["tenant_id"] = "Acme"
    scan = _startup_scan()
    reply_scan = dict(scan)
    if change == "boot":
        reply_scan["boot_id"] = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    elif change == "scan_id":
        reply_scan["scan_id"] = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    hub._responses = {"pve-1": _startup_reply(reply_scan, count=9)}
    hub.holds["pve-1"] = asyncio.Event()
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", scan)
    await _spin_until(lambda: hub.inflight == 1)
    if change == "owner":
        hub.state.system_state["module_metadata"]["spoke-1"]["tenant_id"] = "Other"
    elif change == "route":
        hub.agent_info["guid-1"]["agent_id"] = "new-agent"
    elif change == "state":
        hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", _startup_scan("error"))
    hub.holds["pve-1"].set()
    await asyncio.gather(*hub._osu_scan_tasks.values())
    assert "agent:guid-1" not in hub._osu_state()["nodes"]


@pytest.mark.asyncio
async def test_startup_scan_failed_or_stale_never_becomes_fresh():
    hub = _catchup_hub([("guid-1", "pve-1")])
    for scan in (_startup_scan("error"), {"state": "completed"}):
        hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", scan)
        row = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
        assert row["scan_status"] == "error" and row["eligible"] is None
    assert hub.checks() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("moved", [False, True])
async def test_failed_startup_scan_keeps_repair_controls_for_the_same_owner(moved):
    """A failed scan still offers Fix access, but not across a tenant change mid-check."""
    hub = _catchup_hub([("guid-1", "pve-1")])
    hub.state.system_state["module_metadata"]["spoke-1"]["tenant_id"] = "Acme"
    hub._responses = {"pve-1": _startup_reply(
        _startup_scan("error"), status="ERROR", apply_blocker="no helper",
        features=["fix_access"], reboot_required=True)}
    hub.holds["pve-1"] = asyncio.Event()
    target = next(t for t in hub._osu_targets() if t["id"] == "guid-1")
    task = asyncio.create_task(hub._osu_check_one(target, False))
    await _spin_until(lambda: hub.inflight == 1)
    if moved:
        hub.state.system_state["module_metadata"]["spoke-1"]["tenant_id"] = "Other"
    hub.holds["pve-1"].set()
    row = await task
    assert row["check_failed"] is True and row["eligible"] is None and row["_strict_ok"] is False
    assert row["apply_blocker"] == ("" if moved else "no helper")
    assert row["features"] == ([] if moved else ["fix_access"])
    assert row["reboot_required"] is (not moved)


@pytest.mark.asyncio
async def test_stale_reconnect_signal_verifies_a_new_same_boot_scan():
    hub = _catchup_hub([("guid-1", "pve-1")])
    stale = _startup_scan(age=301)
    fresh = _startup_scan(scan_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd")
    hub._responses = {"pve-1": _startup_reply(fresh, count=3)}
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", stale)
    row = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
    assert row["scan_status"] == "checking" and row["eligible"] is None
    await asyncio.gather(*hub._osu_scan_tasks.values())
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", stale)
    row = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
    assert row["eligible"] is True and row["count"] == 3 and not row.get("scan_status")
    assert len(hub.checks()) == 1


@pytest.mark.asyncio
async def test_stale_reconnect_without_fresh_scan_stays_unverified():
    hub = _catchup_hub([("guid-1", "pve-1")])
    stale = _startup_scan(age=301)
    hub._responses = {"pve-1": _startup_reply(stale, count=3)}
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", stale)
    await asyncio.gather(*hub._osu_scan_tasks.values())
    row = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
    assert row["scan_status"] == "error" and row["eligible"] is None
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", stale)
    assert len(hub.checks()) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("old_state", ["stale", "failed"])
async def test_successful_check_settles_old_startup_signal(old_state):
    hub = _catchup_hub([("guid-1", "pve-1")])
    old = _startup_scan(age=301) if old_state == "stale" else _startup_scan("error")
    hub._osu_state()["run"] = {"status": "running", "items": [
        {"key": "agent:guid-1", "status": "applying"}]}
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", old)
    if old_state == "stale":
        await asyncio.gather(*hub._osu_scan_tasks.values())
    hub._osu_state()["run"] = None
    assert next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")["eligible"] is None
    fresh = _startup_scan(scan_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd")
    hub._responses = {"pve-1": _startup_reply(fresh, count=3)}
    target = next(t for t in hub._osu_targets() if t["id"] == "guid-1")
    hub._osu_merge_results([await hub._osu_check_one(target, True)], full_scan=False)
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", old)
    row = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
    assert row["eligible"] is True and row["count"] == 3 and not row.get("scan_status")


@pytest.mark.asyncio
async def test_late_stale_heartbeat_does_not_mask_a_newer_successful_check():
    hub = _catchup_hub([("guid-1", "pve-1")])
    fresh = _startup_scan(scan_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd")
    hub._responses = {"pve-1": _startup_reply(fresh, count=3)}
    target = next(t for t in hub._osu_targets() if t["id"] == "guid-1")
    hub._osu_merge_results([await hub._osu_check_one(target, True)], full_scan=False)
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", _startup_scan(age=301))
    row = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
    assert row["eligible"] is True and row["count"] == 3 and not row.get("scan_status")


@pytest.mark.asyncio
async def test_stale_heartbeat_from_another_boot_is_not_settled():
    hub = _catchup_hub([("guid-1", "pve-1")])
    hub._responses = {"pve-1": _startup_reply(_startup_scan(), count=3)}
    target = next(t for t in hub._osu_targets() if t["id"] == "guid-1")
    hub._osu_merge_results([await hub._osu_check_one(target, True)], full_scan=False)
    other_boot = _startup_scan(age=301, boot_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc")
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", other_boot)
    await asyncio.gather(*hub._osu_scan_tasks.values())
    row = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
    assert row["scan_status"] == "error" and row["eligible"] is None


@pytest.mark.asyncio
async def test_check_does_not_settle_a_newer_signal_arriving_in_flight():
    hub = _catchup_hub([("guid-1", "pve-1")])
    old = _startup_scan(age=301)
    hub._osu_state()["run"] = {"status": "running", "items": [
        {"key": "agent:guid-1", "status": "applying"}]}
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", old)
    await asyncio.gather(*hub._osu_scan_tasks.values())
    hub._osu_state()["run"] = None
    fresh = _startup_scan(scan_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd")
    hub._responses = {"pve-1": _startup_reply(fresh, count=3)}
    hub.holds["pve-1"] = asyncio.Event()
    target = next(t for t in hub._osu_targets() if t["id"] == "guid-1")
    task = asyncio.create_task(hub._osu_check_one(target, True))
    await _spin_until(lambda: hub.inflight == 1)
    newer = _startup_scan("error", scan_id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", newer)
    hub.holds["pve-1"].set()
    hub._osu_merge_results([await task], full_scan=False)
    row = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
    assert row["scan_status"] == "error" and row["eligible"] is None


@pytest.mark.asyncio
async def test_fresh_check_settles_older_signal_arriving_in_flight():
    hub = _catchup_hub([("guid-1", "pve-1")])
    hub._osu_state()["run"] = {"status": "running", "items": [
        {"key": "agent:guid-1", "status": "applying"}]}
    fresh = _startup_scan(scan_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd")
    hub._responses = {"pve-1": _startup_reply(fresh, count=3)}
    hub.holds["pve-1"] = asyncio.Event()
    target = next(t for t in hub._osu_targets() if t["id"] == "guid-1")
    task = asyncio.create_task(hub._osu_check_one(target, True))
    await _spin_until(lambda: hub.inflight == 1)
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", _startup_scan(age=301))
    await asyncio.gather(*hub._osu_scan_tasks.values())
    hub.holds["pve-1"].set()
    hub._osu_merge_results([await task], full_scan=False)
    row = next(n for n in hub.osu_snapshot()["nodes"] if n["id"] == "guid-1")
    assert row["eligible"] is True and row["count"] == 3 and not row.get("scan_status")


@pytest.mark.asyncio
async def test_startup_scan_waits_for_apply_and_retries_failed_fetch_on_floor():
    hub = _catchup_hub([("guid-1", "pve-1")])
    scan = _startup_scan()
    run = {"status": "running", "items": [{"key": "agent:guid-1", "status": "applying"}]}
    hub._osu_state()["run"] = run
    hub._responses = {"pve-1": _startup_reply(scan, boot_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc")}
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", scan)
    await asyncio.gather(*hub._osu_scan_tasks.values())
    assert hub.checks() == []
    run["items"][0]["status"] = "rebooting"
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", scan)
    await asyncio.gather(*hub._osu_scan_tasks.values())
    assert len(hub.checks()) == 1
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", scan)
    assert len(hub.checks()) == 1
    hub._responses["pve-1"] = _startup_reply(scan, count=2)
    hub.clock[0] += _CATCHUP_RETRY_S
    hub._osu_note_startup_scan("spoke-1", "guid-1", "pve-1", scan)
    await asyncio.gather(*hub._osu_scan_tasks.values())
    assert hub._osu_state()["nodes"]["agent:guid-1"]["count"] == 2


@pytest.mark.asyncio
async def test_scan_check_rejects_pending_mismatched_and_malformed_replies():
    hub = _catchup_hub([("guid-1", "pve-1")])
    target = next(t for t in hub._osu_targets() if t["id"] == "guid-1")
    pending = _startup_scan("scanning")
    hub._responses = {"pve-1": {"status": "ERROR", "os_update_scan": pending}}
    row = await hub._osu_check_one(target, False)
    assert row["scan_status"] == "scanning" and row["_strict_ok"] is False
    completed = _startup_scan()
    for bad in (
        _startup_reply(completed, scan_checked_at=123),
        _startup_reply(completed, boot_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
        _startup_reply(_startup_scan(age=301)),
        _startup_reply({**completed, "age_seconds": float("nan")}),
        _startup_reply({**completed, "refresh_state": "failed", "refresh_age_seconds": None}),
        _startup_reply({**completed, "refresh_state": "unknown", "refresh_age_seconds": None}),
        _startup_reply({**completed, "refresh_age_seconds": float("nan")}),
    ):
        hub._responses["pve-1"] = bad
        row = await hub._osu_check_one(target, False)
        assert row["check_failed"] is True and row["_strict_ok"] is False
    older_refresh = {**completed, "refresh": False, "refresh_age_seconds": 3600}
    hub._responses["pve-1"] = _startup_reply(older_refresh, count=2)
    row = await hub._osu_check_one(target, False)
    assert row["_strict_ok"] is True and row["count"] == 2


@pytest.mark.asyncio
async def test_full_scan_rejects_tenant_change_during_agent_check():
    hub = _catchup_hub([("guid-1", "pve-1")])
    hub.state.system_state["module_metadata"]["spoke-1"]["tenant_id"] = "Acme"
    hub._responses = {"pve-1": _startup_reply(_startup_scan(), count=3)}
    hub.holds["pve-1"] = asyncio.Event()
    target = next(t for t in hub._osu_targets() if t["id"] == "guid-1")
    task = asyncio.create_task(hub._osu_check_one(target, False))
    await _spin_until(lambda: hub.inflight == 1)
    hub.state.system_state["module_metadata"]["spoke-1"]["tenant_id"] = "Other"
    hub.holds["pve-1"].set()
    row = await task
    assert row["check_failed"] is True and row["_strict_ok"] is False
    assert not row.get("count") and "_inventory" not in row


@pytest.mark.asyncio
async def test_catchup_probes_only_the_late_agent_and_merges_it():
    """A full scan covers agent 1. Agent 2 connects later with an old cached row, and the catch-up
    probes only agent 2, read-only, and merges its fresh row without touching the rest."""
    hub = _catchup_hub([("guid-1", "pve-1")])
    hub._responses = {"spoke-1": _ok(), "pve-1": _ok()}
    await hub.osu_check_fleet(refresh=False)
    hub.agent_info["guid-2"] = {"spoke_id": "spoke-1", "agent_id": "pve-2", "hostname": "h-pve2"}
    hub._responses["pve-2"] = _ok(count=3)
    st = hub._osu_state()
    st["nodes"]["agent:guid-2"] = {"kind": "agent", "id": "guid-2", "checked_at": 5.0,
                                   "eligible": False, "marker": "old"}
    st["nodes"]["spoke:other"] = {"kind": "spoke", "id": "other", "checked_at": 1.0, "marker": "keep"}
    checked_at = st["checked_at"]
    inventory_1 = st["inventory"]["agent:guid-1"]
    hub.sent.clear()
    await hub._osu_catchup_agents()
    # Only agent 2 is probed, with refresh=False. No hub, spoke, or agent 1 check, no apply or reboot.
    assert hub.checks() == [("spoke-1", {"agent_id": "pve-2", "refresh": False})]
    assert [c for _, c, _ in hub.sent if not c.endswith("CHECK")] == []
    nodes = st["nodes"]
    assert nodes["agent:guid-2"]["eligible"] is True and nodes["agent:guid-2"]["count"] == 3
    assert "marker" not in nodes["agent:guid-2"]
    assert nodes["spoke:other"]["marker"] == "keep" and "agent:guid-1" in nodes
    assert st["inventory"]["agent:guid-1"] is inventory_1
    assert "agent:guid-2" in st["inventory"]
    # A partial pass never advances the global checked_at, which means the last FULL scan.
    assert st["checked_at"] == checked_at


@pytest.mark.asyncio
async def test_catchup_reconciles_a_drained_warning_without_faking_a_reboot():
    """A verified-clear live reading settles a drained warning, but a reboot still required stays
    not_started, and no reboot command is sent."""
    hub = _catchup_hub([("guid-13", "pve-13")])
    hub._responses = {"spoke-1": _ok(), "pve-13": _clear_reply(reboot_required=True)}
    st = hub._osu_state()
    st["run"] = {"status": "failed", "items": [
        {"key": "agent:guid-13", "reboot_state": _REBOOT_DRAINED, "auto_reboot": "left in maintenance"}]}
    await hub._osu_catchup_agents()
    item = st["run"]["items"][0]
    assert item["reboot_state"] == _REBOOT_NOT_STARTED
    assert item["auto_reboot"] == "maintenance verified clear; reboot still required"
    assert [c for _, c, _ in hub.sent if not c.endswith("CHECK")] == []
    assert st["run"]["status"] == "failed"


@pytest.mark.asyncio
async def test_full_scan_covered_agents_and_repeat_passes_are_not_reprobed():
    """An agent the full scan covered with a complete reply is never probed again by the catch-up,
    however many passes run and however much time passes."""
    hub = _catchup_hub([("guid-1", "pve-1")])
    hub._responses = {"spoke-1": _ok(), "pve-1": _ok()}
    await hub.osu_check_fleet(refresh=False)
    hub.sent.clear()
    await hub._osu_catchup_agents()
    hub.clock[0] += 10000
    await hub._osu_catchup_agents()
    assert hub.checks() == []


@pytest.mark.asyncio
async def test_failed_agent_retries_only_after_the_floor_and_stops_on_success():
    """An unreachable agent is retried only once the 300s floor has passed, and a later success
    ends the retries."""
    hub = _catchup_hub([("guid-3", "pve-3")])
    hub._responses = {"spoke-1": _ok()}  # no canned reply for pve-3: the probe raises
    await hub._osu_catchup_agents()
    assert len(hub.checks()) == 1
    hub.clock[0] += _CATCHUP_RETRY_S - 1
    await hub._osu_catchup_agents()
    assert len(hub.checks()) == 1
    hub.clock[0] += 1  # the floor has passed
    await hub._osu_catchup_agents()
    assert len(hub.checks()) == 2
    assert hub._osu_state()["nodes"]["agent:guid-3"]["unreachable"] is True
    hub._responses["pve-3"] = _ok()
    hub.clock[0] += _CATCHUP_RETRY_S
    await hub._osu_catchup_agents()
    assert len(hub.checks()) == 3
    assert hub._osu_state()["nodes"]["agent:guid-3"]["eligible"] is True
    hub.clock[0] += 100000
    await hub._osu_catchup_agents()
    assert len(hub.checks()) == 3  # covered now: no more retries


@pytest.mark.asyncio
async def test_only_a_valid_success_completes_an_agent():
    """A valid SUCCESS that is ineligible completes once. A raw ERROR reply, even with eligible
    True, has no strict reading, so it stays retryable on the floor."""
    hub = _catchup_hub([("guid-4", "pve-4"), ("guid-5", "pve-5")])
    hub._responses = {"spoke-1": _ok(),
                      "pve-4": _ok(eligible=False, reason="no packages"),
                      "pve-5": {"status": "ERROR", "eligible": True, "message": "boom"}}
    await hub._osu_catchup_agents()
    assert sorted(d["agent_id"] for _, d in hub.checks()) == ["pve-4", "pve-5"]
    failed = hub._osu_state()["nodes"]["agent:guid-5"]
    assert failed["check_failed"] is True
    assert failed["eligible"] is None and failed["reason"] == "boom"
    hub.clock[0] += _CATCHUP_RETRY_S
    hub.sent.clear()
    await hub._osu_catchup_agents()
    assert [d["agent_id"] for _, d in hub.checks()] == ["pve-5"]  # the ERROR agent is retried
    hub.clock[0] += 100000
    hub.sent.clear()
    await hub._osu_catchup_agents()
    assert [d["agent_id"] for _, d in hub.checks()] == ["pve-5"]  # and still is, on the floor


@pytest.mark.asyncio
async def test_reply_for_a_reassigned_route_is_discarded_and_the_new_route_is_probed():
    """An agent moved to another spoke while its probe was in flight: the old owner's reply is
    discarded, and the new route is eligible at once on the next pass."""
    hub = _catchup_hub([("guid-6", "pve-6")])
    hub.active_connections["spoke-2"] = object()
    hub._responses = {"spoke-1": _ok(), "spoke-2": _ok(), "pve-6": _ok(count=7)}
    hub.holds["pve-6"] = asyncio.Event()
    task = asyncio.ensure_future(hub._osu_catchup_agents())
    await _spin_until(lambda: hub.inflight == 1)
    hub.agent_info["guid-6"]["spoke_id"] = "spoke-2"  # reassigned during the I/O
    hub.holds["pve-6"].set()
    await task
    assert "agent:guid-6" not in hub._osu_state()["nodes"]
    hub.sent.clear()
    await hub._osu_catchup_agents()
    assert hub.checks() == [("spoke-2", {"agent_id": "pve-6", "refresh": False})]
    assert hub._osu_state()["nodes"]["agent:guid-6"]["spoke_id"] == "spoke-2"


@pytest.mark.asyncio
async def test_reply_for_a_removed_agent_is_discarded():
    """An agent removed while its probe was in flight: its reply is never stored."""
    hub = _catchup_hub([("guid-7", "pve-7")])
    hub._responses = {"spoke-1": _ok(), "pve-7": _ok()}
    hub.holds["pve-7"] = asyncio.Event()
    task = asyncio.ensure_future(hub._osu_catchup_agents())
    await _spin_until(lambda: hub.inflight == 1)
    del hub.agent_info["guid-7"]  # removed during the I/O
    hub.holds["pve-7"].set()
    await task
    assert "agent:guid-7" not in hub._osu_state().get("nodes", {})


@pytest.mark.asyncio
async def test_catchup_skips_agents_on_disconnected_or_synthetic_spokes():
    """An agent whose owning spoke is not connected, or is a synthetic feed, is never probed."""
    hub = _catchup_hub([("guid-8", "pve-8"), ("guid-9", "pve-9")])
    hub.agent_info["guid-8"]["spoke_id"] = "gone"  # the spoke is not connected
    hub.agent_info["guid-9"]["spoke_id"] = "feed-1"  # a synthetic spoke
    hub.active_connections["feed-1"] = object()
    hub.synthetic_spokes = {"feed-1"}
    hub._responses = {"spoke-1": _ok(), "pve-8": _ok(), "pve-9": _ok()}
    await hub._osu_catchup_agents()
    assert hub.checks() == []


@pytest.mark.asyncio
async def test_catchup_skips_when_disabled_or_an_apply_run_is_going():
    """With auto-check off, or an apply/reboot run in progress, the catch-up probes nothing."""
    hub = _catchup_hub([("guid-10", "pve-10")])
    hub._responses = {"spoke-1": _ok(), "pve-10": _ok()}
    hub.osu_set_autocheck_config(False, 6)
    await hub._osu_catchup_agents()
    assert hub.checks() == []
    hub.osu_set_autocheck_config(True, 6)
    hub._osu_state()["run"] = {"status": "running", "items": []}
    await hub._osu_catchup_agents()
    assert hub.checks() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["disable", "run"])
async def test_disabling_or_starting_a_run_during_a_probe_discards_the_replies(change):
    """A config change or a run that starts during the probe discards the reply, leaves the run
    untouched, and keeps the attempt on its retry floor."""
    hub = _catchup_hub([("guid-11", "pve-11")])
    hub._responses = {"spoke-1": _ok(), "pve-11": _clear_reply(reboot_required=True)}
    run = {"status": "done", "items": [{"key": "agent:guid-11", "reboot_state": _REBOOT_DRAINED,
                                        "auto_reboot": "left in maintenance"}]}
    hub._osu_state()["run"] = run
    hub.holds["pve-11"] = asyncio.Event()
    task = asyncio.ensure_future(hub._osu_catchup_agents())
    await _spin_until(lambda: hub.inflight == 1)
    if change == "disable":
        hub.osu_set_autocheck_config(False, 6)
    else:
        run["status"] = "running"
    hub.holds["pve-11"].set()
    await task
    assert "agent:guid-11" not in hub._osu_state().get("nodes", {})
    assert run["items"][0]["reboot_state"] == _REBOOT_DRAINED
    assert "maintenance_verified_at" not in run["items"][0]
    assert hub._osu_attempts()[("agent", "guid-11", "spoke-1", "pve-11")][1] is False


@pytest.mark.asyncio
async def test_full_scan_and_catchup_never_overlap_and_catchup_reselects_after_the_lock():
    """A catch-up waits behind a running full scan. An agent that appears while the full scan holds
    the lock (so the full scan never enumerated it) is probed only after the full scan is done, and
    the agent the full scan covered is not probed again."""
    hub = _catchup_hub([("guid-12", "pve-12")])
    hub._responses = {"spoke-1": _ok(), "pve-12": _ok(), "pve-15": _ok()}
    hub.holds["spoke-1"] = asyncio.Event()  # hold the full scan's spoke probe
    full = asyncio.ensure_future(hub.osu_check_fleet(refresh=False))
    await _spin_until(lambda: len(hub.checks()) == 2)  # the full scan's spoke and agent probes
    hub.agent_info["guid-15"] = {"spoke_id": "spoke-1", "agent_id": "pve-15", "hostname": "h-pve15"}
    cat = asyncio.ensure_future(hub._osu_catchup_agents())
    for _ in range(20):
        await asyncio.sleep(0)
    assert len(hub.checks()) == 2  # the catch-up has not started while the full scan holds the lock
    hub.holds["spoke-1"].set()
    await full
    await cat
    # Re-selected after the lock: pve-12 was covered by the full scan, pve-15 was not.
    assert [d["agent_id"] for _, d in hub.checks()[2:]] == ["pve-15"]


@pytest.mark.asyncio
async def test_cancelling_a_catchup_releases_the_lock_for_the_next_check():
    """Cancelling a pass mid-probe releases the lock and keeps the attempt on its retry floor, so
    the next full scan runs at once and is not blocked."""
    hub = _catchup_hub([("guid-14", "pve-14")])
    hub._responses = {"spoke-1": _ok(), "pve-14": _ok()}
    hub.holds["pve-14"] = asyncio.Event()  # never set: the probe hangs
    cat = asyncio.ensure_future(hub._osu_catchup_agents())
    await _spin_until(lambda: hub.inflight == 1)
    cat.cancel()
    with pytest.raises(asyncio.CancelledError):
        await cat
    assert not hub._osu_check_lock().locked()
    assert hub._osu_attempts()[("agent", "guid-14", "spoke-1", "pve-14")][1] is False
    hub.holds.clear()
    # The wait_for is only a deadlock guard for a lock that was never released, not a timing check.
    await asyncio.wait_for(hub.osu_check_fleet(refresh=False), 5)
    assert "agent:guid-14" in hub._osu_state()["nodes"]


@pytest.mark.asyncio
async def test_catchup_probes_at_most_eight_per_pass_four_at_a_time():
    """A pass probes at most _CATCHUP_PER_PASS agents, with at most four in flight. The leftover
    agents are handled by the next pass."""
    agents = [(f"guid-{i}", f"pve-{i}") for i in range(10)]
    hub = _catchup_hub(agents)
    hub._responses = {"spoke-1": _ok(), **{a: _ok() for _, a in agents}}
    gate = asyncio.Event()
    for _, a in agents:
        hub.holds[a] = gate
    cat = asyncio.ensure_future(hub._osu_catchup_agents())
    await _spin_until(lambda: hub.inflight == 4)
    for _ in range(20):
        await asyncio.sleep(0)
    assert hub.inflight == 4 and hub.max_inflight == 4
    gate.set()
    await cat
    assert len(hub.checks()) == _CATCHUP_PER_PASS == 8
    assert hub.max_inflight == 4
    hub.sent.clear()
    await hub._osu_catchup_agents()
    assert sorted(d["agent_id"] for _, d in hub.checks()) == ["pve-8", "pve-9"]


@pytest.mark.asyncio
async def test_check_loop_cancel_takes_the_catchup_child_with_it(monkeypatch):
    """Cancelling the check loop cancels and awaits its catch-up child, so no task outlives it."""
    hub = _FakeHub()
    hub.osu_set_autocheck_config(True, 6)
    seen = []    # every sleep, background ones included
    outer = []   # the check loop's own sleeps

    async def _fake(secs):
        """Stand-in for asyncio.sleep: record every sleep, park the background ones, stop on the 2nd loop sleep."""
        seen.append(secs)
        if secs in _BACKGROUND_SLEEPS:
            await asyncio.Event().wait()  # the catch-up child and warm cache park here
        outer.append(secs)
        if len(outer) >= 2:
            raise asyncio.CancelledError()

    import hub_os_updates as hou
    monkeypatch.setattr(hou.asyncio, "sleep", _fake)
    with pytest.raises(asyncio.CancelledError):
        await hub.run_os_updates_check_loop()
    # The child really started (it entered its stagger sleep) and is gone now.
    assert _CATCHUP_STAGGER_S in seen
    leftover = [t for t in asyncio.all_tasks()
                if getattr(t.get_coro(), "__name__", "") == "run_sync_loop" and not t.done()]
    assert leftover == []


# Replies that are not a complete reading are retried on the floor, and only an exact
# SUCCESS with eligible False completes. Observed through _osu_catchup_agents' probe count.
_NOT_COMPLETE = [
    pytest.param({"status": "SUCCESS"}, id="eligible-missing"),
    pytest.param({"status": "SUCCESS", "eligible": None}, id="eligible-none"),
    pytest.param({"status": "SUCCESS", "eligible": 0}, id="eligible-zero"),
    pytest.param({"status": "SUCCESS", "eligible": ""}, id="eligible-empty-string"),
    pytest.param({"status": "ERROR", "eligible": False, "message": "boom"}, id="error-eligible-false"),
    pytest.param({"status": "SUCCESS", "eligible": True, "count": 0}, id="eligible-reboot-missing"),
    pytest.param({"status": "SUCCESS", "eligible": True, "reboot_required": 0}, id="eligible-reboot-zero"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", _NOT_COMPLETE)
async def test_incomplete_agent_reply_is_retried_after_the_floor_each_time(reply):
    """A reply that is not an exact SUCCESS with eligible False, or an eligible reply without a bool
    reboot flag, is not complete: the catch-up probes it again once each floor has passed."""
    hub = _catchup_hub([("guid-20", "pve-20")])
    hub._responses = {"spoke-1": _ok(), "pve-20": reply}
    await hub._osu_catchup_agents()
    assert len(hub.checks()) == 1
    hub.clock[0] += _CATCHUP_RETRY_S - 1
    await hub._osu_catchup_agents()
    assert len(hub.checks()) == 1  # the floor has not passed yet
    hub.clock[0] += 1
    await hub._osu_catchup_agents()
    assert len(hub.checks()) == 2
    hub.clock[0] += _CATCHUP_RETRY_S
    await hub._osu_catchup_agents()
    assert len(hub.checks()) == 3


@pytest.mark.asyncio
async def test_exact_success_with_eligible_false_completes_and_is_not_probed_again():
    """An exact SUCCESS with eligible False is a complete reading: no retry, however late."""
    hub = _catchup_hub([("guid-21", "pve-21")])
    hub._responses = {"spoke-1": _ok(), "pve-21": {"status": "SUCCESS", "eligible": False,
                                                   "reason": "no packages"}}
    await hub._osu_catchup_agents()
    assert len(hub.checks()) == 1
    hub.clock[0] += 100000
    await hub._osu_catchup_agents()
    assert len(hub.checks()) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["partial", "full"])
@pytest.mark.parametrize("how", ["disconnect", "synthetic"])
async def test_owner_lost_during_an_agent_probe_discards_the_reply_on_both_paths(path, how):
    """The owning spoke disconnects, or is marked synthetic, while the agent probe is in flight. The
    reply is not a current route on either merge path, so no row, inventory or drained-run
    reconciliation is accepted. The old row stays as the fallback."""
    hub = _catchup_hub([("guid-22", "pve-22")])
    hub.agent_info["guid-22"]["spoke_id"] = "spoke-2"
    hub.active_connections["spoke-2"] = object()
    hub._responses = {"spoke-1": _ok(), "spoke-2": _ok(),
                      "pve-22": _clear_reply(reboot_required=True)}
    st = hub._osu_state()
    old = {"kind": "agent", "id": "guid-22", "label": "h-pve22", "checked_at": time.time(),
           "marker": "old"}
    st["nodes"]["agent:guid-22"] = dict(old)
    inventory_before = {"os": {}, "installed": [], "at": 1.0}
    st["inventory"] = {"agent:guid-22": inventory_before}
    run = {"status": "done", "items": [{"key": "agent:guid-22", "reboot_state": _REBOOT_DRAINED,
                                        "auto_reboot": "left in maintenance"}]}
    st["run"] = run
    hub.holds["pve-22"] = asyncio.Event()
    if path == "partial":
        task = asyncio.ensure_future(hub._osu_catchup_agents())
    else:
        task = asyncio.ensure_future(hub.osu_check_fleet(refresh=False))
    await _spin_until(lambda: "pve-22" in hub.waiting)
    if how == "disconnect":
        del hub.active_connections["spoke-2"]
    else:
        hub.synthetic_spokes = {"spoke-2"}
    hub.holds["pve-22"].set()
    await task
    assert st["nodes"]["agent:guid-22"] == old
    assert st["inventory"]["agent:guid-22"] is inventory_before
    assert run["items"][0]["reboot_state"] == _REBOOT_DRAINED
    assert "maintenance_verified_at" not in run["items"][0]


@pytest.mark.asyncio
async def test_reconnected_owner_is_probed_once_the_floor_from_the_lost_attempt_has_passed():
    """After the owner reconnects, its agent route is eligible again, but the retry floor from the
    attempt that was discarded still holds until it has passed."""
    hub = _catchup_hub([("guid-23", "pve-23")])
    hub.agent_info["guid-23"]["spoke_id"] = "spoke-2"
    hub.active_connections["spoke-2"] = object()
    hub._responses = {"spoke-1": _ok(), "spoke-2": _ok(), "pve-23": _ok()}
    hub.holds["pve-23"] = asyncio.Event()
    task = asyncio.ensure_future(hub._osu_catchup_agents())
    await _spin_until(lambda: "pve-23" in hub.waiting)
    del hub.active_connections["spoke-2"]  # lost during the probe
    hub.holds["pve-23"].set()
    await task
    assert "agent:guid-23" not in hub._osu_state()["nodes"]
    hub.active_connections["spoke-2"] = object()  # reconnects
    hub.holds.clear()
    hub.sent.clear()
    await hub._osu_catchup_agents()
    assert hub.checks() == []  # the floor from the discarded attempt still holds
    hub.clock[0] += _CATCHUP_RETRY_S
    await hub._osu_catchup_agents()
    assert hub.checks() == [("spoke-2", {"agent_id": "pve-23", "refresh": False})]
    assert hub._osu_state()["nodes"]["agent:guid-23"]["eligible"] is True


@pytest.mark.asyncio
async def test_catchup_logs_one_info_line_with_probed_and_merged_counts(caplog):
    """Each completed pass logs its probed and merged counts, so a startup gap can be confirmed."""
    hub = _catchup_hub([("guid-24", "pve-24")])
    hub._responses = {"spoke-1": _ok(), "pve-24": _ok()}
    with caplog.at_level(logging.INFO, logger="Hub"):
        await hub._osu_catchup_agents()
    assert "agent catch-up probed 1 agent(s), merged 1" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("new_status", ["done", "failed"])
async def test_stale_clear_reply_never_settles_a_run_replaced_during_the_probe(new_status):
    """A run starts and finishes while a catch-up probe is held, so st['run'] is a new object by the
    time the old clear reading arrives. That reading is discarded: no row, inventory, or drained
    reconciliation of the new run, and the attempt keeps its retry floor."""
    hub = _catchup_hub([("guid-25", "pve-25")])
    hub._responses = {"spoke-1": _ok(), "pve-25": _clear_reply(reboot_required=True)}
    st = hub._osu_state()
    st["run"] = {"status": "done", "items": [{"key": "agent:guid-25", "reboot_state": _REBOOT_DRAINED,
                                              "auto_reboot": "left in maintenance"}]}
    hub.holds["pve-25"] = asyncio.Event()
    task = asyncio.ensure_future(hub._osu_catchup_agents())
    await _spin_until(lambda: "pve-25" in hub.waiting)
    new_run = {"status": new_status, "items": [{"key": "agent:guid-25", "reboot_state": _REBOOT_DRAINED,
                                                "auto_reboot": "failed for the new run"}]}
    st["run"] = new_run  # a new run replaces the old one during the probe
    hub.holds["pve-25"].set()
    await task
    assert "agent:guid-25" not in st.get("nodes", {})
    assert "agent:guid-25" not in st.get("inventory", {})
    item = new_run["items"][0]
    assert st["run"] is new_run and new_run["status"] == new_status
    assert item["reboot_state"] == _REBOOT_DRAINED and item["auto_reboot"] == "failed for the new run"
    assert "previous_auto_reboot" not in item and "maintenance_verified_at" not in item
    # The attempt keeps its floor: no probe until it has passed.
    hub.sent.clear()
    hub.clock[0] += _CATCHUP_RETRY_S - 1
    await hub._osu_catchup_agents()
    assert hub.checks() == []
    hub.clock[0] += 1
    await hub._osu_catchup_agents()
    assert [d["agent_id"] for _, d in hub.checks()] == ["pve-25"]
