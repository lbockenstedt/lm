"""Tenant-prefixed agent ids + the shared-agent-id collision guard (hub_agent_rename).

Two live machines can report the same agent id (hostname). The first holder keeps
the id; the second is ignored and asked to take ``<TENANT>-<base id>`` once it is in
a tenant. The mixin is driven through a small stub, like test_install_uuid_identity.
"""

import asyncio
import os
import sys
import time

_LM_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _LM_ROOT not in sys.path:
    sys.path.insert(0, _LM_ROOT)

import hub_agent_rename as har  # noqa: E402
import main  # noqa: E402
from hub_identity import HubIdentityMixin  # noqa: E402


class _State:
    def __init__(self):
        self.system_state = {}
        self.tenants = {"t-lrb": {"name": "LRB"}, "t-stme": {"name": "STME Cordelia"}}
        self.dirty = 0

    def get_tenant(self, tid):
        return self.tenants.get(tid)

    def get_spoke_tenant(self, spoke):
        return {"spoke-lrb": "t-lrb", "spoke-shared": "shared"}.get(spoke)

    def _mark_dirty(self):
        self.dirty += 1


class _Hub(har.HubAgentRenameMixin, HubIdentityMixin):
    def __init__(self, reply=None):
        self.state = _State()
        self.agent_id_alias = {}
        self.agent_info = {}
        self.events = []
        self.sent = []
        self.reply = reply or {"payload": {"data": {"status": "SUCCESS"}}}
        self.key_manager = type("KM", (), {"keys": {}})()
        self.heartbeat = type("HB", (), {"last_seen": {}})()
        self.active_connections = {}
        self.approved_modules = {}
        self.relayed = set()

    def record_spoke_event(self, spoke_id, event, detail=""):
        self.events.append((spoke_id, event, detail))

    def _primary_key(self, spoke_id):
        return spoke_id

    def _relayed_agent_ids(self):
        return self.relayed

    async def request_response(self, spoke_id, cmd, data, timeout=None):
        self.sent.append((spoke_id, cmd, data))
        return self.reply


def _rename(hub, agent_id="pxmx", uuid="u1", spoke="spoke-lrb", tenant="t-lrb"):
    async def go():
        hub._maybe_rename_agent(agent_id, uuid, spoke, tenant)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
    asyncio.run(go())


def test_prefix_and_desired_id():
    assert har.tenant_id_prefix("STME Cordelia") == "STME-CORDELIA"
    assert har.tenant_id_prefix("  ") == ""
    assert har.desired_agent_id("LRB", "pxmx") == "LRB-pxmx"
    assert har.desired_agent_id("", "pxmx") == ""
    assert len(har.desired_agent_id("LRB", "x" * 100)) <= har.AGENT_ID_MAX
    long = har.desired_agent_id("T" * 80, "pxmx-cs-svr-02")
    assert long.endswith("-pxmx-cs-svr-02") and len(long) <= har.AGENT_ID_MAX


def test_collision_only_when_other_holder_is_live():
    hub = _Hub()
    hub.agent_id_alias["pxmx"] = "u1"
    assert not hub._agent_id_collides("pxmx", "u1", "s")      # the holder itself
    assert not hub._agent_id_collides("other", "u2", "s")     # id not armed
    assert not hub._agent_id_collides("pxmx", "u2", "s")      # holder never seen: re-image
    hub._note_agent_uuid_seen("u1")
    assert hub._agent_id_collides("pxmx", "u2", "s")          # holder live: collision
    hub._agent_rename_state()["seen"]["u1"] = time.time() - har.HOLDER_LIVE_S - 5
    assert not hub._agent_id_collides("pxmx", "u2", "s")      # holder went quiet: re-image
    assert not hub._agent_id_collides("pxmx", "", "s")        # legacy agent without a uuid


def test_collision_event_is_rate_limited():
    hub = _Hub()
    hub.agent_id_alias["pxmx"] = "u1"
    hub._note_agent_uuid_seen("u1")
    for _ in range(5):
        assert hub._agent_id_collides("pxmx", "u2", "s2")
    assert [e[1] for e in hub.events] == ["agent_id_collision"]


def test_rename_sends_prefixed_id_and_remembers_base():
    hub = _Hub()
    _rename(hub)
    spoke, cmd, data = hub.sent[0]
    assert (spoke, cmd) == ("spoke-lrb", "SPOKE_RELAY")
    assert data == {"target_agent_id": "pxmx", "command": "SET_AGENT_ID",
                    "data": {"agent_id": "LRB-pxmx", "install_uuid": "u1"}}
    assert hub.state.system_state["agent_base_ids"] == {"u1": "pxmx"}
    assert any(e[1] == "agent_renamed" for e in hub.events)


def test_reassigned_agent_uses_stored_base_and_not_the_old_prefix():
    hub = _Hub()
    hub.state.system_state["agent_base_ids"] = {"u1": "pxmx"}
    _rename(hub, agent_id="LRB-pxmx", tenant="t-stme")
    assert hub.sent[0][2]["data"]["agent_id"] == "STME-CORDELIA-pxmx"


def test_no_rename_when_unassigned_already_prefixed_or_taken():
    hub = _Hub()
    _rename(hub, tenant=None)
    _rename(hub, agent_id="LRB-pxmx", uuid="u3")
    hub.agent_id_alias["LRB-pxmx"] = "someone-else"
    _rename(hub, agent_id="pxmx", uuid="u4")
    assert hub.sent == []


def test_rename_is_throttled_and_older_agents_are_not_retried():
    hub = _Hub(reply={"payload": {"data": {"status": "ERROR", "message": "Unknown command"}}})
    _rename(hub)
    _rename(hub)
    assert len(hub.sent) == 1
    assert "u1" in hub._agent_rename_state()["unsupported"]
    hub._agent_rename_state()["last"].clear()
    _rename(hub)
    assert len(hub.sent) == 1
    assert "agent_base_ids" not in hub.state.system_state


def test_failed_rename_is_retried_after_the_gap():
    hub = _Hub(reply={"payload": {"data": {"status": "ERROR", "message": "install_uuid mismatch"}}})
    _rename(hub)
    hub._agent_rename_state()["last"].clear()
    _rename(hub)
    assert len(hub.sent) == 2
    assert "agent_base_ids" not in hub.state.system_state


def test_old_aliases_dropped_once_the_renamed_agent_reconnects():
    hub = _Hub()
    _rename(hub)
    hub.agent_id_alias.update({"pxmx": "u1", "LRB-pxmx": "u1", "keep": "u2"})
    hub._rename_agent_for_tenant("pxmx", "u1", "spoke-lrb", "u1")
    assert "pxmx" in hub.agent_id_alias                 # not yet on the new id
    hub._rename_agent_for_tenant("LRB-pxmx", "u1", "spoke-lrb", "u1")
    assert hub.agent_id_alias == {"LRB-pxmx": "u1", "keep": "u2"}


def test_colliding_relay_frame_is_dropped_and_asks_for_the_rename():
    hub = _Hub()
    hub.agent_id_alias["pxmx"] = "u1"
    hub._note_agent_uuid_seen("u1")
    calls = []
    hub._reconcile_spoke_identity = lambda *a, **k: calls.append("reconcile")
    payload = {"data": {"agent_id": "pxmx", "install_uuid": "u2",
                        "original_payload": {"payload": {"type": "AGENT_HEARTBEAT"}}}}

    async def go():
        res = await main.LabManagerHub._handle_agent_relay_up(hub, "spoke-lrb", {}, payload)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        return res
    assert asyncio.run(go()) is True
    assert calls == [] and hub.agent_info == {}
    assert hub.sent and hub.sent[0][2]["data"]["agent_id"] == "LRB-pxmx"


def test_colliding_frame_on_shared_spoke_renames_with_shared_prefix():
    hub = _Hub()
    hub.agent_id_alias["pxmx"] = "u1"
    hub._note_agent_uuid_seen("u1")
    payload = {"data": {"agent_id": "pxmx", "install_uuid": "u2", "original_payload": {}}}

    async def go():
        res = await main.LabManagerHub._handle_agent_relay_up(hub, "spoke-shared", {}, payload)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        return res
    assert asyncio.run(go()) is True
    assert hub.sent[0][2]["data"]["agent_id"] == "SHARED-pxmx"


def test_renamed_agent_clears_its_never_used_registrations():
    """A registration left under the agent's old name goes; live or keyed rows stay."""
    class _KM:
        keys = {"KEYED-PXMX": "k"}

    class _HB:
        last_seen = {"SEEN-PXMX": 5.0}

    hub = _Hub()
    hub.key_manager, hub.heartbeat, hub.active_connections = _KM(), _HB(), {}
    hub.approved_modules = {"PXMX": True}
    removed = []
    hub.state.remove_module = lambda sid, save=True: removed.append((sid, save))
    hub.state.system_state.update(
        agent_base_ids={"u1": "pxmx"},
        module_metadata={"PXMX": {}, "u1": {}, "OTHER": {}})
    hub._rename_agent_for_tenant("LRB-pxmx", "u1", "spoke-lrb", "u1")
    assert removed == [("PXMX", False)] and "PXMX" not in hub.approved_modules
    hub.state.system_state["module_metadata"] = {"KEYED-PXMX": {}}
    hub._agent_rename_state()["swept"].clear()
    hub.state.system_state["agent_base_ids"] = {"u1": "keyed-pxmx"}
    hub._rename_agent_for_tenant("LRB-keyed-pxmx", "u1", "spoke-lrb", "u1")
    assert removed == [("PXMX", False)]
    # Another tenant's never-seen row with the same name is left alone.
    hub.state.system_state["module_metadata"] = {"OTHER-T": {"tenant_id": "t-stme"}}
    hub.state.system_state["agent_base_ids"] = {"u1": "other-t"}
    hub._agent_rename_state()["swept"].clear()
    hub._rename_agent_for_tenant("LRB-other-t", "u1", "spoke-lrb", "u1")
    assert removed == [("PXMX", False)]
    # A row that names another machine's install uuid is left alone.
    hub.state.system_state["module_metadata"] = {"OWNED": {"install_uuid": "u2"}}
    hub.state.system_state["agent_base_ids"] = {"u1": "owned"}
    hub._agent_rename_state()["swept"].clear()
    hub._rename_agent_for_tenant("LRB-owned", "u1", "spoke-lrb", "u1")
    assert removed == [("PXMX", False)]
    # A relayed agent's registration (composite heartbeat key or relay set) stays.
    for extra in ({"seen": {"spoke:LIVE-PXMX": 9.0}}, {"relayed": {"live-pxmx"}}):
        hub.heartbeat.last_seen = extra.get("seen", {})
        hub.relayed = extra.get("relayed", set())
        hub.state.system_state["module_metadata"] = {"LIVE-PXMX": {}}
        hub.state.system_state["agent_base_ids"] = {"u1": "live-pxmx"}
        hub._agent_rename_state()["swept"].clear()
        hub._rename_agent_for_tenant("LRB-live-pxmx", "u1", "spoke-lrb", "u1")
    assert removed == [("PXMX", False)]
