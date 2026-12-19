"""Integration: /tenant/devices/nac-instances (etc.) auto-loads the matching
coordinator role on bind and auto-unloads it when no instance references the
spoke anymore — end-to-end through the real routes, not just role_pool's
unit tests. Fake-hub pattern mirrors test_tenant_devices_spoke_guid.py.
"""
from fastapi import FastAPI
from fastapi.testclient import TestClient

import routes.tenant_devices as tenant_devices
from hub_spoke_registry import SpokeRegistryMixin
from main import LabManagerHub
from messaging.protocol import Message, MessageHeader, MessagePayload
from routes.role_pool import PRODUCT_ROLE


def _sess(*, tenants=None, tenant_id=None, user_id="caller"):
    return {"user": {
        "user_id": user_id, "tenants": tenants or [], "tenant_id": tenant_id,
        "permissions": {"role": "tenant_admin"},
    }}


class _State:
    def __init__(self):
        self.system_state = {
            "known_modules": [], "module_names": {}, "module_metadata": {},
            "approved_modules": {}, "global_config": {},
        }

    def get_global_config(self):
        """The saved global config the routes write to."""
        return self.system_state.setdefault("global_config", {})

    def get_spoke_tenant(self, sid):
        return self.system_state.get("module_metadata", {}).get(sid, {}).get("tenant_id")

    def _mark_dirty(self):
        pass


class _Hub:
    _CMD_UNAUTHENTICATED = "unauthenticated"

    # The production NAC push, so ``pushed`` reflects what reconcile really sends.
    get_all_spokes_by_type = SpokeRegistryMixin.get_all_spokes_by_type
    push_nac_config = LabManagerHub.push_nac_config
    reconcile_nac_spokes = LabManagerHub.reconcile_nac_spokes

    def __init__(self):
        self.state = _State()
        self.approved_modules = {}
        self._nac_unconfigured_spokes = set()
        # One NAC push per spoke at a time (push_nac_config).
        self._nac_push_locks = {}
        self.spoke_module_types = {}
        self.active_connections = {}
        self.sent = []
        self.load_role_calls = []
        self.unload_role_calls = []

    def _primary_key(self, sid):
        return sid

    def spoke_can_accept_commands(self, sid):
        return True, None

    async def send_to_spoke(self, msg):
        self.sent.append(msg)

    async def request_response(self, spoke_id, cmd, payload, timeout=None):
        if cmd == "LOAD_ROLE":
            self.load_role_calls.append((spoke_id, payload))
            role = payload["role"]
            sub_id = f"{spoke_id}-{role}"
            module_type = {r: m for r, m in PRODUCT_ROLE.values()}[role]
            self.active_connections[sub_id] = object()
            self.spoke_module_types[sub_id] = module_type
            self.state.system_state["module_metadata"][sub_id] = {"module_type": module_type}
            # A role sub-spoke is approved through its parent agent's vouch.
            self.approved_modules[sub_id] = True
            return {"payload": {"data": {
                "status": "SUCCESS", "sub_spoke_id": sub_id, "module_type": module_type}}}
        if cmd == "UNLOAD_ROLE":
            self.unload_role_calls.append((spoke_id, payload))
            return {"payload": {"data": {"status": "SUCCESS"}}}
        if cmd == "UPDATE_CONFIG":
            # The NAC push: recorded like send_to_spoke; CPPMSpoke answers SUCCESS.
            self.sent.append(Message(header=MessageHeader(sender_id="hub", destination_id=spoke_id),
                                     payload=MessagePayload(type=cmd, data=payload)))
            return {"payload": {"data": {"status": "SUCCESS"}}}
        raise AssertionError(f"unexpected command {cmd}")


class _Ctx:
    def __init__(self, holder):
        self._session_user = lambda req: holder.current


class _Holder:
    def __init__(self):
        self.current = None


def _build():
    hub = _Hub()
    holder = _Holder()
    app = FastAPI()
    app.state.hub = hub
    tenant_devices.register(app, hub, _Ctx(holder))
    return TestClient(app), hub, holder


def _connect_base_agent(hub, sid, tenant="acme"):
    hub.active_connections[sid] = object()
    hub.spoke_module_types[sid] = "agent"
    hub.state.system_state["module_metadata"][sid] = {"tenant_id": tenant, "module_type": "agent"}


def _connect_role_subspoke(hub, sid, module_type, tenant="acme"):
    """Simulate a role sub-spoke that already went through the full connect +
    tenant-assignment flow (i.e. an existing, previously-loaded role) —
    distinct from a freshly auto-loaded one, which this PR does NOT stamp a
    tenant onto (auth is checked against the base agent's tenant instead)."""
    hub.active_connections[sid] = object()
    hub.spoke_module_types[sid] = module_type
    hub.approved_modules[sid] = True
    hub.state.system_state["module_metadata"][sid] = {"tenant_id": tenant, "module_type": module_type}


def test_add_nac_instance_bound_to_bare_agent_auto_loads_cppm():
    c, hub, holder = _build()
    _connect_base_agent(hub, "spokeA")
    holder.current = _sess(tenants=["acme"], tenant_id="acme")

    r = c.post("/tenant/devices/nac-instances", json={
        "instance": {"name": "ClearPass", "spoke_id": "spokeA", "host": "cppm.local"}})
    assert r.status_code == 200
    body = r.json()
    assert body["pushed"] is True
    assert body["instance"]["spoke_id"] == "spokeA-cppm"
    assert hub.load_role_calls == [("spokeA", {"role": "cppm", "config": {}})]
    # UPDATE_CONFIG went to the resolved sub-spoke, not the base agent.
    assert hub.sent[-1].header.destination_id == "spokeA-cppm"


def test_add_nac_instance_bound_to_already_loaded_subspoke_skips_auto_load():
    c, hub, holder = _build()
    _connect_base_agent(hub, "spokeA")
    _connect_role_subspoke(hub, "spokeA-cppm", "nac")
    holder.current = _sess(tenants=["acme"], tenant_id="acme")

    r = c.post("/tenant/devices/nac-instances", json={
        "instance": {"name": "ClearPass", "spoke_id": "spokeA-cppm", "host": "cppm.local"}})
    assert r.status_code == 200
    assert r.json()["instance"]["spoke_id"] == "spokeA-cppm"
    assert hub.load_role_calls == []


def test_delete_last_nac_instance_auto_unloads_cppm():
    c, hub, holder = _build()
    _connect_base_agent(hub, "spokeA")
    holder.current = _sess(tenants=["acme"], tenant_id="acme")
    add = c.post("/tenant/devices/nac-instances", json={
        "instance": {"name": "ClearPass", "spoke_id": "spokeA", "host": "cppm.local"}})
    rid = add.json()["instance"]["id"]

    r = c.delete(f"/tenant/devices/nac-instances/{rid}")
    assert r.status_code == 200
    assert hub.unload_role_calls == [("spokeA", {"role": "cppm"})]


def test_delete_one_of_two_nac_instances_on_same_spoke_does_not_unload():
    c, hub, holder = _build()
    _connect_base_agent(hub, "spokeA")
    holder.current = _sess(tenants=["acme"], tenant_id="acme")
    add1 = c.post("/tenant/devices/nac-instances", json={
        "instance": {"name": "CPPM-1", "spoke_id": "spokeA", "host": "a.local"}})
    rid1 = add1.json()["instance"]["id"]
    # Second instance binds directly to the now-loaded sub-spoke (auto-load
    # already stamped it as connected+nac; give it a tenant like a real
    # freshly-connected sub-spoke would end up with).
    hub.state.system_state["module_metadata"]["spokeA-cppm"] = {
        "tenant_id": "acme", "module_type": "nac"}
    add2 = c.post("/tenant/devices/nac-instances", json={
        "instance": {"name": "CPPM-2", "spoke_id": "spokeA-cppm", "host": "b.local"}})
    assert add2.status_code == 200

    r = c.delete(f"/tenant/devices/nac-instances/{rid1}")
    assert r.status_code == 200
    assert hub.unload_role_calls == []  # the other instance still references spokeA-cppm


def test_reassign_nac_instance_to_a_new_spoke_loads_new_and_unloads_old():
    c, hub, holder = _build()
    _connect_base_agent(hub, "spokeA")
    _connect_base_agent(hub, "spokeB")
    holder.current = _sess(tenants=["acme"], tenant_id="acme")
    add = c.post("/tenant/devices/nac-instances", json={
        "instance": {"name": "ClearPass", "spoke_id": "spokeA", "host": "cppm.local"}})
    rid = add.json()["instance"]["id"]
    assert hub.load_role_calls == [("spokeA", {"role": "cppm", "config": {}})]

    r = c.put(f"/tenant/devices/nac-instances/{rid}", json={"config": {"spoke_id": "spokeB"}})
    assert r.status_code == 200
    assert hub.load_role_calls[-1] == ("spokeB", {"role": "cppm", "config": {}})
    assert hub.unload_role_calls == [("spokeA", {"role": "cppm"})]


def test_spoke_pool_field_persists_through_add_and_update():
    """spoke_pool isn't a backend-known field (PR1 never mentions it) — it
    must still round-trip through the generic record dict unchanged, since
    instance_relocate.py (PR2) reads it directly off the stored record."""
    c, hub, holder = _build()
    _connect_base_agent(hub, "spokeA")
    _connect_base_agent(hub, "spokeB")
    _connect_base_agent(hub, "spokeC")
    holder.current = _sess(tenants=["acme"], tenant_id="acme")

    add = c.post("/tenant/devices/nac-instances", json={"instance": {
        "name": "ClearPass", "spoke_id": "spokeA", "host": "cppm.local",
        "spoke_pool": ["spokeA", "spokeB"]}})
    assert add.status_code == 200
    assert add.json()["instance"]["spoke_pool"] == ["spokeA", "spokeB"]
    rid = add.json()["instance"]["id"]

    upd = c.put(f"/tenant/devices/nac-instances/{rid}", json={
        "config": {"spoke_pool": ["spokeA", "spokeB", "spokeC"]}})
    assert upd.status_code == 200
    stored = hub.state.system_state["global_config"]["nac_instances"][0]
    assert stored["spoke_pool"] == ["spokeA", "spokeB", "spokeC"]


def test_tenant_spoke_mirror_cannot_change_agent_firewalls():
    """The spoke setup mirror must not bypass SNMP agent or vault validation."""
    c, hub, holder = _build()
    holder.current = _sess(tenants=["acme"], tenant_id="acme")
    fw = {"id": "edge", "name": "Edge", "model": "juniper", "tenant_id": "acme"}
    hub.state.system_state["global_config"]["firewalls"] = [fw]
    path = "/tenant/devices/firewalls"
    assert c.post(path, json={"firewall": fw}).status_code == 403
    assert c.put(path + "/edge", json={"config": {"model": "opnsense"}}).status_code == 403
    assert c.delete(path + "/edge").status_code == 403
    assert not hub.sent


def test_tenant_firewall_save_pushes_the_whole_list_and_clears_the_old_spoke():
    """Tenant Devices → Firewalls goes through the same full-list push as
    Setup: editing one box of a pair sends both, and moving the last box off a
    spoke sends that spoke an empty list."""
    from main import LabManagerHub
    c, hub, holder = _build()
    hub.state.get_global_config = lambda: hub.state.system_state["global_config"]
    hub.opn_config_for_spoke = lambda sid: LabManagerHub.opn_config_for_spoke(hub, sid)
    for sid in ("fwA", "fwB"):
        _connect_role_subspoke(hub, sid, "firewall")
    hub.state.system_state["global_config"]["firewalls"] = [
        {"id": f, "spoke_id": "fwA", "tenant_id": "acme", "model": "opnsense",
         "host": h, "api_key": "k", "api_secret": "s"}
        for f, h in (("a", "10.0.0.5"), ("b", "10.0.0.6"))]
    holder.current = _sess(tenants=["acme"], tenant_id="acme")

    def lists():
        out = [(m.header.destination_id, [f["id"] for f in m.payload.data["firewalls"]]) for m in hub.sent]
        hub.sent.clear()
        return out

    assert c.put("/tenant/devices/firewalls/b", json={"config": {"name": "B2"}}).json()["pushed"] is True
    assert lists() == [("fwA", ["a", "b"])]
    c.put("/tenant/devices/firewalls/a", json={"config": {"spoke_id": "fwB"}})
    assert lists() == [("fwB", ["a"]), ("fwA", ["b"])]
    hub.state.system_state["global_config"]["firewalls"].append(
        {"id": "c", "spoke_id": "fwA", "tenant_id": "acme", "model": "opnsense",
         "host": "10.0.0.7", "api_key": "k", "api_secret": "s"})
    # An unbind has no new spoke; the old spoke's smaller list is the push.
    assert c.put("/tenant/devices/firewalls/c", json={"config": {"spoke_id": ""}}).json()["pushed"] is True
    assert lists() == [("fwA", ["b"])]
    c.delete("/tenant/devices/firewalls/c")
    c.delete("/tenant/devices/firewalls/b")
    assert lists() == [("fwA", [])]


def test_tenant_admin_cannot_unbind_a_record_the_reconnect_push_hands_out():
    """A spoke-less NAC instance or nw device is pushed to every spoke of its
    module with no record bound to it (main.py push_config_to_spoke), which
    can be outside the tenant, so a tenant-admin may not unbind one. A Global
    Admin may; a firewall, with no such fallback, can still be parked (see
    the firewall test above)."""
    c, hub, holder = _build()
    _connect_role_subspoke(hub, "nacA", "nac")
    _connect_role_subspoke(hub, "nwA", "nw")
    gc = hub.state.system_state["global_config"]
    gc["nac_instances"] = [{"id": "n1", "name": "CPPM", "spoke_id": "nacA", "tenant_id": "acme"}]
    gc["nw_devices"] = [{"id": "d1", "name": "SW1", "spoke_id": "nwA", "tenant_id": "acme",
                         "object_type": "cx_switch", "address": "10.0.0.9"}]
    holder.current = _sess(tenants=["acme"], tenant_id="acme")
    for route, key, spoke in (("nac-instances/n1", "nac_instances", "nacA"),
                              ("nw-devices/d1", "nw_devices", "nwA")):
        for unbound in ("", None):
            r = c.put(f"/tenant/devices/{route}", json={"config": {"spoke_id": unbound}})
            assert r.status_code == 403, (route, unbound)
            assert gc[key][0]["spoke_id"] == spoke
    # Other edits still go through.
    assert c.put("/tenant/devices/nac-instances/n1", json={"config": {"name": "CPPM-2"}}).status_code == 200
    # A Global Admin may unbind.
    holder.current = {"user": {"user_id": "admin", "permissions": {"admin": True}}}
    assert c.put("/tenant/devices/nac-instances/n1", json={"config": {"spoke_id": ""}}).status_code == 200
    assert gc["nac_instances"][0]["spoke_id"] == ""


def test_deleting_a_spokeless_nac_record_resends_the_spoke_that_held_it():
    """A spoke-less NAC record configures every NAC spoke with no record of
    its own, so deleting it re-sends those spokes their config. With
    another spoke-less record left, the spoke is sent that one; with none,
    the spoke keeps the deleted record's ClearPass, so it is marked
    unconfigured and stale and gets no NAC reads or writes."""
    from hub_spoke_registry import nac_spoke_stale

    def updates(hub):
        """The hosts sent to nacA in UPDATE_CONFIG messages."""
        return [m.payload.data["host"] for m in hub.sent
                if m.header.destination_id == "nacA" and m.payload.type == "UPDATE_CONFIG"]

    for others, expect_host in (([{"id": "h2", "name": "Hub 2", "spoke_id": "", "host": "cp-h2"}], "cp-h2"),
                                ([], None)):
        c, hub, holder = _build()
        _connect_role_subspoke(hub, "nacA", "nac")
        gc = hub.state.system_state["global_config"]
        gc["nac_instances"] = [{"id": "h1", "name": "Hub", "spoke_id": "", "host": "cp-h1"}, *others]
        hub.state.system_state["nac_config_pushed"] = {"nacA": "h1@cp-h1"}
        holder.current = {"user": {"user_id": "admin", "permissions": {"admin": True}}}
        r = c.delete("/tenant/devices/nac-instances/h1")
        assert r.status_code == 200
        assert r.json()["pushed"] is False
        assert updates(hub) == ([expect_host] if expect_host else [])
        assert nac_spoke_stale(hub, "nacA") is (expect_host is None)
        assert ("nacA" in hub._nac_unconfigured_spokes) is (expect_host is None)
