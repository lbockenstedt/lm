"""Command Queue routes span every Client-Sim spoke of the tenant.

Each cs spoke holds only the commands for its own agents, so list / delete /
clear must reach all of them, and never fan out when no tenant is selected.
"""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from simulations.routes import register_simulations_routes


class _Hub:
    """Two cs spokes, each with its own queue, answering CS_* commands."""

    def __init__(self):
        self.spokes = ["spoke-a", "spoke-b"]
        self.queues = {"spoke-a": [{"id": "1"}], "spoke-b": [{"id": "2"}]}
        self.simulations_cache = {}
        self.simulations_store = type("_S", (), {"__getattr__": lambda s, n: (lambda *a, **k: None)})()
        self.tenants_asked = []

    def get_client_sim_spokes(self, tenant_id):
        self.tenants_asked.append(tenant_id)
        return list(self.spokes)

    def get_client_sim_spoke(self, tenant_id):
        return self.spokes[0]

    async def request_response(self, sid, cmd_type, payload, timeout=8.0):
        q = self.queues[sid]
        if cmd_type == "CS_GET_COMMANDS":
            return {"commands": list(q)}
        if cmd_type == "CS_DELETE_COMMAND":
            hit = [c for c in q if c["id"] == payload["id"]]
            if not hit:
                return {"status": "ERROR", "message": "command not found"}
            q.remove(hit[0])
            return {"status": "SUCCESS", "removed": 1}
        if cmd_type == "CS_CLEAR_COMMANDS":
            n = len(q)
            q.clear()
            return {"status": "SUCCESS", "cleared": n}
        return {"status": "SUCCESS"}


def _client(hub):
    app = FastAPI()
    register_simulations_routes(
        app, hub, session_user_fn=lambda req: None, resolve_tenant_fn=lambda req: None,
        is_admin_fn=lambda u: True, check_tenant_access_fn=None, sessions=None,
        has_cs_access_fn=lambda u: True)
    return TestClient(app)


def test_list_merges_every_spoke_live():
    r = _client(_Hub()).get("/sim/api/10/proxmx/commands?tenant_id=10&live=1")
    assert sorted(c["id"] for c in r.json()["commands"]) == ["1", "2"]


def test_list_without_tenant_is_empty_and_asks_no_spokes():
    hub = _Hub()
    r = _client(hub).get("/sim/api/x/proxmx/commands")
    assert r.json() == {"commands": [], "spoke_connected": False}
    assert hub.tenants_asked == []


def test_delete_reaches_the_spoke_that_holds_the_command():
    hub = _Hub()
    r = _client(hub).delete("/sim/api/10/proxmx/commands/2?tenant_id=10")
    assert r.status_code == 200 and r.json()["removed"] == 1
    assert hub.queues["spoke-b"] == []


def test_delete_missing_everywhere_is_an_error():
    r = _client(_Hub()).delete("/sim/api/10/proxmx/commands/zzz?tenant_id=10")
    assert r.status_code == 404


def test_clear_empties_every_spoke_and_sums():
    hub = _Hub()
    r = _client(hub).delete("/sim/api/10/proxmx/commands?tenant_id=10")
    assert r.json()["cleared"] == 2
    assert hub.queues == {"spoke-a": [], "spoke-b": []}


def test_list_keeps_cached_spokes_when_another_is_unreachable():
    hub = _Hub()
    hub.simulations_cache = {"spoke-a": {"command_queue": [{"id": "1"}]}}

    async def boom(sid, cmd_type, payload, timeout=8.0):
        raise RuntimeError("down")
    hub.request_response = boom
    r = _client(hub).get("/sim/api/10/proxmx/commands?tenant_id=10")
    assert r.json()["commands"] == [{"id": "1"}]
    assert r.json()["unreachable_spokes"] == 1


def test_clear_is_an_error_when_a_spoke_did_not_answer():
    hub = _Hub()
    real = hub.request_response

    async def flaky(sid, cmd_type, payload, timeout=8.0):
        if sid == "spoke-b":
            raise RuntimeError("down")
        return await real(sid, cmd_type, payload, timeout)
    hub.request_response = flaky
    r = _client(hub).delete("/sim/api/10/proxmx/commands?tenant_id=10")
    assert r.status_code == 502 and "spoke-b" in r.json()["detail"]
    assert hub.queues["spoke-a"] == []


def test_clear_refused_by_one_spoke_is_an_error():
    hub = _Hub()
    real = hub.request_response

    async def refuse(sid, cmd_type, payload, timeout=8.0):
        if sid == "spoke-b":
            return {"status": "ERROR", "message": "protected"}
        return await real(sid, cmd_type, payload, timeout)
    hub.request_response = refuse
    assert _client(hub).delete("/sim/api/10/proxmx/commands?tenant_id=10").status_code == 502
