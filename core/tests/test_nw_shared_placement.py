"""One shared NW scan files each host under the tenant whose subnet holds it."""
import asyncio
import json

import pytest

import cred_vault
from routes import nw as nw_routes
from test_nw_tenant_scoping import (  # noqa: F401 - _isolate is an autouse fixture
    _answer_scan, _build, _isolate, _mint, _noop_push, _scan_stubs, _tenant_ipam)

CLOUD, RA, FREE = "10.1.0.5", "10.2.0.5", "10.3.0.5"


def _name(ip):
    """A distinct host name (names are compared up to the first dot)."""
    return "sw-" + ip.replace(".", "-")


def _lab(monkeypatch, tmp_path, login="shared", hosts=(CLOUD, RA, FREE), **gc):
    """Cloud and RA (no agents of their own) behind one shared agent.

    Every host is identified with the scan login ``c1``, tagged ``login``.
    Returns the client, the hub and the live IPAM table."""
    c, hub = _build(monkeypatch, tmp_path, shared=True, gc_extra={
        "nw_scan_credentials": [{"id": "c1", "name": "login", "tenant_id": login,
                                 "vault_credential": {"bucket": login, "name": "login"}}],
        "nw_devices": [], **gc})
    for tid in ("cloud", "ra"):
        hub.state.tenant_state["tenants"][tid] = {"netbox_tenant_slug": tid}
    _scan_stubs(monkeypatch, hub)
    _noop_push(hub)

    async def secret(*_args):
        """Resolve the scan login."""
        return {"username": "u", "password": "p"}
    monkeypatch.setattr(cred_vault, "automation_get", secret)
    monkeypatch.setattr(nw_routes, "_nw_spawn_refresh", lambda *a, **k: None)
    _answer_scan(hub, {"reachable": [], "identified": [
        {"address": ip, "hostname": _name(ip), "object_type": "cx_switch",
         "method": "ssh", "credential_id": "c1"} for ip in hosts]})
    ipam = {"cloud": ["10.1.0.0/24"], "ra": ["10.2.0.0/24"], "shared": ["10.0.0.0/8"],
            "acme": [], "othercorp": [], "beta": []}
    _tenant_ipam(monkeypatch, hub, ipam)
    return c, hub, ipam


def _scan(c, hub, tenant, admin=False, **body):
    """Scan all three hosts through the shared agent as ``tenant``."""
    tok = (_mint(hub, "root", tenants=[], admin=True) if admin
           else _mint(hub, tenant + "-admin", tenants=[tenant], role="tenant_admin"))
    return c.post("/api/nw/scan", cookies={"lm_session": tok}, json={
        "tenant": tenant, "spoke_id": "nw-shared", "credential_ids": ["c1"], "dry_run": False,
        "auto_add": True, "targets": [CLOUD, RA, FREE], "ip_sources": ["explicit"], **body})


def _fleet(hub):
    """{address: tenant} of the recorded fleet."""
    return {d["address"]: d["tenant_id"]
            for d in hub.state.system_state["global_config"]["nw_devices"]}


def _probed(hub):
    """Every address handed to the agent."""
    return {ip for _s, cmd, d in hub.calls if cmd in ("NW_SCAN", "NW_PING_SWEEP")
            for ip in d["targets"]}


@pytest.mark.parametrize("initiator", ["cloud", "ra"])
def test_either_tenants_scan_places_every_host_with_its_owner(monkeypatch, tmp_path, initiator):
    """Placement follows IPAM, and a tenant sees only its own and shared results."""
    c, hub, _ipam = _lab(monkeypatch, tmp_path)
    r = _scan(c, hub, initiator)
    assert r.status_code == 200, r.text
    assert _fleet(hub) == {CLOUD: "cloud", RA: "ra", FREE: "shared"}
    own, other = (CLOUD, RA) if initiator == "cloud" else (RA, CLOUD)
    assert {d["address"] for d in r.json()["added"]} == {own, FREE}
    assert other not in json.dumps({k: v for k, v in r.json().items() if k != "targets"})
    # A second scan changes nothing.
    assert _scan(c, hub, initiator).json()["added"] == []
    assert len(hub.state.system_state["global_config"]["nw_devices"]) == 3


def test_global_admin_sees_every_placement(monkeypatch, tmp_path):
    """The admin's scan of the shared tenant reports all owners."""
    c, hub, _ipam = _lab(monkeypatch, tmp_path)
    r = _scan(c, hub, "shared", admin=True)
    assert {d["address"]: d["tenant_id"] for d in r.json()["added"]} == {
        CLOUD: "cloud", RA: "ra", FREE: "shared"}


def test_scheduled_scan_places_hosts_but_reports_only_its_own(monkeypatch, tmp_path):
    """A schedule's counts are shown to the tenant, so they can't reveal another's."""
    _c, hub, _ipam = _lab(monkeypatch, tmp_path, nw_tenant_cfg={"cloud": {
        "scan": {"ip_sources": ["explicit"], "subnets": ["10.1.0.4/30", "10.2.0.4/30"],
                 "credential_ids": ["c1"], "auto_add": True},
        "scan_schedule": {"enabled": True, "dry_run": False}}}, hosts=(CLOUD, RA))
    res = asyncio.run(hub.run_nw_scheduled_scan("cloud"))
    assert _fleet(hub) == {CLOUD: "cloud", RA: "ra"}, res
    assert [d["address"] for d in res["added"]] == [CLOUD]
    assert [d["address"] for d in res["identified"]] == [CLOUD]


def test_private_login_never_follows_a_host_into_another_tenant(monkeypatch, tmp_path):
    """Cloud's own login finds RA's host, but no RA record names it."""
    c, hub, _ipam = _lab(monkeypatch, tmp_path, login="cloud")
    snmp = {"10.1.0.9": "cloud", "10.2.0.9": "ra"}
    _answer_scan(hub, {
        "identified": [{"address": ip, "hostname": _name(ip), "object_type": "cx_switch",
                        "method": "ssh", "credential_id": "c1"} for ip in (CLOUD, RA)],
        "reachable": [{"address": ip, "hostname": "h-" + ip, "snmp_ok": True,
                       "snmp_credential_id": "c1"} for ip in snmp]})
    r = _scan(c, hub, "cloud", targets=[CLOUD, RA, *snmp])
    assert r.status_code == 200, r.text
    gc = hub.state.system_state["global_config"]
    logins = {d["address"]: d.get("vault_credential") for d in gc["nw_devices"]}
    assert logins[CLOUD] == {"bucket": "cloud", "name": "login"}
    assert not logins[RA]
    assert [n["address"] for n in gc["nw_monitor_neighbors"]] == ["10.1.0.9"]
    seen = gc["nw_seen_hosts"]
    assert "10.2.0.9" in seen["ra"] and "c1" not in json.dumps(seen["ra"])
    assert not {RA, "10.2.0.9"} & set(seen["cloud"])


def test_shared_login_is_kept_for_every_owner(monkeypatch, tmp_path):
    """A shared login is usable by every tenant, so its reference stays."""
    c, hub, _ipam = _lab(monkeypatch, tmp_path)
    _scan(c, hub, "cloud")
    assert all(d["vault_credential"] == {"bucket": "shared", "name": "login"}
               for d in hub.state.system_state["global_config"]["nw_devices"])


def test_overlapping_subnet_is_neither_scanned_nor_placed(monkeypatch, tmp_path):
    """Two tenants claim the host, so nobody gets it and the scan says so."""
    c, hub, ipam = _lab(monkeypatch, tmp_path)
    ipam["ra"].append("10.1.0.0/25")
    r = _scan(c, hub, "cloud")
    assert _fleet(hub) == {RA: "ra", FREE: "shared"}
    assert CLOUD not in _probed(hub)
    assert r.json()["status"] == "partial" and "1 address(es)" in r.json()["warnings"][0]
    assert "ra" not in r.json()["warnings"][0].split()


def test_unmapped_tenant_holds_unassigned_hosts(monkeypatch, tmp_path):
    """An unclaimed host may belong to a tenant IPAM doesn't know yet."""
    c, hub, ipam = _lab(monkeypatch, tmp_path)
    del ipam["beta"]
    ipam["shared"] = []
    r = _scan(c, hub, "shared", admin=True)
    assert _fleet(hub) == {CLOUD: "cloud", RA: "ra"}
    assert "beta" in " ".join(r.json()["warnings"])


def test_unreadable_tenant_refuses_the_scan(monkeypatch, tmp_path):
    """NetBox failing for one tenant leaves every address unproven."""
    c, hub, ipam = _lab(monkeypatch, tmp_path)
    ipam["ra"] = None
    r = _scan(c, hub, "cloud")
    assert r.status_code == 503 and "ra" not in r.json()["detail"].split()
    assert _fleet(hub) == {} and not _probed(hub)


@pytest.mark.parametrize("change", ["moved", "overlap", "unreadable", "deleted", "agent"])
def test_ownership_changed_during_the_scan(monkeypatch, tmp_path, change):
    """Placement uses ownership read after the scan, or writes nothing."""
    c, hub, ipam = _lab(monkeypatch, tmp_path)
    inner = hub.request_response

    async def rr(spoke_id, cmd, data, timeout=30.0):
        """Change the authority while the agent is scanning."""
        if cmd == "NW_SCAN":
            if change == "moved":
                ipam.update(cloud=[], ra=["10.1.0.0/24", "10.2.0.0/24"])
            elif change == "overlap":
                ipam["ra"] = ["10.1.0.0/24", "10.2.0.0/24"]
            elif change == "unreadable":
                ipam["ra"] = None
            elif change == "deleted":
                hub.state.tenant_state["tenants"].pop("ra", None)
            else:
                hub.state.system_state["module_metadata"]["nw-shared"] = {"tenant_id": "ra"}
        return await inner(spoke_id, cmd, data, timeout)
    hub.request_response = rr
    r = _scan(c, hub, "cloud")
    assert _fleet(hub) == {
        "moved": {CLOUD: "ra", RA: "ra", FREE: "shared"},
        "overlap": {RA: "ra", FREE: "shared"},
        "unreadable": {}, "agent": {},
        "deleted": {CLOUD: "cloud", RA: "shared", FREE: "shared"}}[change]
    assert r.status_code == (503 if change in ("unreadable", "agent") else 200), r.text


def test_owners_exclusions_apply_to_another_tenants_scan(monkeypatch, tmp_path):
    """RA's exclusion keeps its host unscanned whoever runs the scan."""
    c, hub, _ipam = _lab(monkeypatch, tmp_path, nw_tenant_cfg={
        "ra": {"scan": {"exclusions": [{"type": "ip", "value": RA}]}}})
    monkeypatch.setattr(nw_routes.nw_exclusions, "denied",
                        lambda _hub, tid, ips: set(ips) & {RA} if tid == "ra" else set())
    _scan(c, hub, "cloud")
    assert RA not in _probed(hub) and _fleet(hub) == {CLOUD: "cloud", FREE: "shared"}


def test_tenant_with_its_own_agent_is_left_to_that_agent(monkeypatch, tmp_path):
    """The shared agent never contacts a tenant that runs its own (rule 6.3)."""
    c, hub, _ipam = _lab(monkeypatch, tmp_path)
    hub.state.system_state["module_metadata"]["nw-other"] = {"tenant_id": "ra"}
    _scan(c, hub, "cloud")
    assert RA not in _probed(hub) and _fleet(hub) == {CLOUD: "cloud", FREE: "shared"}


def test_existing_records_are_never_moved_or_doubled(monkeypatch, tmp_path):
    """A record under another tenant may be a manual choice, so it stays."""
    pinned = {"id": "pin", "name": "pinned", "object_type": "cx_switch", "address": RA,
              "tenant_id": "shared", "spoke_id": "nw-shared"}
    same_name = {"id": "c", "name": _name(CLOUD), "object_type": "cx_switch",
                 "address": "10.1.0.200", "tenant_id": "shared", "spoke_id": "nw-shared"}
    before = json.dumps([pinned, same_name])
    c, hub, _ipam = _lab(monkeypatch, tmp_path, nw_devices=[pinned, same_name])
    _scan(c, hub, "cloud")
    devices = hub.state.system_state["global_config"]["nw_devices"]
    assert json.dumps(devices[:2]) == before
    assert [d["address"] for d in devices[2:]] == [FREE]


def test_own_agent_scan_keeps_every_host_in_its_tenant(monkeypatch, tmp_path):
    """A dedicated agent's scan never consults cross-tenant placement."""
    c, hub, ipam = _lab(monkeypatch, tmp_path, hosts=("172.16.0.9",))
    ipam["ra"] = None

    async def refuse(*_args, **_kwargs):
        """Fail if placement is used."""
        raise AssertionError("placement used for a dedicated agent")
    monkeypatch.setattr(nw_routes.nw_ownership, "snapshot", refuse)
    r = _scan(c, hub, "acme", spoke_id="nw-acme", targets=["172.16.0.9"])
    assert r.status_code == 200, r.text
    assert _fleet(hub) == {"172.16.0.9": "acme"}
