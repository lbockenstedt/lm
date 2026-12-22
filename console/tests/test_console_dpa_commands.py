"""Spoke-level DPA knob: CONSOLE_SET_DPA / GET_DPA / SET_DPA_PORT and the
``dpa`` descriptor the WebUI renders on each console port row."""
import asyncio
import os
import random
import socket
import stat
import sys
import threading
import types
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(_SRC))
_bs = types.ModuleType("base_spoke")


class _BaseSpoke:
    def __init__(self, spoke_id, config):
        self.spoke_id = spoke_id
        self.config = config


_bs.BaseSpoke = _BaseSpoke
sys.modules.setdefault("base_spoke", _bs)

asyncssh = pytest.importorskip("asyncssh")

import serial_manager as sm  # noqa: E402
import console_spoke as cs  # noqa: E402
import dpa_scoped  # noqa: E402
import dpa_ssh  # noqa: E402
from test_serial_manager import _FakeSerial  # noqa: E402


def _free_base(span=4):
    """Find a contiguous listener range outside the ephemeral client-port range."""
    for _ in range(50):
        base = random.randint(20000, 30000 - span)
        sockets = []
        try:
            for port in range(base, base + span):
                sock = socket.socket()
                sockets.append(sock)
                sock.bind(("127.0.0.1", port))
            return base
        except OSError:
            continue
        finally:
            for sock in sockets:
                sock.close()
    pytest.skip("no usable free port")


def _make_spoke(monkeypatch, tmp_path):
    monkeypatch.setattr(sm, "serial", _FakeSerial)
    monkeypatch.setattr(_FakeSerial.Serial, "fileno", lambda self: 0, raising=False)
    monkeypatch.setattr(cs, "confirmed_open_hardware", lambda fd, dev, hardware: True)
    monkeypatch.setattr(cs, "enumerate_ports",
                        lambda: [{"port_id": "p1", "device": "/dev/ttyUSB0", "product": "FTDI"}])
    monkeypatch.setattr(dpa_ssh, "ensure_asyncssh", lambda install=True: (asyncssh, None))
    sp = cs.ConsoleSpoke("console-1", {"console_monitor": False, "auto_identify": False})
    sp.store = sm.PortStore(path=tmp_path / "ports.json")
    sp._dpa_cfg = cs.DpaConfigStore(tmp_path / "dpa.json")
    sp._monitor_task = object()
    sp._autoprobe_task = object()
    return sp


def test_dpa_off_by_default_no_descriptor(monkeypatch, tmp_path):
    sp = _make_spoke(monkeypatch, tmp_path)

    async def run():
        res = await sp.handle_command("CONSOLE_LIST_PORTS", {})
        got = await sp.handle_command("CONSOLE_GET_DPA", {})
        return res, got

    res, got = asyncio.run(run())
    assert res["ports"][0].get("dpa") is None
    assert got["config"]["enabled"] is False


@pytest.mark.parametrize("command", [
    "CONSOLE_GET_CAPTURE", "CONSOLE_SET_SETTINGS", "CONSOLE_SET_ALIAS",
    "CONSOLE_AUTOPROBE", "CONSOLE_DETECT_BAUD", "CONSOLE_LLM_COLLECT",
    "CONSOLE_LLM_STORE", "CONSOLE_GET_CONFIG", "CONSOLE_PUSH_CONFIG",
    "CONSOLE_OPEN", "CONSOLE_TAKEOVER", "CONSOLE_SET_DPA_PORT",
])
def test_scoped_port_commands_reject_missing_or_stale_revision(monkeypatch, tmp_path, command):
    """Delayed and legacy commands cannot operate on a newly assigned port."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(sp, "_dpa_scoped_state", lambda: {})
    sp.store.update("p1", owner_revision="new")

    async def run():
        missing = await sp.handle_command(command, {"port_id": "p1", "owner_revision": ""})
        stale = await sp.handle_command(command, {
            "port_id": "p1", "owner_revision": "", "expected_owner_revision": "",
        })
        sp._owner_transition_ports.add("p1")
        transition = await sp.handle_command(command, {
            "port_id": "p1", "owner_revision": "new", "expected_owner_revision": "new",
        })
        return missing, stale, transition

    missing, stale, transition = asyncio.run(run())
    assert missing["status"] == "ERROR"
    assert stale["status"] == "ERROR"
    assert "ownership changed" in stale["message"].lower()
    assert transition["status"] == "ERROR"


def test_enable_ssh_shows_host_port_and_override_rebinds(monkeypatch, tmp_path):
    sp = _make_spoke(monkeypatch, tmp_path)
    base = _free_base()

    async def run():
        r = await sp.handle_command("CONSOLE_SET_DPA", {
            "enabled": True, "ssh_bind": "127.0.0.1", "ssh_base": base,
            "advertise_host": "con01.lab", "password": "s3cret-pass", "spoke_id": "x",
            "vault_credential": {"bucket": "site", "name": "dpa"}})
        assert r["status"] == "SUCCESS", r
        assert r["config"]["has_password"] and "password_hash" not in r["config"]
        assert r["runtime"]["host_key_fingerprint"].startswith("SHA256:")
        ports = (await sp.handle_command("CONSOLE_LIST_PORTS", {}))["ports"]
        d = ports[0]["dpa"]
        assert d["host"] == "con01.lab" and d["ssh_port"] == base and d["proto"] == "ssh"
        assert d["ssh_override"] is False

        # real SSH login through the advertised port
        conn = await asyncssh.connect("127.0.0.1", base, known_hosts=None,
                                      username="any", password="s3cret-pass")
        proc = await conn.create_process(term_type="xterm", encoding=None)
        banner = await asyncio.wait_for(proc.stdout.read(4096), 5)
        assert b"DPA connected" in banner
        conn.close()

        # user override → rebinds to the pinned port
        newp = _free_base()
        r = await sp.handle_command("CONSOLE_SET_DPA_PORT",
                                    {"port_id": "p1", "proto": "ssh", "port": newp})
        assert r["status"] == "SUCCESS", r
        assert r["dpa"]["ssh_port"] == newp and r["dpa"]["ssh_override"] is True
        assert sp.store.get("p1")["dpa_ssh_port_override"] == newp

        bad = await sp.handle_command("CONSOLE_SET_DPA_PORT",
                                      {"port_id": "p1", "proto": "ssh", "port": 22})
        assert bad["status"] == "ERROR"

        # clear → back to auto
        r = await sp.handle_command("CONSOLE_SET_DPA_PORT",
                                    {"port_id": "p1", "proto": "ssh", "port": ""})
        assert r["dpa"]["ssh_override"] is False and r["dpa"]["ssh_port"] == base

        # disable → listeners gone, descriptor gone, persisted
        r = await sp.handle_command("CONSOLE_SET_DPA", {"enabled": False})
        assert r["runtime"]["ssh_listeners"] == 0
        ports = (await sp.handle_command("CONSOLE_LIST_PORTS", {}))["ports"]
        assert ports[0].get("dpa") is None
        if sp._dpa_task:
            sp._dpa_task.cancel()

    asyncio.run(run())
    assert cs.DpaConfigStore(tmp_path / "dpa.json").effective()["enabled"] is False


def test_set_dpa_rejects_invalid(monkeypatch, tmp_path):
    sp = _make_spoke(monkeypatch, tmp_path)
    r = asyncio.run(sp.handle_command("CONSOLE_SET_DPA", {"enabled": True, "password": "x"}))
    assert r["status"] == "ERROR"
    assert sp._dpa_cfg.effective()["enabled"] is False


def test_port_owner_change_preserves_capture_and_rejects_old_identify(monkeypatch, tmp_path):
    """The new owner cannot receive the old owner's scrollback or a late LLM banner."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(sm, "_capture_dir", lambda: tmp_path)
    chan = sm.PortChannel("p1", "/dev/ttyUSB0", {}, lambda *_args: None)
    chan._capture_log = sm.CaptureLog("p1", max_bytes=1024, path=tmp_path / "p1.log")
    chan._record(b"old scrollback")
    sp.sessions._channels["p1"] = chan
    sp.store.update("p1", probe={"banner": "old banner"})

    async def run():
        old = await sp.handle_command("CONSOLE_GET_CAPTURE", {"port_id": "p1"})
        changed = await sp.handle_command("CONSOLE_SET_TENANT", {"port_id": "p1", "tenant_id": "a"})
        new = await sp.handle_command("CONSOLE_GET_CAPTURE", {"port_id": "p1"})
        sp.config["console_llm_identify"] = True
        stale = await sp.handle_command("CONSOLE_LLM_STORE", {
            "port_id": "p1", "banner": "stale", "owner_revision": old["owner_revision"],
        })
        return old, changed, new, stale

    old, changed, new, stale = asyncio.run(run())
    assert old["capture"] == "old scrollback"
    assert changed["status"] == "SUCCESS"
    assert new["capture"] == "" and new["owner_revision"]
    assert stale["status"] == "ERROR"
    archived = {path.read_bytes() for path in (tmp_path / "history").glob("p1-*.log")}
    assert archived == {b"old scrollback", b"old banner"}
    assert sm.PortStore(tmp_path / "ports.json").get("p1")["owner_revision"] == new["owner_revision"]


def test_port_owner_change_is_blocked_while_session_is_active(monkeypatch, tmp_path):
    """Changing an owner cannot leave a previous owner's browser attached."""
    sp = _make_spoke(monkeypatch, tmp_path)
    chan = sm.PortChannel("p1", "/dev/ttyUSB0", {}, lambda *_args: None)
    chan.sessions.add("session")
    sp.sessions._channels["p1"] = chan
    result = asyncio.run(sp.handle_command("CONSOLE_SET_TENANT", {
        "port_id": "p1", "tenant_id": "a",
    }))
    assert result["status"] == "ERROR"
    assert not sp.store.get("p1").get("tenant_id")


def test_port_owner_change_requires_global_dpa_to_be_disabled(monkeypatch, tmp_path):
    """A global password cannot remain valid while a port gains another owner."""
    sp = _make_spoke(monkeypatch, tmp_path)
    ok, _ = sp._dpa_cfg.update({"enabled": True, "password": "global-password",
                                 "vault_credential": {"bucket": "site", "name": "dpa"}})
    assert ok
    result = asyncio.run(sp.handle_command("CONSOLE_SET_TENANT", {
        "port_id": "p1", "tenant_id": "a",
    }))
    assert result["status"] == "ERROR"
    assert not sp.store.get("p1").get("tenant_id")


def test_failed_owner_transition_blocks_capture_until_retry(monkeypatch, tmp_path):
    """An uncertain archive does not expose a partially changed port."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(sm, "_capture_dir", lambda: tmp_path)
    (tmp_path / "p1.log").write_bytes(b"old scrollback")

    async def run():
        with monkeypatch.context() as patch:
            patch.setattr(sm.os, "fsync", lambda _fd: (_ for _ in ()).throw(OSError("disk")))
            failed = await sp.handle_command("CONSOLE_SET_TENANT", {"port_id": "p1", "tenant_id": "a"})
        blocked = await sp.handle_command("CONSOLE_GET_CAPTURE", {"port_id": "p1"})
        retried = await sp.handle_command("CONSOLE_SET_TENANT", {"port_id": "p1", "tenant_id": "a"})
        return failed, blocked, retried

    failed, blocked, retried = asyncio.run(run())
    assert failed["status"] == blocked["status"] == "ERROR"
    assert retried["status"] == "SUCCESS"
    assert sp.store.get("p1")["tenant_id"] == "a"
    assert [path.read_bytes() for path in (tmp_path / "history").glob("p1-*.log")] == [b"old scrollback"]


def test_interrupted_owner_transition_remains_fenced_after_restart(monkeypatch, tmp_path):
    """A crash after preparing an archive cannot expose the old capture."""
    monkeypatch.setattr(cs, "PortStore", lambda: sm.PortStore(tmp_path / "ports.json"))
    monkeypatch.setattr(sm, "_capture_dir", lambda: tmp_path)
    sp = _make_spoke(monkeypatch, tmp_path)
    (tmp_path / "p1.log").write_bytes(b"old scrollback")
    with monkeypatch.context() as patch:
        patch.setattr(sm.CaptureLog, "archive",
                      lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("disk")))
        failed = asyncio.run(sp.handle_command(
            "CONSOLE_SET_TENANT", {"port_id": "p1", "tenant_id": "a"}))
    assert failed["status"] == "ERROR"
    assert sm.PortStore(tmp_path / "ports.json").get("p1")["owner_transition"]

    restarted = _make_spoke(monkeypatch, tmp_path)
    blocked = asyncio.run(restarted.handle_command("CONSOLE_GET_CAPTURE", {"port_id": "p1"}))
    assert blocked["status"] == "ERROR"
    retried = asyncio.run(restarted.handle_command(
        "CONSOLE_SET_TENANT", {"port_id": "p1", "tenant_id": "a"}))
    assert retried["status"] == "SUCCESS"
    assert sm.PortStore(tmp_path / "ports.json").get("p1")["owner_transition"] is None
    assert [path.read_bytes() for path in (tmp_path / "history").glob("p1-*.log")] == [b"old scrollback"]


def test_inflight_probe_cannot_restore_previous_owner_banner(monkeypatch, tmp_path):
    """A probe awaiting enumeration is discarded if the port changes owner."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(sm, "_capture_dir", lambda: tmp_path)

    async def run():
        entered = asyncio.Event()
        proceed = asyncio.Event()

        async def enumerate_later():
            entered.set()
            await proceed.wait()
            return []

        monkeypatch.setattr(sp, "_enumerate_ports", enumerate_later)
        task = asyncio.create_task(sp._emit_probe_result(
            "p1", {"banner": "old tenant", "identity": {"serial": "S123"}},
            expected_revision=sp._owner_revision("p1")))
        await entered.wait()
        changed = await sp.handle_command("CONSOLE_SET_TENANT", {"port_id": "p1", "tenant_id": "a"})
        proceed.set()
        return changed, await task

    changed, stored = asyncio.run(run())
    assert changed["status"] == "SUCCESS"
    assert stored is False
    assert not (sp.store.get("p1").get("probe") or {}).get("banner")


def test_probe_event_carries_owner_revision(monkeypatch, tmp_path):
    """The hub can fence automatic identification from a delayed event."""
    sp = _make_spoke(monkeypatch, tmp_path)
    sp.store.update("p1", owner_revision="revision-1")
    sent = []

    async def send(command, payload):
        sent.append((command, payload))

    sp.control_plane = types.SimpleNamespace(send_to_hub=send)
    asyncio.run(sp._emit_probe_result(
        "p1", {"banner": "test", "identity": {"hostname": "device"}},
        expected_revision="revision-1"))
    assert sent[0][1]["owner_revision"] == "revision-1"


def test_return_inventory_includes_missing_assigned_ports(monkeypatch, tmp_path):
    """A missing assigned port must not disappear from the return plan."""
    sp = _make_spoke(monkeypatch, tmp_path)
    port = {"port_id": "p1", "device": "/dev/ttyUSB0", "kind": "uart"}
    monkeypatch.setattr(cs, "enumerate_ports", lambda: [port])
    sp.store.update("p1", tenant_id="tenant-a", owner_revision="revision-1",
                    probe={"identity": {"ip": "192.0.2.1"}})
    sp.store.update("p2", tenant_id="tenant-a", owner_revision="revision-2")
    result = asyncio.run(sp.handle_command("CONSOLE_RETURN_INVENTORY", {}))
    assert result["status"] == "SUCCESS"
    ports = {entry["port_id"]: entry for entry in result["ports"]}
    assert ports["p1"]["hardware"] == dpa_scoped.confirmed_hardware([port], "p1")[0]
    assert ports["p1"]["device_ip"] == "192.0.2.1"
    assert ports["p2"]["tenant_id"] == "tenant-a"
    assert not ports["p2"]["present"] and not ports["p2"]["hardware"]


def test_return_inventory_rejects_duplicate_hardware_identifiers(monkeypatch, tmp_path):
    """An ambiguous enumeration must never look like a complete snapshot."""
    sp = _make_spoke(monkeypatch, tmp_path)
    port = {"port_id": "p1", "device": "/dev/ttyUSB0", "kind": "uart"}
    monkeypatch.setattr(cs, "enumerate_ports", lambda: [port, port])
    result = asyncio.run(sp.handle_command("CONSOLE_RETURN_INVENTORY", {}))
    assert result["status"] == "ERROR"


def test_tenant_return_retries_after_hardware_mismatch_and_closes_old_session(monkeypatch, tmp_path):
    """Keep a failed return quarantined, then archive and bind the pool on retry."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(sm, "_capture_dir", lambda: tmp_path)
    port = {"port_id": "p1", "device": "/dev/ttyUSB0", "kind": "uart"}
    hardware = dpa_scoped.confirmed_hardware([port], "p1")[0]
    monkeypatch.setattr(cs, "enumerate_ports", lambda: [port])
    store = dpa_scoped.ScopedDpaStore(tmp_path / "scoped.json")
    generation = store.quarantine(None)
    generation = store.configure_pool(generation, "shared", {"bucket": "admin", "name": "pool"}, "pool-pass")
    generation = store.bind(generation, "p1", hardware, "tenant-a",
                            {"bucket": "tenant-a", "name": "dpa"}, "tenant-pass")
    sp._dpa_scope_store = store
    sp.store.update("p1", tenant_id="tenant-a", owner_revision="old")
    (tmp_path / "p1.log").write_bytes(b"old owner")
    channel = sm.PortChannel("p1", "/dev/ttyUSB0", {}, lambda *_args: None)
    channel.monitored = True
    channel.attach("old-session", True)
    channel.write("old-session", b"old pending input")
    sp.sessions._channels["p1"] = channel
    sp.sessions._session_port["old-session"] = "p1"
    sent = []

    async def send(command, payload):
        sent.append((command, payload))

    async def apply():
        return None

    sp.control_plane = types.SimpleNamespace(send_to_hub=send)
    monkeypatch.setattr(sp, "_dpa_apply_locked", apply)
    plan = {"p1": {"hardware": hardware, "before": "old", "after": "new",
                   "owner": "tenant-a", "device_ip": ""}}
    payload = {"tenant_id": "tenant-a", "pool_tenant": "shared", "operation": "delete-1",
               "expected_generation": generation, "ports": plan}

    async def run():
        incomplete = await sp.handle_command("CONSOLE_RETURN_TENANT_TO_POOL", {**payload, "ports": {}})
        assert incomplete["status"] == "ERROR"
        assert store.snapshot()["pending_return"] is None
        port["device"] = "/dev/ttyUSB1"
        failed = await sp.handle_command("CONSOLE_RETURN_TENANT_TO_POOL", payload)
        pending = sp._dpa_scoped_state()
        assert pending["phase"] == "quarantined" and pending["pending_return"]
        blocked = await sp.handle_command("CONSOLE_GET_CAPTURE", {
            "port_id": "p1", "expected_owner_revision": "old",
        })
        queued = channel.pending_out()
        data = {"session_id": "old-session", "data": "eA=="}
        blocked_input = await sp.handle_command("CONSOLE_DATA", data)
        await sp._serial_relay_down("CONSOLE_DATA", data)
        await sp._replay_capture("old-session", "p1")
        assert blocked_input["status"] == "ERROR"
        assert channel.pending_out() == queued
        assert not sent
        port["device"] = "/dev/ttyUSB0"
        payload["expected_generation"] = pending["generation"]
        completed = await sp.handle_command("CONSOLE_RETURN_TENANT_TO_POOL", payload)
        sp._dpa_scope_store = dpa_scoped.ScopedDpaStore(tmp_path / "scoped.json")
        retried = await sp.handle_command("CONSOLE_RETURN_TENANT_TO_POOL", payload)
        changed = await sp.handle_command("CONSOLE_RETURN_TENANT_TO_POOL", {**payload, "ports": {}})
        sp.store.update("p2", tenant_id="tenant-a")
        reowned = await sp.handle_command("CONSOLE_RETURN_TENANT_TO_POOL", payload)
        return failed, blocked, completed, retried, changed, reowned

    failed, blocked, completed, retried, changed, reowned = asyncio.run(run())
    assert failed["status"] == blocked["status"] == "ERROR"
    assert completed["status"] == retried["status"] == "SUCCESS"
    assert changed["status"] == reowned["status"] == "ERROR"
    assert sp.store.get("p1")["tenant_id"] == "shared"
    assert sp.store.get("p1")["owner_revision"] == "new"
    state = store.snapshot()
    assert state["phase"] == "active" and state["pending_return"] is None
    assert state["bindings"]["p1"]["tenant"] == "shared"
    assert "tenant-a" not in state["credentials"]
    assert "old-session" not in sp.sessions._session_port
    assert channel.pending_out() == 0
    assert sent == [("CONSOLE_CLOSED", {"session_id": "old-session"})]
    assert b"old owner" in {p.read_bytes() for p in (tmp_path / "history").glob("p1-*.log")}


def test_inferred_return_rechecks_address_under_owner_lock(monkeypatch, tmp_path):
    """A changed passive identity must not be assigned using an old subnet plan."""
    sp = _make_spoke(monkeypatch, tmp_path)
    port = {"port_id": "p1", "device": "/dev/ttyUSB0", "kind": "uart"}
    hardware = dpa_scoped.confirmed_hardware([port], "p1")[0]
    monkeypatch.setattr(cs, "enumerate_ports", lambda: [port])
    store = dpa_scoped.ScopedDpaStore(tmp_path / "scoped.json")
    generation = store.quarantine(None)
    generation = store.configure_pool(generation, "shared", {"bucket": "admin", "name": "pool"}, "pool-pass")
    sp._dpa_scope_store = store
    sp.store.update("p1", owner_revision="old", probe={"identity": {"ip": "192.0.2.1"}})
    change_owner = sp._change_port_owner

    def identity_changes(*args):
        sp.store.update("p1", probe={"identity": {"ip": "192.0.2.2"}})
        change_owner(*args)

    async def apply():
        return None

    monkeypatch.setattr(sp, "_change_port_owner", identity_changes)
    monkeypatch.setattr(sp, "_dpa_apply_locked", apply)
    payload = {"tenant_id": "tenant-a", "pool_tenant": "shared", "operation": "delete-2",
               "expected_generation": generation, "ports": {
                   "p1": {"hardware": hardware, "before": "old", "after": "new",
                          "owner": "", "device_ip": "192.0.2.1"}}}
    result = asyncio.run(sp.handle_command("CONSOLE_RETURN_TENANT_TO_POOL", payload))
    assert result["status"] == "ERROR"
    assert sp.store.get("p1").get("tenant_id", "") == ""
    assert store.snapshot()["phase"] == "quarantined"


def test_unscoped_return_disables_legacy_dpa_and_recovers(monkeypatch, tmp_path):
    """Returning a tenant must not leave the shared legacy password usable."""
    sp = _make_spoke(monkeypatch, tmp_path)
    port = {"port_id": "p1", "device": "/dev/ttyUSB0", "kind": "uart"}
    hardware = dpa_scoped.confirmed_hardware([port], "p1")[0]
    monkeypatch.setattr(cs, "enumerate_ports", lambda: [port])
    ok, _ = sp._dpa_cfg.update({"enabled": True, "password": "legacy-password",
                                "vault_credential": {"bucket": "admin", "name": "legacy"}})
    assert ok
    sp.store.update("p1", tenant_id="tenant-a", owner_revision="old")

    async def apply():
        return None

    monkeypatch.setattr(sp, "_dpa_apply_locked", apply)
    payload = {"tenant_id": "tenant-a", "pool_tenant": "shared", "operation": "delete-3",
               "expected_generation": None, "ports": {
                   "p1": {"hardware": hardware, "before": "old", "after": "new",
                          "owner": "tenant-a", "device_ip": ""}}}

    async def run():
        port["device"] = "/dev/ttyUSB1"
        failed = await sp.handle_command("CONSOLE_RETURN_TENANT_TO_POOL", payload)
        assert sp._return_journal.snapshot()["pending"]
        assert not sp._dpa_cfg.effective()["enabled"]
        sp._return_journal = dpa_scoped.PortReturnJournal(sp.store.path.parent / "port-return.json")
        port["device"] = "/dev/ttyUSB0"
        done = await sp.handle_command("CONSOLE_RETURN_TENANT_TO_POOL", payload)
        retried = await sp.handle_command("CONSOLE_RETURN_TENANT_TO_POOL", payload)
        reenable = await sp.handle_command("CONSOLE_SET_DPA", {"enabled": True})
        return failed, done, retried, reenable

    failed, done, retried, reenable = asyncio.run(run())
    assert failed["status"] == reenable["status"] == "ERROR"
    assert done["status"] == retried["status"] == "SUCCESS"
    assert done["return_complete"] is True and done["config"]["enabled"] is False
    assert sp.store.get("p1")["tenant_id"] == "shared"
    assert not sp._dpa_cfg.effective()["enabled"]


def test_queued_exclusive_probe_does_not_run_after_owner_change(monkeypatch, tmp_path):
    """A queued device operation must not execute for a different tenant."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(sm, "_capture_dir", lambda: tmp_path)
    called = []

    async def run():
        lock = asyncio.Lock()
        sp._probe_locks = {"p1": lock}
        await lock.acquire()
        task = asyncio.create_task(sp._exclusive_probe("p1", lambda: called.append(True)))
        await asyncio.sleep(0)
        changed = await sp.handle_command("CONSOLE_SET_TENANT", {"port_id": "p1", "tenant_id": "a"})
        lock.release()
        with pytest.raises(RuntimeError, match="ownership is changing"):
            await task
        return changed

    assert asyncio.run(run())["status"] == "SUCCESS"
    assert called == []


def test_stale_tenant_assignment_cannot_replace_newer_owner(monkeypatch, tmp_path):
    """A delayed owner change must match the port revision it observed."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(sm, "_capture_dir", lambda: tmp_path)

    async def run():
        ports = await sp.handle_command("CONSOLE_LIST_PORTS", {})
        revision = ports["ports"][0]["owner_revision"]
        first = await sp.handle_command("CONSOLE_SET_TENANT", {
            "port_id": "p1", "tenant_id": "a", "expected_owner_revision": revision,
        })
        delayed = await sp.handle_command("CONSOLE_SET_TENANT", {
            "port_id": "p1", "tenant_id": "b", "expected_owner_revision": revision,
        })
        return ports, first, delayed

    ports, first, delayed = asyncio.run(run())
    assert ports["owner_revision_supported"] is True
    assert first["status"] == "SUCCESS" and delayed["status"] == "ERROR"
    assert sp.store.get("p1")["tenant_id"] == "a"


def test_scoped_port_rejects_legacy_owner_assignment_without_revision(monkeypatch, tmp_path):
    """A delayed old-hub command cannot bypass the scoped owner fence."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(sm, "_capture_dir", lambda: tmp_path)
    store = dpa_scoped.ScopedDpaStore(tmp_path / "scoped.json")
    generation = store.quarantine(None)
    generation = store.configure_pool(generation, "shared", {"bucket": "__admin__", "name": "pool"},
                                      "pool-password")
    store.activate_pool(generation)
    sp._dpa_scope_store = store

    async def run():
        old = await sp.handle_command("CONSOLE_SET_TENANT", {"port_id": "p1", "tenant_id": "a"})
        new = await sp.handle_command("CONSOLE_SET_TENANT", {
            "port_id": "p1", "tenant_id": "a", "expected_owner_revision": "",
        })
        return old, new

    old, new = asyncio.run(run())
    assert old["status"] == "ERROR" and "Update the hub" in old["message"]
    assert new["status"] == "SUCCESS"


def test_configure_shared_pool_quarantines_and_never_returns_password(monkeypatch, tmp_path):
    """Keep distinct pool credentials across restart without stopping on invalid input."""
    sp = _make_spoke(monkeypatch, tmp_path)
    store = dpa_scoped.ScopedDpaStore(tmp_path / "scoped.json")
    generation = store.quarantine(None)
    generation = store.bind(generation, "p1", "hardware-a", "tenant-a",
                            {"bucket": "tenant-a", "name": "dpa"}, "tenant-password")
    sp._dpa_scope_store = store

    async def apply():
        return None

    monkeypatch.setattr(sp, "_dpa_apply_locked", apply)

    async def run():
        invalid = await sp.handle_command("CONSOLE_CONFIGURE_SCOPED_POOL", {
            "expected_generation": generation, "tenant_id": "shared",
            "vault_credential": {"bucket": "__admin__", "name": "pool"}, "password": "tenant-password",
        })
        assert invalid["status"] == "ERROR"
        assert store.snapshot()["phase"] == "active"
        return await sp.handle_command("CONSOLE_CONFIGURE_SCOPED_POOL", {
            "expected_generation": generation, "tenant_id": "shared",
            "vault_credential": {"bucket": "__admin__", "name": "pool"}, "password": "pool-password",
        })

    result = asyncio.run(run())
    assert result["status"] == "SUCCESS"
    assert "pool-password" not in str(result)
    assert result["scoped"]["pool_tenant"] == "shared"
    assert dpa_scoped.ScopedDpaStore(tmp_path / "scoped.json").snapshot()["phase"] == "active"


def test_clear_shared_pool_disables_dpa_only_after_bindings_are_removed(monkeypatch, tmp_path):
    """A pool can be retired safely without stranding a tenant's binding."""
    sp = _make_spoke(monkeypatch, tmp_path)
    store = dpa_scoped.ScopedDpaStore(tmp_path / "scoped.json")
    generation = store.quarantine(None)
    generation = store.configure_pool(generation, "shared", {"bucket": "__admin__", "name": "pool"},
                                      "pool-password")
    generation = store.bind(generation, "p1", "hardware", "tenant",
                            {"bucket": "tenant", "name": "dpa"}, "tenant-password")
    sp._dpa_scope_store = store

    async def apply():
        return None

    monkeypatch.setattr(sp, "_dpa_apply_locked", apply)

    async def run():
        denied = await sp.handle_command("CONSOLE_CLEAR_SCOPED_POOL", {"expected_generation": generation})
        assert denied["status"] == "ERROR" and store.snapshot()["phase"] == "active"
        rev = store.quarantine(generation)
        rev = store.unbind(rev, "p1")
        return await sp.handle_command("CONSOLE_CLEAR_SCOPED_POOL", {"expected_generation": rev})

    result = asyncio.run(run())
    assert result["status"] == "SUCCESS"
    assert result["scoped"]["pool_tenant"] == "" and result["scoped"]["phase"] == "quarantined"
    assert sp._dpa_cfg.effective()["enabled"] is False


def test_initial_shared_pool_retires_legacy_global_password(monkeypatch, tmp_path):
    """Switching to scoped mode cannot reuse the old console-wide password."""
    sp = _make_spoke(monkeypatch, tmp_path)
    ok, _ = sp._dpa_cfg.update({"enabled": True, "password": "global-password",
                                 "vault_credential": {"bucket": "__admin__", "name": "old"}})
    assert ok
    monkeypatch.setattr(sp, "_ensure_dpa_task", lambda: None)

    async def apply():
        return None

    monkeypatch.setattr(sp, "_dpa_apply_locked", apply)

    async def run():
        body = {"expected_generation": None, "tenant_id": "shared",
                "vault_credential": {"bucket": "__admin__", "name": "pool"}}
        denied = await sp.handle_command("CONSOLE_CONFIGURE_SCOPED_POOL", {**body, "password": "global-password"})
        assert denied["status"] == "ERROR" and sp._dpa_scoped_state() is None
        return await sp.handle_command("CONSOLE_CONFIGURE_SCOPED_POOL", {**body, "password": "fresh-password"})

    result = asyncio.run(run())
    assert result["status"] == "SUCCESS"
    assert result["scoped"]["phase"] == "active" and result["scoped"]["bindings"] == {}
    assert sp._dpa_cfg.effective()["password_hash"] == ""
    with pytest.raises(dpa_scoped.ScopedDpaError, match="not previously used"):
        sp._dpa_scope_store.validate_binding("p1", "hardware", "tenant",
            {"bucket": "tenant", "name": "dpa"}, "global-password")


def test_initial_shared_pool_enables_scoped_dpa_without_port_bindings(monkeypatch, tmp_path):
    """The first pool password enables scoped DPA even before a tenant is bound."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(sp, "_ensure_dpa_task", lambda: None)

    async def apply():
        return None

    monkeypatch.setattr(sp, "_dpa_apply_locked", apply)
    result = asyncio.run(sp.handle_command("CONSOLE_CONFIGURE_SCOPED_POOL", {
        "expected_generation": None, "tenant_id": "shared",
        "vault_credential": {"bucket": "__admin__", "name": "pool"}, "password": "pool-password",
    }))
    assert result["status"] == "SUCCESS"
    assert sp._dpa_cfg.effective()["enabled"] is True
    assert result["scoped"]["bindings"] == {}


def test_scoped_dpa_binds_ports_to_distinct_tenant_passwords(monkeypatch, tmp_path):
    """Only each port's tenant password works; global credentials never apply."""
    sp = _make_spoke(monkeypatch, tmp_path)
    ports = [{"port_id": f"p{i}", "device": f"/dev/ttyUSB{i}", "kind": "usb",
              "vid": "1234", "pid": "abcd", "serial": f"s{i}", "location": f"1-{i}"}
             for i in (1, 2)]
    monkeypatch.setattr(cs, "enumerate_ports", lambda: ports)
    sp.store.update("p1", tenant_id="tenant-a")
    base = _free_base()

    async def run():
        try:
            result = await sp.handle_command("CONSOLE_BIND_SCOPED_DPA", {
                "expected_generation": None, "port_id": "p1", "tenant_id": "tenant-a",
                "vault_credential": {"bucket": "tenant-a", "name": "dpa"},
                "password": "password-a", "config": {"ssh_bind": "127.0.0.1", "ssh_base": base},
            })
            assert result["status"] == "SUCCESS", result
            assigned = await sp.handle_command("CONSOLE_SET_TENANT", {
                "port_id": "p2", "tenant_id": "tenant-b", "expected_owner_revision": ""})
            assert assigned["status"] == "SUCCESS"
            old_conn = await asyncssh.connect("127.0.0.1", sp._dpa_ssh.assignment("p1"),
                                              known_hosts=None, username="dpa", password="password-a")
            old_proc = await old_conn.create_process(term_type="xterm", encoding=None)
            assert b"DPA connected" in await asyncio.wait_for(old_proc.stdout.read(4096), 5)
            stale = await sp.handle_command("CONSOLE_BIND_SCOPED_DPA", {
                "expected_generation": 0, "port_id": "p2", "tenant_id": "tenant-b",
            })
            assert stale["status"] == "ERROR"
            duplicate = await sp.handle_command("CONSOLE_BIND_SCOPED_DPA", {
                "expected_generation": result["scoped"]["generation"], "port_id": "p2",
                "tenant_id": "tenant-b", "vault_credential": {"bucket": "tenant-b", "name": "dpa"},
                "password": "password-a",
            })
            assert duplicate["status"] == "ERROR"
            assert sp._dpa_scoped_state()["phase"] == "active" and not old_conn.is_closed()
            result = await sp.handle_command("CONSOLE_BIND_SCOPED_DPA", {
                "expected_generation": result["scoped"]["generation"], "port_id": "p2",
                "tenant_id": "tenant-b", "vault_credential": {"bucket": "tenant-b", "name": "dpa"},
                "password": "password-b",
            })
            assert result["status"] == "SUCCESS", result
            await asyncio.wait_for(old_conn.wait_closed(), 5)
            assert result["runtime"]["telnet_listeners"] == 0
            generation = result["scoped"]["generation"]
            updates = await asyncio.gather(*[
                sp.handle_command("CONSOLE_BIND_SCOPED_DPA", {
                    "expected_generation": generation, "port_id": pid, "tenant_id": tenant,
                    "vault_credential": {"bucket": tenant, "name": "dpa"}, "password": password,
                })
                for pid, tenant, password in (("p1", "tenant-a", "password-a"),
                                               ("p2", "tenant-b", "password-b"))
            ])
            assert sorted(update["status"] for update in updates) == ["ERROR", "SUCCESS"]
            result = next(update for update in updates if update["status"] == "SUCCESS")
            for pid, password, wrong in (("p1", "password-a", "password-b"),
                                         ("p2", "password-b", "password-a")):
                tcp = sp._dpa_ssh.assignment(pid)
                assert tcp
                with pytest.raises(asyncssh.PermissionDenied):
                    await asyncssh.connect("127.0.0.1", tcp, known_hosts=None,
                                           username="dpa", password=wrong)
                conn = await asyncssh.connect("127.0.0.1", tcp, known_hosts=None,
                                              username="dpa", password=password)
                conn.close()
            rejected = await sp.handle_command("CONSOLE_SET_DPA", {"enabled": True})
            assert rejected["status"] == "ERROR"
            assert (await sp.handle_command("CONSOLE_SET_TENANT", {
                "port_id": "p1", "tenant_id": "tenant-b",
                "expected_owner_revision": sp._owner_revision("p1")}))["status"] == "ERROR"
            conn = await asyncssh.connect("127.0.0.1", sp._dpa_ssh.assignment("p1"),
                                          known_hosts=None, username="dpa", password="password-a")
            proc = await conn.create_process(term_type="xterm", encoding=None)
            assert b"DPA connected" in await asyncio.wait_for(proc.stdout.read(4096), 5)
            ports[0]["location"] = "different-location"
            proc.stdin.write(b"should-not-reach-device")
            await asyncio.wait_for(proc.stdout.read(), 5)
            assert not sp.sessions.has_user_sessions("p1")
            conn.close()
            removed = await sp.handle_command("CONSOLE_UNBIND_SCOPED_DPA", {
                "expected_generation": result["scoped"]["generation"], "port_id": "p1",
            })
            assert removed["status"] == "SUCCESS"
            assigned = await sp.handle_command("CONSOLE_SET_TENANT", {
                "port_id": "p1", "tenant_id": "tenant-b",
                "expected_owner_revision": sp._owner_revision("p1")})
            assert assigned["status"] == "ERROR"
            rebound = await sp.handle_command("CONSOLE_BIND_SCOPED_DPA", {
                "expected_generation": removed["scoped"]["generation"], "port_id": "p1",
                "tenant_id": "tenant-a", "vault_credential": {"bucket": "tenant-a", "name": "dpa"},
                "password": "new-password-a",
            })
            assert rebound["status"] == "SUCCESS"
            assert "password-a" not in str(result) and "password-b" not in str(result)
        finally:
            if sp._dpa_task:
                sp._dpa_task.cancel()
            if sp._dpa_ssh:
                await sp._dpa_ssh.stop()
            await sp._close_dpa_clients()

    asyncio.run(run())


def test_scoped_revoke_fences_a_timed_out_initial_bind(monkeypatch, tmp_path):
    """A late first bind cannot resurrect an owner after revocation."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(cs, "enumerate_ports", lambda: [{
        "port_id": "p1", "device": "/dev/ttyUSB0", "kind": "usb", "vid": "1234",
        "pid": "abcd", "serial": "s1", "location": "1-1",
    }])
    sp.store.update("p1", tenant_id="tenant-a")

    async def run():
        revoked = await sp.handle_command("CONSOLE_REVOKE_SCOPED_DPA", {
            "expected_generation": None, "tenants": ["tenant-a"],
        })
        assert revoked["status"] == "SUCCESS"
        assert revoked["scoped"]["phase"] == "quarantined"
        late = await sp.handle_command("CONSOLE_BIND_SCOPED_DPA", {
            "expected_generation": None, "port_id": "p1", "tenant_id": "tenant-a",
            "vault_credential": {"bucket": "tenant-a", "name": "dpa"}, "password": "password-a",
        })
        assert late["status"] == "ERROR"
        assert sp._dpa_scope_store.snapshot()["bindings"] == {}

    asyncio.run(run())


def test_scoped_unbind_waits_for_inflight_serial_output(monkeypatch, tmp_path):
    """Unbind acknowledges only after a previously dequeued write has finished."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(cs, "enumerate_ports", lambda: [{
        "port_id": "p1", "device": "/dev/ttyUSB0", "kind": "usb", "vid": "1234",
        "pid": "abcd", "serial": "s1", "location": "1-1",
    }])
    sp.store.update("p1", tenant_id="tenant-a")
    started, release = threading.Event(), threading.Event()

    async def run():
        try:
            result = await sp.handle_command("CONSOLE_BIND_SCOPED_DPA", {
                "expected_generation": None, "port_id": "p1", "tenant_id": "tenant-a",
                "vault_credential": {"bucket": "tenant-a", "name": "dpa"}, "password": "password-a",
                "config": {"ssh_bind": "127.0.0.1", "ssh_base": _free_base()},
            })
            assert result["status"] == "SUCCESS"
            conn = await asyncssh.connect("127.0.0.1", sp._dpa_ssh.assignment("p1"),
                                          known_hosts=None, username="dpa", password="password-a")
            proc = await conn.create_process(term_type="xterm", encoding=None)
            assert b"DPA connected" in await asyncio.wait_for(proc.stdout.read(4096), 5)
            channel = sp.sessions.channel("p1")
            original_write = channel.ser.write
            fenced = asyncio.Event()
            original_fence = channel.fence_output

            def blocked_write(data):
                started.set()
                assert release.wait(5)
                original_write(data)

            def mark_fenced():
                original_fence()
                fenced.set()

            monkeypatch.setattr(channel.ser, "write", blocked_write)
            monkeypatch.setattr(channel, "fence_output", mark_fenced)
            proc.stdin.write(b"pending")
            assert await asyncio.to_thread(started.wait, 3)
            task = asyncio.create_task(sp.handle_command("CONSOLE_UNBIND_SCOPED_DPA", {
                "expected_generation": result["scoped"]["generation"], "port_id": "p1",
            }))
            await asyncio.wait_for(fenced.wait(), 3)
            assert not task.done()
            release.set()
            assert (await asyncio.wait_for(task, 5))["status"] == "SUCCESS"
            conn.close()
        finally:
            release.set()
            if sp._dpa_task:
                sp._dpa_task.cancel()
            if sp._dpa_ssh:
                await sp._dpa_ssh.stop()
            await sp._close_dpa_clients()

    asyncio.run(run())


def test_scoped_quarantine_directory_fsync_failure_closes_legacy(monkeypatch, tmp_path):
    """A renamed quarantine state cannot leave prior legacy listeners active."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(cs, "enumerate_ports", lambda: [{
        "port_id": "p1", "device": "/dev/ttyUSB0", "kind": "usb", "vid": "1234",
        "pid": "abcd", "serial": "s1", "location": "1-1",
    }])
    sp.store.update("p1", tenant_id="tenant-a")
    base = _free_base()

    async def run():
        try:
            enabled = await sp.handle_command("CONSOLE_SET_DPA", {
                "enabled": True, "ssh_bind": "127.0.0.1", "ssh_base": base,
                "password": "old-password", "vault_credential": {"bucket": "site", "name": "dpa"},
            })
            assert enabled["status"] == "SUCCESS"
            conn = await asyncssh.connect("127.0.0.1", base, known_hosts=None,
                                          username="dpa", password="old-password")
            original_fsync = os.fsync

            def fail_directory(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("directory sync failed")
                return original_fsync(fd)

            monkeypatch.setattr(dpa_scoped.os, "fsync", fail_directory)
            result = await sp.handle_command("CONSOLE_BIND_SCOPED_DPA", {
                "expected_generation": None, "port_id": "p1", "tenant_id": "tenant-a",
                "vault_credential": {"bucket": "tenant-a", "name": "dpa"}, "password": "new-password",
            })
            assert result["status"] == "ERROR"
            await asyncio.wait_for(conn.wait_closed(), 5)
            assert sp._dpa_scope_store.snapshot()["phase"] == "quarantined"
            assert sp._dpa_ssh is None and sp._dpa is None
        finally:
            if sp._dpa_task:
                sp._dpa_task.cancel()
            await sp._close_dpa_clients()

    asyncio.run(run())


def test_scoped_dpa_restart_and_missing_state_fail_closed(monkeypatch, tmp_path):
    """Restart restores scoped auth; a lost authorization file never revives legacy DPA."""
    sp = _make_spoke(monkeypatch, tmp_path)
    ports = [{"port_id": "p1", "device": "/dev/ttyUSB0", "kind": "usb", "vid": "1234",
              "pid": "abcd", "serial": "s1", "location": "1-1"}]
    monkeypatch.setattr(cs, "enumerate_ports", lambda: ports)
    sp.store.update("p1", tenant_id="tenant-a")
    base = _free_base()

    async def run():
        result = await sp.handle_command("CONSOLE_BIND_SCOPED_DPA", {
            "expected_generation": None, "port_id": "p1", "tenant_id": "tenant-a",
            "vault_credential": {"bucket": "tenant-a", "name": "dpa"},
            "password": "password-a", "config": {"ssh_bind": "127.0.0.1", "ssh_base": base},
        })
        assert result["status"] == "SUCCESS"
        if sp._dpa_task:
            sp._dpa_task.cancel()
        await sp._dpa_ssh.stop()
        await sp._close_dpa_clients()

        restarted = _make_spoke(monkeypatch, tmp_path)
        monkeypatch.setattr(cs, "enumerate_ports", lambda: ports)
        restarted._dpa_cfg._role.update(enabled=True, telnet_enabled=True, telnet_bind="0.0.0.0")
        await restarted._enumerate_ports()
        await restarted._dpa_apply()
        assert restarted._dpa is None
        conn = await asyncssh.connect("127.0.0.1", base, known_hosts=None,
                                      username="dpa", password="password-a")
        conn.close()
        await restarted._dpa_ssh.stop()
        await restarted._close_dpa_clients()

        (tmp_path / "dpa-scoped.json").unlink()
        missing = _make_spoke(monkeypatch, tmp_path)
        await missing._dpa_apply()
        assert missing._dpa is None and missing._dpa_ssh is None

    asyncio.run(run())


def test_scoped_disable_stays_off_if_general_config_is_corrupt(monkeypatch, tmp_path):
    """A disabled scoped server cannot restart through legacy role settings."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(cs, "enumerate_ports", lambda: [{
        "port_id": "p1", "device": "/dev/ttyUSB0", "kind": "usb", "vid": "1234",
        "pid": "abcd", "serial": "s1", "location": "1-1",
    }])
    sp.store.update("p1", tenant_id="tenant-a")

    async def run():
        result = await sp.handle_command("CONSOLE_BIND_SCOPED_DPA", {
            "expected_generation": None, "port_id": "p1", "tenant_id": "tenant-a",
            "vault_credential": {"bucket": "tenant-a", "name": "dpa"},
            "password": "password-a", "config": {"ssh_bind": "127.0.0.1", "ssh_base": _free_base()},
        })
        assert result["status"] == "SUCCESS"
        result = await sp.handle_command("CONSOLE_SET_DPA", {"enabled": False})
        assert result["status"] == "SUCCESS" and result["scoped"]["phase"] == "quarantined"
        if sp._dpa_task:
            sp._dpa_task.cancel()
        (tmp_path / "dpa.json").write_text("corrupt")
        restarted = _make_spoke(monkeypatch, tmp_path)
        restarted._dpa_cfg._role.update(enabled=True, telnet_enabled=True, telnet_bind="0.0.0.0")
        await restarted._dpa_apply()
        assert restarted._dpa is None and restarted._dpa_ssh is None

    asyncio.run(run())


def test_disable_closes_sessions_from_before_and_after_reconfiguration(monkeypatch, tmp_path):
    """Disabling DPA revokes live SSH and Telnet sessions, including old managers."""
    sp = _make_spoke(monkeypatch, tmp_path)
    for _ in range(50):
        ssh_base = _free_base()
        telnet_base = ssh_base + 512 if ssh_base <= 64823 else ssh_base - 512
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", telnet_base))
            except OSError:
                continue
        break
    else:
        pytest.skip("no distinct DPA port ranges")

    async def run():
        conn = idle_conn = writer = raw_writer = None
        try:
            result = await sp.handle_command("CONSOLE_SET_DPA", {
                "enabled": True, "ssh_enabled": True, "telnet_enabled": True,
                "ssh_bind": "127.0.0.1", "ssh_base": ssh_base,
                "telnet_bind": "127.0.0.1", "telnet_base": telnet_base,
                "advertise_host": "localhost", "password": "s3cret-pass",
                "vault_credential": {"bucket": "site", "name": "dpa"},
            })
            assert result["status"] == "SUCCESS", result
            conn = await asyncssh.connect("127.0.0.1", ssh_base, known_hosts=None,
                                          username="dpa", password="s3cret-pass")
            process = await conn.create_process(term_type="xterm", encoding=None)
            assert b"DPA connected" in await asyncio.wait_for(process.stdout.readuntil(b"***\r\n"), 5)
            idle_conn = await asyncssh.connect("127.0.0.1", ssh_base, known_hosts=None,
                                               username="dpa", password="s3cret-pass")
            raw_reader, raw_writer = await asyncio.open_connection("127.0.0.1", ssh_base)
            assert (await asyncio.wait_for(raw_reader.readline(), 5)).startswith(b"SSH-")

            result = await sp.handle_command("CONSOLE_SET_DPA", {"advertise_host": "127.0.0.1"})
            assert result["status"] == "SUCCESS", result
            assert process.exit_status is None
            reader, writer = await asyncio.open_connection("127.0.0.1", telnet_base)
            assert b"DPA connected" in await asyncio.wait_for(reader.readuntil(b"***\r\n"), 5)
            assert sp.sessions.has_user_sessions("p1")

            result = await sp.handle_command("CONSOLE_SET_DPA", {"enabled": False})
            assert result["status"] == "SUCCESS", result
            await asyncio.wait_for(process.stdout.read(), 5)
            await asyncio.wait_for(reader.read(), 5)
            await asyncio.wait_for(raw_reader.read(), 5)
            assert not sp.sessions.has_user_sessions("p1")
            await asyncio.wait_for(idle_conn.wait_closed(), 5)
            with pytest.raises((asyncssh.Error, OSError)):
                await idle_conn.create_process(term_type="xterm", encoding=None)
            assert not sp.sessions.has_user_sessions("p1")
        finally:
            if conn is not None:
                conn.close()
            if idle_conn is not None:
                idle_conn.close()
            if writer is not None:
                writer.close()
                await writer.wait_closed()
            if raw_writer is not None:
                raw_writer.close()
                await raw_writer.wait_closed()
            if sp._dpa_task:
                sp._dpa_task.cancel()
            for manager in (sp._dpa, sp._dpa_ssh):
                if manager is not None:
                    await manager.stop()

    asyncio.run(run())


def test_disable_is_not_overtaken_by_concurrent_enable(monkeypatch, tmp_path):
    """A later enable cannot change the config before an earlier disable applies."""
    sp = _make_spoke(monkeypatch, tmp_path)
    ok, error = sp._dpa_cfg.update({
        "enabled": True, "password": "s3cret-pass",
        "vault_credential": {"bucket": "site", "name": "dpa"},
    })
    assert ok, error

    async def immediate_thread(fn, *args, **kwargs):
        return fn(*args, **kwargs)

    monkeypatch.setattr(cs.asyncio, "to_thread", immediate_thread)
    monkeypatch.setattr(sp, "_ensure_dpa_task", lambda: None)

    async def run():
        applying = asyncio.Event()
        release = asyncio.Event()
        first = True

        async def apply():
            nonlocal first
            if first:
                first = False
                applying.set()
                await release.wait()

        monkeypatch.setattr(sp, "_dpa_apply_locked", apply)
        disabling = asyncio.create_task(sp.handle_command("CONSOLE_SET_DPA", {"enabled": False}))
        enabling = None
        try:
            await asyncio.wait_for(applying.wait(), 5)
            enabling = asyncio.create_task(sp.handle_command("CONSOLE_SET_DPA", {"enabled": True}))
            await asyncio.sleep(0)
            assert not sp._dpa_cfg.effective()["enabled"]
            release.set()
            disabled = await asyncio.wait_for(disabling, 5)
            enabled = await asyncio.wait_for(enabling, 5)
            assert disabled["status"] == "SUCCESS" and not disabled["config"]["enabled"]
            assert enabled["status"] == "SUCCESS" and enabled["config"]["enabled"]
        finally:
            release.set()
            tasks = [disabling]
            if enabling is not None:
                tasks.append(enabling)
            await asyncio.gather(*tasks, return_exceptions=True)

    asyncio.run(run())


def test_cancelled_update_finishes_before_the_next_update(monkeypatch, tmp_path):
    """Caller cancellation must not release the update lock while a write continues."""
    sp = _make_spoke(monkeypatch, tmp_path)
    ok, error = sp._dpa_cfg.update({
        "enabled": True, "password": "s3cret-pass",
        "vault_credential": {"bucket": "site", "name": "dpa"},
    })
    assert ok, error
    monkeypatch.setattr(sp, "_ensure_dpa_task", lambda: None)

    async def run():
        entered = asyncio.Event()
        release = asyncio.Event()
        applied = []
        writes = []

        async def thread(fn, *args, **kwargs):
            writes.append(args[0]["enabled"])
            if len(writes) == 1:
                entered.set()
                await release.wait()
            return fn(*args, **kwargs)

        async def apply():
            applied.append(sp._dpa_cfg.effective()["enabled"])

        monkeypatch.setattr(cs.asyncio, "to_thread", thread)
        monkeypatch.setattr(sp, "_dpa_apply_locked", apply)
        first = asyncio.create_task(sp.handle_command("CONSOLE_SET_DPA", {"enabled": False}))
        await asyncio.wait_for(entered.wait(), 5)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        second = asyncio.create_task(sp.handle_command("CONSOLE_SET_DPA", {"enabled": True}))
        done, _ = await asyncio.wait({second}, timeout=0.05)
        assert not done
        assert writes == [False]
        release.set()
        assert (await asyncio.wait_for(second, 5))["status"] == "SUCCESS"
        assert writes == [False, True]
        assert applied == [False, True]

    asyncio.run(run())


def test_cancelled_disable_still_revokes_a_live_bridge(monkeypatch, tmp_path):
    """A cancelled caller cannot prevent the already-started disable from revoking."""
    sp = _make_spoke(monkeypatch, tmp_path)
    ok, error = sp._dpa_cfg.update({
        "enabled": True, "password": "s3cret-pass",
        "vault_credential": {"bucket": "site", "name": "dpa"},
    })
    assert ok, error
    monkeypatch.setattr(sp, "_ensure_dpa_task", lambda: None)

    async def run():
        entered = asyncio.Event()
        release = asyncio.Event()
        bridge_closed = asyncio.Event()

        async def thread(fn, *args, **kwargs):
            entered.set()
            await release.wait()
            return fn(*args, **kwargs)

        async def bridge():
            try:
                await asyncio.Event().wait()
            finally:
                bridge_closed.set()

        monkeypatch.setattr(cs.asyncio, "to_thread", thread)
        live = asyncio.create_task(bridge())
        sp._dpa_bridges.add(live)
        caller = asyncio.create_task(sp.handle_command("CONSOLE_SET_DPA", {"enabled": False}))
        await asyncio.wait_for(entered.wait(), 5)
        caller.cancel()
        with pytest.raises(asyncio.CancelledError):
            await caller
        release.set()
        await asyncio.wait_for(bridge_closed.wait(), 5)
        await asyncio.wait_for(asyncio.gather(*sp._dpa_updates), 5)
        assert live.cancelled()
        assert not sp._dpa_cfg.effective()["enabled"]
        assert not sp._dpa_revocation_pending

    asyncio.run(run())


def test_disable_reports_connection_close_failure_and_allows_retry(monkeypatch, tmp_path):
    """A failed SSH connection close must not be reported as a successful disable."""
    sp = _make_spoke(monkeypatch, tmp_path)
    ok, error = sp._dpa_cfg.update({
        "enabled": True, "password": "s3cret-pass",
        "vault_credential": {"bucket": "site", "name": "dpa"},
    })
    assert ok, error

    class BrokenConnection:
        def close(self):
            raise OSError("close failed")

    conn = BrokenConnection()
    sp._dpa_connections.add(conn)

    async def run():
        result = await sp.handle_command("CONSOLE_SET_DPA", {"enabled": False})
        assert result["status"] == "ERROR"
        assert not sp._dpa_cfg.effective()["enabled"]
        sp._dpa_connections.remove(conn)
        assert (await sp.handle_command("CONSOLE_SET_DPA", {"enabled": False}))["status"] == "SUCCESS"

    asyncio.run(run())


def test_disable_reports_unconfirmed_connection_close(monkeypatch, tmp_path):
    """A connection that never closes is reported rather than blocking indefinitely."""
    sp = _make_spoke(monkeypatch, tmp_path)
    monkeypatch.setattr(cs, "_DPA_SHUTDOWN_TIMEOUT", 0.01)

    class HangingConnection:
        def close(self):
            pass

        async def wait_closed(self):
            await asyncio.Event().wait()

    sp._dpa_connections.add(HangingConnection())

    async def run():
        result = await asyncio.wait_for(
            sp.handle_command("CONSOLE_SET_DPA", {"enabled": False}), 5)
        assert result["status"] == "ERROR"

    asyncio.run(run())


def test_enable_does_not_bypass_failed_revocation(monkeypatch, tmp_path):
    """Re-enabling cannot bypass an unresolved session revocation."""
    sp = _make_spoke(monkeypatch, tmp_path)
    ok, error = sp._dpa_cfg.update({
        "enabled": True, "password": "s3cret-pass",
        "vault_credential": {"bucket": "site", "name": "dpa"},
    })
    assert ok, error

    class BrokenConnection:
        def close(self):
            raise OSError("close failed")

    conn = BrokenConnection()
    sp._dpa_connections.add(conn)

    async def run():
        assert (await sp.handle_command("CONSOLE_SET_DPA", {"enabled": False}))["status"] == "ERROR"
        assert (await sp.handle_command("CONSOLE_SET_DPA", {"enabled": True}))["status"] == "ERROR"
        assert sp._dpa_revocation_pending
        assert sp._dpa is None and sp._dpa_ssh is None
        sp._dpa_connections.remove(conn)
        assert (await sp.handle_command("CONSOLE_SET_DPA", {"enabled": False}))["status"] == "SUCCESS"
        assert not sp._dpa_revocation_pending

    asyncio.run(run())


def test_failed_bridge_detach_is_retried_before_enable(monkeypatch, tmp_path):
    """A failed serial detach stays pending until a subsequent attempt succeeds."""
    sp = _make_spoke(monkeypatch, tmp_path)
    calls = []

    def close_session(sid):
        calls.append(sid)
        if len(calls) == 1:
            raise OSError("serial detach failed")

    async def failed_bridge():
        raise cs.DpaCleanupError("dpa-session", lambda sid: None, close_session)

    async def run():
        task = asyncio.create_task(failed_bridge())
        await asyncio.gather(task, return_exceptions=True)
        sp._dpa_bridges.add(task)
        first = await sp.handle_command("CONSOLE_SET_DPA", {"enabled": False})
        assert first["status"] == "ERROR"
        assert sp._dpa_revocation_pending
        second = await sp.handle_command("CONSOLE_SET_DPA", {"enabled": False})
        assert second["status"] == "SUCCESS"
        assert not sp._dpa_revocation_pending
        assert task not in sp._dpa_bridges
        assert calls == ["dpa-session", "dpa-session"]

    asyncio.run(run())
