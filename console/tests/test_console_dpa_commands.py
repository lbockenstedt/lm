"""Spoke-level DPA knob: CONSOLE_SET_DPA / GET_DPA / SET_DPA_PORT and the
``dpa`` descriptor the WebUI renders on each console port row."""
import asyncio
import socket
import sys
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
import dpa_ssh  # noqa: E402
from test_serial_manager import _FakeSerial  # noqa: E402


def _free_base(span=4):
    for _ in range(50):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            base = s.getsockname()[1]
        if 1024 <= base <= 65335:
            return base
    pytest.skip("no usable free port")


def _make_spoke(monkeypatch, tmp_path):
    monkeypatch.setattr(sm, "serial", _FakeSerial)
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
