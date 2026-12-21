"""Unit tests for Direct Port Access (DPA) — the reverse Telnet terminal-server.

Covers the pure port allocator, the Telnet IAC stripping state machine, and the
connection bridge (with fully faked serial session + socket streams, so no
pyserial / real sockets are needed).
"""
import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import dpa  # noqa: E402


# ── allocator ────────────────────────────────────────────────────────────────
def test_allocate_first_port_is_base():
    assert dpa.allocate_port({}, "p1", base=2200, span=200) == 2200


def test_allocate_is_stable_for_known_port():
    assert dpa.allocate_port({"p1": 2205}, "p1", base=2200, span=200) == 2205


def test_allocate_skips_taken_ports():
    existing = {"p1": 2200, "p2": 2201}
    assert dpa.allocate_port(existing, "p3", base=2200, span=200) == 2202


def test_allocate_reuses_lowest_gap():
    existing = {"p1": 2200, "p2": 2202}
    assert dpa.allocate_port(existing, "p3", base=2200, span=200) == 2201


def test_allocate_out_of_window_reassigns():
    # A persisted port outside the current window is treated as unassigned.
    assert dpa.allocate_port({"p1": 9999}, "p1", base=2200, span=10) == 2200


def test_allocate_exhausted_raises():
    existing = {f"p{i}": 2200 + i for i in range(3)}
    try:
        dpa.allocate_port(existing, "new", base=2200, span=3)
        assert False, "expected RuntimeError"
    except RuntimeError:
        pass


# ── telnet IAC stripping ─────────────────────────────────────────────────────
def test_strip_telnet_passthrough():
    clean, state = dpa.strip_telnet(b"hello")
    assert clean == b"hello" and state == 0


def test_strip_telnet_removes_command():
    # IAC DO SGA embedded in data.
    raw = bytes([ord("a"), dpa.IAC, dpa.DO, dpa.OPT_SGA, ord("b")])
    clean, state = dpa.strip_telnet(raw)
    assert clean == b"ab" and state == 0


def test_strip_telnet_escaped_ff_is_data():
    raw = bytes([dpa.IAC, dpa.IAC])  # escaped literal 0xFF
    clean, state = dpa.strip_telnet(raw)
    assert clean == bytes([0xFF]) and state == 0


def test_strip_telnet_subnegotiation_dropped():
    raw = bytes([ord("x"), dpa.IAC, dpa.SB, dpa.OPT_ECHO, 1, 2, dpa.IAC, dpa.SE, ord("y")])
    clean, state = dpa.strip_telnet(raw)
    assert clean == b"xy" and state == 0


def test_strip_telnet_split_across_chunks():
    # IAC arrives at the end of one chunk, the command in the next.
    clean1, state = dpa.strip_telnet(bytes([ord("a"), dpa.IAC]))
    assert clean1 == b"a" and state == 1
    clean2, state = dpa.strip_telnet(bytes([dpa.DO, dpa.OPT_SGA, ord("b")]), state)
    assert clean2 == b"b" and state == 0


# ── connection bridge (faked serial + streams) ───────────────────────────────
class _FakeWriter:
    def __init__(self):
        self.buf = bytearray()
        self.closed = False

    def write(self, data):
        self.buf.extend(data)

    async def drain(self):
        pass

    def close(self):
        self.closed = True

    def get_extra_info(self, _):
        return ("127.0.0.1", 5555)


class _FakeReader:
    """Yields queued client chunks, then EOF (b"")."""
    def __init__(self, chunks):
        self._chunks = list(chunks)

    async def read(self, _n):
        if self._chunks:
            return self._chunks.pop(0)
        return b""


class _FakeSessions:
    """Minimal SessionManager stand-in capturing the DPA session lifecycle."""
    def __init__(self, writable=True):
        self.writable = writable
        self.opened = None
        self.writes = []
        self.closed = []
        self.sinks = {}

    def open(self, sid, port_id, dev, settings, writable):
        self.opened = (sid, port_id, dev, writable)
        return {"writer": self.writable}

    def write(self, sid, data):
        self.writes.append((sid, data))
        return True

    def close(self, sid):
        self.closed.append(sid)


def _make_manager(sessions, reader_chunks):
    sinks = {}

    def register_sink(sid, cb):
        sinks[sid] = cb

    def unregister_sink(sid):
        sinks.pop(sid, None)

    class _Store:
        def settings(self, pid):
            return {}

        def all_items(self):
            return {}

        def update(self, *a, **k):
            pass

    mgr = dpa.DpaManager(
        store=_Store(),
        enumerate_ports=lambda: [{"port_id": "p1"}],
        open_session=sessions.open,
        write_session=sessions.write,
        close_session=sessions.close,
        register_sink=register_sink,
        unregister_sink=unregister_sink,
        port_device=lambda pid: "/dev/ttyUSB0",
        port_name=lambda pid: "TESTSW",
    )
    mgr._loop = asyncio.get_event_loop()
    return mgr, sinks


def test_bridge_client_to_serial_and_serial_to_client():
    async def run():
        sessions = _FakeSessions(writable=True)
        # client types "conf" then closes; serial echoes back "OK".
        reader = _FakeReader([b"conf"])
        writer = _FakeWriter()
        mgr, sinks = _make_manager(sessions, reader)

        async def feed_serial():
            # wait for the sink to be registered, push device bytes, then EOF.
            for _ in range(50):
                if sinks:
                    break
                await asyncio.sleep(0.001)
            sid = next(iter(sinks))
            sinks[sid](b"OK")
            await asyncio.sleep(0.01)
            if sid in sinks:
                sinks[sid](b"")  # serial EOF ends the bridge (if client hasn't already)

        await asyncio.gather(mgr.bridge(reader, writer, "p1"), feed_serial())

        # client bytes were written to serial
        assert (sessions.opened[0], b"conf") in sessions.writes
        # device bytes reached the client, and the session was cleaned up
        assert b"OK" in bytes(writer.buf)
        assert sessions.closed == [sessions.opened[0]]
        assert writer.closed

    asyncio.new_event_loop().run_until_complete(run())


@pytest.mark.parametrize("cancel", [False, True])
def test_bridge_closes_session_when_opened_identity_is_unverified(cancel):
    """Unverified or interrupted serial opens never attach a client."""
    async def run():
        sessions = _FakeSessions()
        writer = _FakeWriter()
        manager, sinks = _make_manager(sessions, [])
        entered = asyncio.Event()

        async def verify(_sid, _port):
            entered.set()
            if cancel:
                await asyncio.Future()
            return False

        manager.validate_opened = verify
        task = asyncio.create_task(manager.bridge(_FakeReader([b"secret"]), writer, "p1"))
        await entered.wait()
        if cancel:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            await task
        assert sessions.closed == [sessions.opened[0]]
        assert not sessions.writes and not sinks and writer.closed

    asyncio.run(run())


def test_bridge_readonly_client_cannot_write():
    async def run():
        sessions = _FakeSessions(writable=False)  # another session holds the writer
        reader = _FakeReader([b"hax"])
        writer = _FakeWriter()
        mgr, sinks = _make_manager(sessions, reader)

        async def feed_serial():
            for _ in range(50):
                if sinks:
                    break
                await asyncio.sleep(0.001)
            sid = next(iter(sinks))
            sinks[sid](b"")

        await asyncio.gather(mgr.bridge(reader, writer, "p1"), feed_serial())
        assert sessions.writes == []  # read-only: client input dropped
        assert b"read-only" in bytes(writer.buf)

    asyncio.new_event_loop().run_until_complete(run())


@pytest.mark.parametrize("direction", ["client", "serial"])
def test_bridge_stops_both_directions_when_binding_changes(direction):
    """No bytes cross a bridge once its hardware or tenant binding is invalid."""
    async def run():
        sessions = _FakeSessions()
        mgr, sinks = _make_manager(sessions, [])
        incoming = asyncio.Queue()
        authorized = True

        class Reader:
            async def read(self, size):
                return await incoming.get()

        async def validate(port_id):
            return "/dev/ttyUSB0" if authorized else None

        mgr.validate_session = validate
        writer = _FakeWriter()
        task = asyncio.create_task(mgr.bridge(Reader(), writer, "p1", telnet=False))
        for _ in range(100):
            if sinks:
                break
            await asyncio.sleep(0.001)
        assert sinks
        authorized = False
        if direction == "client":
            await incoming.put(b"blocked-client")
        else:
            next(iter(sinks.values()))(b"blocked-serial")
        await asyncio.wait_for(task, 5)
        assert not sessions.writes
        assert b"blocked-serial" not in writer.buf
        assert sessions.closed and writer.closed

    asyncio.run(run())


def test_bridge_cancellation_during_banner_releases_session():
    """Cancellation during the first drain must release the serial session."""
    async def run():
        sessions = _FakeSessions()
        mgr, sinks = _make_manager(sessions, [])
        draining = asyncio.Event()

        class BlockingWriter(_FakeWriter):
            async def drain(self):
                draining.set()
                await asyncio.Event().wait()

        writer = BlockingWriter()
        task = asyncio.create_task(mgr.bridge(_FakeReader([]), writer, "p1"))
        await asyncio.wait_for(draining.wait(), 5)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        assert sessions.closed == [sessions.opened[0]]
        assert not sinks
        assert writer.closed

    asyncio.run(run())


def test_bridge_cleanup_failure_remains_visible_to_shutdown():
    """Failed serial cleanup must remain visible to later disable attempts."""
    async def run():
        sessions = _FakeSessions()
        mgr, _ = _make_manager(sessions, [])

        def fail_close(_sid):
            raise OSError("serial detach failed")

        mgr.close_session = fail_close
        task = asyncio.create_task(mgr.bridge(_FakeReader([]), _FakeWriter(), "p1"))
        await asyncio.gather(task, return_exceptions=True)
        assert task in mgr._active_bridges
        assert isinstance(task.exception(), dpa.DpaCleanupError)
        assert isinstance(task.exception().__cause__, OSError)

    asyncio.run(run())


def test_bridge_cleanup_failure_can_be_retried():
    """A transient detach failure can be retried using the original session id."""
    async def run():
        sessions = _FakeSessions()
        mgr, _ = _make_manager(sessions, [])
        attempts = 0

        def close_once_fails(sid):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise OSError("serial detach failed")
            sessions.close(sid)

        mgr.close_session = close_once_fails
        task = asyncio.create_task(mgr.bridge(_FakeReader([]), _FakeWriter(), "p1"))
        await asyncio.gather(task, return_exceptions=True)
        error = task.exception()
        assert isinstance(error, dpa.DpaCleanupError)
        error.retry()
        assert sessions.closed == [sessions.opened[0]]

    asyncio.run(run())


def test_stopped_manager_rejects_late_telnet_client():
    """A connection accepted before shutdown cannot attach after shutdown starts."""
    async def run():
        sessions = _FakeSessions()
        mgr, _ = _make_manager(sessions, [])
        writer = _FakeWriter()
        assert mgr._peer_allowed(writer)
        mgr.begin_stop()
        await mgr._on_client(_FakeReader([]), writer, "p1")
        assert writer.closed
        assert sessions.opened is None

    asyncio.run(run())


def test_bridge_no_device_refuses():
    async def run():
        sessions = _FakeSessions()
        mgr, _ = _make_manager(sessions, _FakeReader([]))
        mgr.port_device = lambda pid: None  # device vanished
        writer = _FakeWriter()
        await mgr.bridge(_FakeReader([]), writer, "p1")
        assert sessions.opened is None
        assert writer.closed and b"not available" in bytes(writer.buf)

    asyncio.new_event_loop().run_until_complete(run())


# ── source allow-list (CIDR, not string prefix) ──────────────────────────────
def test_allow_list_is_cidr_not_string_prefix():
    nets = dpa.parse_allow("10.1.0.0/16, 192.168.5.7")
    assert dpa.ip_allowed("10.1.2.3", nets)
    assert dpa.ip_allowed("192.168.5.7", nets)
    # The old startswith() check let "10.1" admit 10.100.x.x.
    assert not dpa.ip_allowed("10.100.2.3", nets)
    assert not dpa.ip_allowed("192.168.5.70", nets)


def test_allow_list_empty_allows_all_and_bad_entries_dropped():
    assert dpa.ip_allowed("8.8.8.8", [])
    assert [str(n) for n in dpa.parse_allow(["nope", "10.0.0.1"])] == ["10.0.0.1/32"]


def test_allow_list_ipv4_mapped_and_garbage_peer():
    nets = dpa.parse_allow(["127.0.0.1"])
    assert dpa.ip_allowed("::ffff:127.0.0.1", nets)
    assert not dpa.ip_allowed("", nets)


# ── per-port override ────────────────────────────────────────────────────────
class _DictStore:
    def __init__(self, data=None):
        self.data = data or {}

    def all_items(self):
        return dict(self.data)

    def settings(self, pid):
        return {}

    def update(self, pid, **kw):
        self.data.setdefault(pid, {}).update(kw)


def _mgr(store, **kw):
    return dpa.DpaManager(
        store=store, enumerate_ports=lambda: [], open_session=None, write_session=None,
        close_session=None, register_sink=None, unregister_sink=None,
        port_device=lambda pid: None, port_name=lambda pid: pid, **kw)


def test_override_wins_and_auto_ports_avoid_it():
    store = _DictStore({"p1": {"dpa_ssh_port_override": 3001}, "p2": {}})
    m = _mgr(store, proto="ssh", store_key="dpa_ssh_port", base=3001, span=10)
    assert m.desired_port("p1") == 3001
    assert m.desired_port("p2") == 3002  # 3001 is pinned by p1


def test_override_displaces_stale_auto_assignment():
    store = _DictStore({"p1": {"dpa_ssh_port": 3001}, "p2": {"dpa_ssh_port_override": 3001}})
    m = _mgr(store, proto="ssh", store_key="dpa_ssh_port", base=3001, span=10)
    assert m.desired_port("p2") == 3001
    assert m.desired_port("p1") == 3002


def test_validate_override():
    store = _DictStore({"p2": {"dpa_ssh_port_override": 4000}})
    m = _mgr(store, proto="ssh", store_key="dpa_ssh_port")
    assert m.validate_override("p1", 80)
    assert m.validate_override("p1", 4000)          # pinned to p2
    assert m.validate_override("p1", 4001) is None
    assert m.validate_override("p2", 4000) is None  # re-pinning own port is fine


def test_reconcile_rebinds_on_override_and_back_on_clear():
    async def run():
        store = _DictStore({"p1": {}})
        m = _mgr(store, proto="telnet", bind="127.0.0.1", base=0, span=1)
        bound = []

        class _Srv:
            def close(self):
                pass

            async def wait_closed(self):
                pass

        async def listen(pid, host, port):
            bound.append(port)
            return _Srv()

        m.listen = listen
        m.enumerate_ports = lambda: [{"port_id": "p1"}]
        m.base, m.span = 5000, 5
        await m.reconcile()
        assert m.assignment("p1") == 5000
        store.data["p1"]["dpa_port_override"] = 6000
        await m.reconcile()
        assert m.assignment("p1") == 6000
        store.data["p1"]["dpa_port_override"] = None
        await m.reconcile()
        assert m.assignment("p1") == 5000
        assert bound == [5000, 6000, 5000]

    asyncio.new_event_loop().run_until_complete(run())


# ── raw (ssh) bridge mode ────────────────────────────────────────────────────
def test_bridge_raw_mode_skips_telnet_negotiation_and_stripping():
    async def run():
        sessions = _FakeSessions(writable=True)
        payload = bytes([dpa.IAC, dpa.DO, 1, ord("x")])  # must pass through untouched
        reader = _FakeReader([payload])
        writer = _FakeWriter()
        mgr, sinks = _make_manager(sessions, reader)
        mgr.proto = "ssh"

        async def feed_serial():
            for _ in range(50):
                if sinks:
                    break
                await asyncio.sleep(0.001)
            await asyncio.sleep(0.01)
            sid = next(iter(sinks), None)
            if sid:
                sinks[sid](b"")

        await asyncio.gather(mgr.bridge(reader, writer, "p1"), feed_serial())
        assert (sessions.opened[0], payload) in sessions.writes
        assert not bytes(writer.buf).startswith(dpa.TELNET_INIT)

    asyncio.new_event_loop().run_until_complete(run())


def test_bridge_wires_break_handler():
    async def run():
        sessions = _FakeSessions(writable=True)
        breaks = []

        class _BreakReader(_FakeReader):
            def set_break_handler(self, cb):
                cb()  # simulate an SSH ~B arriving

        mgr, _ = _make_manager(sessions, None)
        await mgr.bridge(_BreakReader([]), _FakeWriter(), "p1", telnet=False,
                         on_break=breaks.append)
        assert breaks == [sessions.opened[0]]

    asyncio.new_event_loop().run_until_complete(run())


# ── stop() is final (race: stale reconcile after a CONSOLE_SET_DPA rebuild) ──
def test_stopped_manager_cannot_resurrect_or_leak_listeners():
    async def run():
        store = _DictStore({"p1": {}, "p2": {}})
        m = _mgr(store, proto="telnet", bind="127.0.0.1", base=5000, span=5)
        m.enumerate_ports = lambda: [{"port_id": "p1"}, {"port_id": "p2"}]
        closed, gate = [], asyncio.Event()

        class _Srv:
            def __init__(self, port):
                self.port = port

            def close(self):
                closed.append(self.port)

            async def wait_closed(self):
                pass

        async def listen(pid, host, port):
            if pid == "p2":
                await gate.wait()  # bind still in flight when stop() runs
            return _Srv(port)

        m.listen = listen
        rec = asyncio.ensure_future(m.reconcile())
        await asyncio.sleep(0.01)
        await m.stop()           # rebuild tears this manager down mid-reconcile
        gate.set()
        await rec
        assert m._servers == {}
        assert 5001 in closed    # the late bind was closed, not leaked
        await m.reconcile()      # a stale caller can't bring it back
        assert m._servers == {}

    asyncio.new_event_loop().run_until_complete(run())
