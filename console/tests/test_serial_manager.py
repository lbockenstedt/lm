"""Unit tests for the Console serial layer's pyserial-free logic.

These run without pyserial installed (the module guards its import), covering
stable port_id derivation, baud-detect scoring, and the port settings store.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import serial_manager as m  # noqa: E402


def test_derive_port_id_usb_serial():
    assert m.derive_port_id("/dev/ttyUSB0", serial_number="FTX1") == "usb-FTX1"


def test_derive_port_id_vidpid_location():
    assert m.derive_port_id("/dev/ttyUSB1", vid=0x0403, pid=0x6001, location="1-1.2") == "usb-0403:6001@1-1.2"


def test_derive_port_id_uart_by_path():
    # On-board UARTs key on the fixed device path (stable hardware position).
    assert m.derive_port_id("/dev/ttyAMA0") == "uart-ttyAMA0"


def test_derive_port_id_is_stable_across_calls():
    a = m.derive_port_id("/dev/ttyUSB9", serial_number="ABC")
    b = m.derive_port_id("/dev/ttyUSB3", serial_number="ABC")  # different dev, same adapter
    assert a == b  # id follows the adapter, not the kernel-assigned ttyUSB number


class _FakePortInfo:
    """Minimal stand-in for pyserial's ListPortInfo, only the attrs
    enumerate_ports() reads."""
    def __init__(self, device, vid=None, pid=None, serial_number=None,
                 location=None, manufacturer="", product=""):
        self.device = device
        self.vid = vid
        self.pid = pid
        self.serial_number = serial_number
        self.location = location
        self.manufacturer = manufacturer
        self.product = product
        self.description = ""


class _FakeListPorts:
    def __init__(self, ports):
        self._ports = ports

    def comports(self):
        return self._ports


def test_enumerate_ports_falls_back_to_sysfs_busport_when_location_missing(monkeypatch):
    # A "lame" adapter: no serial#, and this pyserial backend didn't populate
    # location — enumerate_ports must still land on the stable vid:pid@busport
    # form (ConsolePi's by-path) rather than the ttyUSBn-order fallback.
    monkeypatch.setattr(m, "_list_ports", _FakeListPorts(
        [_FakePortInfo("/dev/ttyUSB0", vid=0x1A86, pid=0x7523)]))
    monkeypatch.setattr(m, "_by_id_map", lambda: {})
    monkeypatch.setattr(m, "usb_physical_path", lambda dev: "1-2.3")
    ports = m.enumerate_ports()
    assert ports[0]["port_id"] == "usb-1a86:7523@1-2.3"


def test_enumerate_ports_uses_pyserial_location_over_sysfs_when_present(monkeypatch):
    monkeypatch.setattr(m, "_list_ports", _FakeListPorts(
        [_FakePortInfo("/dev/ttyUSB0", vid=0x1A86, pid=0x7523, location="1-9.9")]))
    monkeypatch.setattr(m, "_by_id_map", lambda: {})
    monkeypatch.setattr(m, "usb_physical_path", lambda dev: "SHOULD-NOT-BE-USED")
    ports = m.enumerate_ports()
    assert ports[0]["port_id"] == "usb-1a86:7523@1-9.9"


def test_score_sample_prefers_printable_with_prompt():
    good = m.score_sample(b"Switch> \r\nlogin: ")
    noise = m.score_sample(bytes([0xFF, 0xFE, 0x00, 0x81, 0x9A]))
    empty = m.score_sample(b"")
    assert good > 1.0  # printable ratio (~1.0) + prompt bonus (0.5)
    assert noise == 0.0
    assert empty == 0.0


def test_port_store_roundtrip(tmp_path):
    store = m.PortStore(path=tmp_path / "ports.json")
    store.update("usb-FTX1", alias="core-sw-1", settings={"baud": 115200})
    # Defaults merge with saved overrides.
    s = store.settings("usb-FTX1")
    assert s["baud"] == 115200 and s["bytesize"] == 8 and s["parity"] == "N"
    assert store.get("usb-FTX1")["alias"] == "core-sw-1"
    # Persisted across instances.
    store2 = m.PortStore(path=tmp_path / "ports.json")
    assert store2.settings("usb-FTX1")["baud"] == 115200
    assert store2.get("usb-FTX1")["alias"] == "core-sw-1"


def test_port_store_partial_settings_update_keeps_others(tmp_path):
    store = m.PortStore(path=tmp_path / "ports.json")
    store.update("p1", settings={"baud": 9600, "flow": "rtscts"})
    store.update("p1", settings={"baud": 38400})  # change only baud
    s = store.settings("p1")
    assert s["baud"] == 38400 and s["flow"] == "rtscts"


def test_port_store_delete_removes_the_record(tmp_path):
    store = m.PortStore(path=tmp_path / "ports.json")
    store.update("p1", alias="x")
    store.delete("p1")
    assert store.get("p1") == {}
    assert "p1" not in store.all_items()


def test_port_store_delete_missing_key_is_a_noop(tmp_path):
    store = m.PortStore(path=tmp_path / "ports.json")
    store.delete("nope")  # must not raise


def test_find_by_identity_matches_on_serial(tmp_path):
    store = m.PortStore(path=tmp_path / "ports.json")
    store.update("old-pid", alias="core-sw",
                 probe={"identity": {"hostname": "core-sw", "serial": "SN123"}})
    found = store.find_by_identity({"serial": "SN123"}, exclude_port_id="new-pid")
    assert found == "old-pid"


def test_find_by_identity_matches_on_mac_when_no_serial(tmp_path):
    store = m.PortStore(path=tmp_path / "ports.json")
    store.update("old-pid", probe={"identity": {"mac": "38:21:C7:BA:E9:35"}})
    # Case-insensitive match.
    found = store.find_by_identity({"mac": "38:21:c7:ba:e9:35"}, exclude_port_id="new-pid")
    assert found == "old-pid"


def test_find_by_identity_skips_ports_still_plugged_in(tmp_path):
    store = m.PortStore(path=tmp_path / "ports.json")
    store.update("pid-1", probe={"identity": {"serial": "SN123"}})
    assert store.find_by_identity({"serial": "SN123"}, exclude_port_id="new-pid",
                                  skip_ports={"pid-1"}) is None
    assert store.find_by_identity({"serial": "SN123"}, exclude_port_id="new-pid",
                                  skip_ports={"other"}) == "pid-1"


def test_find_by_identity_excludes_the_current_port_id(tmp_path):
    store = m.PortStore(path=tmp_path / "ports.json")
    store.update("pid-1", probe={"identity": {"serial": "SN123"}})
    # A port must never "reconcile" against its own record.
    assert store.find_by_identity({"serial": "SN123"}, exclude_port_id="pid-1") is None


def test_find_by_identity_no_match_returns_none(tmp_path):
    store = m.PortStore(path=tmp_path / "ports.json")
    store.update("old-pid", probe={"identity": {"serial": "SN123"}})
    assert store.find_by_identity({"serial": "SN999"}, exclude_port_id="new-pid") is None


def test_find_by_identity_with_no_identifying_fields_returns_none(tmp_path):
    store = m.PortStore(path=tmp_path / "ports.json")
    store.update("old-pid", probe={"identity": {"hostname": "core-sw"}})
    # hostname alone (no serial/mac) isn't trusted as a stable device identity.
    assert store.find_by_identity({"hostname": "core-sw"}, exclude_port_id="new-pid") is None


# ── usb_physical_path (ConsolePi-style "lame adapter" by-path fallback) ──────

def test_usb_physical_path_reads_sysfs_device_symlink(tmp_path, monkeypatch):
    # Simulate .../usb1/1-2/1-2.3/1-2.3:1.0/ttyUSB0 without touching real sysfs.
    fake_real = str(tmp_path / "usb1" / "1-2" / "1-2.3" / "1-2.3:1.0" / "ttyUSB0")
    monkeypatch.setattr(m.os.path, "realpath", lambda p: fake_real)
    assert m.usb_physical_path("/dev/ttyUSB0") == "1-2.3"


def test_usb_physical_path_returns_none_when_sysfs_missing(monkeypatch):
    def _boom(p):
        raise OSError("no such sysfs path")
    monkeypatch.setattr(m.os.path, "realpath", _boom)
    assert m.usb_physical_path("/dev/ttyUSB0") is None


def test_usb_physical_path_no_match_when_path_has_no_busport_segment(monkeypatch):
    monkeypatch.setattr(m.os.path, "realpath", lambda p: "/sys/devices/platform/serial8250/tty/ttyS0")
    assert m.usb_physical_path("/dev/ttyS0") is None


# ── DeviceCache (device-identity-keyed warm cache, independent of port_id) ───

def test_device_cache_remember_and_lookup_by_serial(tmp_path):
    cache = m.DeviceCache(path=tmp_path / "devices.json")
    cache.remember({"serial": "SN123", "hostname": "core-sw"}, port_id="pid-1",
                   alias="Core Switch", tenant_id="t1")
    found = cache.lookup({"serial": "SN123"})
    assert found["port_id"] == "pid-1"
    assert found["alias"] == "Core Switch"
    assert found["tenant_id"] == "t1"


def test_device_cache_lookup_by_mac_case_insensitive(tmp_path):
    cache = m.DeviceCache(path=tmp_path / "devices.json")
    cache.remember({"mac": "38:21:C7:BA:E9:35"}, port_id="pid-1")
    assert cache.lookup({"mac": "38:21:c7:ba:e9:35"})["port_id"] == "pid-1"


def test_device_cache_hostname_only_identity_is_not_remembered(tmp_path):
    # Same safety rule as PortStore.find_by_identity: hostname alone is too
    # weak (collision-prone) to key a cross-restart merge on.
    cache = m.DeviceCache(path=tmp_path / "devices.json")
    cache.remember({"hostname": "core-sw"}, port_id="pid-1")
    assert not any(k.startswith(("serial:", "mac:")) for k in cache.all_items())
    assert cache.lookup({"hostname": "core-sw"}) is None
    # ...but the port's OWN last-known profile is kept (restores THIS port only).
    assert cache.lookup_port("pid-1")["identity"] == {"hostname": "core-sw"}
    assert cache.lookup_port("other-pid") is None


def test_device_cache_persists_across_instances(tmp_path):
    path = tmp_path / "devices.json"
    m.DeviceCache(path=path).remember({"serial": "SN999"}, port_id="pid-7", alias="Stack A")
    reloaded = m.DeviceCache(path=path)
    assert reloaded.lookup({"serial": "SN999"})["alias"] == "Stack A"


def test_device_cache_lookup_unknown_identity_returns_none(tmp_path):
    cache = m.DeviceCache(path=tmp_path / "devices.json")
    assert cache.lookup({"serial": "NEVER-SEEN"}) is None


# ── Writer-lock takeover (force_attach / SessionManager.takeover) ────────────
# PortChannel.__init__ opens a real pyserial handle, which isn't available in
# this pyserial-free test env — bypass it (object.__new__) and hand-seed just
# the attributes attach/force_attach/write actually touch, mirroring the
# existing "these run without pyserial installed" convention for this file.

def _bare_channel():
    chan = object.__new__(m.PortChannel)
    chan.sessions = set()
    chan.writer = None
    chan.last_user_write_at = 0.0
    chan._outlock = threading.Lock()
    chan._output_fenced = False
    return chan


def test_attach_first_writable_wins():
    chan = _bare_channel()
    assert chan.attach("s1", writable=True) is True
    assert chan.writer == "s1"
    # A second writable attach does NOT steal the lock — it becomes a
    # read-only observer instead (attach() is never forceful).
    assert chan.attach("s2", writable=True) is False
    assert chan.writer == "s1"
    assert "s2" in chan.sessions


def test_force_attach_evicts_current_writer():
    chan = _bare_channel()
    chan.attach("s1", writable=True)
    chan.sessions.add("s2")
    prev = chan.force_attach("s2")
    assert prev == "s1"
    assert chan.writer == "s2"


def test_force_attach_noop_when_caller_already_writer():
    chan = _bare_channel()
    chan.attach("s1", writable=True)
    assert chan.force_attach("s1") is None
    assert chan.writer == "s1"


def test_force_attach_with_no_prior_writer_returns_none():
    chan = _bare_channel()
    chan.sessions.add("s1")
    prev = chan.force_attach("s1")
    assert prev is None
    assert chan.writer == "s1"


def test_force_attach_clears_stale_last_user_write_at():
    """The departing writer's keystroke timestamp must not be inherited by
    whoever takes the lock next — otherwise an idle session that just took
    over the writer lock would look "recently active" purely from the
    PREVIOUS writer's typing (see console_spoke._user_recently_active, which
    trusts this timestamp as liveness evidence for the boot watcher)."""
    chan = _bare_channel()
    chan.attach("s1", writable=True)
    chan.last_user_write_at = 12345.0  # s1 typed recently
    chan.sessions.add("s2")
    chan.force_attach("s2")
    assert chan.last_user_write_at == 0.0


def test_detach_writer_clears_stale_last_user_write_at():
    """Same reasoning as force_attach: once the writer who produced the
    timestamp leaves, it's no longer evidence of anything — a stale value
    would let a merely-attached idle session (or no session at all) look
    "recently active" the instant the real typist disconnects."""
    chan = _bare_channel()
    chan.attach("s1", writable=True)
    chan.last_user_write_at = 12345.0
    chan.detach("s1")
    assert chan.last_user_write_at == 0.0


def test_detach_non_writer_leaves_last_user_write_at_intact():
    """Detaching a read-only OBSERVER (not the writer) must not erase the
    writer's own still-valid recent-activity evidence."""
    chan = _bare_channel()
    chan.attach("s1", writable=True)
    chan.sessions.add("s2")
    chan.last_user_write_at = 12345.0
    chan.detach("s2")
    assert chan.last_user_write_at == 12345.0


def test_session_manager_takeover_delegates_to_channel():
    mgr = m.SessionManager(on_data=lambda sid, data: None)
    chan = _bare_channel()
    chan.attach("s1", writable=True)
    chan.sessions.add("s2")
    mgr._channels["p1"] = chan
    mgr._session_port["s1"] = "p1"
    mgr._session_port["s2"] = "p1"
    prev = mgr.takeover("s2")
    assert prev == "s1"
    assert chan.writer == "s2"


def test_session_manager_takeover_unknown_session_returns_none():
    mgr = m.SessionManager(on_data=lambda sid, data: None)
    assert mgr.takeover("ghost-session") is None


# ── PortChannel capture + paced writes + SessionManager monitor lifecycle ────
# These exercise the pieces that need a serial handle, using a fake serial module
# injected into serial_manager (pyserial isn't installed in CI).
import threading  # noqa: E402
import time as _time  # noqa: E402


class _FakeSerial:
    """Minimal pyserial stand-in. ``feed`` bytes are handed out by read()."""
    PARITY_NONE = "N"
    PARITY_EVEN = "E"
    PARITY_ODD = "O"

    class SerialException(Exception):
        pass

    class Serial:
        instances = []

        def __init__(self, **kw):
            port = kw.get("port", "")
            if "bad" in port:  # simulate a faulty/non-real port
                raise _FakeSerial.SerialException(
                    "Could not configure port: (5, 'Input/output error')")
            self.kw = kw
            self.written = bytearray()
            self.closed = False
            self._feed = bytearray()
            self._lock = threading.Lock()
            _FakeSerial.Serial.instances.append(self)

        def feed(self, data: bytes):
            with self._lock:
                self._feed += data

        def read(self, n):
            _time.sleep(0.005)
            with self._lock:
                if not self._feed:
                    return b""
                out = bytes(self._feed[:n])
                del self._feed[:n]
                return out

        def write(self, b):
            self.written += b

        def flush(self):
            pass

        def send_break(self, duration=0.25):
            pass

        def close(self):
            self.closed = True


def _use_fake_serial(monkeypatch):
    monkeypatch.setattr(m, "serial", _FakeSerial)
    # In-memory capture only — no on-disk capture side effects (or cross-test
    # contamination from a seeded capture file) in these unit tests. The
    # persistent CaptureLog is covered by its own tests below.
    monkeypatch.setenv("LM_CONSOLE_CAPTURE_BYTES", "0")
    _FakeSerial.Serial.instances = []


def _wait(cond, timeout=2.0):
    end = _time.time() + timeout
    while _time.time() < end:
        if cond():
            return True
        _time.sleep(0.01)
    return False


def test_channel_records_capture_and_rolls(monkeypatch):
    _use_fake_serial(monkeypatch)
    chan = m.PortChannel("p1", "/dev/ttyUSB0", {"baud": 9600}, lambda sid, d: None)
    chan._record(b"hello ")
    chan._record(b"world")
    assert chan.capture_tail() == b"hello world"
    assert chan.bytes_seen == 11
    assert chan.last_activity > 0
    # Rolling cap keeps only the tail. Force a small cap for the assertion.
    chan.CAPTURE_MAX = 8
    chan._record(b"1234567890")
    assert len(chan.capture) == 8
    assert chan.capture_tail(4) == b"7890"


def test_capture_owner_change_archives_old_bytes_before_accepting_new_ones(monkeypatch, tmp_path):
    """Keep prior capture on disk without replaying it to the next owner."""
    import threading

    _use_fake_serial(monkeypatch)
    chan = m.PortChannel("p1", "/dev/ttyUSB0", {"baud": 9600}, lambda sid, d: None)
    chan._capture_log = m.CaptureLog("p1", max_bytes=1000, path=tmp_path / "p1.log")
    chan._record(b"previous tenant")
    started = threading.Event()
    done = threading.Event()

    def record():
        started.set()
        chan._record(b"next tenant")
        done.set()

    thread = threading.Thread(target=record)

    def change_owner():
        thread.start()
        assert started.wait(1)
        assert not done.is_set()

    chan.archive_capture(change_owner)
    thread.join(2)
    assert done.is_set()
    assert chan.persisted_tail() == b"next tenant"
    archives = list((tmp_path / "history").glob("p1-*.log"))
    assert len(archives) == 1
    assert archives[0].read_bytes() == b"previous tenant"


def test_capture_discards_read_in_flight_during_owner_change(monkeypatch, tmp_path):
    """A read begun under the old owner cannot reach a new session."""
    import threading

    _use_fake_serial(monkeypatch)
    monkeypatch.setattr(m, "_capture_dir", lambda: tmp_path)
    delivered = []
    chan = m.PortChannel("p1", "/dev/ttyUSB0", {}, lambda sid, data: delivered.append((sid, data)))
    entered, release = threading.Event(), threading.Event()

    def read(_size):
        entered.set()
        assert release.wait(5)
        return b"previous tenant"

    chan.ser.read = read
    thread = threading.Thread(target=chan._read_loop)
    thread.start()
    try:
        assert entered.wait(1)
        chan.archive_capture(lambda: None)
        chan.sessions.add("new-session")
    finally:
        chan._stop.set()
        release.set()
        thread.join(5)
    assert not thread.is_alive()
    assert chan.capture_tail() == b""
    assert delivered == []


def test_capture_archive_failure_does_not_change_owner(monkeypatch, tmp_path):
    """A failed archive must not run the owner change."""
    _use_fake_serial(monkeypatch)
    chan = m.PortChannel("p1", "/dev/ttyUSB0", {"baud": 9600}, lambda sid, d: None)
    chan._capture_log = m.CaptureLog("p1", max_bytes=1000, path=tmp_path / "p1.log")
    chan._record(b"previous tenant")
    monkeypatch.setattr(m.os, "replace", lambda *_args: (_ for _ in ()).throw(OSError("disk")))
    changed = []
    with pytest.raises(OSError):
        chan.archive_capture(lambda: changed.append(True))
    assert changed == []
    assert chan.persisted_tail() == b"previous tenant"


def test_capture_owner_change_preserves_memory_when_disk_capture_is_disabled(monkeypatch, tmp_path):
    """Keep both a legacy disk capture and the current in-memory tail."""
    _use_fake_serial(monkeypatch)
    monkeypatch.setattr(m, "_capture_dir", lambda: tmp_path)
    (tmp_path / "p1.log").write_bytes(b"older on-disk capture")
    chan = m.PortChannel("p1", "/dev/ttyUSB0", {"baud": 9600}, lambda sid, d: None)
    chan._record(b"current in-memory capture")
    chan.archive_capture(lambda: None)
    assert chan.capture_tail() == b""
    assert {path.read_bytes() for path in (tmp_path / "history").glob("p1-*.log")} == {
        b"older on-disk capture", b"current in-memory capture",
    }


def test_channel_paced_write_streams_full_paste_in_order(monkeypatch):
    _use_fake_serial(monkeypatch)
    # Zero delays so the test is fast; correctness = all bytes, in order.
    chan = m.PortChannel("p1", "/dev/ttyUSB0",
                         {"baud": 9600, "paste_line_delay_ms": 0, "paste_chunk": 16},
                         lambda sid, d: None)
    chan.start()
    chan.attach("s1", writable=True)
    paste = ("".join(f"line-{i}\n" for i in range(200))).encode()
    assert chan.write("s1", paste) is True
    assert _wait(lambda: bytes(chan.ser.written) == paste), "paste did not fully drain"
    assert chan.pending_out() == 0
    chan.close()


def test_dpa_output_fence_discards_pending_and_waits_for_inflight(monkeypatch):
    """Revocation cannot acknowledge while a dequeued write is still running."""
    _use_fake_serial(monkeypatch)
    chan = m.PortChannel("p1", "/dev/ttyUSB0", {"paste_chunk": 4}, lambda sid, d: None)
    started, release = threading.Event(), threading.Event()
    original_write = chan.ser.write

    def blocked_write(data):
        started.set()
        assert release.wait(5)
        original_write(data)

    monkeypatch.setattr(chan.ser, "write", blocked_write)
    chan.start()
    try:
        assert chan.attach("dpa-1", writable=True)
        assert chan.write("dpa-1", b"first")
        assert started.wait(2)
        assert chan.write("dpa-1", b"pending")
        chan.fence_output()
        assert not chan.write("dpa-1", b"late")
        with pytest.raises(RuntimeError, match="suspended"):
            chan.attach("new", writable=True)
        assert not chan.wait_output_idle(0.01)
        release.set()
        assert chan.wait_output_idle(2)
        assert bytes(chan.ser.written) == b"firs"
        assert chan.pending_out() == 0
        chan.resume_output()
        assert chan.write("dpa-1", b"ok")
        assert _wait(lambda: bytes(chan.ser.written) == b"firsok")
    finally:
        release.set()
        chan.close()


def test_channel_write_requires_writer_lock(monkeypatch):
    _use_fake_serial(monkeypatch)
    chan = m.PortChannel("p1", "/dev/ttyUSB0", {"baud": 9600}, lambda sid, d: None)
    chan.start()
    chan.attach("reader", writable=False)  # observer, no writer lock
    assert chan.write("reader", b"nope") is False
    chan.close()


def test_write_after_detach_does_not_resurrect_last_user_write_at(monkeypatch):
    """TOCTOU close: write() must re-verify writer identity INSIDE the same
    lock detach()/force_attach() use to clear the writer + timestamp. A write
    call that read self.writer as still matching, then lost a race with a
    detach() before reaching the lock, must NOT land its timestamp afterward —
    that would resurrect the exact "departed writer's keystroke looks like
    current activity" bug detach() exists to prevent."""
    _use_fake_serial(monkeypatch)
    chan = m.PortChannel("p1", "/dev/ttyUSB0", {"baud": 9600}, lambda sid, d: None)
    chan.attach("s1", writable=True)

    # Simulate detach() winning the race: it runs (clearing writer + the
    # timestamp) in between write()'s old pre-lock identity check and its
    # now-locked re-check, by detaching BEFORE calling write() at all — if the
    # re-check inside the lock didn't exist, write() would still have looked
    # up "s1" == self.writer via a stale read and stamped activity anyway.
    chan.detach("s1")
    assert chan.write("s1", b"late keystroke") is False
    assert chan.last_user_write_at == 0.0
    chan.close()


def test_session_manager_monitor_keepalive_and_handoff(monkeypatch):
    _use_fake_serial(monkeypatch)
    sm = m.SessionManager(on_data=lambda sid, d: None)
    # Passive monitor holds the port open with no user attached.
    chan = sm.ensure_monitor("p1", "/dev/ttyUSB0", {"baud": 9600})
    assert chan is not None and chan.monitored is True
    assert sm.is_open("p1") and not sm.has_user_sessions("p1")
    # A user attaches to the SAME channel (streaming handoff), gets writer lock.
    info = sm.open("u1", "p1", "/dev/ttyUSB0", {"baud": 9600}, writable=True)
    assert info["writer"] is True and info["created"] is False
    assert sm.has_user_sessions("p1")
    # User leaves — channel stays open because the monitor still wants it.
    sm.close("u1")
    assert sm.is_open("p1") and not sm.has_user_sessions("p1")
    # Dropping the monitor with no users finally closes it.
    sm.stop_monitor("p1")
    assert not sm.is_open("p1")


def test_session_close_can_retry_failed_detach(monkeypatch):
    """Keep the session mapping when a detach fails partway through."""
    _use_fake_serial(monkeypatch)
    sm = m.SessionManager(on_data=lambda sid, d: None)
    sm.open("u1", "p1", "/dev/ttyUSB0", {"baud": 9600}, writable=True)
    chan = sm._channels["p1"]
    detach = chan.detach
    attempts = 0

    def fail_once(sid):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise OSError("detach failed")
        return detach(sid)

    monkeypatch.setattr(chan, "detach", fail_once)
    with pytest.raises(OSError):
        sm.close("u1")
    assert sm._session_port["u1"] == "p1"
    sm.close("u1")
    assert not sm.has_user_sessions("p1")
    assert "u1" not in sm._session_port


def test_ensure_monitor_reopens_on_baud_change(monkeypatch):
    """A newly auto-detected baud must actually take effect: ensure_monitor tears
    down and reopens an idle (no-user) channel when the requested baud differs,
    so a boot captured at the wrong rate becomes legible."""
    _use_fake_serial(monkeypatch)
    sm = m.SessionManager(on_data=lambda sid, d: None)
    chan1 = sm.ensure_monitor("p1", "/dev/ttyUSB0", {"baud": 9600})
    assert chan1 is not None and chan1.baud == 9600
    # Same baud → same channel (idempotent, no reopen).
    assert sm.ensure_monitor("p1", "/dev/ttyUSB0", {"baud": 9600}) is chan1
    # New baud with no user attached → reopen at the new rate.
    chan2 = sm.ensure_monitor("p1", "/dev/ttyUSB0", {"baud": 115200})
    assert chan2 is not None and chan2 is not chan1
    assert chan2.baud == 115200 and chan1.ser.closed is True
    assert chan2.snapshot()["baud"] == 115200


def test_ensure_monitor_no_reopen_while_user_attached(monkeypatch):
    """A baud change must NOT yank the handle out from under a live user session."""
    _use_fake_serial(monkeypatch)
    sm = m.SessionManager(on_data=lambda sid, d: None)
    chan1 = sm.ensure_monitor("p1", "/dev/ttyUSB0", {"baud": 9600})
    sm.open("u1", "p1", "/dev/ttyUSB0", {"baud": 9600}, writable=True)
    chan2 = sm.ensure_monitor("p1", "/dev/ttyUSB0", {"baud": 115200})
    assert chan2 is chan1 and chan1.ser.closed is False  # user keeps their channel


def test_open_rebuilds_channel_whose_reader_died(monkeypatch):
    """Connecting must never attach a user to a channel whose serial reader has
    already died (device errored/pulled, or a close() raced the in-flight read):
    that yields a console that connects then immediately goes silent /
    disconnects. open() tears the dead channel down and rebuilds a live one."""
    _use_fake_serial(monkeypatch)
    sm = m.SessionManager(on_data=lambda sid, d: None)
    chan1 = sm.ensure_monitor("p1", "/dev/ttyUSB0", {"baud": 9600})
    assert chan1 is not None
    # Simulate the reader thread having exited (dead serial handle).
    chan1._reader_alive = False
    info = sm.open("u1", "p1", "/dev/ttyUSB0", {"baud": 9600}, writable=True)
    assert info["created"] is True             # a fresh, live channel was built
    assert chan1.ser.closed is True            # the dead one was torn down
    new_chan = sm.channel("p1")
    assert new_chan is not None and new_chan is not chan1
    assert new_chan.reader_alive() is True     # user attaches to a LIVE handle
    assert info["writer"] is True
    sm.close("u1")


def test_open_reuses_live_channel(monkeypatch):
    """The dead-channel guard must NOT disturb a healthy monitored channel — a
    user still shares the existing live handle (streaming handoff)."""
    _use_fake_serial(monkeypatch)
    sm = m.SessionManager(on_data=lambda sid, d: None)
    chan1 = sm.ensure_monitor("p1", "/dev/ttyUSB0", {"baud": 9600})
    info = sm.open("u1", "p1", "/dev/ttyUSB0", {"baud": 9600}, writable=True)
    assert info["created"] is False and sm.channel("p1") is chan1
    assert chan1.ser.closed is False
    sm.close("u1")


def test_session_manager_records_open_error_for_faulty_port(monkeypatch):
    _use_fake_serial(monkeypatch)
    sm = m.SessionManager(on_data=lambda sid, d: None)
    chan = sm.ensure_monitor("bad1", "/dev/ttyS2-bad", {"baud": 9600})
    assert chan is None
    err = sm.monitor_error("bad1")
    assert err and "input/output error" in err.lower()
    assert not sm.is_open("bad1")


def test_stop_monitor_keeps_channel_if_user_present(monkeypatch):
    _use_fake_serial(monkeypatch)
    sm = m.SessionManager(on_data=lambda sid, d: None)
    sm.ensure_monitor("p1", "/dev/ttyUSB0", {"baud": 9600})
    sm.open("u1", "p1", "/dev/ttyUSB0", {"baud": 9600}, writable=True)
    sm.stop_monitor("p1")  # release passive hold, but a user is on it
    assert sm.is_open("p1") and sm.has_user_sessions("p1")
    sm.close("u1")
    assert not sm.is_open("p1")  # now truly empty


# ── detect_baud confidence flag ──────────────────────────────────────────────
# Auto-baud must only LOCK a rate when the line yields readable text; a silent or
# garbled sweep reports a best-guess but flags confident=False so callers keep
# sweeping instead of committing to a wrong rate.
class _BaudFakeSerial:
    """Serial stand-in whose readable rate is configurable via ``good_baud``."""
    good_baud = None

    class SerialException(Exception):
        pass

    class Serial:
        def __init__(self, dev, baud, timeout=0.3):
            self.baud = baud
            self._buf = (b"Switch> \r\nlogin: "
                         if baud == _BaudFakeSerial.good_baud else b"")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def reset_input_buffer(self):
            pass

        def write(self, b):
            pass

        def read(self, n):
            out, self._buf = self._buf[:n], self._buf[n:]
            return out

        def close(self):
            pass


def test_detect_baud_confident_when_line_is_readable(monkeypatch):
    _BaudFakeSerial.good_baud = 115200
    monkeypatch.setattr(m, "serial", _BaudFakeSerial)
    res = m.detect_baud("/dev/ttyUSB0", [9600, 115200, 38400])
    assert res["baud"] == 115200
    assert res["confident"] is True


def test_detect_baud_not_confident_when_silent(monkeypatch):
    _BaudFakeSerial.good_baud = None  # every rate stays silent
    monkeypatch.setattr(m, "serial", _BaudFakeSerial)
    res = m.detect_baud("/dev/ttyUSB0", [9600, 115200, 38400])
    # A best-guess baud may still be returned, but it must NOT be locked.
    assert res["confident"] is False


# ── multi-Enter nudging ──────────────────────────────────────────────────────
# Reported from the field: some switches need Enter pressed several times before
# they emit anything. With a single Enter per rate the CORRECT rate looked dead,
# the sweep moved on, and detection settled on a wrong one — which is what the
# "console does not recognise the characters I type" reports look like.
class _NudgeFakeSerial:
    """Serial stand-in that answers only after ``needed`` Enters, and only at
    ``good_baud``."""
    good_baud = 115200
    needed = 3
    opens = 0
    writes_at_good = 0

    class SerialException(Exception):
        pass

    class Serial:
        def __init__(self, dev, baud, timeout=0.3):
            self.baud = baud
            self._buf = b""
            self._enters = 0
            _NudgeFakeSerial.opens += 1

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def reset_input_buffer(self):
            pass

        def flush(self):
            pass

        def write(self, b):
            if self.baud != _NudgeFakeSerial.good_baud:
                return
            _NudgeFakeSerial.writes_at_good += 1
            self._enters += 1
            if self._enters >= _NudgeFakeSerial.needed:
                self._buf += b"Switch> \r\nlogin: "

        def read(self, n):
            out, self._buf = self._buf[:n], self._buf[n:]
            return out

        def close(self):
            pass


def _reset_nudge_fake(good_baud=115200, needed=3):
    _NudgeFakeSerial.good_baud = good_baud
    _NudgeFakeSerial.needed = needed
    _NudgeFakeSerial.opens = 0
    _NudgeFakeSerial.writes_at_good = 0


def test_detect_baud_presses_enter_more_than_once(monkeypatch):
    """The core of the fix: a device silent until the 3rd Enter is still found."""
    _reset_nudge_fake(good_baud=115200, needed=3)
    monkeypatch.setattr(m, "serial", _NudgeFakeSerial)
    res = m.detect_baud("/dev/ttyUSB0", [115200, 9600], read_secs=0.3)
    assert res["baud"] == 115200
    assert res["confident"] is True
    assert _NudgeFakeSerial.writes_at_good >= 3


def test_detect_baud_single_enter_would_have_missed_it(monkeypatch):
    """Pins WHY this matters: with nudges=1 the same device is missed, so the
    test above is proving the nudging and not something incidental."""
    _reset_nudge_fake(good_baud=115200, needed=3)
    monkeypatch.setattr(m, "serial", _NudgeFakeSerial)
    res = m.detect_baud("/dev/ttyUSB0", [115200, 9600], read_secs=0.3, nudges=1)
    assert res["confident"] is False


def test_detect_baud_stops_nudging_once_the_line_answers(monkeypatch):
    """A talkative device must not eat the whole nudge budget — the first Enter
    answers, so we stop rather than spending three on every port."""
    _reset_nudge_fake(good_baud=115200, needed=1)
    monkeypatch.setattr(m, "serial", _NudgeFakeSerial)
    res = m.detect_baud("/dev/ttyUSB0", [115200], read_secs=0.3)
    assert res["confident"] is True
    assert _NudgeFakeSerial.writes_at_good == 1


def test_detect_baud_falls_through_to_9600_when_115200_stays_silent(monkeypatch):
    """The order the operator asked for: 115200 first (nudged), then 9600."""
    _reset_nudge_fake(good_baud=9600, needed=3)
    monkeypatch.setattr(m, "serial", _NudgeFakeSerial)
    res = m.detect_baud("/dev/ttyUSB0", read_secs=0.3)
    assert res["baud"] == 9600
    assert res["confident"] is True


def test_detect_baud_keeps_trying_the_remaining_rates(monkeypatch):
    """Neither priority rate answers -> the sweep continues into the others
    rather than stopping at 9600."""
    _reset_nudge_fake(good_baud=38400, needed=2)
    monkeypatch.setattr(m, "serial", _NudgeFakeSerial)
    res = m.detect_baud("/dev/ttyUSB0", read_secs=0.3)
    assert res["baud"] == 38400
    assert res["confident"] is True


def test_detect_baud_sweep_budget_is_split_not_multiplied(monkeypatch):
    """Nudging must not make the sweep N times longer: a fully silent 8-rate
    sweep still costs about read_secs per rate, not read_secs * nudges."""
    _reset_nudge_fake(good_baud=None, needed=99)  # nothing ever answers
    monkeypatch.setattr(m, "serial", _NudgeFakeSerial)
    started = _time.monotonic()
    res = m.detect_baud("/dev/ttyUSB0", [115200, 9600], read_secs=0.6, nudges=3)
    elapsed = _time.monotonic() - started
    assert res["confident"] is False
    # 2 rates x 0.6s budget = ~1.2s; x3 (the bug we are avoiding) would be ~3.6s.
    assert elapsed < 2.4, "per-rate budget was multiplied by the nudge count"


def test_detect_baud_presses_enter_six_times_at_9600_and_three_elsewhere(monkeypatch):
    """Field report: some gear only negotiates its rate after several spaced
    Enters. 115200/9600 get 6, exotic rates keep the quick 3."""
    _reset_nudge_fake(good_baud=9600, needed=5)
    monkeypatch.setattr(m, "serial", _NudgeFakeSerial)
    res = m.detect_baud("/dev/ttyUSB0", [115200, 9600], read_secs=0.6)
    assert res["baud"] == 9600 and res["confident"] is True
    _reset_nudge_fake(good_baud=38400, needed=5)
    res = m.detect_baud("/dev/ttyUSB0", [38400], read_secs=0.6)
    assert res["confident"] is False
    assert _NudgeFakeSerial.writes_at_good == 3


def test_default_candidates_try_115200_then_9600_first():
    """The two rates that cover almost all console gear must lead the sweep, in
    that order, so detection reaches them before any exotic rate."""
    assert m.DEFAULT_BAUD_CANDIDATES[:2] == [115200, 9600]
    assert m.PRIORITY_BAUDS == (115200, 9600)


class _MapFakeSerial:
    """Serial stand-in returning a per-baud reply from ``replies`` and recording
    every rate that gets opened, so a test can assert the sweep stopped early."""
    replies = {}
    probed = []

    class SerialException(Exception):
        pass

    class Serial:
        def __init__(self, dev, baud, timeout=0.3):
            self.baud = baud
            _MapFakeSerial.probed.append(baud)
            self._buf = _MapFakeSerial.replies.get(baud, b"")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def reset_input_buffer(self):
            pass

        def write(self, b):
            pass

        def read(self, n):
            out, self._buf = self._buf[:n], self._buf[n:]
            return out

        def close(self):
            pass


def test_priority_rate_locks_over_a_higher_scoring_exotic_rate(monkeypatch):
    """115200 answering with plain readable text (confident but no prompt bonus)
    must LOCK even though a later exotic rate would score higher on a prompt
    banner — we stop at the priority rate and never probe the exotic ones."""
    _MapFakeSerial.probed = []
    # 115200: printable, no prompt hint -> ~1.0 (confident, but below the 1.3
    # hard-stop). 38400: a prompt banner -> ~1.5, which would win if reached.
    _MapFakeSerial.replies = {115200: b"the quick brown fox jumps over\r\n",
                              38400: b"Switch> \r\nlogin: "}
    monkeypatch.setattr(m, "serial", _MapFakeSerial)
    res = m.detect_baud("/dev/ttyUSB0")  # DEFAULT order: 115200, 9600, 38400, …
    assert res["baud"] == 115200 and res["confident"] is True
    assert 38400 not in _MapFakeSerial.probed, "exotic rate must never be reached"


def test_falls_back_to_9600_when_115200_is_silent(monkeypatch):
    """115200 silent, 9600 readable -> lock 9600 and stop before exotic rates:
    'always go back to 115200 then 9600'."""
    _MapFakeSerial.probed = []
    _MapFakeSerial.replies = {9600: b"the quick brown fox jumps over\r\n",
                              38400: b"Switch> \r\nlogin: "}
    monkeypatch.setattr(m, "serial", _MapFakeSerial)
    res = m.detect_baud("/dev/ttyUSB0")
    assert res["baud"] == 9600 and res["confident"] is True
    assert _MapFakeSerial.probed[:2] == [115200, 9600]
    assert 38400 not in _MapFakeSerial.probed


# ── Persistent circular capture (5 MiB per console device, disk-backed) ────────

def test_safe_port_name_sanitizes():
    assert m._safe_port_name("usb-0403:6001@1-1.2") == "usb-0403_6001_1-1.2"
    assert m._safe_port_name("a/b\\c") == "a_b_c"
    assert m._safe_port_name("") == "port"


def test_capture_max_bytes_env_override(monkeypatch):
    monkeypatch.delenv("LM_CONSOLE_CAPTURE_BYTES", raising=False)
    assert m._capture_max_bytes() == m.CAPTURE_MAX_BYTES
    monkeypatch.setenv("LM_CONSOLE_CAPTURE_BYTES", "1024")
    assert m._capture_max_bytes() == 1024
    monkeypatch.setenv("LM_CONSOLE_CAPTURE_BYTES", "0")  # disables disk persistence
    assert m._capture_max_bytes() == 0
    monkeypatch.setenv("LM_CONSOLE_CAPTURE_BYTES", "garbage")
    assert m._capture_max_bytes() == m.CAPTURE_MAX_BYTES


def test_capture_log_append_and_load_tail(tmp_path):
    log = m.CaptureLog("p1", max_bytes=1000, path=tmp_path / "p1.log")
    log.append(b"hello ")
    log.append(b"world")
    assert log.load_tail(1000) == b"hello world"
    # load_tail caps to the last N bytes.
    assert log.load_tail(5) == b"world"


def test_capture_log_survives_reinstantiation(tmp_path):
    p = tmp_path / "p1.log"
    m.CaptureLog("p1", max_bytes=1000, path=p).append(b"persisted")
    # A fresh CaptureLog (spoke restart) reloads the on-disk tail.
    assert m.CaptureLog("p1", max_bytes=1000, path=p).load_tail(1000) == b"persisted"


def test_capture_log_compacts_past_2x_cap(tmp_path):
    p = tmp_path / "p1.log"
    log = m.CaptureLog("p1", max_bytes=100, path=p)
    log.append(b"A" * 80)   # size 80
    log.append(b"B" * 80)   # size 160 (< 200, no compaction)
    assert p.stat().st_size == 160
    log.append(b"C" * 80)   # size 240 (> 2*100) → compact to last 100 bytes
    assert p.stat().st_size == 100
    tail = log.load_tail(100)
    assert tail == b"B" * 20 + b"C" * 80        # last 100 of A80 B80 C80
    # The circular log never keeps more than the cap once compacted.
    assert len(tail) == 100
