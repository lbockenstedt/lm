"""Offline v3 handoff/crash tests with real sockets, never sandbox execution."""

import array
import errno
import json
import os
import socket
import struct
import subprocess
import sys
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest
from test_developer_sandbox_boundary import ENV, IMAGE, INCARNATION, FakeStream

from developer.sandbox import controller as module
from developer.sandbox import server
from developer.sandbox.controller import Controller, SandboxError
from developer.sandbox.leases import LeaseMonitor

REAL_SOCKET = socket.socket
VERIFY_PEER_CLOCK = server.verify_peer_clock
pytest_plugins = ["test_developer_sandbox_boundary"]


def wait_for(predicate):
    """Bound asynchronous assertions without a tight busy-runner timing threshold."""
    deadline = time.monotonic() + 3
    while not predicate():
        if time.monotonic() >= deadline:
            pytest.fail("independent reclamation did not complete")
        time.sleep(0.01)


class Stream(FakeStream):
    """Stub network acquisition but retain actual shared descriptor semantics."""

    def __init__(self, raw):
        """Own one real socketpair endpoint."""
        super().__init__()
        self.raw = raw
        self.fail_shutdown = False
        self.on_connect = None

    def fileno(self):
        """Pass the actual descriptor through SCM_RIGHTS."""
        return self.raw.fileno()

    def set_inheritable(self, value):
        """Apply actual close-on-exec protection."""
        self.raw.set_inheritable(value)

    def connect(self, destination):
        """Exercise lifecycle races without connecting to a host listener."""
        super().connect(destination)
        if self.on_connect:
            self.on_connect()

    def shutdown(self, how):
        """Revoke actual duplicates, or inject persistent kernel failure."""
        if self.fail_shutdown:
            raise OSError(errno.EIO, "injected shutdown")
        self.raw.shutdown(how)

    def close(self):
        """Release only the controller's actual reference."""
        super().close()
        self.raw.close()


class Control:
    """Use real local IO while simulating Linux peer credentials on macOS."""

    def __init__(self, raw):
        """Own the controller endpoint and record handoff mode."""
        self.raw = raw
        self.partial = False
        self.flags = []

    def __getattr__(self, name):
        """Delegate all other socket operations to the actual endpoint."""
        return getattr(self.raw, name)

    def getsockopt(self, *args):
        """Simulate a dedicated trusted manager, not a Linux authentication proof."""
        return struct.pack("3i", os.getpid(), 1234, 0)

    def sendmsg(self, buffers, rights, flags):
        """Deliver real rights, optionally interrupting the JSON response."""
        assert self.raw.gettimeout() == 0
        self.flags.append(flags)
        if self.partial:
            buffers = [buffers[0][:10]]
        return self.raw.sendmsg(buffers, rights, flags)


@pytest.fixture
def prepared(sandbox, monkeypatch):
    """Prepare two real streams/channels before replacing the connector factory."""
    controller, runner = sandbox
    controller.start(ENV, INCARNATION, 1, IMAGE)
    pairs = [socket.socketpair() for _ in range(2)]
    channels = [socket.socketpair() for _ in range(2)]
    streams = [Stream(pair[0]) for pair in pairs]
    controls = [Control(pair[0]) for pair in channels]
    managers = [pair[1] for pair in channels]
    available = iter(streams)
    received = []
    monkeypatch.setattr(module.socket, "socket", lambda *args: next(available))
    monkeypatch.setattr(module.socket, "SO_MARK", 36, raising=False)
    monkeypatch.setattr(server.socket, "SO_PEERCRED", 17, raising=False)
    try:
        yield controller, runner, streams, controls, managers, pairs, received
    finally:
        runner.fail_remove = False
        for manager in managers:
            manager.close()
        controller.leases.close()
        for raw in received:
            raw.close()
        for pair in pairs + channels:
            for raw in pair:
                raw.close()


def request(connection_id="e" * 32, deadline=None):
    """Produce a trusted synthetic authority binding before connection acquisition."""
    return {"operation": "connect", "env_id": ENV, "incarnation": INCARNATION,
            "generation": 1, "protocol_version": 3, "connection_id": connection_id,
            "authorization_deadline": time.monotonic() + 59 if deadline is None else deadline}


def start_wire(prepared, index=0, document=None):
    """Run one actual framed/rights handoff with the fake host controller."""
    controller, _runner, _streams, controls, managers, _pairs, _received = prepared
    managers[index].sendall(json.dumps(document or request()).encode() + b"\n")
    return server.handle_connection(controller, controls[index], 1234)


def receive(prepared, index=0, size=16384):
    """Own every received descriptor and apply the receiver's close-on-exec duty."""
    manager = prepared[4][index]
    manager.settimeout(3)
    data, ancillary, flags, _address = manager.recvmsg(size, socket.CMSG_SPACE(4))
    descriptors = array.array("i")
    for level, kind, value in ancillary:
        assert (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
        descriptors.frombytes(value)
    assert not flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC)
    assert len(descriptors) == 1
    os.set_inheritable(descriptors[0], False)
    raw = REAL_SOCKET(fileno=descriptors[0])
    raw.settimeout(3)
    prepared[6].append(raw)
    return data, raw


def test_sandbox_v3_exact_response_persistent_channel_and_exec_protection(prepared):
    """One newline/one FD succeeds without EOF and all owned FDs resist exec leaks."""
    document = request()
    assert start_wire(prepared, document=document)
    data, duplicate = receive(prepared)
    assert data.count(b"\n") == 1 and data.endswith(b"\n")
    result = json.loads(data)["result"]
    assert set(result) == {"handle", "env_id", "incarnation", "generation", "state",
                           "image", "endpoint", "connection_id", "tls_certificate",
                           "tls_sha256", "protocol_version", "lease_seconds",
                           "authorization_deadline"}
    assert result["protocol_version"] == 3 and result["lease_seconds"] == 60
    assert result["connection_id"] == document["connection_id"]
    assert result["authorization_deadline"] == document["authorization_deadline"]
    assert not duplicate.get_inheritable()
    assert not prepared[2][0].raw.get_inheritable()
    assert not prepared[3][0].get_inheritable()
    assert prepared[3][0].flags == [socket.MSG_DONTWAIT]
    prepared[4][0].settimeout(0.05)
    with pytest.raises(TimeoutError):
        prepared[4][0].recv(1)
    prepared[4][0].close()
    wait_for(lambda: not prepared[0]._connections)
    assert duplicate.recv(1) == b""


@pytest.mark.parametrize("prefix", [0, 1, 32, 16384])
def test_sandbox_lost_or_rejected_response_reclaims_unknown_id(prepared, prefix):
    """Receiver disconnect reclaims even when it cannot trust/parse a connection ID."""
    observer = REAL_SOCKET(fileno=os.dup(prepared[2][0].fileno()))
    prepared[6].append(observer)
    assert start_wire(prepared)
    if prefix:
        receive(prepared, size=prefix)
    prepared[4][0].close()
    wait_for(lambda: not prepared[0]._connections)
    observer.settimeout(3)
    assert observer.recv(1) == b""
    assert start_wire(prepared, 1, request("f" * 32))


def test_sandbox_partial_actual_rights_handoff_revokes_all_duplicates(prepared):
    """A real delivered FD remains unusable after its truncated JSON handoff."""
    prepared[3][0].partial = True
    with pytest.raises(SandboxError, match="handoff failed"):
        start_wire(prepared)
    data, duplicate = receive(prepared)
    assert len(data) == 10 and b"\n" not in data
    assert duplicate.recv(1) == b""
    assert not prepared[0]._connections
    assert prepared[0]._load(ENV)["connections_used"] == ["e" * 32]


def test_sandbox_post_response_junk_revokes_exact_channel(prepared):
    """Control channels have no ACK or second-request phase."""
    assert start_wire(prepared)
    _data, duplicate = receive(prepared)
    prepared[4][0].sendall(b"unexpected acknowledgement")
    wait_for(lambda: not prepared[0]._connections)
    assert duplicate.recv(1) == b""


def test_sandbox_timer_reclaims_without_reconcile_or_lifecycle_lock(prepared):
    """The independent watcher revokes a healthy socket despite a busy lifecycle."""
    assert start_wire(prepared)
    _data, duplicate = receive(prepared)
    controller = prepared[0]
    controller.leases._leases["e" * 32].expires = time.monotonic() + 0.05
    with controller._lock():
        wait_for(lambda: not controller._connections)
        assert duplicate.recv(1) == b""


def test_sandbox_manager_process_death_closes_inherited_control(prepared):
    """An actual exiting manager child triggers EOF while a passed TCP duplicate survives."""
    assert start_wire(prepared)
    _data, duplicate = receive(prepared)
    manager = prepared[4][0]
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(0.1)"],
        pass_fds=(manager.fileno(),), close_fds=True)
    try:
        manager.close()
        process.wait(timeout=3)
        wait_for(lambda: not prepared[0]._connections)
        assert duplicate.recv(1) == b""
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=3)


def test_sandbox_one_channel_cannot_revoke_another(prepared):
    """Independent request ownership survives a sibling disconnect/stale callback."""
    assert start_wire(prepared)
    _first_data, first = receive(prepared)
    old_stream = prepared[2][0]
    assert start_wire(prepared, 1, request("f" * 32))
    _second_data, second = receive(prepared, 1)
    prepared[4][0].close()
    wait_for(lambda: "e" * 32 not in prepared[0]._connections)
    assert first.recv(1) == b""
    assert prepared[0]._monitor_revoke("e" * 32, (ENV, INCARNATION, 1), old_stream)
    prepared[0].leases.cancel("f" * 32, old_stream)
    assert "f" * 32 in prepared[0]._connections
    second.sendall(b"safe")
    prepared[5][1][1].settimeout(3)
    assert prepared[5][1][1].recv(4) == b"safe"


def test_sandbox_pending_connect_can_be_stopped_without_lock_deadlock(prepared):
    """Teardown runs during acquisition, preventing any subsequent FD handoff."""
    controller = prepared[0]
    prepared[2][0].on_connect = lambda: controller.stop(ENV, INCARNATION, 1)
    document = request()
    with pytest.raises(SandboxError, match="fence revoked"), controller.connect(
            ENV, INCARNATION, 1, connection_id=document["connection_id"],
            authorization_deadline=document["authorization_deadline"], control=prepared[3][0]):
        pytest.fail("stopped acquisition yielded a stream")
    assert controller._load(ENV)["state"] == "stopped"
    assert not controller._connections


def test_sandbox_stop_replacement_fences_handoff(prepared):
    """A captured old-generation stream cannot pass rights after replacement."""
    controller = prepared[0]
    document = request()
    with pytest.raises(SandboxError, match="stale"), controller.connect(
            ENV, INCARNATION, 1, connection_id=document["connection_id"],
            authorization_deadline=document["authorization_deadline"], control=prepared[3][0]
    ) as (result, stream):
        controller.stop(ENV, INCARNATION, 1)
        controller.start(ENV, INCARNATION, 2, IMAGE)
        controller.handoff(result, stream, lambda: pytest.fail("stale send invoked"), 1)
    assert controller._load(ENV)["generation"] == 2
    assert not controller._connections


def test_sandbox_monitor_retries_quarantined_worker_after_shutdown_failure(prepared):
    """Failed shutdown plus failed kill retain evidence until independent retry succeeds."""
    controller, runner = prepared[:2]
    assert start_wire(prepared)
    _data, duplicate = receive(prepared)
    prepared[2][0].fail_shutdown = True
    runner.fail_remove = True
    runner.on_remove = prepared[5][0][1].close
    prepared[4][0].close()
    wait_for(lambda: controller._load(ENV)["state"] == "cleanup_failed")
    assert "e" * 32 in controller._connections
    assert controller._public(controller._load(ENV))["endpoint"] is None
    runner.fail_remove = False
    wait_for(lambda: not controller._connections)
    assert duplicate.recv(1) == b""
    assert controller._load(ENV)["state"] == "failed"


@pytest.mark.parametrize("deadline", [True, False, float("nan"), float("inf"),
                                     -float("inf"), -1, 10**1000])
def test_sandbox_v3_rejects_invalid_deadlines_without_open(prepared, deadline):
    """Booleans, nonfinite and oversized timestamps cannot acquire a stream."""
    document = request(deadline=deadline)
    assert not start_wire(prepared, document=document)
    response = json.loads(prepared[4][0].recv(16384))
    assert response["ok"] is False
    assert not prepared[0]._connections
    assert prepared[0]._load(ENV)["connections_used"] == []


@pytest.mark.parametrize("version", [1, 2, True])
def test_sandbox_no_legacy_connect_fallback(prepared, version):
    """Only the explicitly authorized v3 schema is accepted."""
    document = request()
    document["protocol_version"] = version
    assert not start_wire(prepared, document=document)
    data, ancillary, _flags, _address = prepared[4][0].recvmsg(16384, socket.CMSG_SPACE(4))
    assert not json.loads(data)["ok"] and ancillary == []
    assert not prepared[0]._connections


def test_sandbox_same_packet_trailing_bytes_are_not_buffered_away(prepared):
    """Forbidden bytes following the request are rejected before any FD opening."""
    prepared[4][0].sendall(json.dumps(request()).encode() + b"\njunk")
    assert not server.handle_connection(prepared[0], prepared[3][0], 1234)
    assert not json.loads(prepared[4][0].recv(16384))["ok"]
    assert prepared[0]._load(ENV)["connections_used"] == []


def test_sandbox_authorized_id_consumption_survives_release_and_restart(prepared):
    """Consumed IDs cannot be replayed even after release or controller reconstruction."""
    assert start_wire(prepared)
    receive(prepared)
    prepared[0].release(ENV, INCARNATION, 1, "e" * 32)
    restarted = Controller(prepared[0].config, prepared[1])
    restarted._host_gate = lambda: None
    for controller in (prepared[0], restarted):
        with pytest.raises(SandboxError, match="already consumed"), controller.connect(
                ENV, INCARNATION, 1, connection_id="e" * 32,
                authorization_deadline=time.monotonic() + 59):
            pytest.fail("replayed ID accepted")
    restarted.reconcile(recovering=True)
    assert restarted._load(ENV)["state"] == "failed"
    with pytest.raises(SandboxError, match="not running"), restarted.connect(
            ENV, INCARNATION, 1, connection_id="f" * 32,
            authorization_deadline=time.monotonic() + 59):
        pytest.fail("pre-crash fence resurrected")


def test_sandbox_ledger_full_is_explicit_and_does_not_open(prepared):
    """Bounded durable state fails closed instead of evicting replay evidence."""
    controller = prepared[0]
    record = controller._load(ENV)
    record["connections_used"] = [f"{index:032x}" for index in range(1024)]
    controller._save(record)
    with pytest.raises(SandboxError, match="ledger full"), controller.connect(
            ENV, INCARNATION, 1, connection_id="e" * 32,
            authorization_deadline=time.monotonic() + 59):
        pytest.fail("full ledger opened stream")
    assert not controller._connections
    assert (controller.config.state_root / f"{ENV}.json").stat().st_size < 65536


def test_sandbox_deadline_rechecked_at_handoff(prepared):
    """A watcher scheduling delay cannot allow an already-expired descriptor send."""
    controller = prepared[0]
    document = request()
    with pytest.raises(SandboxError, match="fence revoked"), controller.connect(
            ENV, INCARNATION, 1, connection_id=document["connection_id"],
            authorization_deadline=document["authorization_deadline"], control=prepared[3][0]
    ) as (result, stream):
        identity, tracked, _expires = controller._connections[document["connection_id"]]
        controller._connections[document["connection_id"]] = (identity, tracked, 0)
        controller.handoff(result, stream, lambda: pytest.fail("expired send invoked"), 1)
    assert not controller._connections


@pytest.mark.parametrize("phase", ["admission", "acquisition"])
def test_sandbox_deadline_expiry_during_slow_acquisition(prepared, monkeypatch, phase):
    """A deadline crossing either IO phase cannot produce an exposed stream."""
    controller = prepared[0]
    now = time.monotonic()
    clock = [now]
    monkeypatch.setattr(module, "time", SimpleNamespace(
        monotonic=lambda: clock[0], sleep=time.sleep, time=time.time))
    if phase == "admission":
        observe = controller._observe

        def slow_observe(record):
            """Advance only the synthetic controller clock during host verification."""
            result = observe(record)
            clock[0] += 61
            return result

        monkeypatch.setattr(controller, "_observe", slow_observe)
    else:
        prepared[2][0].on_connect = lambda: clock.__setitem__(0, now + 61)
    with pytest.raises(SandboxError, match="expired|fence revoked"), controller.connect(
            ENV, INCARNATION, 1, connection_id="e" * 32,
            authorization_deadline=now + 59, control=prepared[3][0]):
        pytest.fail("expired acquisition yielded a stream")
    assert not controller._connections
    assert controller._load(ENV)["connections_used"] == ([] if phase == "admission" else ["e" * 32])


def test_sandbox_failed_acquisition_consumes_id_before_open(prepared):
    """Socket failure cannot turn the same authorization into a retryable capability."""
    controller = prepared[0]

    def fail_connect():
        """Inject a connection failure after durable consumption."""
        assert controller._load(ENV)["connections_used"] == ["e" * 32]
        raise OSError(errno.ECONNREFUSED, "synthetic peer unavailable")

    prepared[2][0].on_connect = fail_connect
    with pytest.raises(OSError), controller.connect(
            ENV, INCARNATION, 1, connection_id="e" * 32,
            authorization_deadline=time.monotonic() + 59, control=prepared[3][0]):
        pytest.fail("failed acquisition yielded a stream")
    with pytest.raises(SandboxError, match="already consumed"), controller.connect(
            ENV, INCARNATION, 1, connection_id="e" * 32,
            authorization_deadline=time.monotonic() + 59):
        pytest.fail("failed authorization replayed")
    assert not controller._connections


def test_sandbox_integer_deadline_echo_is_exact(prepared):
    """Both JSON integer and finite float timestamps preserve their original value."""
    document = request(deadline=int(time.monotonic()) + 30)
    assert start_wire(prepared, document=document)
    data, _duplicate = receive(prepared)
    echo = json.loads(data)["result"]["authorization_deadline"]
    assert type(echo) is int and echo == document["authorization_deadline"]


def test_sandbox_rejects_different_clock_namespace(monkeypatch):
    """An authenticated UID alone cannot authorize a clock-offset manager."""
    monkeypatch.setattr(server, "Path", lambda path: SimpleNamespace(
        stat=lambda: SimpleNamespace(st_dev=1, st_ino=1 if "/self/" in path else 2)))
    with pytest.raises(SandboxError, match="clock namespace"):
        VERIFY_PEER_CLOCK(42)


def test_sandbox_connect_default_disabled(prepared):
    """Operator opt-in is required even with a synthetic valid authorization binding."""
    controller = prepared[0]
    controller.config = replace(controller.config, enable_connect=False)
    with pytest.raises(SandboxError, match="connect disabled"), controller.connect(
            ENV, INCARNATION, 1, connection_id="e" * 32,
            authorization_deadline=time.monotonic() + 59):
        pytest.fail("disabled connect opened stream")
    assert not controller._connections


def test_sandbox_monitor_registration_failure_releases_exact_reservation(prepared, monkeypatch):
    """Thread startup failure consumes the ID but leaves no stream/channel leak."""
    controller = prepared[0]

    def fail_start(_thread):
        """Inject failure before any monitor worker starts."""
        raise RuntimeError("injected thread startup")

    monkeypatch.setattr("developer.sandbox.leases.Thread.start", fail_start)
    with pytest.raises(SandboxError, match="registration failed"), controller.connect(
            ENV, INCARNATION, 1, connection_id="e" * 32,
            authorization_deadline=time.monotonic() + 59, control=prepared[3][0]):
        pytest.fail("failed monitor yielded a stream")
    assert not controller._connections
    assert prepared[2][0].raw.fileno() == -1
    assert prepared[3][0].fileno() == -1
    assert controller._load(ENV)["connections_used"] == ["e" * 32]


def test_sandbox_stale_monitor_object_never_revokes_reused_id():
    """Object binding, not a reusable descriptor/ID alone, controls cancellation."""
    monitor = LeaseMonitor()
    control, manager = socket.socketpair()
    stream, peer = socket.socketpair()
    unrelated, unrelated_peer = socket.socketpair()
    try:
        monitor.register("e" * 32, control, stream, lambda: True, time.monotonic() + 1)
        monitor.cancel("e" * 32, unrelated)
        assert not monitor._leases["e" * 32].cancelled.is_set()
        monitor.cancel("e" * 32, stream)
    finally:
        monitor.close()
        for raw in (control, manager, stream, peer, unrelated, unrelated_peer):
            raw.close()
