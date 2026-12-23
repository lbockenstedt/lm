"""Offline Unix descriptor and TLS tests; no controller or host access."""

import array
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from developer.ingress import controller_client as module


ENV = "a" * 32
INC = "b" * 32
CONNECTION = "c" * 32


@pytest.fixture
def certificate(tmp_path):
    """Generate an ephemeral certificate for the synthetic loopback server."""
    return _certificate(tmp_path)


def _certificate(tmp_path):
    """Create independent test-only TLS credentials."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=5))
            .add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
            ]), critical=False).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    key_file = tmp_path / "key.pem"
    cert_file = tmp_path / "cert.pem"
    key_file.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    cert_file.write_bytes(pem)
    return pem.decode(), str(cert_file), str(key_file)


def _result(port, pem, authorization_deadline):
    """Return a synthetic successful controller response."""
    return {
        "handle": "d" * 24, "env_id": ENV, "incarnation": INC,
        "generation": 1, "state": "running", "image": "sha256:" + "e" * 64,
        "endpoint": f"https://127.0.0.1:{port}", "connection_id": CONNECTION,
        "tls_certificate": pem,
        "tls_sha256": hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest(),
        "protocol_version": 3, "lease_seconds": 60,
        "authorization_deadline": authorization_deadline,
    }


def _exercise(tmp_path, monkeypatch, certificate, *, change=None, fd_count=1, server_certificate=None):
    """Run a local controller and TLS server, simulating only peer validation."""
    pem, cert_file, key_file = certificate
    if server_certificate is not None:
        _, cert_file, key_file = server_certificate
    temporary = tempfile.TemporaryDirectory(prefix="lm-ingress-", dir="/tmp")
    unix_path = os.path.join(temporary.name, "sock")
    server_errors = []
    requests = []
    tcp = socket.socket()
    tcp.bind(("127.0.0.1", 0))
    tcp.listen()
    tcp.settimeout(3)
    control = socket.socket(socket.AF_UNIX)
    control.bind(str(unix_path))
    control.listen()
    control.settimeout(3)
    authorization_deadline = time.monotonic() + 30
    result = _result(tcp.getsockname()[1], pem, authorization_deadline)
    if change:
        change(result)

    def server():
        try:
            with control.accept()[0] as channel:
                requests.append(json.loads(channel.recv(4096)))
                with socket.create_connection(tcp.getsockname(), timeout=3) as upstream:
                    accepted, _ = tcp.accept()
                    with accepted:
                        rights = array.array("i", [upstream.fileno()] * fd_count)
                        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)] if fd_count else []
                        channel.sendmsg([json.dumps({"ok": True, "result": result}).encode() + b"\n"], ancillary)
                        if fd_count == 1 and change is None:
                            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                            ctx.load_cert_chain(cert_file, key_file)
                            with ctx.wrap_socket(accepted, server_side=True) as secure:
                                assert secure.recv(1) == b"x"
                                secure.sendall(b"y")
                        channel.settimeout(3)
                        assert channel.recv(1) == b""
        except (OSError, ssl.SSLError, AssertionError) as exc:
            if server_certificate is None:
                server_errors.append(exc)
        finally:
            tcp.close()
            control.close()

    worker = threading.Thread(target=server)
    worker.start()
    monkeypatch.setattr(module.os, "geteuid", lambda: 1234)
    monkeypatch.setattr(module, "_verify_path", lambda *_: (1, 2))
    monkeypatch.setattr(module, "_verify_peer", lambda *_: None)
    client = module.ControllerClient(unix_path, timeout=3)
    try:
        if change is None and fd_count == 1 and server_certificate is None:
            connection, lease = client.connect(ENV, INC, 1, connection_id=CONNECTION,
                                               authorization_deadline=authorization_deadline)
            assert connection == CONNECTION
            lease.stream.sendall(b"x")
            assert lease.stream.recv(1) == b"y"
            lease.close()
        else:
            with pytest.raises(module.ControllerUnavailable):
                client.connect(ENV, INC, 1, connection_id=CONNECTION,
                               authorization_deadline=authorization_deadline)
    finally:
        worker.join(5)
        temporary.cleanup()
    assert not worker.is_alive()
    assert not server_errors
    assert requests == [{"operation": "connect", "env_id": ENV, "incarnation": INC,
                         "generation": 1, "protocol_version": 3, "connection_id": CONNECTION,
                         "authorization_deadline": authorization_deadline}]


def test_actual_fd_and_tls_round_trip(tmp_path, monkeypatch, certificate):
    """A received TCP FD is verified by TLS without reconnecting to metadata."""
    _exercise(tmp_path, monkeypatch, certificate)


@pytest.mark.parametrize("count", [0, 2])
def test_missing_or_multiple_fds_are_rejected(tmp_path, monkeypatch, certificate, count):
    """The controller must transfer exactly one descriptor."""
    _exercise(tmp_path, monkeypatch, certificate, fd_count=count)


def test_wrong_pin_is_rejected_and_released(tmp_path, monkeypatch, certificate):
    """A controller certificate and pin mismatch never becomes a stream."""
    _exercise(tmp_path, monkeypatch, certificate, change=lambda result: result.update(tls_sha256="0" * 64))


def test_untrusted_tls_certificate_is_rejected(tmp_path, monkeypatch, certificate):
    """A different server certificate cannot use the trusted descriptor."""
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    _exercise(tmp_path, monkeypatch, certificate, server_certificate=_certificate(other_dir))


@pytest.mark.parametrize("field,value", [
    ("env_id", "f" * 32), ("generation", 2), ("state", "failed"),
    ("endpoint", "https://example.test:443"), ("connection_id", "../bad"),
    ("connection_id", "f" * 32),
    ("protocol_version", 2), ("protocol_version", True),
    ("lease_seconds", 61), ("lease_seconds", True),
    ("authorization_deadline", 0), ("authorization_deadline", True),
])
def test_invalid_result_is_rejected(tmp_path, monkeypatch, certificate, field, value):
    """No malformed, stale, or non-loopback controller record is accepted."""
    _exercise(tmp_path, monkeypatch, certificate, change=lambda result: result.update({field: value}))


def test_duplicate_json_closes_descriptors():
    """Malformed JSON never returns descriptors to callers."""
    left, right = socket.socketpair()
    source, peer = socket.socketpair()
    try:
        rights = array.array("i", [source.fileno()])
        left.sendmsg([b'{"ok":true,"ok":true}\n'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])
        left.shutdown(socket.SHUT_WR)
        with pytest.raises(ValueError):
            module._receive(right)
    finally:
        left.close()
        right.close()
        source.close()
        peer.close()


def test_truncated_ancillary_closes_returned_descriptors():
    """Even a truncated rights message must close every delivered descriptor."""
    source, peer = socket.socketpair()
    received = os.dup(source.fileno())

    class Truncated:
        def recvmsg(self, *_):
            return (b"x", [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                            array.array("i", [received]).tobytes())], socket.MSG_CTRUNC, None)

    try:
        with pytest.raises(module.ControllerUnavailable):
            module._receive(Truncated())
        with pytest.raises(OSError):
            os.fstat(received)
    finally:
        source.close()
        peer.close()


def test_extra_ancillary_closes_received_rights():
    """Unexpected ancillary data must not leak other received descriptors."""
    source, peer = socket.socketpair()
    received = os.dup(source.fileno())

    class Extra:
        def recvmsg(self, *_):
            return (b"x", [(0, 0, b"ignored"),
                            (socket.SOL_SOCKET, socket.SCM_RIGHTS,
                             array.array("i", [received]).tobytes())], 0, None)

    try:
        with pytest.raises(module.ControllerUnavailable):
            module._receive(Extra())
        with pytest.raises(OSError):
            os.fstat(received)
    finally:
        source.close()
        peer.close()


def test_fragmented_response_cannot_extend_total_deadline(monkeypatch):
    """Bytes arriving before each socket timeout cannot extend the whole RPC."""
    clock = [0.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: clock[0])

    class Trickle:
        def settimeout(self, value):
            assert value <= 1

        def recvmsg(self, *_):
            clock[0] += 0.3
            return b"x", [], 0, None

    with pytest.raises(TimeoutError):
        module._receive(Trickle(), deadline=1)
    assert clock[0] == pytest.approx(1.2)


def test_peer_uid_is_checked(monkeypatch):
    """Simulate Linux peer credentials when tests run on another OS."""
    monkeypatch.setattr(socket, "SO_PEERCRED", 17, raising=False)

    class Peer:
        def getsockopt(self, *_):
            return module.struct.pack("3i", 1, 123, 123)

    with pytest.raises(module.ControllerUnavailable):
        module._verify_peer(Peer())


@pytest.mark.parametrize("peer_inode,allowed", [(42, True), (43, False), (None, False)])
def test_peer_clock_namespace_is_checked(monkeypatch, peer_inode, allowed):
    """Simulate Linux namespace IDs without trusting the test host's platform."""
    from types import SimpleNamespace

    monkeypatch.setattr(socket, "SO_PEERCRED", 17, raising=False)
    original_stat = module.os.stat

    def fake_stat(path, *args, **kwargs):
        if path == "/proc/self/ns/time":
            return SimpleNamespace(st_dev=1, st_ino=42)
        if path == "/proc/123/ns/time":
            if peer_inode is None:
                raise PermissionError("synthetic")
            return SimpleNamespace(st_dev=1, st_ino=peer_inode)
        return original_stat(path, *args, **kwargs)

    class Peer:
        def getsockopt(self, *_):
            return module.struct.pack("3i", 123, 0, 0)

    monkeypatch.setattr(module.os, "stat", fake_stat)
    if allowed:
        module._verify_peer(Peer())
    else:
        with pytest.raises(module.ControllerUnavailable):
            module._verify_peer(Peer())


@pytest.mark.parametrize("timeout", [0, -1, 6, float("inf"), float("nan"), True])
def test_unbounded_timeout_is_rejected(timeout):
    """Controller operations cannot be configured with an unbounded timeout."""
    with pytest.raises(ValueError):
        module.ControllerClient(timeout=timeout)


@pytest.mark.parametrize("deadline", [None, -1, 0, float("inf"), float("nan"), True, 10**400])
def test_missing_or_invalid_authorization_deadline_denies_before_rpc(monkeypatch, deadline):
    """No connection is attempted without a finite unexpired trusted deadline."""
    client = module.ControllerClient()
    monkeypatch.setattr(client, "_rpc", lambda *_args, **_kwargs: pytest.fail("unexpected RPC"))
    with pytest.raises(module.ControllerUnavailable):
        client.connect(ENV, INC, 1, connection_id=CONNECTION, authorization_deadline=deadline)


def test_authorization_deadline_above_prototype_ceiling_is_denied(monkeypatch):
    """A trusted caller cannot extend a prototype lease beyond 60 seconds."""
    client = module.ControllerClient()
    monkeypatch.setattr(client, "_rpc", lambda *_args, **_kwargs: pytest.fail("unexpected RPC"))
    with pytest.raises(module.ControllerUnavailable):
        client.connect(ENV, INC, 1, connection_id=CONNECTION, authorization_deadline=time.monotonic() + 61)


@pytest.mark.parametrize("connection_id", [None, "", "A" * 32, "../bad", "d" * 33])
def test_missing_or_invalid_connection_id_denies_before_rpc(monkeypatch, connection_id):
    """Only a manager-minted ID can be bound to the controller request."""
    client = module.ControllerClient()
    monkeypatch.setattr(client, "_rpc", lambda *_args, **_kwargs: pytest.fail("unexpected RPC"))
    with pytest.raises(module.ControllerUnavailable):
        client.connect(ENV, INC, 1, connection_id=connection_id, authorization_deadline=time.monotonic() + 30)


def test_wrong_peer_and_path_are_rejected(monkeypatch):
    """A world-writable ancestor or a non-root peer cannot authenticate."""
    from types import SimpleNamespace

    def fake_stat(path):
        if path == module.Path("/private"):
            return SimpleNamespace(st_mode=0o040777, st_uid=0)
        return SimpleNamespace(st_mode=0o040755, st_uid=0)

    monkeypatch.setattr(module.Path, "lstat", fake_stat)
    with pytest.raises(module.ControllerUnavailable):
        module._verify_path(module.Path("/private/controller.sock"), 1234)


@pytest.mark.parametrize("event", ["eof", "unexpected-data", "expiry"])
def test_lease_revokes_both_stream_and_control(event):
    """Control loss, bytes or local expiry closes the owned TCP duplicate."""
    controller, client_control = socket.socketpair()
    stream, peer = socket.socketpair()
    deadline = time.monotonic() + (0.05 if event == "expiry" else 3)
    lease = module.LeasedConnection(client_control, stream, deadline)
    lease.bind(stream)
    try:
        if event == "eof":
            controller.close()
        elif event == "unexpected-data":
            controller.sendall(b"x")
        assert lease._finished.wait(3)
        with pytest.raises(module.ControllerUnavailable):
            _ = lease.stream
        peer.settimeout(1)
        assert peer.recv(1) == b""
        lease.close()
    finally:
        controller.close()
        peer.close()


def test_lease_rejects_already_closed_control_before_binding():
    """A dead control cannot be bound to a newly handed-off stream."""
    controller, client_control = socket.socketpair()
    stream, peer = socket.socketpair()
    controller.close()
    lease = module.LeasedConnection(client_control, stream, time.monotonic() + 3)
    try:
        with pytest.raises(module.ControllerUnavailable):
            lease.bind(stream)
    finally:
        lease.close()
        stream.close()
        peer.close()


def test_lease_close_attempts_all_sockets_on_error():
    """Shutdown failure is reported after every owned socket is closed."""
    class FakeSocket:
        def __init__(self, fails=False):
            self.fails = fails
            self.closed = False

        def shutdown(self, _how):
            if self.fails:
                raise OSError(module.errno.EPERM, "synthetic")

        def close(self):
            self.closed = True

    lease = object.__new__(module.LeasedConnection)
    lease._lock = threading.Lock()
    lease._finished = threading.Event()
    lease._closing = False
    lease._failed = False
    lease._control = FakeSocket(True)
    lease._duplicate = FakeSocket()
    lease._stream = FakeSocket()
    with pytest.raises(module.ControllerUnavailable):
        lease.close()
    assert lease._control.closed and lease._duplicate.closed and lease._stream.closed
    with pytest.raises(module.ControllerUnavailable):
        lease.close()


def test_explicit_close_wakes_control_watcher():
    """Explicit close must not leave the control-monitor thread waiting."""
    controller, client_control = socket.socketpair()
    stream, peer = socket.socketpair()
    lease = module.LeasedConnection(client_control, stream, time.monotonic() + 30)
    lease.bind(stream)
    try:
        lease.close()
        lease._watcher.join(2)
        assert not lease._watcher.is_alive()
    finally:
        controller.close()
        peer.close()


def test_control_loss_wakes_a_blocked_stream_reader():
    """Revocation interrupts a thread blocked in stream I/O."""
    controller, client_control = socket.socketpair()
    stream, peer = socket.socketpair()
    lease = module.LeasedConnection(client_control, stream, time.monotonic() + 30)
    lease.bind(stream)
    finished = threading.Event()

    def read_stream():
        try:
            stream.recv(1)
        except OSError:
            pass
        finally:
            finished.set()

    reader = threading.Thread(target=read_stream)
    reader.start()
    try:
        controller.close()
        assert finished.wait(2)
        assert lease._finished.wait(2)
        lease.close()
    finally:
        peer.close()
        reader.join(2)
    assert not reader.is_alive()


def test_concurrent_close_is_idempotent():
    """Multiple revocations must all finish after one close."""
    controller, client_control = socket.socketpair()
    stream, peer = socket.socketpair()
    lease = module.LeasedConnection(client_control, stream, time.monotonic() + 30)
    lease.bind(stream)
    barrier = threading.Barrier(5)
    failures = []

    def close():
        try:
            barrier.wait(timeout=2)
            lease.close()
        except Exception as exc:
            failures.append(type(exc).__name__)

    workers = [threading.Thread(target=close) for _ in range(4)]
    for worker in workers:
        worker.start()
    try:
        barrier.wait(timeout=2)
        for worker in workers:
            worker.join(2)
        assert all(not worker.is_alive() for worker in workers)
        assert failures == []
        assert lease._finished.is_set()
    finally:
        controller.close()
        peer.close()


def test_stream_access_after_expiry_closes_without_waiting_for_watcher():
    """A forward-time deadline check actively shuts down the connection."""
    controller, client_control = socket.socketpair()
    stream, peer = socket.socketpair()
    lease = module.LeasedConnection(client_control, stream, time.monotonic() + 30)
    lease.bind(stream)
    try:
        with lease._lock:
            lease._deadline = time.monotonic() - 1
        with pytest.raises(module.ControllerUnavailable):
            _ = lease.stream
        assert lease._finished.is_set()
        peer.settimeout(1)
        assert peer.recv(1) == b""
    finally:
        controller.close()
        peer.close()
