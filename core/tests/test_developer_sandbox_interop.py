"""Offline v3 controller/receiver integration; host security is simulated."""

import os
import socket
import ssl
import struct
import tempfile
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest
from test_developer_sandbox_boundary import ENV, IMAGE, INCARNATION

from developer.ingress import controller_client as ingress
from developer.sandbox import controller as sandbox_module
from developer.sandbox import server

pytest_plugins = ["test_developer_sandbox_boundary"]


@pytest.mark.parametrize("end_by", ["client", "controller", "disconnect", "partial"])
def test_controller_receiver_tls_and_replay(sandbox, tmp_path, monkeypatch, end_by):
    """Exchange or interrupt a real handoff and reject the consumed ID's replay."""
    controller, _runner = sandbox
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.bind(("127.0.0.1", 0))
    tcp.listen()
    tcp.settimeout(5)
    controller.config = replace(controller.config, first_port=tcp.getsockname()[1])
    certificate = controller._certificate
    key_material = {}

    def capture_certificate(record):
        cert, key = certificate(record)
        key_material.update(cert=cert, key=key)
        return cert, key

    monkeypatch.setattr(controller, "_certificate", capture_certificate)
    controller.start(ENV, INCARNATION, 1, IMAGE)
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(key_material["cert"])
    key_path.write_bytes(key_material["key"])
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert_path, key_path)
    unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    rpc_dir = tempfile.TemporaryDirectory(prefix="lm-v3-", dir="/tmp")
    path = Path(rpc_dir.name) / "control.sock"
    unix.bind(str(path))
    unix.listen()
    unix.settimeout(5)
    failures = []
    handoffs = []

    class MarkedSocket:
        """Perform real TCP I/O while simulating privileged SO_MARK."""

        def __init__(self, *args):
            self.raw = socket.socket(*args)

        def __getattr__(self, name):
            return getattr(self.raw, name)

        def setsockopt(self, level, option, value):
            if option != sandbox_module.socket.SO_MARK:
                self.raw.setsockopt(level, option, value)

    class SocketModule:
        """Override only the controller's outbound socket constructor."""

        SO_MARK = getattr(socket, "SO_MARK", 36)
        socket = MarkedSocket

        def __getattr__(self, name):
            return getattr(socket, name)

    class ControllerPeer:
        """Use actual Unix IO but simulate Linux manager peer credentials."""

        def __init__(self, raw):
            self.raw = raw

        def __getattr__(self, name):
            return getattr(self.raw, name)

        def getsockopt(self, *_args):
            return struct.pack("3i", os.getpid(), 1234, 0)

        def sendmsg(self, buffers, ancillary, flags):
            if end_by == "partial":
                buffers = [buffers[0][:10]]
            return self.raw.sendmsg(buffers, ancillary, flags)

    def serve_control():
        try:
            for _ in range(2):
                conn, _address = unix.accept()
                retained = False
                try:
                    retained = server.handle_connection(controller, ControllerPeer(conn), 1234)
                except sandbox_module.SandboxError:
                    if end_by != "partial":
                        raise
                    handoffs.append("partial")
                else:
                    handoffs.append(retained)
                finally:
                    if not retained:
                        conn.close()
        except Exception as exc:  # noqa: BLE001 - report thread errors to the test
            failures.append(exc)

    def serve_tls():
        try:
            conn, _address = tcp.accept()
            with tls.wrap_socket(conn, server_side=True) as stream:
                stream.settimeout(5)
                assert stream.recv(4) == b"ping"
                stream.sendall(b"pong")
                assert stream.recv(1) == b""
        except (ssl.SSLError, ConnectionResetError) as exc:
            if end_by != "partial":
                failures.append(exc)
        except Exception as exc:  # noqa: BLE001 - report thread errors to the test
            failures.append(exc)

    monkeypatch.setattr(sandbox_module, "socket", SocketModule())
    monkeypatch.setattr(socket, "SO_PEERCRED", 17, raising=False)
    monkeypatch.setattr(ingress, "_verify_peer", lambda _control: None)
    monkeypatch.setattr(ingress, "_verify_path", lambda _path, _uid: (1, 1))
    control_thread = threading.Thread(target=serve_control, daemon=True)
    tls_thread = threading.Thread(target=serve_tls, daemon=True)
    control_thread.start()
    tls_thread.start()
    client = ingress.ControllerClient(str(path))
    deadline = time.monotonic() + 30
    connection_id = "e" * 32
    lease = None
    try:
        if end_by == "partial":
            with pytest.raises(ingress.ControllerUnavailable):
                client.connect(ENV, INCARNATION, 1, connection_id=connection_id,
                               authorization_deadline=deadline)
            assert connection_id not in controller._connections
        else:
            returned, lease = client.connect(
                ENV, INCARNATION, 1, connection_id=connection_id,
                authorization_deadline=deadline,
            )
            assert returned == connection_id
            lease.stream.sendall(b"ping")
            assert lease.stream.recv(4) == b"pong"
            if end_by == "controller":
                assert controller.stop(ENV, INCARNATION, 1)["state"] == "stopped"
                with pytest.raises(ingress.ControllerUnavailable):
                    _ = lease.stream
            if end_by == "disconnect":
                lease._control.shutdown(socket.SHUT_RDWR)
                with pytest.raises(ingress.ControllerUnavailable):
                    _ = lease.stream
                limit = time.monotonic() + 3
                while connection_id in controller._connections and time.monotonic() < limit:
                    time.sleep(0.01)
                assert connection_id not in controller._connections
            lease.close()
            lease = None
        with pytest.raises(ingress.ControllerUnavailable):
            client.connect(ENV, INCARNATION, 1, connection_id=connection_id,
                           authorization_deadline=deadline)
    finally:
        if lease is not None:
            lease.close()
        control_thread.join(timeout=6)
        tls_thread.join(timeout=6)
        unix.close()
        tcp.close()
        rpc_dir.cleanup()
    assert not control_thread.is_alive() and not tls_thread.is_alive()
    assert not failures
    assert handoffs == (["partial", False] if end_by == "partial" else [True, False])
