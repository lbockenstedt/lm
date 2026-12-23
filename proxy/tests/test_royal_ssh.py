"""Exercise the Royal SSH broker with real local SSH clients and targets."""

import asyncio
import datetime
import errno
import ipaddress
import logging
import select
import socket
import ssl
from pathlib import Path
from types import SimpleNamespace

import asyncssh
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from proxy.royal_gateway_tunnel import _relay
from proxy.src import royal_ssh
from proxy.src.proxy_spoke import ProxySpoke
from proxy.src.royal_ssh import RoyalSSHBroker
from royal_broker import RoyalBroker
from royal_config import config_version


@pytest.fixture
def gateway_tls(tmp_path):
    """Create a test CA, proxy identity and two distinct gateway identities."""
    now = datetime.datetime.now(datetime.timezone.utc)  # noqa: UP017 - Python 3.9
    ca_key = Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(minutes=1))
          .not_valid_after(now + datetime.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_key, None))
    ca_pem = ca.public_bytes(serialization.Encoding.PEM).decode()

    def identity(name, san=False):
        key = Ed25519PrivateKey.generate()
        builder = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                   .issuer_name(ca_name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(minutes=1))
                   .not_valid_after(now + datetime.timedelta(days=1)))
        if san:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                critical=False)
        cert = builder.sign(ca_key, None).public_bytes(serialization.Encoding.PEM)
        key_path, cert_path = tmp_path / (name + ".key"), tmp_path / (name + ".crt")
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                               serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        cert_path.write_bytes(cert)
        return str(cert_path), str(key_path), cert.decode()

    return SimpleNamespace(ca=ca_pem, server=identity("proxy", True),
                           client=identity("gateway"), other=identity("other"),
                           ssh_key=asyncssh.generate_private_key("ssh-ed25519"))


def _gateway_config(tls):
    """Return the public gateway trust configuration."""
    return {"gateway_ca": tls.ca, "gateway_certificates": tls.client[2],
            "authorized_clients": [tls.ssh_key.get_fingerprint("sha256")]}


def _client_username(tls):
    """Select the device and the client's configured key fingerprint."""
    return "device-id|" + tls.ssh_key.get_fingerprint("sha256")


async def _gateway_listener(broker, tls, client=None, server_name="127.0.0.1"):
    """Forward a local SSH connection over the mutual-TLS gateway transport."""
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cadata=tls.ca)
    context.load_cert_chain(*(client or tls.client)[:2])

    return await asyncio.start_server(
        lambda reader, writer: _relay(reader, writer, "127.0.0.1",
                                      broker.listener.getsockname()[1],
                                      server_name, context),
        "127.0.0.1", 0)


async def _assert_peer_closed(reader):
    """Accept an orderly EOF or a reset from a closed gateway connection."""
    try:
        assert await asyncio.wait_for(reader.read(1), 3) == b""
    except ConnectionResetError:
        pass


class Target(asyncssh.SSHServer):
    """A fake device accepting only its configured password."""

    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        return username == "device-user" and password == "device-password-marker"


class Client(asyncssh.SSHClient):
    """Respond to the broker's approval prompt."""

    def kbdint_auth_requested(self):
        return ""

    def kbdint_challenge_received(self, name, instructions, lang, prompts):
        return [""] * len(prompts)


class _FailOnceListener:
    """Inject one accept error while retaining a real listening socket."""

    def __init__(self, listener, error):
        """Store the listener and error to inject."""
        self.listener = listener
        self.error = error

    def accept(self):
        """Raise the injected error once, then accept normally."""
        if self.error is not None:
            error, self.error = self.error, None
            raise OSError(error, "injected accept error")
        return self.listener.accept()

    def fileno(self):
        """Expose the underlying listening descriptor."""
        return self.listener.fileno()

    def getsockname(self):
        """Expose the underlying bound address."""
        return self.listener.getsockname()

    def close(self):
        """Close the underlying listener."""
        self.listener.close()


@pytest.mark.asyncio
async def test_approved_session_relays_and_credentials_are_one_use(tmp_path, monkeypatch, caplog, gateway_tls):
    """Only the live challenge opens one verified target shell, without logging its login."""
    host_key = asyncssh.generate_private_key("ssh-ed25519")

    async def target_process(process):
        process.stdout.write(b"target-ready\n")
        process.exit(0)

    target = await asyncssh.create_server(Target, "127.0.0.1", 0,
                                          server_host_keys=[host_key],
                                          process_factory=target_process, encoding=None)
    target_port = target.get_port()
    key_text = host_key.export_public_key().decode().strip()
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    deliveries = []

    class Control:
        async def request_royal_ssh(self, data):
            deliveries.append(data.copy())
            assert broker.accept_credential({"challenge": data["challenge"],
                                             "address": "127.0.0.1",
                                             "username": "device-user",
                                             "password": "device-password-marker"})
            assert not broker.accept_credential({"challenge": data["challenge"],
                                                 "address": "127.0.0.1",
                                                 "username": "device-user",
                                                 "password": "device-password-marker"})
            return {"status": "SUCCESS"}

    proxy.control_plane = Control()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1", "config_version": "a" * 64,
                        **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"[127.0.0.1]:{target_port} {key_text}\n"})
    gateway = await _gateway_listener(broker, gateway_tls)
    connect = asyncssh.connect

    def connect_target(host, **kwargs):
        return connect(host, port=target_port, **kwargs)

    monkeypatch.setattr("proxy.src.royal_ssh.asyncssh.connect", connect_target)
    caplog.set_level(logging.DEBUG, logger="asyncssh")
    asyncssh.set_debug_level(3)
    try:
        async with connect("127.0.0.1", gateway.sockets[0].getsockname()[1],
                           username=_client_username(gateway_tls), client_factory=Client,
                           known_hosts=None, client_keys=[gateway_tls.ssh_key], agent_path=None) as conn:
            result = await conn.run(encoding=None)
            assert b"target-ready" in result.stdout
            assert result.exit_status == 0
            with pytest.raises(asyncssh.ChannelOpenError):
                await conn.open_connection("127.0.0.1", target_port)
            with pytest.raises(asyncssh.ProcessError):
                await conn.run(check=True, encoding=None)
        assert len(deliveries) == 1
        assert deliveries[0]["device_id"] == "device-id"
        assert "device-password-marker" not in caplog.text
        assert not any(hasattr(record, "packet") for record in caplog.records)
        assert "Trying password auth" in caplog.text
    finally:
        asyncssh.set_debug_level(1)
        gateway.close()
        await gateway.wait_closed()
        await broker.stop()
        target.close()
        await target.wait_closed()


@pytest.mark.asyncio
async def test_unknown_gateway_cannot_authenticate(tmp_path, gateway_tls):
    """A client outside the configured gateway networks never submits a request."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    target_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1", "config_version": "a" * 64,
                        **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["192.0.2.1/32"],
                        "known_hosts": f"device.example {target_key}"})
    gateway = await _gateway_listener(broker, gateway_tls)
    try:
        with pytest.raises((asyncssh.Error, OSError)):
            await asyncssh.connect("127.0.0.1", gateway.sockets[0].getsockname()[1],
                                   username=_client_username(gateway_tls), client_factory=Client,
                                   known_hosts=None, client_keys=[gateway_tls.ssh_key], agent_path=None)
        assert not broker.pending
    finally:
        gateway.close()
        await gateway.wait_closed()
        await broker.stop()


@pytest.mark.asyncio
async def test_gateway_certificate_must_be_explicitly_pinned(tmp_path, gateway_tls):
    """A different valid certificate from the same CA cannot reach SSH."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    target_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1",
                        "config_version": "a" * 64, **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {target_key}"})
    gateway = await _gateway_listener(broker, gateway_tls, client=gateway_tls.other)
    try:
        with pytest.raises((asyncssh.Error, OSError)):
            await asyncssh.connect("127.0.0.1", gateway.sockets[0].getsockname()[1],
                                   username=_client_username(gateway_tls), client_factory=Client,
                                   known_hosts=None, client_keys=[gateway_tls.ssh_key], agent_path=None)
        assert not broker.pending and not broker.connections
    finally:
        gateway.close()
        await gateway.wait_closed()
        await broker.stop()


@pytest.mark.asyncio
async def test_gateway_local_client_needs_the_selected_private_key(tmp_path, gateway_tls):
    """Gateway-local access alone cannot register an approval challenge."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    target_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1",
                        "config_version": "a" * 64, **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {target_key}"})
    gateway = await _gateway_listener(broker, gateway_tls)
    wrong_key = asyncssh.generate_private_key("ssh-ed25519")
    try:
        with pytest.raises(asyncssh.PermissionDenied):
            await asyncssh.connect("127.0.0.1", gateway.sockets[0].getsockname()[1],
                                   username=_client_username(gateway_tls), client_keys=[wrong_key],
                                   known_hosts=None, agent_path=None)
        assert not broker.pending
    finally:
        gateway.close()
        await gateway.wait_closed()
        await broker.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["missing_client_certificate", "wrong_proxy_name"])
async def test_gateway_tls_rejects_missing_identity_or_wrong_proxy(tmp_path, gateway_tls, kind):
    """Neither anonymous clients nor an unverified proxy can reach SSH."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    target_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1",
                        "config_version": "a" * 64, **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {target_key}"})
    gateway = None
    try:
        if kind == "missing_client_certificate":
            context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cadata=gateway_tls.ca)
            try:
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", broker.listener.getsockname()[1],
                    ssl=context, server_hostname="127.0.0.1")
                writer.write(b"SSH-2.0-no-certificate\r\n")
                await writer.drain()
                assert await asyncio.wait_for(reader.read(1), 5) == b""
                writer.close()
                await writer.wait_closed()
            except (OSError, ssl.SSLError):
                pass
        else:
            gateway = await _gateway_listener(broker, gateway_tls, server_name="wrong.example")
            with pytest.raises((asyncssh.Error, OSError)):
                await asyncssh.connect("127.0.0.1", gateway.sockets[0].getsockname()[1],
                                       username=_client_username(gateway_tls), client_factory=Client,
                                       known_hosts=None, client_keys=[gateway_tls.ssh_key], agent_path=None)
        assert not broker.pending and not broker.connections
    finally:
        if gateway is not None:
            gateway.close()
            await gateway.wait_closed()
        await broker.stop()


@pytest.mark.asyncio
async def test_disconnect_invalidates_pending_approval(tmp_path, gateway_tls):
    """A disconnected SSH connection cannot receive a late credential."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    registered = asyncio.Event()
    request = {}

    class Control:
        async def request_royal_ssh(self, data):
            request.update(data)
            registered.set()
            return {"status": "SUCCESS"}

    proxy.control_plane = Control()
    target_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1", "config_version": "a" * 64,
                        **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {target_key}"})
    gateway = await _gateway_listener(broker, gateway_tls)
    conn = await asyncssh.connect(
        "127.0.0.1", gateway.sockets[0].getsockname()[1], username=_client_username(gateway_tls),
        client_factory=Client, known_hosts=None, client_keys=[gateway_tls.ssh_key], agent_path=None)
    try:
        await conn.create_process(encoding=None)
        await asyncio.wait_for(registered.wait(), 5)
        conn.close()
        await conn.wait_closed()
        for _ in range(50):
            if not broker.pending:
                break
            await asyncio.sleep(0.01)
        assert not broker.accept_credential({"challenge": request["challenge"],
                                             "address": "127.0.0.1",
                                             "username": "device-user",
                                             "password": "device-password-marker"})
    finally:
        conn.close()
        await conn.wait_closed()
        gateway.close()
        await gateway.wait_closed()
        await broker.stop()


@pytest.mark.asyncio
async def test_device_host_key_mismatch_never_sends_password(tmp_path, monkeypatch, gateway_tls):
    """A device with an untrusted key is rejected before password authentication."""
    attempts = []

    class Untrusted(Target):
        def validate_password(self, username, password):
            attempts.append(username)
            return True

    target = await asyncssh.create_server(
        Untrusted, "127.0.0.1", 0,
        server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")])
    target_port = target.get_port()
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)

    class Control:
        async def request_royal_ssh(self, data):
            accepted = broker.accept_credential({"challenge": data["challenge"],
                                                 "address": "127.0.0.1",
                                                 "username": "device-user",
                                                 "password": "device-password-marker"})
            return {"status": "SUCCESS" if accepted else "ERROR"}

    proxy.control_plane = Control()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1", "config_version": "a" * 64,
                        **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"[127.0.0.1]:{target_port} {trusted_key}\n"})
    gateway = await _gateway_listener(broker, gateway_tls)
    connect = asyncssh.connect
    monkeypatch.setattr("proxy.src.royal_ssh.asyncssh.connect",
                        lambda host, **kwargs: connect(host, port=target_port, **kwargs))
    try:
        async with connect("127.0.0.1", gateway.sockets[0].getsockname()[1],
                           username=_client_username(gateway_tls), client_factory=Client,
                           known_hosts=None, client_keys=[gateway_tls.ssh_key], agent_path=None) as conn:
            result = await conn.run(encoding=None)
            assert result.exit_status == 1
        assert not attempts
    finally:
        gateway.close()
        await gateway.wait_closed()
        await broker.stop()
        target.close()
        await target.wait_closed()


@pytest.mark.parametrize("partial_hello", [False, True])
@pytest.mark.asyncio
async def test_stop_closes_incomplete_gateway_tls_handshake(tmp_path, gateway_tls, partial_hello, monkeypatch):
    """Shutdown closes a gateway accepted before its TLS handshake completes."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1",
                        "config_version": "a" * 64, **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {trusted_key}"})
    handshake_started = asyncio.Event()
    start_tls = asyncio.StreamWriter.start_tls

    async def observe_handshake(writer, *args, **kwargs):
        """Signal only when the server begins the TLS upgrade."""
        handshake_started.set()
        return await start_tls(writer, *args, **kwargs)

    monkeypatch.setattr(asyncio.StreamWriter, "start_tls", observe_handshake)
    reader, writer = await asyncio.open_connection("127.0.0.1", broker.listener.getsockname()[1])
    try:
        if partial_hello:
            writer.write(b"\x16\x03\x03\x00")
            await writer.drain()

        async def wait_for_accept():
            """Wait until the server owns the accepted transport."""
            while not broker.gateways:
                await asyncio.sleep(0.01)

        await asyncio.wait_for(wait_for_accept(), 5)
        accepted = next(iter(broker.gateways))
        await asyncio.wait_for(handshake_started.wait(), 3)
        await asyncio.wait_for(broker.stop(), 3)
        assert accepted.socket.fileno() == -1
        await _assert_peer_closed(reader)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionResetError:
            pass
        await broker.stop()


@pytest.mark.asyncio
async def test_stop_closes_gateway_before_handoff_task_runs(tmp_path, gateway_tls):
    """A newly accepted socket cannot escape shutdown when its task is still queued."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1",
                        "config_version": "a" * 64, **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {trusted_key}"})
    client = socket.create_connection(broker.listener.getsockname(), timeout=3)
    client.settimeout(3)
    try:
        asyncio.get_running_loop().remove_reader(broker.listener.fileno())
        ready, _, _ = await asyncio.to_thread(select.select, [broker.listener], [], [], 3)
        assert ready
        broker._accept_gateways()
        accepted = next(iter(broker.gateways))
        assert not accepted.handing_off
        broker.running = False
        await broker._stop()
        assert accepted.socket.fileno() == -1
        assert await asyncio.to_thread(client.recv, 1) == b""
    finally:
        client.close()
        await broker.stop()


@pytest.mark.asyncio
async def test_stop_waits_for_queued_gateway_handoff(tmp_path, gateway_tls, monkeypatch):
    """A transport handoff in progress must finish ownership before shutdown returns."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1",
                        "config_version": "a" * 64, **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {trusted_key}"})
    loop = asyncio.get_running_loop()
    original = loop.connect_accepted_socket
    handoff_started, continue_handoff = asyncio.Event(), asyncio.Event()

    async def delayed_handoff(*args, **kwargs):
        """Hold the handoff at its asynchronous boundary."""
        handoff_started.set()
        await continue_handoff.wait()
        return await original(*args, **kwargs)

    monkeypatch.setattr(loop, "connect_accepted_socket", delayed_handoff)
    reader, writer = await asyncio.open_connection("127.0.0.1", broker.listener.getsockname()[1])
    try:
        await asyncio.wait_for(handoff_started.wait(), 3)
        accepted = next(iter(broker.gateways))
        stopping = asyncio.create_task(broker.stop())
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert not stopping.done()
        continue_handoff.set()
        await asyncio.wait_for(stopping, 3)
        assert accepted.socket.fileno() == -1
        await _assert_peer_closed(reader)
    finally:
        continue_handoff.set()
        writer.close()
        await writer.wait_closed()
        await broker.stop()


@pytest.mark.asyncio
async def test_failed_gateway_handoff_closes_accepted_socket(tmp_path, gateway_tls, monkeypatch):
    """A failed transport handoff does not leave the accepted connection open."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1",
                        "config_version": "a" * 64, **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {trusted_key}"})
    loop = asyncio.get_running_loop()

    async def fail_handoff(*_args, **_kwargs):
        """Simulate transport setup failing before ownership is transferred."""
        raise OSError("handoff failed")

    monkeypatch.setattr(loop, "connect_accepted_socket", fail_handoff)
    reader, writer = await asyncio.open_connection("127.0.0.1", broker.listener.getsockname()[1])
    try:
        await _assert_peer_closed(reader)
        await asyncio.wait_for(broker.stop(), 3)
    finally:
        writer.close()
        await writer.wait_closed()
        await broker.stop()


@pytest.mark.asyncio
async def test_failed_accepted_socket_cleanup_is_reported():
    """Keep accepted sockets visible if setup and the first close both fail."""
    class BrokenSocket:
        def __init__(self):
            """Set up a socket that fails its first close."""
            self.closed = False

        def fileno(self):
            """Report a descriptor that no close has released."""
            return 7

        def setblocking(self, _blocking):
            """Fail before transport handoff."""
            raise OSError("setup failed")

        def close(self):
            """Fail once, then allow cleanup."""
            if not self.closed:
                self.closed = True
                raise OSError("close failed")

    sock = BrokenSocket()

    class Listener:
        def __init__(self):
            """Accept exactly one socket."""
            self.accepted = False

        def accept(self):
            """Return the broken socket once."""
            if self.accepted:
                raise BlockingIOError()
            self.accepted = True
            return sock, ("127.0.0.1", 1)

    broker = RoyalSSHBroker(SimpleNamespace())
    broker.listener = Listener()
    broker.running = True
    broker._accept_gateways()
    assert len(broker.gateways) == 1
    broker.listener = None
    with pytest.raises(RuntimeError, match="shutdown failed"):
        await broker.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["disallowed_peer", "capacity"])
async def test_rejected_gateway_close_failure_is_reported(monkeypatch, reason):
    """A failed rejection close cannot be hidden by a later successful close."""
    class BrokenSocket:
        def __init__(self):
            """Record close attempts."""
            self.closes = 0
            self.descriptor = 7

        def fileno(self):
            """Report the descriptor until the test releases it."""
            return self.descriptor

        def setblocking(self, _blocking):
            """Accept nonblocking setup."""

        def close(self):
            """Fail the first close; later calls do not prove it closed."""
            self.closes += 1
            if self.closes == 1:
                raise OSError("close failed")

    sock = BrokenSocket()

    class Listener:
        def __init__(self):
            """Accept the test socket once."""
            self.accepted = False

        def accept(self):
            """Return the test socket once."""
            if self.accepted:
                raise BlockingIOError()
            self.accepted = True
            return sock, ("127.0.0.1", 1)

    broker = RoyalSSHBroker(SimpleNamespace())
    broker.listener = Listener()
    broker.running = True
    monkeypatch.setattr(broker, "gateway_allowed", lambda _peer: reason == "capacity")
    if reason == "capacity":
        monkeypatch.setattr("proxy.src.royal_ssh._MAX_GATEWAYS", 0)
    broker._accept_gateways()
    assert len(broker.gateways) == 1
    broker.listener = None
    with pytest.raises(RuntimeError, match="shutdown failed"):
        await broker.stop()
    # The next attempt succeeds once the descriptor is really released.
    sock.descriptor = -1
    await broker.stop()
    assert not broker.gateways


@pytest.mark.asyncio
async def test_failed_close_that_released_the_descriptor_frees_capacity(monkeypatch):
    """A close error on a released descriptor must not use up a gateway slot for good."""
    left, right = socket.socketpair()

    class ReleasedWithError:
        """Close the real socket, then report an error as the kernel may."""
        setblocking = left.setblocking
        fileno = left.fileno

        def close(self):
            """Release the descriptor and raise."""
            left.close()
            raise OSError("close failed")

    accepted = [(ReleasedWithError(), ("127.0.0.1", 1))]

    class Listener:
        def accept(self):
            """Return the test socket once."""
            if not accepted:
                raise BlockingIOError()
            return accepted.pop()

    broker = RoyalSSHBroker(SimpleNamespace())
    broker.listener = Listener()
    broker.running = True
    monkeypatch.setattr(broker, "gateway_allowed", lambda _peer: False)
    try:
        broker._accept_gateways()
        assert not broker.gateways
        broker.listener = None
        await broker.stop()
    finally:
        right.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("connected, ignores_cancel", [(False, False), (False, True), (True, True)])
async def test_stop_bounds_a_handoff_that_never_completes(
        tmp_path, gateway_tls, monkeypatch, connected, ignores_cancel):
    """Shutdown ends in bounded time and reports a socket it could not close."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1",
                        "config_version": "a" * 64, **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {trusted_key}"})
    started, release = asyncio.Event(), asyncio.Event()

    real_handoff = asyncio.get_running_loop().connect_accepted_socket

    async def stuck_handoff(*args, **kwargs):
        """Never complete, and optionally outlive cancellation too."""
        if connected:
            await real_handoff(*args, **kwargs)
        started.set()
        while not release.is_set():
            try:
                await release.wait()
            except asyncio.CancelledError:
                if not ignores_cancel:
                    raise
        raise OSError("handoff ended")

    monkeypatch.setattr(asyncio.get_running_loop(), "connect_accepted_socket", stuck_handoff)
    monkeypatch.setattr(royal_ssh, "_HANDOFF_TIMEOUT", 0.05)
    reader, writer = await asyncio.open_connection("127.0.0.1", broker.listener.getsockname()[1])
    try:
        await asyncio.wait_for(started.wait(), 3)
        accepted = next(iter(broker.gateways))
        if ignores_cancel:
            with pytest.raises(RuntimeError, match="shutdown failed"):
                await asyncio.wait_for(broker.stop(), 3)
            assert accepted in broker.gateways
            release.set()
        await asyncio.wait_for(broker.stop(), 3)
        assert accepted.socket.fileno() == -1 and not broker.gateways
        await _assert_peer_closed(reader)
    finally:
        release.set()
        writer.close()
        await writer.wait_closed()


@pytest.mark.parametrize("error", [errno.ECONNABORTED, errno.EINTR, errno.EMFILE, errno.ENFILE,
                                   errno.ENOBUFS, errno.ENOMEM])
@pytest.mark.asyncio
async def test_transient_accept_error_keeps_gateway_available(tmp_path, gateway_tls, monkeypatch, error):
    """A temporary accept error must not permanently stop the Royal listener."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1",
                        "config_version": "a" * 64, **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {trusted_key}"})
    broker.listener = _FailOnceListener(broker.listener, error)
    monkeypatch.setattr(royal_ssh, "_ACCEPT_RETRY_DELAY", 0.001)
    broker._accept_gateways()
    assert broker.running
    reader, writer = await asyncio.open_connection("127.0.0.1", broker.listener.getsockname()[1])
    try:
        async def wait_for_accept():
            """Wait until the listener accepts a subsequent client."""
            while not broker.gateways:
                await asyncio.sleep(0.001)

        await asyncio.wait_for(wait_for_accept(), 3)
        await broker.stop()
        await _assert_peer_closed(reader)
    finally:
        writer.close()
        await writer.wait_closed()
        await broker.stop()


@pytest.mark.asyncio
async def test_stop_cancels_accept_retry(tmp_path, gateway_tls, monkeypatch):
    """A pending accept retry must not reopen a stopped listener."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1",
                        "config_version": "a" * 64, **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {trusted_key}"})
    broker.listener = _FailOnceListener(broker.listener, errno.EMFILE)
    monkeypatch.setattr(royal_ssh, "_ACCEPT_RETRY_DELAY", 60)
    broker._accept_gateways()
    retry = broker._accept_retry
    assert retry is not None
    await broker.stop()
    assert retry.cancelled()


@pytest.mark.asyncio
async def test_gateway_abort_failure_does_not_skip_other_connections(tmp_path, gateway_tls, monkeypatch):
    """A failed gateway abort fails shutdown but still closes the other gateways."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1",
                        "config_version": "a" * 64, **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"device.example {trusted_key}"})
    clients = [await asyncio.open_connection("127.0.0.1", broker.listener.getsockname()[1])
               for _ in range(2)]
    try:
        async def wait_for_gateways():
            """Wait until both accepted sockets have transports."""
            while len(broker.gateways) < 2:
                await asyncio.sleep(0.001)
            await asyncio.gather(*(item.ready for item in broker.gateways))

        await asyncio.wait_for(wait_for_gateways(), 3)
        first, second = tuple(broker.gateways)

        def fail_abort():
            """Simulate a transport that refuses the shutdown request."""
            raise OSError("abort failed")

        monkeypatch.setattr(first.writer.transport, "abort", fail_abort)
        with pytest.raises(RuntimeError, match="shutdown failed"):
            await asyncio.wait_for(broker.stop(), 3)
        assert second.socket.fileno() == -1
    finally:
        for _, writer in clients:
            writer.close()
            await writer.wait_closed()


@pytest.mark.asyncio
async def test_stop_waits_for_active_target_and_client_sessions(tmp_path, monkeypatch, gateway_tls):
    """A completed shutdown leaves no live SSH bridge or target connection."""
    ready = asyncio.Event()
    closed = asyncio.Event()
    host_key = asyncssh.generate_private_key("ssh-ed25519")

    async def target_process(process):
        ready.set()
        try:
            await process.wait_closed()
        finally:
            closed.set()

    target = await asyncssh.create_server(Target, "127.0.0.1", 0,
                                          server_host_keys=[host_key],
                                          process_factory=target_process, encoding=None)
    target_port = target.get_port()
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False,
                            _data_dir=str(tmp_path), control_plane=None,
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    broker = RoyalSSHBroker(proxy)

    class Control:
        async def request_royal_ssh(self, data):
            accepted = broker.accept_credential({"challenge": data["challenge"],
                                                 "address": "127.0.0.1",
                                                 "username": "device-user",
                                                 "password": "device-password-marker"})
            return {"status": "SUCCESS" if accepted else "ERROR"}

    proxy.control_plane = Control()
    key_text = host_key.export_public_key().decode().strip()
    await broker.start({"enabled": True, "port": 0, "bind_host": "127.0.0.1", "config_version": "a" * 64,
                        **_gateway_config(gateway_tls),
                        "gateway_cidrs": ["127.0.0.1/32"],
                        "known_hosts": f"[127.0.0.1]:{target_port} {key_text}\n"})
    gateway = await _gateway_listener(broker, gateway_tls)
    connect = asyncssh.connect
    monkeypatch.setattr("proxy.src.royal_ssh.asyncssh.connect",
                        lambda host, **kwargs: connect(host, port=target_port, **kwargs))
    try:
        async with connect("127.0.0.1", gateway.sockets[0].getsockname()[1], username=_client_username(gateway_tls),
                           client_factory=Client, known_hosts=None,
                           client_keys=[gateway_tls.ssh_key], agent_path=None) as conn:
            await conn.create_process(encoding=None)
            await asyncio.wait_for(ready.wait(), 5)
            await asyncio.wait_for(broker.stop(), 5)
            await asyncio.wait_for(closed.wait(), 5)
            assert not broker.sessions
            assert conn.is_closed()
    finally:
        gateway.close()
        await gateway.wait_closed()
        await broker.stop()
        target.close()
        await target.wait_closed()


@pytest.mark.asyncio
async def test_cancelled_stop_cannot_acknowledge_unfinished_target_close(tmp_path):
    """A later stop waits for target cleanup even if the first caller was cancelled."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False, _data_dir=str(tmp_path))
    broker = RoyalSSHBroker(proxy)
    started, release, session_ready = asyncio.Event(), asyncio.Event(), asyncio.Event()

    class DelayedTarget:
        def close(self):
            started.set()

        async def wait_closed(self):
            await release.wait()

    async def session():
        task = asyncio.current_task()
        broker.sessions.add(task)
        session_ready.set()
        try:
            await asyncio.Event().wait()
        finally:
            broker.sessions.discard(task)
            await asyncio.shield(broker._track_target_close(DelayedTarget()))

    session_task = asyncio.create_task(session())
    await session_ready.wait()
    first = asyncio.create_task(broker.stop())
    await asyncio.wait_for(started.wait(), 5)
    first.cancel()
    await asyncio.gather(first, return_exceptions=True)
    second = asyncio.create_task(broker.stop())
    await asyncio.sleep(0)
    assert not second.done()
    release.set()
    await asyncio.wait_for(second, 5)
    assert session_task.done() and not broker.target_closures


@pytest.mark.asyncio
async def test_stop_rejects_cancelled_client_and_target_close(tmp_path):
    """A cancelled close is not evidence that either endpoint has disconnected."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False, _data_dir=str(tmp_path))

    class CancelledClient:
        def close(self):
            pass

        async def wait_closed(self):
            raise asyncio.CancelledError

    broker = RoyalSSHBroker(proxy)
    broker.connections.add(CancelledClient())
    with pytest.raises(RuntimeError, match="shutdown failed"):
        await broker.stop()

    started = asyncio.Event()

    class IncompleteTarget:
        def close(self):
            pass

        async def wait_closed(self):
            started.set()
            await asyncio.Event().wait()

    broker = RoyalSSHBroker(proxy)
    target_close = broker._track_target_close(IncompleteTarget())
    await asyncio.wait_for(started.wait(), 5)
    target_close.cancel()
    await asyncio.gather(target_close, return_exceptions=True)
    with pytest.raises(RuntimeError, match="shutdown failed"):
        await broker.stop()


@pytest.mark.asyncio
async def test_cancelled_gateway_cleanup_remains_tracked(tmp_path):
    """Tunnel cancellation cannot make shutdown skip a gateway close."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False, _data_dir=str(tmp_path))
    broker = RoyalSSHBroker(proxy)
    closed, release = asyncio.Event(), asyncio.Event()

    class GatewayWriter:
        def get_extra_info(self, name):
            return None

        def close(self):
            closed.set()

        async def wait_closed(self):
            await release.wait()

    tunnel = asyncio.create_task(broker._gateway_connection(None, GatewayWriter()))
    await asyncio.wait_for(closed.wait(), 5)
    tunnel.cancel()
    await asyncio.gather(tunnel, return_exceptions=True)
    stopping = asyncio.create_task(broker.stop())
    await asyncio.sleep(0)
    assert not stopping.done()
    release.set()
    await asyncio.wait_for(stopping, 5)
    assert not broker.gateway_closures


@pytest.mark.asyncio
async def test_gateway_cleanup_closes_all_endpoints_and_reports_failure(tmp_path):
    """One failed close does not prevent other endpoint closes or permit acknowledgement."""
    proxy = SimpleNamespace(tenant_id="tenant-a", tenant_shared=False, _data_dir=str(tmp_path))
    broker = RoyalSSHBroker(proxy)
    closed = []

    class Endpoint:
        def __init__(self, fail):
            self.fail = fail

        def close(self):
            closed.append(self)
            if self.fail:
                raise OSError("close failed")

        async def wait_closed(self):
            if self.fail:
                raise asyncio.CancelledError

    endpoints = [Endpoint(True), Endpoint(False), Endpoint(False)]
    cleanup = broker._track_gateway_close(*endpoints)
    await asyncio.gather(cleanup, return_exceptions=True)
    assert closed == endpoints
    with pytest.raises(RuntimeError, match="shutdown failed"):
        await broker.stop()


@pytest.mark.asyncio
async def test_tenant_reassignment_closes_pending_sessions(tmp_path, gateway_tls):
    """Reconfiguration is idempotent, but a tenant change invalidates pending requests."""
    proxy = ProxySpoke("proxy", {"data_dir": str(tmp_path)})
    proxy.tls_cert, proxy.tls_key = gateway_tls.server[:2]
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    config = {"enabled": True, "port": 0, "bind_host": "127.0.0.1", "config_version": "a" * 64,
              **_gateway_config(gateway_tls),
              "gateway_cidrs": ["127.0.0.1/32"],
              "known_hosts": f"device.example {trusted_key}"}
    assert (await proxy._apply_config({"tenant_id": "tenant-a", "royal_sync": config}))["status"] == "SUCCESS"
    broker = proxy._royal_ssh
    future = asyncio.get_running_loop().create_future()
    broker.pending["x" * 32] = future
    assert (await proxy._apply_config({"tenant_id": "tenant-a", "royal_sync": config}))["status"] == "SUCCESS"
    assert proxy._royal_ssh is broker and not future.cancelled()
    assert (await proxy._apply_config({"tenant_id": "tenant-b"}))["status"] == "SUCCESS"
    assert proxy._royal_ssh is None and future.cancelled()


@pytest.mark.asyncio
async def test_hub_disconnect_stops_listener_until_fresh_configuration(tmp_path, gateway_tls):
    """Disconnect revokes pending work and requires a fresh reconnect push."""
    proxy = ProxySpoke("proxy", {"data_dir": str(tmp_path)})
    proxy.tls_cert, proxy.tls_key = gateway_tls.server[:2]
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    config = {"enabled": True, "port": 0, "bind_host": "127.0.0.1", "config_version": "a" * 64,
              **_gateway_config(gateway_tls),
              "gateway_cidrs": ["127.0.0.1/32"],
              "known_hosts": f"device.example {trusted_key}"}
    payload = {"tenant_id": "tenant-a", "royal_sync": config}
    assert (await proxy._apply_config(payload))["status"] == "SUCCESS"
    old = proxy._royal_ssh
    future = asyncio.get_running_loop().create_future()
    old.pending["x" * 32] = future
    await proxy.on_hub_disconnect()
    assert proxy._royal_ssh is None and future.cancelled() and not old.running
    assert (await proxy._apply_config(payload))["status"] == "SUCCESS"
    assert proxy._royal_ssh is not old and proxy._royal_ssh.running
    await proxy.on_hub_disconnect()


@pytest.mark.asyncio
@pytest.mark.parametrize("trigger", ["reconnect", "disconnect", "tenant", "certificate"])
async def test_next_push_recovers_a_failed_royal_shutdown(tmp_path, gateway_tls, monkeypatch, trigger):
    """The same settings restart the listener, and a retry never revives stale ones."""
    proxy = ProxySpoke("proxy", {"data_dir": str(tmp_path)})
    proxy.tls_cert, proxy.tls_key = gateway_tls.server[:2]

    async def no_web():
        """Skip the HTTPS listener."""

    monkeypatch.setattr(proxy, "_ensure_web_server", no_web)
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    config = {"enabled": True, "port": 0, "bind_host": "127.0.0.1", "config_version": "a" * 64,
              **_gateway_config(gateway_tls),
              "gateway_cidrs": ["127.0.0.1/32"],
              "known_hosts": f"device.example {trusted_key}"}
    payload = {"tenant_id": "tenant-a", "royal_sync": config}
    assert (await proxy._apply_config(payload))["status"] == "SUCCESS"
    old = proxy._royal_ssh
    real_stop = old._stop

    async def failed_stop():
        """Close everything, then report one socket as still open."""
        await real_stop()
        raise RuntimeError("Royal SSH session shutdown failed")

    monkeypatch.setattr(old, "_stop", failed_stop)
    if trigger == "certificate":
        _, key, pem = gateway_tls.other
        key_pem = await asyncio.to_thread(Path(key).read_text, encoding="utf-8")
        assert (await proxy._apply_cert({"cert": pem, "key": key_pem}))["status"] == "ERROR"
    else:
        with pytest.raises(RuntimeError, match="shutdown failed"):
            if trigger == "tenant":
                await proxy._apply_config({"tenant_id": "tenant-b"})
            else:
                await proxy.on_hub_disconnect()
    assert proxy._royal_ssh is old and not old.running
    monkeypatch.setattr(old, "_stop", real_stop)

    # A push without Royal settings restarts only what the connected hub still wants.
    tenant = "tenant-b" if trigger == "tenant" else "tenant-a"
    if trigger != "reconnect":
        assert (await proxy._apply_config({"tenant_id": tenant}))["status"] == "SUCCESS"
        assert bool(proxy._royal_ssh) is (trigger == "certificate")
    assert (await proxy._apply_config({"tenant_id": tenant, "royal_sync": config}))["status"] == "SUCCESS"
    assert proxy._royal_ssh is not old and proxy._royal_ssh.running
    await proxy.on_hub_disconnect()


@pytest.mark.asyncio
async def test_certificate_rotation_restarts_royal_with_new_tls_identity(tmp_path, gateway_tls, monkeypatch):
    """Certificate installs and path changes replace the running Royal TLS context."""
    proxy = ProxySpoke("proxy", {"data_dir": str(tmp_path)})
    proxy.tls_cert, proxy.tls_key = gateway_tls.server[:2]

    async def no_web():
        pass

    monkeypatch.setattr(proxy, "_ensure_web_server", no_web)
    trusted_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    config = {"enabled": True, "port": 0, "bind_host": "127.0.0.1", "config_version": "a" * 64,
              **_gateway_config(gateway_tls), "gateway_cidrs": ["127.0.0.1/32"],
              "known_hosts": f"device.example {trusted_key}"}
    assert (await proxy._apply_config({"tenant_id": "tenant-a", "royal_sync": config}))["status"] == "SUCCESS"
    old = proxy._royal_ssh
    pending = asyncio.get_running_loop().create_future()
    old.pending["x" * 32] = pending
    _, key, pem = gateway_tls.other
    key_pem = await asyncio.to_thread(Path(key).read_text, encoding="utf-8")
    result = await proxy._apply_cert({"cert": pem, "key": key_pem})
    assert result["status"] == "SUCCESS"
    assert pending.cancelled() and not old.running and proxy._royal_ssh is not old

    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cadata=gateway_tls.ca)
    context.check_hostname = False
    context.load_cert_chain(*gateway_tls.client[:2])
    port = proxy._royal_ssh.listener.getsockname()[1]
    _, writer = await asyncio.open_connection("127.0.0.1", port, ssl=context)
    assert writer.get_extra_info("ssl_object").getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(pem)
    writer.close()
    await writer.wait_closed()

    old = proxy._royal_ssh
    result = await proxy._apply_config({"tls_cert": gateway_tls.server[0], "tls_key": gateway_tls.server[1]})
    assert result["status"] == "SUCCESS" and proxy._royal_ssh is not old and not old.running
    assert (await proxy._apply_cert({"cert": "invalid", "key": "invalid"}))["status"] == "ERROR"
    assert proxy._royal_ssh is None


@pytest.mark.asyncio
async def test_queued_refresh_fetches_current_settings_from_hub(tmp_path):
    """A queued refresh applies fresh hub state, never an old queued snapshot."""
    proxy = ProxySpoke("proxy", {"data_dir": str(tmp_path)})
    received = []

    class Control:
        async def request_to_hub(self, kind, data, timeout):
            received.append((kind, data))
            return {"status": "SUCCESS", "config": {
                "tenant_id": "tenant-b", "tenant_shared": False,
                "royal_sync": {"enabled": False}}}

    proxy.control_plane = Control()
    result = await proxy.handle_command("ROYAL_CONFIG_REFRESH", {})
    assert result["status"] == "SUCCESS"
    assert proxy.tenant_id == "tenant-b"
    assert received == [("ROYAL_CONFIG_GET", {})]


@pytest.mark.asyncio
async def test_hub_approval_to_verified_device_end_to_end(tmp_path, monkeypatch, gateway_tls):
    """A real SSH client reaches a fake device only after the hub approves its request."""
    import royal_broker

    monkeypatch.setenv("LM_APP_ENCRYPTION", "1")
    key = asyncssh.generate_private_key("ssh-ed25519")

    async def target_process(process):
        process.stdout.write(b"approved-device\n")
        process.exit(0)

    target = await asyncssh.create_server(Target, "127.0.0.1", 0, server_host_keys=[key],
                                          process_factory=target_process, encoding=None)
    target_port = target.get_port()
    trusted = f"[127.0.0.1]:{target_port} {key.export_public_key().decode().strip()}"
    settings = {"enabled": True, "port": 2222, "bind_host": "127.0.0.1",
                **_gateway_config(gateway_tls),
                "proxy_host": "proxy.example.test", "gateway_cidrs": ["127.0.0.1/32"],
                "authorized_clients": [{"fingerprint": gateway_tls.ssh_key.get_fingerprint("sha256"),
                                        "user_id": "operator"}],
                "known_hosts": trusted, "device_bindings": [{
                    "device_id": "device-id", "address": "127.0.0.1",
                    "vault_credential": {"bucket": "acme", "name": "device-login"},
                }]}
    socket = object()
    state = SimpleNamespace(
        tenant_state={"tenants": {"acme": {"royal_sync": settings}}},
        system_state={"users": {"operator": {}}, "global_config": {"nw_devices": [{
            "id": "device-id", "tenant_id": "acme", "name": "Switch", "address": "127.0.0.1",
            "vault_credential": {"bucket": "acme", "name": "device-login"},
        }]}},
        get_spoke_tenant=lambda pk: "acme",
    )
    hub = SimpleNamespace(
        state=state, spoke_module_types={"proxy": "proxy"}, approved_modules={"proxy": True},
        spoke_authenticated={"proxy": True}, active_connections={"proxy": socket},
        spoke_enc_capable={"proxy": True},
    )
    hub_broker = RoyalBroker(hub)
    hub_broker.set_bindings("acme", settings, hub_broker.prepare_bindings("acme", settings))
    proxy = SimpleNamespace(tenant_id="acme", tenant_shared=False, _data_dir=str(tmp_path),
                            tls_cert=gateway_tls.server[0], tls_key=gateway_tls.server[1])
    listener = RoyalSSHBroker(proxy)
    challenge = {}

    class Control:
        async def request_royal_ssh(self, data):
            challenge.update(data)
            accepted = hub_broker.begin(SimpleNamespace(pk="proxy", websocket=socket), data)
            if accepted:
                pending = hub_broker.peek(data["challenge"])
                accepted = await hub_broker.approve(data["challenge"], pending, lambda: True, "operator")
            return {"status": "SUCCESS" if accepted else "ERROR"}

    async def vault(*args):
        return {"username": "device-user", "password": "device-password-marker"}

    async def deliver(sid, command, data, timeout):
        return {"status": "SUCCESS" if listener.accept_credential(data) else "ERROR"}

    monkeypatch.setattr(royal_broker.cred_vault, "automation_get", vault)
    hub.request_response = deliver
    proxy.control_plane = Control()
    await listener.start({**settings, "port": 0, "config_version": config_version("acme", settings),
                          "authorized_clients": [gateway_tls.ssh_key.get_fingerprint("sha256")]})
    gateway = await _gateway_listener(listener, gateway_tls)
    connect = asyncssh.connect
    monkeypatch.setattr("proxy.src.royal_ssh.asyncssh.connect",
                        lambda host, **kwargs: connect(host, port=target_port, **kwargs))
    try:
        async with connect("127.0.0.1", gateway.sockets[0].getsockname()[1], username=_client_username(gateway_tls),
                           client_factory=Client, known_hosts=None,
                           client_keys=[gateway_tls.ssh_key], agent_path=None) as conn:
            result = await conn.run(encoding=None)
            assert result.exit_status == 0 and b"approved-device" in result.stdout
        assert hub_broker.peek(challenge["challenge"]) is None
    finally:
        gateway.close()
        await gateway.wait_closed()
        await listener.stop()
        target.close()
        await target.wait_closed()
