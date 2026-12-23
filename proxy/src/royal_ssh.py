"""Tenant proxy SSH broker for explicitly approved Royal sessions."""

import asyncio
import errno
import ipaddress
import logging
import os
import secrets
import socket
import ssl
from pathlib import Path

import asyncssh
from cryptography import x509
from cryptography.hazmat.primitives import hashes

logger = logging.getLogger("RoyalSSH")
_MAX_PENDING = 16
_MAX_GATEWAYS = 128
_LOGIN_TIMEOUT = 90
_ACCEPT_RETRY_DELAY = 1
_HANDOFF_TIMEOUT = 10


class _NoPacketLogs(logging.Filter):
    """Block AsyncSSH's decoded packet dumps, which can include passwords."""

    def filter(self, record):
        """Allow metadata logs but never raw SSH protocol packets."""
        return not hasattr(record, "packet")


class _AcceptedGateway:
    """Track a gateway from socket acceptance through transport shutdown."""

    def __init__(self, sock):
        """Create ownership state before handing the socket to asyncio."""
        self.socket = sock
        self.writer = None
        self.handing_off = False
        self.tls_ready = False
        self.ready = asyncio.get_running_loop().create_future()
        self.task = None

    def close_socket(self):
        """Close the accepted socket and return whether its descriptor is released.

        A close that raises can still have released the descriptor: Python and
        Linux both give it up before reporting the error, and a second close
        would do nothing. The descriptor, not the error, says if it is open."""
        try:
            self.socket.close()
        except OSError as exc:
            logger.error("Royal gateway socket close failed (%s)", type(exc).__name__)
        return self.socket.fileno() == -1


def _host_key(path):
    """Load a stable private host key, creating it only when it is absent."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        fd = None
    if fd is not None:
        key = asyncssh.generate_private_key("ssh-ed25519")
        with os.fdopen(fd, "wb") as file:
            file.write(key.export_private_key())
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as file:
        if os.fstat(file.fileno()).st_mode & 0o077:
            raise ValueError("SSH broker host key permissions are too broad")
        return asyncssh.import_private_key(file.read())


class RoyalSSHBroker:
    """Run a single tenant-bound listener with no device credential persistence."""

    def __init__(self, proxy):
        """Create a stopped listener attached to its proxy role."""
        self.proxy = proxy
        self.listener = None
        self.pending = {}
        self.connections = set()
        self.sessions = set()
        self.tunnels = set()
        self.target_closures = set()
        self.gateway_closures = set()
        self.gateways = set()
        self.gateway_tls = None
        self._accept_retry = None
        self._stop_task = None
        self.known_hosts = None
        self.gateway_networks = ()
        self.fingerprint = ""
        self.running = False
        self.config_version = ""
        self.gateway_certificates = set()
        self.authorized_clients = set()
        self.ssh_options = None

    async def start(self, config):
        """Bind only with authenticated gateways, known host keys and tenant."""
        if (not self.proxy.tenant_id or self.proxy.tenant_shared
                or config.get("enabled") is not True):
            raise ValueError("Royal SSH needs an enabled, dedicated tenant proxy")
        networks = config.get("gateway_cidrs")
        known_hosts = config.get("known_hosts")
        port = config.get("port")
        version = config.get("config_version")
        gateway_ca = config.get("gateway_ca")
        gateway_certificates = config.get("gateway_certificates")
        clients = config.get("authorized_clients")
        if (not isinstance(networks, list) or not networks
                or not isinstance(known_hosts, str) or not known_hosts.strip()
                or len(known_hosts) > 1024 * 1024
                or not isinstance(gateway_ca, str) or not gateway_ca.strip()
                or not isinstance(gateway_certificates, str) or not gateway_certificates.strip()
                or not isinstance(clients, list) or not clients
                or any(not isinstance(client, str) or not client.startswith("SHA256:")
                       for client in clients)
                or not isinstance(version, str) or len(version) != 64
                or not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535):
            raise ValueError("Royal SSH configuration is incomplete")
        parsed = tuple(ipaddress.ip_network(value, strict=False) for value in networks)
        if any(network.prefixlen == 0 for network in parsed):
            raise ValueError("Royal SSH gateway networks cannot allow every source")
        self.gateway_networks = parsed
        self.authorized_clients = set(clients)
        self.config_version = version
        self.known_hosts = asyncssh.import_known_hosts(known_hosts)
        try:
            certificates = x509.load_pem_x509_certificates(gateway_certificates.encode("ascii"))
            self.gateway_certificates = {certificate.fingerprint(hashes.SHA256())
                                         for certificate in certificates}
            if not self.gateway_certificates:
                raise ValueError("no gateway certificates")
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.load_cert_chain(getattr(self.proxy, "tls_cert", None),
                                getattr(self.proxy, "tls_key", None))
            tls.load_verify_locations(cadata=gateway_ca)
            tls.verify_mode = ssl.CERT_REQUIRED
        except (TypeError, UnicodeError, ValueError, OSError, ssl.SSLError) as exc:
            raise ValueError("Royal SSH gateway TLS configuration is invalid") from exc
        ssh_logger = logging.getLogger("asyncssh")
        if not any(isinstance(item, _NoPacketLogs) for item in ssh_logger.filters):
            ssh_logger.addFilter(_NoPacketLogs())
        key = await asyncio.to_thread(_host_key, Path(self.proxy._data_dir) / "royal_ssh_host_key")
        self.fingerprint = key.get_fingerprint("sha256")
        self.ssh_options = await asyncssh.SSHServerConnectionOptions.construct(
            server_factory=lambda: _RoyalServer(self), config=None,
            server_host_keys=[key], process_factory=self._process, encoding=None,
            line_editor=False, login_timeout=_LOGIN_TIMEOUT, keepalive_interval=30,
            authorized_client_keys=None, public_key_auth=True, host_based_auth=False,
            kbdint_auth=False, password_auth=False, gss_auth=False, gss_kex=False,
            agent_forwarding=False,
        )
        # Own accepted sockets before any asynchronous TLS handshake can start.
        host = config.get("bind_host") or "0.0.0.0"
        family = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
        listener = socket.socket(family, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.setblocking(False)
            listener.bind((host, port))
            listener.listen(socket.SOMAXCONN)
            self.listener = listener
            self.gateway_tls = tls
            self.running = True
            asyncio.get_running_loop().add_reader(listener.fileno(), self._accept_gateways)
        except BaseException:
            self.running = False
            self.listener = None
            listener.close()
            raise

    def _forget_closed_gateways(self):
        """Stop tracking finished gateways whose socket has been released."""
        self.gateways = {item for item in self.gateways
                         if item.socket.fileno() != -1 or item.task and not item.task.done()}

    def _accept_gateways(self):
        """Register each accepted socket synchronously, before scheduling its handshake."""
        for _ in range(32):
            if not self.running or self.listener is None:
                return
            try:
                sock, peer = self.listener.accept()
            except (BlockingIOError, InterruptedError, ConnectionAbortedError):
                return
            except OSError as exc:
                if exc.errno not in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM):
                    raise
                logger.warning("Royal gateway accept delayed by resource exhaustion (%s)", type(exc).__name__)
                loop = asyncio.get_running_loop()
                loop.remove_reader(self.listener.fileno())
                self._accept_retry = loop.call_later(_ACCEPT_RETRY_DELAY, self._resume_accept)
                return
            # A gateway that closed late must not keep using up capacity.
            self._forget_closed_gateways()
            gateway = _AcceptedGateway(sock)
            self.gateways.add(gateway)
            try:
                sock.setblocking(False)
                if len(self.gateways) > _MAX_GATEWAYS or not self.gateway_allowed(peer):
                    if gateway.close_socket():
                        self.gateways.discard(gateway)
                    continue
                gateway.task = asyncio.create_task(self._adopt_gateway(gateway))
                gateway.task.add_done_callback(lambda task, item=gateway: self._gateway_done(item, task))
            except Exception as exc:  # noqa: BLE001 - retain or close every accepted socket
                logger.error("Royal gateway accept setup failed (%s)", type(exc).__name__)
                if gateway.close_socket():
                    self.gateways.discard(gateway)

    def _resume_accept(self):
        """Resume accepting after transient resource exhaustion, unless stopped."""
        self._accept_retry = None
        if self.running and self.listener is not None:
            asyncio.get_running_loop().add_reader(self.listener.fileno(), self._accept_gateways)

    def _gateway_done(self, gateway, task):
        """Close pre-handoff sockets even when a setup task never starts."""
        if not task.cancelled() and task.exception() is not None:
            logger.error("Royal gateway setup failed (%s)", type(task.exception()).__name__)
        # A gateway still open stays tracked, so shutdown cannot overlook it. Failed
        # endpoint closes are tracked separately, in gateway_closures.
        if gateway.writer is None:
            gateway.close_socket()
        self._forget_closed_gateways()

    async def _adopt_gateway(self, gateway):
        """Upgrade an owned gateway socket to authenticated TLS and bridge its SSH stream."""
        reader = asyncio.StreamReader()

        def connected(_reader, writer):
            """Record the transport before a concurrent stop can acknowledge closure."""
            writer.transport.pause_reading()
            gateway.writer = writer
            if not gateway.ready.done():
                gateway.ready.set_result(writer)

        protocol = asyncio.StreamReaderProtocol(reader, connected)
        try:
            if not self.running:
                return
            gateway.handing_off = True
            await asyncio.get_running_loop().connect_accepted_socket(
                lambda: protocol, gateway.socket)
            writer = gateway.writer
            if not self.running:
                return
            await writer.start_tls(self.gateway_tls, ssl_handshake_timeout=10)
            gateway.tls_ready = True
            await self._gateway_connection(reader, writer)
        except (OSError, ssl.SSLError, TimeoutError) as exc:
            logger.warning("Royal gateway setup failed (%s)", type(exc).__name__)
        finally:
            if not gateway.ready.done():
                gateway.ready.set_result(None)
            if gateway.writer is not None:
                gateway.writer.close()
                if gateway.tls_ready:
                    try:
                        await gateway.writer.wait_closed()
                    except (ConnectionError, ssl.SSLError):
                        pass
                else:
                    # asyncio does not notify the stream protocol when TLS fails mid-handshake.
                    deadline = asyncio.get_running_loop().time() + 10
                    while gateway.socket.fileno() != -1:
                        if asyncio.get_running_loop().time() >= deadline:
                            raise RuntimeError("Royal gateway socket did not close")
                        await asyncio.sleep(0.001)

    async def stop(self):
        """Close the listener, pending requests and sessions before reconfiguration.

        A failed attempt is not final: the next call tries again, so a gateway
        that closed late does not block reconfiguration until a restart."""
        task = self._stop_task
        if task is None or task.done() and (task.cancelled() or task.exception() is not None):
            self.running = False
            self._stop_task = asyncio.create_task(self._stop())
        await asyncio.shield(self._stop_task)

    async def _stop(self):
        """Complete shutdown even if the caller waiting for it is cancelled."""
        if self._accept_retry is not None:
            self._accept_retry.cancel()
            self._accept_retry = None
        if self.listener is not None:
            asyncio.get_running_loop().remove_reader(self.listener.fileno())
            self.listener.close()
            self.listener = None
        gateways = tuple(self.gateways)
        gateway_errors = []
        # A handoff can be queued before connection_made; wait until it is owned.
        # One shared limit: a handoff that never completes must not hang shutdown.
        handoffs = [item.ready for item in gateways if item.handing_off and not item.ready.done()]
        if handoffs:
            await asyncio.wait(handoffs, timeout=_HANDOFF_TIMEOUT)
        for gateway in gateways:
            try:
                if gateway.writer is not None:
                    gateway.writer.transport.abort()
                elif not gateway.handing_off or gateway.task.done():
                    gateway.close_socket()
            except Exception as exc:  # noqa: BLE001 - continue closing the other gateways
                gateway_errors.append(exc)
            if gateway.task is not None and not gateway.task.done():
                gateway.task.cancel()
        connections = tuple(self.connections)
        sessions = tuple(self.sessions)
        tunnels = tuple(self.tunnels)
        for connection in connections:
            connection.close()
        for future in tuple(self.pending.values()):
            if not future.done():
                future.cancel()
        self.pending.clear()
        for task in sessions + tunnels:
            task.cancel()
        client_results = await asyncio.gather(*(connection.wait_closed() for connection in connections),
                                              return_exceptions=True)
        # Cancelling a gateway that is still being set up normally closes its socket;
        # one that ignores the cancellation stays tracked and fails this shutdown.
        setups = {item.task for item in gateways if item.task is not None and not item.tls_ready}
        stuck = (await asyncio.wait(setups, timeout=_HANDOFF_TIMEOUT))[1] if setups else set()
        tasks = set(sessions + tunnels) | {
            item.task for item in gateways if item.task is not None and item.task not in stuck}
        task_results = await asyncio.gather(*tasks, return_exceptions=True)
        target_results = await asyncio.gather(*self.target_closures, return_exceptions=True)
        gateway_results = await asyncio.gather(*self.gateway_closures, return_exceptions=True)
        self._forget_closed_gateways()
        if (gateway_errors or self.gateways.intersection(gateways)
                or any(isinstance(result, BaseException) for result in client_results + target_results + gateway_results)
                or any(isinstance(result, Exception) for result in task_results)):
            raise RuntimeError("Royal SSH session shutdown failed")

    async def _close_target(self, target):
        """Close a target independently of the session task's cancellation."""
        target.close()
        await target.wait_closed()

    def _track_target_close(self, target):
        """Keep failed or unfinished target closes visible to shutdown."""
        task = asyncio.create_task(self._close_target(target))
        self.target_closures.add(task)

        def forget_success(done):
            """Keep failed closes so shutdown cannot acknowledge them as complete."""
            if not done.cancelled() and done.exception() is None:
                self.target_closures.discard(done)

        task.add_done_callback(forget_success)
        return task

    async def _close_gateway(self, ssh_connection, bridge_writer, gateway_writer):
        """Close all gateway endpoints and require every close to complete."""
        endpoints = [item for item in (ssh_connection, bridge_writer, gateway_writer) if item is not None]
        errors = []
        for endpoint in endpoints:
            try:
                endpoint.close()
            except Exception as exc:  # noqa: BLE001 - attempt every endpoint close
                errors.append(exc)

        async def wait_closed(endpoint):
            """A TLS stream's close waiter reports peer resets after connection_lost."""
            try:
                await endpoint.wait_closed()
            except (ConnectionError, ssl.SSLError):
                if endpoint is not gateway_writer:
                    raise

        results = await asyncio.gather(
            *(wait_closed(endpoint) for endpoint in endpoints), return_exceptions=True)
        errors.extend(result for result in results if isinstance(result, BaseException))
        if errors:
            raise RuntimeError("Royal gateway endpoint shutdown failed") from errors[0]

    def _track_gateway_close(self, ssh_connection, bridge_writer, gateway_writer):
        """Retain incomplete or failed gateway cleanup for shutdown."""
        task = asyncio.create_task(self._close_gateway(ssh_connection, bridge_writer, gateway_writer))
        self.gateway_closures.add(task)

        def forget_success(done):
            """Keep unsuccessful closes visible to shutdown."""
            if not done.cancelled() and done.exception() is None:
                self.gateway_closures.discard(done)

        task.add_done_callback(forget_success)
        return task

    async def _gateway_connection(self, reader, writer):
        """Bridge a verified gateway TLS stream to a private socketpair SSH server."""
        task = asyncio.current_task()
        self.tunnels.add(task)
        ssh_connection = None
        bridge_writer = None
        try:
            tls = writer.get_extra_info("ssl_object")
            peer_cert = tls.getpeercert(binary_form=True) if tls else None
            if (not self.running or len(self.tunnels) > _MAX_GATEWAYS
                    or not self.gateway_allowed(writer.get_extra_info("peername"))
                    or not peer_cert
                    or x509.load_der_x509_certificate(peer_cert).fingerprint(hashes.SHA256())
                    not in self.gateway_certificates):
                return
            first, second = socket.socketpair()
            first.setblocking(False)
            second.setblocking(False)
            loop = asyncio.get_running_loop()
            try:
                _, ssh_connection = await loop.connect_accepted_socket(
                    lambda: asyncssh.SSHServerConnection(loop, self.ssh_options), first)
                bridge_reader, bridge_writer = await asyncio.open_connection(sock=second)
            except BaseException:
                first.close()
                second.close()
                raise

            async def copy(source, destination):
                """Relay opaque SSH bytes without decoding or logging them."""
                while data := await source.read(32768):
                    destination.write(data)
                    await destination.drain()

            forward = asyncio.create_task(copy(reader, bridge_writer))
            reverse = asyncio.create_task(copy(bridge_reader, writer))
            try:
                await asyncio.wait((forward, reverse), return_when=asyncio.FIRST_COMPLETED)
            finally:
                for relay in (forward, reverse):
                    relay.cancel()
                await asyncio.gather(forward, reverse, return_exceptions=True)
        except (OSError, ssl.SSLError, ValueError) as exc:
            logger.warning("Royal gateway connection failed (%s)", type(exc).__name__)
        finally:
            try:
                await asyncio.shield(self._track_gateway_close(ssh_connection, bridge_writer, writer))
            finally:
                self.tunnels.discard(task)

    def gateway_allowed(self, peer):
        """Only an explicitly configured gateway source may reach authentication."""
        try:
            address = ipaddress.ip_address(peer[0])
        except (ValueError, TypeError, IndexError):
            return False
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return any(address.version == network.version and address in network
                   for network in self.gateway_networks)

    def accept_credential(self, data):
        """Deliver one hub-authorized credential to its waiting SSH connection."""
        if not self.running or not isinstance(data, dict):
            return False
        challenge = data.get("challenge")
        future = self.pending.get(challenge) if isinstance(challenge, str) else None
        if (future is None or future.done()
                or any(not isinstance(data.get(k), str) or not data[k]
                       for k in ("address", "username", "password"))):
            return False
        future.set_result({k: data[k] for k in ("address", "username", "password")})
        return True

    async def _process(self, process):
        """Bridge one approved shell to the verified network device."""
        context = process.get_extra_info("royal_context")
        if (not self.running or context is None or context.used or not context.authenticated
                or process.command is not None or process.subsystem is not None):
            process.exit(1)
            return
        context.used = True
        credential = None
        task = asyncio.current_task()
        self.sessions.add(task)
        target = None
        try:
            credential = await context.request_credential(process)
            if not credential:
                process.exit(1)
                return
            target = await asyncssh.connect(
                    credential["address"], username=credential["username"],
                    password=credential["password"], known_hosts=self.known_hosts,
                    config=None, client_keys=[], agent_path=None,
                    preferred_auth=["password", "keyboard-interactive"],
                    connect_timeout=15, login_timeout=20, encoding=None)
            options = {"encoding": None}
            if process.term_type:
                options.update(term_type=process.term_type, term_size=process.term_size)
            async with target.create_process(**options) as remote:
                await self._bridge(process, remote)
        except (TimeoutError, asyncssh.Error, OSError) as exc:
            logger.warning("Royal SSH device connection failed (%s)", type(exc).__name__)
            process.stderr.write(b"Device connection failed; check the proxy host key and device status.\r\n")
            process.exit(1)
        finally:
            if credential is not None:
                credential.clear()
            self.sessions.discard(task)
            if target is not None:
                await asyncio.shield(self._track_target_close(target))

    async def _bridge(self, process, remote):
        """Relay raw terminal data and resize events until either side closes."""
        async def upstream():
            """Copy client input, forwarding terminal resizes."""
            while True:
                try:
                    data = await process.stdin.read(32768)
                except asyncssh.TerminalSizeChanged as exc:
                    remote.change_terminal_size(*exc.term_size)
                    continue
                if not data:
                    remote.stdin.write_eof()
                    return
                remote.stdin.write(data)
                await remote.stdin.drain()

        async def downstream(reader, writer):
            """Copy one device output stream to the client."""
            while data := await reader.read(32768):
                writer.write(data)
                await writer.drain()

        tasks = [asyncio.create_task(upstream()),
                 asyncio.create_task(downstream(remote.stdout, process.stdout)),
                 asyncio.create_task(downstream(remote.stderr, process.stderr))]
        remote_done = asyncio.create_task(remote.wait_closed())
        local_done = asyncio.create_task(process.wait_closed())
        try:
            done, _ = await asyncio.wait((remote_done, local_done), return_when=asyncio.FIRST_COMPLETED)
            if remote_done in done:
                await asyncio.gather(tasks[1], tasks[2])
                process.exit(remote.exit_status if remote.exit_status is not None else 1)
        finally:
            for task in tasks + [remote_done, local_done]:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, remote_done, local_done, return_exceptions=True)


class _RoyalServer(asyncssh.SSHServer):
    """Authenticate an approved client key before requesting browser approval."""

    def __init__(self, broker):
        """Bind this connection to its broker, initially without a credential."""
        self.broker = broker
        self.connection = None
        self.allowed = False
        self.challenge = None
        self.device_id = None
        self.fingerprint = None
        self.authenticated = False
        self.used = False

    def connection_made(self, conn):
        """Accept only the private SSH transport created for a verified gateway."""
        self.connection = conn
        self.allowed = self.broker.running
        self.broker.connections.add(conn)
        conn.set_extra_info(royal_context=self)

    def connection_lost(self, exc):
        """Forget a disconnected client's pending challenge and credential."""
        self.broker.connections.discard(self.connection)
        future = self.broker.pending.pop(self.challenge, None)
        if future and not future.done():
            future.cancel()

    def begin_auth(self, username):
        """Bind this connection to its requested device and exact client key."""
        device_id, separator, fingerprint = username.rpartition("|")
        self.allowed = bool(self.allowed and separator and device_id and len(device_id) <= 256
                            and fingerprint in self.broker.authorized_clients)
        self.device_id, self.fingerprint = device_id, fingerprint
        return True

    def public_key_auth_supported(self):
        """Only approved public keys may begin a session."""
        return self.allowed

    def validate_public_key(self, username, key):
        """Require the exact key selected in the username."""
        return bool(self.allowed and key.get_fingerprint("sha256") == self.fingerprint)

    def auth_completed(self):
        """Record successful signature verification, not an unsigned key probe."""
        self.authenticated = self.allowed

    async def request_credential(self, process):
        """Register a challenge only after client-key authentication succeeds."""
        if (not self.broker.running or not self.authenticated or self.challenge is not None
                or len(self.broker.pending) >= _MAX_PENDING):
            return None
        self.challenge = secrets.token_urlsafe(24)
        future = asyncio.get_running_loop().create_future()
        self.broker.pending[self.challenge] = future
        control = self.broker.proxy.control_plane
        try:
            response = await control.request_royal_ssh({
                "challenge": self.challenge, "device_id": self.device_id,
                "client_fingerprint": self.fingerprint,
                "config_version": self.broker.config_version}) if control else None
            if not isinstance(response, dict) or response.get("status") != "SUCCESS":
                return None
            process.stdout.write(("In Lab Manager, approve this code: " + self.challenge + "\r\n").encode())
            await process.stdout.drain()
            return await asyncio.wait_for(future, timeout=_LOGIN_TIMEOUT - 5)
        except (TimeoutError, asyncio.CancelledError):
            return None
        finally:
            self.broker.pending.pop(self.challenge, None)
