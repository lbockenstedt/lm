"""Offline controller/transport tests; never run Docker, nft or branch code."""

import array
import errno
import hashlib
import io
import json
import os
import secrets
import socket
import struct
import sys
import tempfile
import time
from copy import deepcopy
from pathlib import Path
from threading import Thread
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from developer.runtime import sandbox_client
from developer.sandbox import controller as module
from developer.sandbox import server
from developer.sandbox.controller import Config, Controller, SandboxError
from developer.sandbox.policy import normalized, ruleset

ENV = "a" * 32
INCARNATION = "b" * 32
IMAGE = "sha256:" + "c" * 64


def test_manager_client_interoperates_with_controller_over_unix_socket(sandbox, monkeypatch):
    """Exchange real framed RPCs; peer credentials and host operations are simulated."""
    controller, _runner = sandbox
    rpc_dir = tempfile.TemporaryDirectory(prefix="lm-rpc-", dir="/tmp")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    path = str(Path(rpc_dir.name) / "controller.sock")
    listener.bind(path)
    listener.listen()
    listener.settimeout(5)
    failures = []

    class PeerSocket:
        """Preserve real socket I/O while simulating Linux peer credentials."""

        def __init__(self, wrapped, uid):
            self.wrapped = wrapped
            self.uid = uid

        def __getattr__(self, name):
            return getattr(self.wrapped, name)

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.wrapped.close()

        def getsockopt(self, *_args):
            return struct.pack("3i", 123, self.uid, 0)

    def serve_requests():
        """Handle the exact three requests expected by this test."""
        try:
            for _ in range(3):
                conn, _address = listener.accept()
                with PeerSocket(conn, 1234) as peer:
                    server.handle_connection(controller, peer, 1234)
        except Exception as exc:  # noqa: BLE001 - propagate thread failure to the test
            failures.append(exc)

    monkeypatch.setattr(socket, "SO_PEERCRED", 17, raising=False)
    transport = SimpleNamespace(
        AF_UNIX=socket.AF_UNIX, SOCK_STREAM=socket.SOCK_STREAM,
        SOL_SOCKET=socket.SOL_SOCKET, SO_PEERCRED=socket.SO_PEERCRED,
        socket=lambda *args: PeerSocket(socket.socket(*args), 0),
    )
    monkeypatch.setattr(sandbox_client, "socket", transport)
    monkeypatch.setattr(sandbox_client.SandboxClient, "_check_socket", lambda _self: None)
    worker = Thread(target=serve_requests, daemon=True)
    worker.start()
    client = sandbox_client.SandboxClient(path)
    try:
        assert client.start(ENV, INCARNATION, 1, IMAGE)["state"] == "running"
        assert client.status(ENV, INCARNATION, 1)["state"] == "running"
        stopped = client.stop(ENV, INCARNATION, 1)
        assert stopped["state"] == "stopped" and stopped["endpoint"] is None
    finally:
        worker.join(timeout=6)
        listener.close()
        rpc_dir.cleanup()
    assert not worker.is_alive()
    assert failures == []


class FakeRunner:
    """Model daemon/resource responses, recording every attempted operation."""

    def __init__(self):
        """Initialize isolated fake kernel and daemon state."""
        self.calls = []
        self.networks = {}
        self.containers = {}
        self.tables = {}
        self.fail_start = False
        self.fail_remove = False
        self.on_remove = None
        self.image_volumes = None
        self.dep_guard_disabled = False
        self.info = {"ID": "test-daemon", "Runtimes": {"runsc": {"path": "/unused"}}}

    def run(self, args, input_text=None):
        """Emulate only the fixed controller argv used by these tests."""
        self.calls.append((args, input_text))
        if "nft" in args[0]:
            if input_text:
                if "--check" not in args:
                    for command in json.loads(input_text)["nftables"]:
                        item = command["add"]
                        if "table" in item:
                            self.tables[item["table"]["name"]] = {"nftables": []}
                        table = item.get("table", {}).get("name") or next(iter(item.values()))["table"]
                        self.tables[table]["nftables"].append(item)
                return ""
            if "delete" in args:
                del self.tables[args[-1]]
                return ""
            if args[-1] == "tables":
                return json.dumps({"nftables": [
                    table["nftables"][0] for table in self.tables.values()]})
            return json.dumps(self.tables[args[-1]])
        args = args[3:]
        kind, operation = args[:2]
        if kind == "info":
            return json.dumps(self.info)
        if operation == "inspect":
            if kind == "image":
                return json.dumps({"Id": args[-1], "Config": {"Volumes": self.image_volumes}})
            resource = (self.networks if kind == "network" else self.containers)[args[-1]]
            return json.dumps(resource)
        if operation == "ls":
            name = args[args.index("--filter") + 1][6:-1]
            resources = self.networks if kind == "network" else self.containers
            return name if name in resources else ""
        if operation == "rm":
            if self.fail_remove and kind == "container":
                raise SandboxError("fake removal failure")
            resources = self.networks if kind == "network" else self.containers
            removed = resources.pop(args[-1])
            if kind == "container":
                self.networks[args[-1]]["Containers"].pop(removed["Id"], None)
                if self.on_remove is not None:
                    self.on_remove()
            return ""
        labels = dict(item.split("=", 1) for index, item in enumerate(args)
                      if index > 0 and args[index - 1] == "--label")
        if operation == "create" and kind == "network":
            options = dict(item.split("=", 1) for index, item in enumerate(args)
                           if index > 0 and args[index - 1] == "--opt")
            self.networks[args[-1]] = {
                "Labels": labels, "Internal": True, "EnableIPv6": False,
                "Driver": "bridge", "Scope": "local", "Options": options, "Containers": {},
            }
            return "network-id"
        if operation == "create":
            self.dep_guard_disabled = "LM_DEP_GUARD_DISABLE=1\n" in Path(
                args[args.index("--env-file") + 1]).read_text()
            name = args[args.index("--name") + 1]
            binding = args[args.index("--publish") + 1].split(":")
            self.containers[name] = {
                "Id": "d" * 64, "Image": IMAGE, "Mounts": [],
                "Config": {"Labels": labels, "User": "65532:65532"},
                "HostConfig": {
                    "Runtime": "runsc", "NetworkMode": name, "Privileged": False,
                    "ReadonlyRootfs": True, "CapDrop": ["ALL"], "Binds": None,
                    "PortBindings": {"10443/tcp": [
                        {"HostIp": binding[0], "HostPort": binding[1]}]},
                },
                "NetworkSettings": {"Networks": {name: {}}}, "State": {"Running": False},
            }
            return "d" * 64
        if operation == "start":
            if self.fail_start:
                raise SandboxError("fake start failure")
            container = self.containers[args[-1]]
            container["State"]["Running"] = True
            self.networks[args[-1]]["Containers"][container["Id"]] = {}
            return ""
        raise AssertionError(f"unexpected command: {args[:2]}")


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """Run real lifecycle logic and flock with simulated protected root storage."""
    config = Config(tmp_path, tmp_path / "approval.json", 1234, enable_connect=True)
    runner = FakeRunner()
    controller = Controller(config, runner)
    monkeypatch.setattr(module, "protected_path", lambda *args, **kwargs: None)
    monkeypatch.setattr(controller, "_host_gate", lambda: None)
    monkeypatch.setattr(server, "verify_peer_clock", lambda _pid: None)
    original_fstat = os.fstat

    def root_fstat(descriptor):
        """Simulate root ownership only; preserve real descriptor/lock behavior."""
        value = original_fstat(descriptor)
        fields = list(value)
        fields[4] = 0
        return os.stat_result(fields)

    monkeypatch.setattr(module.os, "fstat", root_fstat)
    yield controller, runner
    controller.leases.close()


def bound_connect(controller, env_id, incarnation, generation):
    """Supply fresh trusted bindings to offline controller-only tests."""
    return controller.connect(env_id, incarnation, generation,
                              connection_id=secrets.token_hex(16),
                              authorization_deadline=time.monotonic() + 59)


@pytest.mark.parametrize("env,incarnation,generation,image", [
    ("../etc/passwd", INCARNATION, 1, IMAGE),
    (ENV, "host;sh", 1, IMAGE),
    (ENV, INCARNATION, True, IMAGE),
    (ENV, INCARNATION, 0, IMAGE),
    (ENV, INCARNATION, 2**31, IMAGE),
    (ENV, INCARNATION, 1, "repo:latest"),
    (ENV, INCARNATION, 1, IMAGE + "\n--privileged"),
])
def test_sandbox_rejects_hostile_specs_without_commands(sandbox, env, incarnation, generation, image):
    """Malformed caller input never reaches privileged resource operations."""
    controller, runner = sandbox
    with pytest.raises(SandboxError):
        controller.start(env, incarnation, generation, image)
    assert runner.calls == []


def test_sandbox_requires_positive_prerequisites(sandbox, monkeypatch):
    """A missing host approval cannot fall back to ordinary containers."""
    controller, runner = sandbox

    def missing():
        """Represent unavailable independent host isolation evidence."""
        raise SandboxError("host isolation approval missing")

    monkeypatch.setattr(controller, "_host_gate", missing)
    with pytest.raises(SandboxError, match="approval missing"):
        controller.start(ENV, INCARNATION, 1, IMAGE)
    assert runner.calls == []


def test_sandbox_launch_is_fixed_private_and_policy_first(sandbox):
    """A real launch plan has no caller sockets, mounts, command or public port."""
    controller, runner = sandbox
    result = controller.start(ENV, INCARNATION, 1, IMAGE)
    assert result["state"] == "running"
    assert result["endpoint"] == "https://127.0.0.1:4001"
    creation = next(args for args, _ in runner.calls if "container" in args and "create" in args)
    assert creation[creation.index("--runtime") + 1] == "runsc"
    assert "--privileged" not in creation and "--mount" not in creation
    assert "--cap-drop" in creation and "--read-only" in creation
    assert creation[creation.index("--entrypoint") + 1] == "/opt/lm/.venv/bin/python"
    assert runner.dep_guard_disabled
    assert creation[creation.index("--publish") + 1] == "127.0.0.1:4001:10443/tcp"
    assert "--pull" in creation and "never" in creation
    assert not any("LM_FERNET_KEY=" in value for value in creation)
    assert not list(controller.config.state_root.glob(".env-*"))
    table_index = next(index for index, (_, data) in enumerate(runner.calls) if data)
    create_index = runner.calls.index((creation, None))
    assert table_index < create_index


def test_sandbox_generation_fences_and_tombstones(sandbox):
    """Old teardown/image changes cannot affect a newer generation or resurrect."""
    controller, runner = sandbox
    first = controller.start(ENV, INCARNATION, 1, IMAGE)
    assert controller.start(ENV, INCARNATION, 1, IMAGE) == first
    with pytest.raises(SandboxError, match="different image"):
        controller.start(ENV, INCARNATION, 1, "sha256:" + "e" * 64)
    controller.stop(ENV, INCARNATION, 1)
    assert controller.start(ENV, INCARNATION, 1, IMAGE)["state"] == "stopped"
    second = controller.start(ENV, INCARNATION, 2, IMAGE)
    calls = len(runner.calls)
    with pytest.raises(SandboxError, match="stale"):
        controller.stop(ENV, INCARNATION, 1)
    with pytest.raises(SandboxError, match="reused"):
        controller.start(ENV, "f" * 32, 3, IMAGE)
    assert len(runner.calls) == calls
    assert second["handle"] != first["handle"]


def test_sandbox_failed_start_cleans_or_reports_cleanup_failure(sandbox):
    """Denied launch never yields an endpoint and retains unreaped resource state."""
    controller, runner = sandbox
    runner.fail_start = True
    runner.fail_remove = True
    with pytest.raises(SandboxError, match="cleanup_failed"):
        controller.start(ENV, INCARNATION, 1, IMAGE)
    result = controller.status(ENV, INCARNATION, 1)
    assert result["state"] == "cleanup_failed" and result["endpoint"] is None
    assert runner.tables and runner.networks
    runner.fail_remove = False
    controller.stop(ENV, INCARNATION, 1)
    assert not runner.tables and not runner.networks and not runner.containers


def test_sandbox_policy_drift_contained_before_endpoint(sandbox):
    """An extra accept or missing deny withdraws and removes the running resource."""
    controller, runner = sandbox
    controller.start(ENV, INCARNATION, 1, IMAGE)
    table = next(iter(runner.tables.values()))
    table["nftables"][-1]["rule"]["expr"][-1] = {"accept": None}
    with pytest.raises(SandboxError, match="withdrawn"):
        controller.status(ENV, INCARNATION, 1)
    assert controller.status(ENV, INCARNATION, 1)["endpoint"] is None
    assert not runner.containers and not runner.tables


def test_sandbox_foreign_resource_never_deleted(sandbox):
    """Even a matching name cannot authorize cleanup of foreign ownership."""
    controller, runner = sandbox
    controller.start(ENV, INCARNATION, 1, IMAGE)
    container = next(iter(runner.containers.values()))
    container["Config"]["Labels"]["lm.incarnation"] = "f" * 32
    with pytest.raises(SandboxError, match="ownership mismatch"):
        controller.stop(ENV, INCARNATION, 1)
    assert runner.containers and runner.networks and runner.tables
    assert controller.status(ENV, INCARNATION, 1)["state"] == "cleanup_failed"


@pytest.mark.parametrize("mutation", ["bridge", "ipv6", "peer", "privileged", "port", "network"])
def test_sandbox_rejects_observed_runtime_escape_configuration(sandbox, mutation):
    """Positive checks cover actual bridge/namespace/bind configuration, not flags."""
    controller, runner = sandbox
    controller.start(ENV, INCARNATION, 1, IMAGE)
    network = next(iter(runner.networks.values()))
    container = next(iter(runner.containers.values()))
    if mutation == "bridge":
        network["Options"]["com.docker.network.bridge.name"] = "wrong-bridge"
    elif mutation == "ipv6":
        network["EnableIPv6"] = True
    elif mutation == "peer":
        network["Containers"]["other"] = {}
    elif mutation == "privileged":
        container["HostConfig"]["Privileged"] = True
    elif mutation == "port":
        container["HostConfig"]["PortBindings"]["10443/tcp"][0]["HostIp"] = "0.0.0.0"
    else:
        container["NetworkSettings"]["Networks"]["host"] = {}
    with pytest.raises(SandboxError, match="withdrawn"):
        controller.status(ENV, INCARNATION, 1)
    assert not runner.containers


def test_sandbox_implicit_image_volumes_rejected(sandbox):
    """Branch image volume declarations cannot create unbounded implicit storage."""
    controller, runner = sandbox
    runner.image_volumes = {"/run": {}}
    with pytest.raises(SandboxError):
        controller.start(ENV, INCARNATION, 1, IMAGE)
    assert not runner.networks and not runner.containers


def test_sandbox_parallel_starts_are_serialized(sandbox):
    """Independent worker threads exercise the real flock and one resource identity."""
    controller, runner = sandbox
    results, failures = [], []

    def start():
        """Attempt the same generation concurrently without hiding failure."""
        try:
            results.append(controller.start(ENV, INCARNATION, 1, IMAGE))
        except SandboxError as exc:
            failures.append(str(exc))

    threads = [Thread(target=start) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
        assert not thread.is_alive()
    assert not failures and results[0] == results[1]
    assert sum("container" in args and "create" in args for args, _ in runner.calls) == 1


def test_sandbox_private_json_rejects_symlink_and_public_state(tmp_path, monkeypatch):
    """Private state cannot redirect privileged reads or expose lifecycle metadata."""
    path = tmp_path / "state.json"
    path.write_text("{}")
    path.chmod(0o644)
    monkeypatch.setattr(module, "protected_path", lambda *args, **kwargs: None)
    with pytest.raises(SandboxError, match="private"):
        module.private_json(path)
    path.chmod(0o600)
    alias = tmp_path / "alias"
    alias.symlink_to(path)
    with pytest.raises(SandboxError, match="regular"):
        module.private_json(alias)


def test_sandbox_policy_order_and_dual_stack_drop():
    """Evaluate packet matches for host/metadata paths and trusted ingress replies."""
    policy = ruleset("test", "bridge", 1234)

    def verdict(chain, packet):
        """Evaluate the literal policy subset without pretending it tests the kernel."""
        for item in policy["nftables"]:
            rule = item.get("rule")
            if not rule or rule["chain"] != chain:
                continue
            for expression in rule["expr"][:-1]:
                match = expression["match"]
                source = next(iter(match["left"].values()))
                key = source.get("key", source.get("field"))
                if packet.get(key) != match["right"]:
                    break
            else:
                return next(iter(rule["expr"][-1]))
        return "accept"

    for family in ("ipv4", "ipv6"):
        for destination in ("169.254.169.254", "168.63.129.16", "gateway", "::1"):
            assert verdict("input", {"iifname": "bridge", "state": "new",
                                    "family": family, "destination": destination}) == "drop"
            assert verdict("forward", {"iifname": "bridge", "family": family}) == "drop"
    assert verdict("output", {"oifname": "bridge", "l4proto": "tcp", "skuid": 1234,
                              "direction": "original", "state": "new", "dport": 10443}) == "accept"
    assert verdict("output", {"oifname": "bridge", "l4proto": "tcp", "skuid": 9999}) == "drop"
    assert verdict("input", {"iifname": "bridge", "l4proto": "tcp", "direction": "reply",
                             "state": "established", "sport": 10443}) == "accept"
    handled = deepcopy(policy)
    for item in handled["nftables"]:
        next(iter(item.values()))["handle"] = 123
    assert normalized(handled) == policy


class FakeConnection:
    """Represent authenticated Linux peer credentials and bounded request IO."""

    def __init__(self, payload, uid=1234):
        """Keep reads observable so unauthorized peers prove no request parsing."""
        self.payload, self.uid, self.response, self.read = payload, uid, b"", False

    def settimeout(self, seconds):
        """Accept the fixed service timeout in the fake socket."""

    def getsockopt(self, *args):
        """Return the simulated kernel credential tuple."""
        return struct.pack("3i", 1, self.uid, 1)

    def makefile(self, mode):
        """Expose only a bounded fake request stream."""
        self.read = True
        return io.BytesIO(self.payload)

    def recv(self, size):
        """Read bounded synthetic control input without kernel IO."""
        self.read = True
        chunk, self.payload = self.payload[:size], self.payload[size:]
        return chunk

    def setblocking(self, value):
        """Accept transport mode changes without performing kernel IO."""

    def sendall(self, response):
        """Capture the actual serialized controller response."""
        self.response = response


@pytest.mark.parametrize("extra", [{"command": "sh"}, {"socket": "/run/docker.sock"}, {"path": "/etc"}])
def test_sandbox_rpc_rejects_arbitrary_control_surface(sandbox, extra):
    """Peer authorization does not permit daemon options or file/socket selectors."""
    controller, runner = sandbox
    request = {"operation": "start", "env_id": ENV, "incarnation": INCARNATION,
               "generation": 1, "immutable_artifact_digest": IMAGE, **extra}
    with pytest.raises(SandboxError, match="fields"):
        server.dispatch(controller, request)
    assert not runner.calls


def test_sandbox_rpc_authenticates_before_read(sandbox, monkeypatch):
    """An arbitrary local UID cannot send privileged control messages."""
    controller, runner = sandbox
    monkeypatch.setattr(server.socket, "SO_PEERCRED", 17, raising=False)
    connection = FakeConnection(b'{"operation":"start"}\n', uid=9999)
    with pytest.raises(SandboxError, match="authorized"):
        server.handle_connection(controller, connection, 1234)
    assert connection.read is False and not runner.calls


@pytest.mark.parametrize("payload", [b"{" + b"x" * 5000, b"[]\n", b"{}\n", b"\xff\n"])
def test_sandbox_rpc_bounded_error_response(sandbox, monkeypatch, payload):
    """Malformed requests have explicit errors without invoking host commands."""
    controller, runner = sandbox
    monkeypatch.setattr(server.socket, "SO_PEERCRED", 17, raising=False)
    connection = FakeConnection(payload)
    server.handle_connection(controller, connection, 1234)
    response = json.loads(connection.response)
    assert response["ok"] is False and connection.response.endswith(b"\n")
    assert not runner.calls


@pytest.mark.parametrize("mutation", ["boot", "expiry", "proof", "implementation", "binary",
                                      "runtime_args", "proxy", "socket_permissions"])
def test_sandbox_host_gate_checks_independent_evidence(sandbox, monkeypatch, mutation):
    """Exercise real admission validation, not the mocked lifecycle gate."""
    controller, runner = sandbox
    root = controller.config.state_root
    binaries = {}
    for name in ("docker", "nft", "runsc"):
        path = root / name
        path.write_bytes(b"platform executable")
        path.chmod(0o700)
        binaries[name] = path
    daemon_path = root / "daemon.json"
    daemon_path.write_text('{"userland-proxy": false}')
    daemon_path.chmod(0o600)
    # macOS AF_UNIX paths are short; pytest's generated directory can exceed it.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="lm-sb-") as sockets, \
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as daemon_socket:
        socket_path = Path(sockets) / "d.sock"
        daemon_socket.bind(str(socket_path))
        socket_path.chmod(0o600)
        controller.config = Config(
            root, root / "approval.json", 1234,
            docker=binaries["docker"], nft=binaries["nft"], runsc=binaries["runsc"],
            docker_socket=socket_path, daemon_config=daemon_path,
        )
        runner.info["Runtimes"]["runsc"]["path"] = str(binaries["runsc"])
        implementation = hashlib.sha256()
        for name in ("controller.py", "policy.py", "server.py", "leases.py"):
            implementation.update(Path(module.__file__).with_name(name).read_bytes())
        document = {
            "boot_id": "this-boot", "docker_id": "test-daemon", "tested_at": time.time(),
            "profile": module.profile_digest(1234),
            "implementation_sha256": implementation.hexdigest(),
            "binaries": {name: hashlib.sha256(path.read_bytes()).hexdigest()
                         for name, path in binaries.items()},
            "proofs": {name: {"passed": True, "evidence_sha256": "1" * 64}
                       for name in module.REQUIRED_PROOFS},
        }
        original_read = Path.read_text

        def read_text(path, *args, **kwargs):
            """Supply a synthetic boot identity only; read every other file normally."""
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return "this-boot"
            return original_read(path, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", read_text)
        monkeypatch.setattr(module.sys, "platform", "linux")
        monkeypatch.setattr(module.os, "geteuid", lambda: 0)
        approval_path = controller.config.approval_file
        approval_path.write_text(json.dumps(document))
        approval_path.chmod(0o600)
        Controller._host_gate(controller)
        if mutation == "boot":
            document["boot_id"] = "previous-boot"
        elif mutation == "expiry":
            document["tested_at"] = time.time() - 4000
        elif mutation == "proof":
            document["proofs"]["runtime_dns"]["passed"] = False
        elif mutation == "implementation":
            document["implementation_sha256"] = "f" * 64
        elif mutation == "binary":
            binaries["runsc"].write_bytes(b"changed runtime")
        elif mutation == "runtime_args":
            runner.info["Runtimes"]["runsc"]["runtimeArgs"] = ["--network=host"]
        elif mutation == "proxy":
            daemon_path.write_text('{"userland-proxy": true}')
        else:
            socket_path.chmod(0o660)
        approval_path.write_text(json.dumps(document))
        with pytest.raises(SandboxError):
            Controller._host_gate(controller)


def test_sandbox_tls_rotation_and_no_private_key_in_rpc_or_state(sandbox):
    """Certificates rotate with generation, with private material only in tmpfs bootstrap."""
    controller, runner = sandbox
    first = controller.start(ENV, INCARNATION, 1, IMAGE)
    record = controller._load(ENV)
    first_pin = record["tls_sha256"]
    assert "tls_certificate" not in first
    assert "PRIVATE KEY" not in json.dumps(record)
    assert "BEGIN CERTIFICATE" in record["tls_certificate"]
    controller.stop(ENV, INCARNATION, 1)
    controller.start(ENV, INCARNATION, 2, IMAGE)
    assert controller._load(ENV)["tls_sha256"] != first_pin
    for args, _ in runner.calls:
        assert not any("PRIVATE KEY" in value or value.startswith("LM_DEV_KEY=") for value in args)


class FakeStream:
    """Simulate marked TCP streams while retaining shutdown/close evidence."""

    def __init__(self):
        """Start with no socket operations or leaked descriptor."""
        self.closed, self.shutdown_called, self.options, self.destination = False, False, [], None

    def settimeout(self, seconds):
        """Accept the bounded connect timeout."""

    def setsockopt(self, *args):
        """Record the privileged mark rather than exercising host networking."""
        self.options.append(args)

    def connect(self, destination):
        """Record only the controller-selected loopback destination."""
        self.destination = destination

    def fileno(self):
        """Supply a fake descriptor for fake ancillary-message tests."""
        return 42

    def shutdown(self, how):
        """Show that every client duplicate is revoked before cleanup."""
        self.shutdown_called = True

    def close(self):
        """Show the controller's descriptor is always released."""
        self.closed = True


def test_sandbox_connection_fence_rotation_release_and_revocation(sandbox, monkeypatch):
    """Only current identities connect; stop shuts streams before replacement."""
    controller, _runner = sandbox
    controller.start(ENV, INCARNATION, 1, IMAGE)
    streams = []

    def factory(*args):
        """Create a new bounded fake stream for each authorized connection."""
        stream = FakeStream()
        streams.append(stream)
        return stream

    monkeypatch.setattr(module.socket, "SO_MARK", 36, raising=False)
    monkeypatch.setattr(module.socket, "socket", factory)
    with bound_connect(controller, ENV, INCARNATION, 1) as (result, stream):
        assert result["tls_sha256"] == controller._load(ENV)["tls_sha256"]
        assert stream.destination == ("127.0.0.1", 4001)
        assert stream.options[-1][-1] == module.CONTROLLER_MARK
    controller.release(ENV, INCARNATION, 1, result["connection_id"])
    assert stream.shutdown_called and stream.closed
    with bound_connect(controller, ENV, INCARNATION, 1) as (_result, second):
        pass
    controller.stop(ENV, INCARNATION, 1)
    assert second.shutdown_called and second.closed
    controller.start(ENV, INCARNATION, 2, IMAGE)
    with pytest.raises(SandboxError, match="stale"), bound_connect(controller, ENV, INCARNATION, 1):
        pytest.fail("stale connection opened")
    assert len(streams) == 2


def test_sandbox_partial_descriptor_send_revokes_duplicates(sandbox, monkeypatch):
    """A short control write cannot leak a usable FD or emit ambiguous replies."""
    controller, _runner = sandbox
    controller.start(ENV, INCARNATION, 1, IMAGE)
    stream = FakeStream()
    monkeypatch.setattr(module.socket, "socket", lambda *args: stream)
    monkeypatch.setattr(module.socket, "SO_MARK", 36, raising=False)
    monkeypatch.setattr(server.socket, "SO_PEERCRED", 17, raising=False)
    monkeypatch.setattr(controller.leases, "register", lambda *args: None)
    request = {"operation": "connect", "env_id": ENV, "incarnation": INCARNATION,
               "generation": 1, "protocol_version": 3, "connection_id": "e" * 32,
               "authorization_deadline": time.monotonic() + 59}
    connection = FakeConnection(json.dumps(request).encode() + b"\n")
    connection.sendmsg = lambda payloads, rights, flags: len(payloads[0]) - 1
    with pytest.raises(SandboxError, match="handoff failed"):
        server.handle_connection(controller, connection, 1234)
    assert stream.closed and stream.shutdown_called
    assert not controller._connections and connection.response == b""


def test_sandbox_real_fd_duplicate_shutdown(sandbox, monkeypatch):
    """Exercise SCM_RIGHTS and shutdown on local socketpairs, not a real worker."""
    controller, _runner = sandbox
    controller.start(ENV, INCARNATION, 1, IMAGE)
    original_socket = socket.socket
    worker, counterpart = socket.socketpair()
    control, manager = socket.socketpair()

    class LocalStream(FakeStream):
        """Use a real local stream FD but fake mark/connect for portability."""

        def fileno(self):
            """Pass the local stream through the kernel ancillary mechanism."""
            return worker.fileno()

        def shutdown(self, how):
            """Shutdown the actual stream underlying both duplicated descriptors."""
            worker.shutdown(how)

        def close(self):
            """Close the controller's actual local stream."""
            worker.close()

        def set_inheritable(self, value):
            """Protect the real controller-side stream from exec inheritance."""
            worker.set_inheritable(value)

    class LocalControl:
        """Delegate actual framing/handoff, simulating only Linux peer identity."""

        def settimeout(self, seconds):
            """Bound the real control socket operations."""
            control.settimeout(seconds)

        def getsockopt(self, *args):
            """Supply test peer credentials without claiming a Linux auth test."""
            return struct.pack("3i", 1, 1234, 1)

        def makefile(self, mode):
            """Read the actual pre-sent request."""
            return control.makefile(mode)

        def recv(self, size):
            """Read the actual bounded request."""
            return control.recv(size)

        def setblocking(self, value):
            """Keep the actual descriptor send nonblocking."""
            control.setblocking(value)

        def fileno(self):
            """Let the independent watcher select the real control socket."""
            return control.fileno()

        def set_inheritable(self, value):
            """Protect the real controller-side control from exec inheritance."""
            control.set_inheritable(value)

        def shutdown(self, how):
            """Signal actual EOF to the receiver."""
            control.shutdown(how)

        def close(self):
            """Release the actual controller channel."""
            control.close()

        def sendmsg(self, *args):
            """Pass descriptors through the real local kernel."""
            return control.sendmsg(*args)

        def sendall(self, data):
            """Transmit any error over the real control stream."""
            control.sendall(data)

    received = None
    try:
        monkeypatch.setattr(module.socket, "socket", lambda *args: LocalStream())
        monkeypatch.setattr(module.socket, "SO_MARK", 36, raising=False)
        monkeypatch.setattr(server.socket, "SO_PEERCRED", 17, raising=False)
        request = {"operation": "connect", "env_id": ENV, "incarnation": INCARNATION,
                   "generation": 1, "protocol_version": 3, "connection_id": "e" * 32,
                   "authorization_deadline": time.monotonic() + 59}
        manager.sendall(json.dumps(request).encode() + b"\n")
        server.handle_connection(controller, LocalControl(), 1234)
        message, ancillary, flags, _address = manager.recvmsg(16384, socket.CMSG_SPACE(4))
        assert not flags and json.loads(message)["ok"] is True
        descriptors = array.array("i")
        descriptors.frombytes(ancillary[0][2])
        assert len(descriptors) == 1
        received = original_socket(fileno=descriptors[0])
        received.sendall(b"synthetic")
        assert counterpart.recv(9) == b"synthetic"
        controller.stop(ENV, INCARNATION, 1)
        received.settimeout(1)
        assert received.recv(1) == b""
    finally:
        for stream in (received, worker, counterpart, control, manager):
            if stream is not None:
                stream.close()


def test_sandbox_restart_recovers_worker_before_admission(sandbox):
    """A new controller cannot retain old workers with surviving passed FDs."""
    controller, runner = sandbox
    controller.start(ENV, INCARNATION, 1, IMAGE)
    controller.reconcile(recovering=True)
    assert controller.status(ENV, INCARNATION, 1)["state"] == "failed"
    assert not runner.containers and not runner.tables


@pytest.mark.parametrize("termination_fails", [False, True])
def test_sandbox_shutdown_failure_retains_real_duplicate_until_peer_killed(
        sandbox, monkeypatch, termination_fails):
    """EIO cannot discard tracking; failed worker kill stays blocked and retryable."""
    controller, runner = sandbox
    controller.start(ENV, INCARNATION, 1, IMAGE)
    original_socket = socket.socket
    worker, counterpart = socket.socketpair()
    duplicate = original_socket(fileno=os.dup(worker.fileno()))

    class FailingStream(FakeStream):
        """Inject EIO while retaining the actual original and duplicated stream."""

        def fileno(self):
            """Expose the real retained descriptor."""
            return worker.fileno()

        def shutdown(self, how):
            """Model a kernel shutdown failure without affecting either descriptor."""
            raise OSError(errno.EIO, "injected shutdown failure")

        def close(self):
            """Release only the controller's actual descriptor."""
            self.closed = True
            worker.close()

    stream = FailingStream()
    try:
        monkeypatch.setattr(module.socket, "socket", lambda *args: stream)
        monkeypatch.setattr(module.socket, "SO_MARK", 36, raising=False)
        with bound_connect(controller, ENV, INCARNATION, 1) as (result, _stream):
            pass
        connection_id = result["connection_id"]
        with pytest.raises(SandboxError, match="shutdown failed"):
            controller._close_connection(connection_id)
        assert connection_id in controller._connections and not stream.closed
        duplicate.sendall(b"still-live")
        assert counterpart.recv(10) == b"still-live"
        runner.fail_remove = termination_fails
        runner.on_remove = counterpart.close
        with pytest.raises(SandboxError, match="cleanup_failed" if termination_fails else "state=failed"):
            controller.release(ENV, INCARNATION, 1, connection_id)
        status = controller.status(ENV, INCARNATION, 1)
        assert status["endpoint"] is None
        if termination_fails:
            assert connection_id in controller._connections and not stream.closed
            assert runner.containers and runner.tables
            with pytest.raises(SandboxError, match="not running"), \
                    bound_connect(controller, ENV, INCARNATION, 1):
                pytest.fail("quarantined worker admitted a new stream")
            runner.fail_remove = False
            controller.reconcile()
        assert not controller._connections and stream.closed
        assert not runner.containers and not runner.networks and not runner.tables
        duplicate.settimeout(1)
        assert duplicate.recv(1) == b""
    finally:
        for connection in (worker, counterpart, duplicate):
            connection.close()


@pytest.mark.parametrize("operation", ["expiry", "stop", "failed_handoff"])
def test_sandbox_every_revocation_site_terminates_on_persistent_shutdown_error(
        sandbox, monkeypatch, operation):
    """The same error class cannot leave a usable worker via sibling call sites."""
    controller, runner = sandbox
    controller.start(ENV, INCARNATION, 1, IMAGE)

    class FailingStream(FakeStream):
        """Represent persistent shutdown failure at all cleanup call sites."""

        def shutdown(self, how):
            """Keep the socket unrevoked until worker deletion is verified."""
            raise OSError(errno.EIO, "injected")

    streams = []

    def factory(*args):
        """Create separately tracked fake descriptors."""
        stream = FailingStream()
        streams.append(stream)
        return stream

    monkeypatch.setattr(module.socket, "socket", factory)
    monkeypatch.setattr(module.socket, "SO_MARK", 36, raising=False)
    with bound_connect(controller, ENV, INCARNATION, 1):
        pass
    if operation == "expiry":
        with bound_connect(controller, ENV, INCARNATION, 1):
            pass
        for key, (identity, stream, _expires) in list(controller._connections.items()):
            controller._connections[key] = (identity, stream, 0)
        controller.reconcile()
    elif operation == "stop":
        assert controller.stop(ENV, INCARNATION, 1)["state"] == "stopped"
    else:
        with pytest.raises(SandboxError, match="injected descriptor handoff failure"), \
                bound_connect(controller, ENV, INCARNATION, 1):
            raise SandboxError("injected descriptor handoff failure")
    assert all(stream.closed for stream in streams)
    assert not controller._connections and not runner.containers and not runner.tables
