"""Privileged local controller for disposable branch hubs, never a Docker proxy.

Only a trusted manager may call this API. Actual branch execution requires a
root-owned, current-boot operator approval report AND live prerequisite/policy
checks. Unit tests do not supply that approval for a real host.
"""

import base64
import errno
import fcntl
import hashlib
import json
import logging
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import RLock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .leases import LeaseMonitor
from .policy import CONTROLLER_MARK, normalized, profile_digest, ruleset, transaction

logger = logging.getLogger("DeveloperSandbox")
IDENTIFIER = re.compile(r"[0-9a-f]{32}")
IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
REQUIRED_PROOFS = frozenset({
    "runtime_metadata", "runtime_dns", "runtime_host", "runtime_ipv6",
    "runtime_peer", "runtime_socket", "build_metadata", "build_dns",
    "build_host", "ingress_positive", "policy_restart", "daemon_restart",
    "marked_connect", "tls_rotation", "stale_descriptors", "lost_response",
    "manager_crash", "controller_crash", "lease_timer", "connection_replay",
    "authorization_clock", "authorization_deadline",
})
BOOTSTRAP = """
import base64, os, pathlib, subprocess, sys
directory = pathlib.Path("/home/lm/tls")
directory.mkdir(mode=0o700)
for variable, name in (("LM_DEV_CERT", "cert.pem"), ("LM_DEV_KEY", "key.pem")):
    path = directory / name
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(base64.b64decode(os.environ.pop(variable), validate=True))
os.environ["LM_TLS_CERT"] = str(directory / "cert.pem")
os.environ["LM_TLS_KEY"] = str(directory / "key.pem")
subprocess.run([sys.executable, "-m", "pip", "check"], check=True)
os.execv(sys.executable, [sys.executable, "core/src/main.py"])
"""


class SandboxError(RuntimeError):
    """A sanitized, actionable admission, lifecycle or prerequisite failure."""


@dataclass(frozen=True)
class Config:
    """Private operator configuration, not fields accepted by the socket API."""

    state_root: Path
    approval_file: Path
    ingress_uid: int
    docker: Path = Path("/usr/bin/docker")
    nft: Path = Path("/usr/sbin/nft")
    runsc: Path = Path("/usr/local/bin/runsc")
    docker_socket: Path = Path("/run/docker.sock")
    daemon_config: Path = Path("/etc/docker/daemon.json")
    first_port: int = 4001  # User-directed private per-instance port range.
    port_count: int = 1
    enable_connect: bool = False

    def __post_init__(self) -> None:
        """Reject unsafe operator configuration before touching resources."""
        paths = (self.state_root, self.approval_file, self.docker, self.nft,
                 self.runsc, self.docker_socket, self.daemon_config)
        if any(not isinstance(path, Path) or not path.is_absolute() for path in paths):
            raise SandboxError("controller paths must be absolute")
        if type(self.ingress_uid) is not int or self.ingress_uid <= 0 or self.ingress_uid == 65532:
            raise SandboxError("a dedicated non-root ingress UID is required")
        if (type(self.first_port) is not int or type(self.port_count) is not int
                or self.first_port < 1024 or not 1 <= self.port_count <= 32
                or self.first_port + self.port_count > 65536):
            raise SandboxError("invalid bounded loopback port range")
        if type(self.enable_connect) is not bool:
            raise SandboxError("enable_connect must be an operator boolean")


class Runner:
    """Bound command execution without shell, inherited credentials or output."""

    def run(self, args: list[str], input_text: str | None = None) -> str:
        """Execute fixed argv and return bounded output without leaking stderr."""
        # Temporary files prevent an untrusted inspect response filling RAM.
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            try:
                result = subprocess.run(
                    args, input=input_text, text=True, stdout=output, stderr=errors,
                    timeout=30, check=False,
                    env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise SandboxError("controller command unavailable or timed out") from exc
            if result.returncode:
                raise SandboxError(f"controller command failed (exit {result.returncode})")
            output.seek(0)
            data = output.read(131073)
            if len(data) > 131072:
                raise SandboxError("controller command response exceeds limit")
            try:
                return data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SandboxError("controller command returned invalid text") from exc


def protected_path(path: Path, *, directory: bool = False) -> None:
    """Reject symlinks and non-root/writable ancestors of privileged files."""
    for candidate in (*reversed(path.parents), path):
        metadata = candidate.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            raise SandboxError("symlink in privileged controller path")
        if metadata.st_uid != 0 or metadata.st_mode & 0o022:
            raise SandboxError("controller path must be root-owned and not group/world writable")
    if directory and not path.is_dir():
        raise SandboxError("controller state path must be a directory")


def private_json(path: Path) -> dict:
    """Read only bounded, protected regular JSON configuration or state."""
    protected_path(path)
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
        raise SandboxError("controller JSON must be a private regular file")
    if metadata.st_size > 65536:
        raise SandboxError("controller JSON exceeds size limit")
    try:
        value = json.loads(path.read_text())
    except (ValueError, UnicodeError) as exc:
        raise SandboxError("invalid controller JSON") from exc
    if not isinstance(value, dict):
        raise SandboxError("controller JSON must be an object")
    return value


def validate_identity(env_id: str, incarnation: str, generation: int) -> None:
    """Accept only manager-generated identifiers and a bounded integer fence."""
    if (not isinstance(env_id, str) or not IDENTIFIER.fullmatch(env_id)
            or not isinstance(incarnation, str) or not IDENTIFIER.fullmatch(incarnation)
            or type(generation) is not int or not 1 <= generation <= 2**31 - 1):
        raise SandboxError("invalid environment identity or generation")


class Controller:
    """Serialize ownership and tombstones across manager workers/processes."""

    def __init__(self, config: Config, runner: Runner | None = None):
        """Keep operator policy separate from caller-controlled launch identity."""
        self.config = config
        self.runner = runner or Runner()
        self._connections: dict[str, tuple[tuple[str, str, int], socket.socket, float]] = {}
        self._connection_lock = RLock()
        self.leases = LeaseMonitor()

    def _docker(self, *arguments: str) -> str:
        """Address only the protected local daemon, never a caller endpoint."""
        return self.runner.run([
            str(self.config.docker), f"--host=unix://{self.config.docker_socket}",
            f"--config={self.config.state_root / 'docker-client'}", *arguments,
        ])

    def _nft(self, *arguments: str, input_text: str | None = None) -> str:
        """Invoke the pinned host firewall tool with fixed arguments."""
        return self.runner.run([str(self.config.nft), *arguments], input_text)

    @contextmanager
    def _lock(self):
        """Hold a bounded cross-process lifecycle lock through resource changes."""
        protected_path(self.config.state_root, directory=True)
        path = self.config.state_root / "controller.lock"
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            metadata = os.fstat(descriptor)
            if metadata.st_uid != 0 or not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
                raise SandboxError("unsafe controller lock")
            deadline = time.monotonic() + 5
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise SandboxError("controller busy; retry lifecycle request")
                    time.sleep(0.05)
            yield
        finally:
            os.close(descriptor)

    def _load(self, env_id: str) -> dict | None:
        """Read this environment's durable record, retaining stopped tombstones."""
        path = self.config.state_root / f"{env_id}.json"
        return private_json(path) if path.exists() else None

    def _save(self, record: dict) -> None:
        """Persist generation/ownership before resource creation and fsync it."""
        path = self.config.state_root / f"{record['env_id']}.json"
        descriptor, temporary = tempfile.mkstemp(dir=self.config.state_root, prefix=".state-")
        try:
            with os.fdopen(descriptor, "w") as stream:
                json.dump(record, stream, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(self.config.state_root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def _host_gate(self) -> None:
        """Require independently supplied current-boot proof and live prerequisites."""
        if not sys.platform.startswith("linux") or os.geteuid() != 0:
            raise SandboxError("sandbox controller requires a dedicated Linux root service")
        for binary in (self.config.docker, self.config.nft, self.config.runsc):
            protected_path(binary)
            if not binary.is_file() or not os.access(binary, os.X_OK):
                raise SandboxError("required sandbox executable unavailable")
        protected_path(self.config.docker_socket)
        socket_metadata = self.config.docker_socket.lstat()
        if not stat.S_ISSOCK(socket_metadata.st_mode) or socket_metadata.st_mode & 0o077:
            raise SandboxError("local Docker socket unavailable")
        daemon = private_json(self.config.daemon_config)
        if daemon.get("userland-proxy") is not False:
            raise SandboxError("Docker userland proxy must be explicitly disabled")
        info = self._decode(self._docker("info", "--format", "{{json .}}"))
        runtimes = info.get("Runtimes")
        if not isinstance(runtimes, dict) or not isinstance(runtimes.get("runsc"), dict):
            raise SandboxError("approved runsc runtime not registered")
        runtime = runtimes["runsc"]
        if runtime.get("path") != str(self.config.runsc) or runtime.get("runtimeArgs"):
            raise SandboxError("approved runsc runtime not registered")
        approval = private_json(self.config.approval_file)
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        binaries = {
            name: hashlib.sha256(path.read_bytes()).hexdigest()
            for name, path in (("docker", self.config.docker), ("nft", self.config.nft),
                               ("runsc", self.config.runsc))
        }
        implementation = hashlib.sha256()
        for name in ("controller.py", "policy.py", "server.py", "leases.py"):
            path = Path(__file__).with_name(name)
            protected_path(path)
            implementation.update(path.read_bytes())
        tested_at = approval.get("tested_at")
        if type(tested_at) not in (int, float):
            raise SandboxError("host isolation approval timestamp invalid")
        age = time.time() - tested_at
        if (approval.get("boot_id") != boot_id or not info.get("ID")
                or approval.get("docker_id") != info["ID"]
                or approval.get("profile") != profile_digest(self.config.ingress_uid)
                or approval.get("implementation_sha256") != implementation.hexdigest()
                or approval.get("binaries") != binaries or not 0 <= age <= 3600):
            raise SandboxError("host isolation approval missing, changed or expired")
        proofs = approval.get("proofs", {})
        if not isinstance(proofs, dict) or set(proofs) != REQUIRED_PROOFS:
            raise SandboxError("host attack-negative/positive proof set incomplete")
        for proof in proofs.values():
            if (not isinstance(proof, dict) or proof.get("passed") is not True
                    or not isinstance(proof.get("evidence_sha256"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", proof["evidence_sha256"])):
                raise SandboxError("host isolation validation evidence incomplete")

    @staticmethod
    def _decode(text: str) -> dict:
        """Reject malformed tool responses without returning false success."""
        try:
            value = json.loads(text)
        except ValueError as exc:
            raise SandboxError("invalid controller tool JSON") from exc
        if not isinstance(value, dict):
            raise SandboxError("controller tool response must be an object")
        return value

    @staticmethod
    def _resource(record: dict) -> str:
        """Derive names from the full lifecycle identity, never user branch text."""
        raw = f"{record['env_id']}:{record['incarnation']}:{record['generation']}"
        return hashlib.sha256(raw.encode()).hexdigest()[:24]

    def _policy(self, record: dict) -> dict:
        """Generate this resource's fixed dual-stack host packet boundary."""
        token = self._resource(record)
        return ruleset(f"lmdev_{token}", f"lmd{token[:12]}", self.config.ingress_uid)

    def _verify_policy(self, record: dict) -> None:
        """Reject deleted, reordered or altered live rules, including extra accepts."""
        expected = self._policy(record)
        table = expected["nftables"][0]["table"]["name"]
        actual = self._decode(self._nft("-j", "list", "table", "inet", table))
        if normalized(actual) != expected:
            raise SandboxError("live sandbox firewall does not match approved policy")

    def _labels(self, record: dict) -> dict:
        """Define independent ownership checks for all Docker resources."""
        return {"lm.sandbox": self._resource(record), "lm.environment": record["env_id"],
                "lm.incarnation": record["incarnation"],
                "lm.generation": str(record["generation"])}

    def _inspect(self, kind: str, name: str) -> dict:
        """Read exactly one named resource, not caller-selected daemon data."""
        return self._decode(self._docker(kind, "inspect", "--format", "{{json .}}", name))

    def _verify_owner(self, kind: str, record: dict) -> dict:
        """Check full identity labels before observing or deleting any resource."""
        token = self._resource(record)
        value = self._inspect(kind, f"lmdev-{token}")
        labels = value.get("Labels") if kind == "network" else value.get("Config", {}).get("Labels")
        if labels != self._labels(record):
            raise SandboxError("resource ownership mismatch; refusing operation")
        return value

    def _exists(self, kind: str, name: str) -> bool:
        """Distinguish absent resources from daemon/transport failures."""
        arguments = ["ls"]
        if kind == "container":
            arguments.append("--all")
        field = "{{.Names}}" if kind == "container" else "{{.Name}}"
        result = self._docker(kind, *arguments, "--filter", f"name=^{name}$", "--format", field)
        return name in result.splitlines()

    def _cleanup(self, record: dict) -> None:
        """Keep deny rules until the owned container and network are removed."""
        try:
            self._close_connections(record)
        except SandboxError:
            # Failed shutdown must not prevent killing the socket's peer.
            logger.error("Stream shutdown incomplete; terminating sandbox worker")
        name = f"lmdev-{self._resource(record)}"
        if self._exists("container", name):
            self._verify_owner("container", record)
            self._docker("container", "rm", "--force", name)
        if self._exists("container", name):
            raise SandboxError("sandbox worker still present after removal")
        if self._exists("network", name):
            self._verify_owner("network", record)
            self._docker("network", "rm", name)
        if self._exists("network", name):
            raise SandboxError("sandbox network still present after removal")
        # Only confirmed peer removal permits forgetting an unrevoked duplicate.
        identity = (record["env_id"], record["incarnation"], record["generation"])
        with self._connection_lock:
            for connection_id, (owner, stream, _expires) in list(self._connections.items()):
                if owner == identity:
                    stream.close()
                    del self._connections[connection_id]
                    self.leases.cancel(connection_id, stream)
        tables = self._decode(self._nft("-j", "list", "tables"))["nftables"]
        table = f"lmdev_{self._resource(record)}"
        if any(item.get("table", {}).get("name") == table
               and item["table"].get("family") == "inet" for item in tables):
            self._nft("delete", "table", "inet", table)

    def _launch(self, record: dict) -> None:
        """Create only fixed internal networking, tmpfs storage and sandbox flags."""
        token = self._resource(record)
        name = f"lmdev-{token}"
        labels = [argument for key, value in self._labels(record).items()
                  for argument in ("--label", f"{key}={value}")]
        image = self._inspect("image", record["image"])
        if image.get("Id") != record["image"] or image.get("Config", {}).get("Volumes"):
            raise SandboxError("image must be preloaded by digest with no implicit volumes")
        self._docker(
            "network", "create", "--internal", "--driver", "bridge",
            "--opt", f"com.docker.network.bridge.name=lmd{token[:12]}",
            "--opt", "com.docker.network.bridge.enable_icc=false", *labels, name,
        )
        network = self._verify_owner("network", record)
        if not self._network_safe(network, record):
            raise SandboxError("network must be internal with IPv6 disabled")
        document = transaction(self._policy(record))
        self._nft("-j", "--check", "-f", "-", input_text=document)
        self._nft("-j", "-f", "-", input_text=document)
        self._verify_policy(record)
        # An ephemeral env-file keeps disposable secrets out of process argv.
        descriptor, env_file = tempfile.mkstemp(dir=self.config.state_root, prefix=".env-")
        try:
            with os.fdopen(descriptor, "w") as stream:
                key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
                stream.write(f"LM_FERNET_KEY={key}\nLM_TLS_PORT=10443\nHOME=/home/lm\n"
                             "LM_DEP_GUARD_DISABLE=1\n")
                certificate, private_key = self._certificate(record)
                record["tls_certificate"] = certificate.decode()
                parsed = x509.load_pem_x509_certificate(certificate)
                record["tls_sha256"] = parsed.fingerprint(hashes.SHA256()).hex()
                stream.write(f"LM_DEV_CERT={base64.b64encode(certificate).decode()}\n")
                stream.write(f"LM_DEV_KEY={base64.b64encode(private_key).decode()}\n")
                self._save(record)
            tmpfs = []
            for path, size in (("/tmp", 64), ("/home/lm", 16),
                               ("/var/lib/lm/state", 64), ("/opt/lm/core/data", 16)):
                tmpfs.extend(["--tmpfs", (f"{path}:rw,nosuid,nodev,noexec,size={size}m,"
                              "uid=65532,gid=65532,mode=0700")])
            self._docker(
                "container", "create", "--name", name, "--pull", "never",
                "--runtime", "runsc", "--user", "65532:65532", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
                "--pids-limit", "128", "--memory", "1g", "--memory-swap", "1g",
                "--cpus", "0.75", "--ulimit", "nofile=1024:1024", "--ipc", "private",
                "--no-healthcheck", "--log-driver", "local",
                "--log-opt", "max-size=5m", "--log-opt", "max-file=2",
                "--network", name, "--dns", "127.0.0.1",
                "--publish", f"127.0.0.1:{record['port']}:10443/tcp",
                "--env-file", env_file, "--workdir", "/opt/lm",
                "--entrypoint", "/opt/lm/.venv/bin/python",
                *tmpfs, *labels, record["image"], "-c", BOOTSTRAP,
            )
        finally:
            os.unlink(env_file)
        self._verify_policy(record)
        self._docker("container", "start", name)
        self._verify_running(record)

    def _verify_running(self, record: dict) -> None:
        """Check network membership, running state and firewall before reporting."""
        self._verify_policy(record)
        network = self._verify_owner("network", record)
        container = self._verify_owner("container", record)
        members = network.get("Containers", {})
        host = container.get("HostConfig", {})
        name = f"lmdev-{self._resource(record)}"
        if (not self._network_safe(network, record)
                or set(members) != {container.get("Id")}
                or host.get("Runtime") != "runsc" or host.get("NetworkMode") != name
                or host.get("Privileged") is not False or host.get("ReadonlyRootfs") is not True
                or host.get("CapDrop") != ["ALL"] or host.get("Binds")
                or container.get("Mounts")
                or set(container.get("NetworkSettings", {}).get("Networks", {})) != {name}
                or host.get("PortBindings") != {
                    "10443/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(record["port"])}]}
                or container.get("Image") != record["image"]
                or container.get("Config", {}).get("User") != "65532:65532"
                or container.get("State", {}).get("Running") is not True):
            raise SandboxError("sandbox runtime/network verification failed")

    def _network_safe(self, network: dict, record: dict) -> bool:
        """Verify the actual bridge name, not merely intended Docker flags."""
        options = network.get("Options", {})
        token = self._resource(record)
        return (network.get("Internal") is True and network.get("EnableIPv6") is False
                and network.get("Driver") == "bridge" and network.get("Scope") == "local"
                and options.get("com.docker.network.bridge.name") == f"lmd{token[:12]}"
                and options.get("com.docker.network.bridge.enable_icc") == "false")

    def _certificate(self, record: dict) -> tuple[bytes, bytes]:
        """Issue an independent disposable TLS identity, never branch-supplied."""
        import ipaddress
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self._resource(record))])
        now = datetime.now(UTC)
        certificate = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=24))
            .add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256())
        )
        return (
            certificate.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()),
        )

    def start(self, env_id: str, incarnation: str, generation: int,
              immutable_artifact_digest: str) -> dict:
        """Start one fenced hub; return running, not application-readiness proof."""
        validate_identity(env_id, incarnation, generation)
        if (not isinstance(immutable_artifact_digest, str)
                or not IMAGE.fullmatch(immutable_artifact_digest)):
            raise SandboxError("a preloaded immutable image digest is required")
        with self._lock():
            current = self._load(env_id)
            if current:
                if current["incarnation"] != incarnation or generation < current["generation"]:
                    raise SandboxError("stale or reused environment identity")
                if generation == current["generation"]:
                    if current["image"] != immutable_artifact_digest:
                        raise SandboxError("generation cannot select a different image")
                    return self._observe(current)
                if current["state"] not in ("stopped", "failed"):
                    raise SandboxError("stop the current generation before replacement")
                self._cleanup(current)
            self._host_gate()
            records = [private_json(path) for path in self.config.state_root.glob("*.json")
                       if IDENTIFIER.fullmatch(path.stem)]
            if any(item["state"] == "cleanup_failed" for item in records):
                raise SandboxError("unreaped sandbox blocks new admission")
            used = {item["port"] for item in records if item["env_id"] != env_id
                    and item["state"] in ("starting", "running", "cleanup_failed")}
            ports = set(range(self.config.first_port,
                              self.config.first_port + self.config.port_count)) - used
            if not ports:
                raise SandboxError("sandbox admission capacity exhausted")
            record = {"env_id": env_id, "incarnation": incarnation, "generation": generation,
                      "image": immutable_artifact_digest, "port": min(ports), "state": "starting",
                      "connections_used": []}
            self._save(record)
            try:
                self._launch(record)
            except (SandboxError, OSError, KeyError, TypeError, ValueError) as exc:
                record["state"] = "cleanup_failed"
                try:
                    self._cleanup(record)
                    record["state"] = "failed"
                except (SandboxError, OSError, KeyError, TypeError, ValueError):
                    logger.error("Sandbox cleanup incomplete for %s generation %s", env_id, generation)
                self._save(record)
                logger.error("Sandbox launch failed for %s generation %s", env_id, generation)
                raise SandboxError(f"sandbox launch failed; state={record['state']}") from exc
            record["state"] = "running"
            self._save(record)
            return self._public(record)

    def _observe(self, record: dict) -> dict:
        """Contain a running workload when approval or policy cannot be verified."""
        if record["state"] == "running":
            try:
                self._host_gate()
                self._verify_running(record)
            except (SandboxError, OSError, KeyError, TypeError, ValueError) as exc:
                record["state"] = "cleanup_failed"
                try:
                    self._cleanup(record)
                    record["state"] = "failed"
                finally:
                    self._save(record)
                raise SandboxError("sandbox lost verification; withdrawn from service") from exc
        return self._public(record)

    def status(self, env_id: str, incarnation: str, generation: int) -> dict:
        """Observe exactly the requested fence, never another generation."""
        validate_identity(env_id, incarnation, generation)
        with self._lock():
            return self._observe(self._matching(env_id, incarnation, generation))

    def _matching(self, env_id: str, incarnation: str, generation: int) -> dict:
        """Reject stale teardown/status even if a resource name is reused."""
        record = self._load(env_id)
        if not record or (record["incarnation"], record["generation"]) != (incarnation, generation):
            raise SandboxError("unknown or stale environment fence")
        return record

    def stop(self, env_id: str, incarnation: str, generation: int) -> dict:
        """Fence resurrection before cleanup; never delete another lifecycle."""
        validate_identity(env_id, incarnation, generation)
        with self._lock():
            record = self._matching(env_id, incarnation, generation)
            record["state"] = "cleanup_failed"
            self._save(record)
            self._cleanup(record)
            record["state"] = "stopped"
            self._save(record)
            return self._public(record)

    def reconcile(self, *, recovering: bool = False) -> None:
        """Contain orphaned/incompletely verified resources on service recovery."""
        with self._lock():
            with self._connection_lock:
                connections = list(self._connections.items())
            for connection_id, (identity, stream, expires) in connections:
                if expires <= time.monotonic():
                    try:
                        with self._connection_lock:
                            current = self._connections.get(connection_id)
                            if current is not None and current[1] is stream:
                                self._revoke_connection(self._matching(*identity), connection_id)
                    except SandboxError:
                        logger.error("Expired sandbox stream required worker containment")
            for path in self.config.state_root.glob("*.json"):
                if not IDENTIFIER.fullmatch(path.stem):
                    continue
                record = private_json(path)
                if recovering and record["state"] == "running":
                    # Passed FDs may outlive the controller; kill their worker
                    # before allowing any post-crash connection/generation.
                    record["state"] = "cleanup_failed"
                    self._save(record)
                    try:
                        self._cleanup(record)
                        record["state"] = "failed"
                        self._save(record)
                    except (SandboxError, OSError, KeyError, TypeError, ValueError):
                        logger.error("Sandbox crash recovery incomplete for %s", path.stem)
                elif record["state"] == "running":
                    try:
                        self._observe(record)
                    except (SandboxError, OSError, KeyError, TypeError, ValueError):
                        logger.error("Sandbox verification failed for %s", path.stem)
                elif record["state"] in ("starting", "cleanup_failed"):
                    try:
                        self._cleanup(record)
                        record["state"] = "failed"
                        self._save(record)
                    except (SandboxError, OSError, KeyError, TypeError, ValueError):
                        logger.error("Sandbox recovery incomplete for %s", path.stem)

    @contextmanager
    def connect(self, env_id: str, incarnation: str, generation: int,
                *, connection_id: str, authorization_deadline: float,
                control: socket.socket | None = None):
        """Consume an authorized binding before open; revalidate after unlocked connect."""
        validate_identity(env_id, incarnation, generation)
        if not self.config.enable_connect:
            raise SandboxError("descriptor connect disabled pending reviewed host approval")
        if not isinstance(connection_id, str) or not IDENTIFIER.fullmatch(connection_id):
            raise SandboxError("invalid authorized connection identity")
        if (type(authorization_deadline) not in (int, float)
                or not time.monotonic() < authorization_deadline <= time.monotonic() + 60):
            raise SandboxError("invalid or expired authorization deadline")
        with self._lock():
            record = self._matching(env_id, incarnation, generation)
            observed = self._observe(record)
            if observed["state"] != "running":
                raise SandboxError("sandbox is not running")
            if not hasattr(socket, "SO_MARK"):
                raise SandboxError("marked controller sockets unsupported")
            with self._connection_lock:
                if len(self._connections) >= 16 or connection_id in self._connections:
                    raise SandboxError("sandbox connection capacity/identity unavailable")
            used = record.get("connections_used", [])
            if (not isinstance(used, list) or len(used) > 1024
                    or any(not isinstance(value, str) or not IDENTIFIER.fullmatch(value)
                           for value in used) or len(set(used)) != len(used)):
                raise SandboxError("invalid consumed connection ledger")
            if connection_id in used:
                raise SandboxError("authorized connection identity already consumed")
            if len(used) == 1024:
                raise SandboxError("connection ledger full; a new generation is required")
            if time.monotonic() >= authorization_deadline:
                raise SandboxError("authorization expired during admission")
            record["connections_used"] = [*used, connection_id]
            self._save(record)
            stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            identity = (env_id, incarnation, generation)
            expires = authorization_deadline
            try:
                with self._connection_lock:
                    if len(self._connections) >= 16 or connection_id in self._connections:
                        raise SandboxError("sandbox connection capacity/identity unavailable")
                    self._connections[connection_id] = (identity, stream, expires)
                    if control is not None:
                        self.leases.register(
                            connection_id, control, stream,
                            lambda: self._monitor_revoke(connection_id, identity, stream), expires)
            except (SandboxError, OSError, RuntimeError, ValueError) as exc:
                with self._connection_lock:
                    current = self._connections.get(connection_id)
                    if current is not None and current[1] is stream:
                        del self._connections[connection_id]
                        self.leases.cancel(connection_id, stream)
                    stream.close()
                raise SandboxError("connection reservation or lease registration failed") from exc
        try:
            remaining = expires - time.monotonic()
            if remaining <= 0:
                raise SandboxError("authorization expired before acquisition")
            stream.settimeout(min(5, remaining))
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, CONTROLLER_MARK)
            stream.connect(("127.0.0.1", record["port"]))
            with self._lock():
                record = self._matching(*identity)
                observed = self._observe(record)
                with self._connection_lock:
                    current = self._connections.get(connection_id)
                    if (not current or current[1] is not stream
                            or observed["state"] != "running" or time.monotonic() >= expires):
                        raise SandboxError("connection fence revoked before handoff")
            result = {**observed, "connection_id": connection_id,
                      "tls_certificate": record["tls_certificate"],
                      "tls_sha256": record["tls_sha256"],
                      "authorization_deadline": authorization_deadline}
            yield result, stream
        except (SandboxError, OSError, KeyError, TypeError, ValueError):
            self._monitor_revoke(connection_id, identity, stream)
            raise

    def handoff(self, result: dict, stream: socket.socket, send: Callable[[], int],
                expected_bytes: int) -> None:
        """Fence one nonblocking sendmsg; never wait for peer I/O holding this lock."""
        identity = (result["env_id"], result["incarnation"], result["generation"])
        with self._lock(), self._connection_lock:
            record = self._matching(*identity)
            current = self._connections.get(result["connection_id"])
            if (record["state"] != "running" or not current or current[1] is not stream
                    or time.monotonic() >= current[2]):
                raise SandboxError("connection fence revoked before descriptor send")
            if send() != expected_bytes:
                raise SandboxError("incomplete descriptor handoff")

    def _monitor_revoke(self, connection_id: str, identity: tuple[str, str, int],
                        stream: socket.socket) -> bool:
        """Shutdown independently of lifecycle waits; fence any worker containment."""
        with self._connection_lock:
            current = self._connections.get(connection_id)
            if not current or current[0] != identity or current[1] is not stream:
                return True
            try:
                self._close_connection(connection_id)
                return True
            except SandboxError:
                pass  # Retain the socket and attempt verified peer termination.
        try:
            with self._lock(), self._connection_lock:
                current = self._connections.get(connection_id)
                if not current or current[0] != identity or current[1] is not stream:
                    return True
                record = self._matching(*identity)
                self._revoke_connection(record, connection_id)
        except (SandboxError, OSError, KeyError):
            pass  # Inspect retained ownership below, including completed containment.
        with self._connection_lock:
            current = self._connections.get(connection_id)
            complete = not current or current[0] != identity or current[1] is not stream
            if not complete:
                logger.error("Request-bound stream containment incomplete")
            return complete

    def release(self, env_id: str, incarnation: str, generation: int,
                connection_id: str) -> dict:
        """Let the trusted manager close a stream on user/session revocation."""
        validate_identity(env_id, incarnation, generation)
        if not isinstance(connection_id, str) or not IDENTIFIER.fullmatch(connection_id):
            raise SandboxError("invalid connection identity")
        with self._lock(), self._connection_lock:
            record = self._matching(env_id, incarnation, generation)
            value = self._connections.get(connection_id)
            if not value or value[0] != (env_id, incarnation, generation):
                raise SandboxError("unknown or stale connection identity")
            self._revoke_connection(record, connection_id)
            return self._public(record)

    def _revoke_connection(self, record: dict, connection_id: str) -> None:
        """Terminate the peer on failed shutdown; preserve evidence/retry on failure."""
        try:
            self._close_connection(connection_id)
        except SandboxError as exc:
            record["state"] = "cleanup_failed"
            try:
                try:
                    self._save(record)
                finally:
                    self._cleanup(record)
                record["state"] = "failed"
            except (SandboxError, OSError, KeyError, TypeError, ValueError) as failure:
                logger.error("Sandbox stream revocation remains incomplete")
                raise SandboxError("stream revocation incomplete; state=cleanup_failed") from failure
            finally:
                self._save(record)
            raise SandboxError(f"stream revocation failed; state={record['state']}") from exc

    def _close_connection(self, connection_id: str) -> None:
        """Shutdown all duplicates; a concurrent completed revocation is a no-op."""
        with self._connection_lock:
            current = self._connections.get(connection_id)
            if current is None:
                return
            _identity, stream, _expires = current
            try:
                stream.shutdown(socket.SHUT_RDWR)
            except OSError as exc:
                if exc.errno != errno.ENOTCONN:
                    logger.warning("Sandbox stream shutdown failed: errno=%s", exc.errno)
                    raise SandboxError("sandbox stream shutdown failed") from exc
            stream.close()
            del self._connections[connection_id]
            self.leases.cancel(connection_id, stream)

    def _close_connections(self, record: dict) -> None:
        """Revoke all current-fence streams before removing/replacing a worker."""
        identity = (record["env_id"], record["incarnation"], record["generation"])
        failed = False
        with self._connection_lock:
            for connection_id, (owner, _stream, _expires) in list(self._connections.items()):
                if owner == identity:
                    try:
                        self._close_connection(connection_id)
                    except SandboxError:
                        failed = True
        if failed:
            raise SandboxError("sandbox stream shutdown incomplete")

    def _public(self, record: dict) -> dict:
        """Expose only opaque identity/status and a trusted loopback proxy target."""
        return {"handle": self._resource(record), "env_id": record["env_id"],
                "incarnation": record["incarnation"], "generation": record["generation"],
                "state": record["state"], "image": record["image"],
                "endpoint": f"https://127.0.0.1:{record['port']}"
                if record["state"] == "running" else None}
