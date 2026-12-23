"""Private controller descriptor receiver; not an ingress or authorization API."""

import array
import errno
import hashlib
import hmac
import json
import logging
import math
import os
import re
import select
import socket
import ssl
import stat
import struct
import threading
import time
from pathlib import Path


_LOG = logging.getLogger(__name__)
_ID = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)
_HANDLE = re.compile(r"[0-9a-f]{24}\Z", re.ASCII)
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z", re.ASCII)
_PIN = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_ENDPOINT = re.compile(r"https://127\.0\.0\.1:([1-9][0-9]{0,4})\Z", re.ASCII)
_BASE = {"handle", "env_id", "incarnation", "generation", "state", "image", "endpoint"}
_EXTRA = {"connection_id", "tls_certificate", "tls_sha256", "protocol_version",
          "lease_seconds", "authorization_deadline"}
_MAX_RESPONSE = 16384


class ControllerUnavailable(Exception):
    """Controller authentication, protocol or transport failed."""


def _unique_pairs(pairs):
    """Reject ambiguous JSON field names at every nesting level."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _verify_path(path: Path, manager_uid: int):
    """Check all ancestors and the socket without following symbolic links."""
    if not path.is_absolute():
        raise ControllerUnavailable("Controller unavailable")
    for parent in (path.parent, *path.parent.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ControllerUnavailable("Controller unavailable")
    info = path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != manager_uid or stat.S_IMODE(info.st_mode) != 0o600:
        raise ControllerUnavailable("Controller unavailable")
    return info.st_dev, info.st_ino


def _verify_peer(control):
    """Require a root Linux peer in the same monotonic clock namespace."""
    if not hasattr(socket, "SO_PEERCRED"):
        raise ControllerUnavailable("Controller unavailable")
    pid, uid, _gid = struct.unpack("3i", control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if uid != 0 or pid <= 0:
        raise ControllerUnavailable("Controller unavailable")
    try:
        local = os.stat("/proc/self/ns/time")
        remote = os.stat(f"/proc/{pid}/ns/time")
    except OSError as exc:
        raise ControllerUnavailable("Controller unavailable") from exc
    if (local.st_dev, local.st_ino) != (remote.st_dev, remote.st_ino):
        raise ControllerUnavailable("Controller unavailable")


def _remaining(deadline):
    """Return remaining monotonic time or fail once the total deadline expires."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Controller deadline expired")
    return remaining


def _receive(control, deadline=None, *, keep_open=False):
    """Read one bounded response and own every received descriptor."""
    data = bytearray()
    descriptors = []
    control_messages = 0
    try:
        while True:
            if deadline is not None:
                control.settimeout(_remaining(deadline))
            chunk, ancdata, flags, _ = control.recvmsg(
                _MAX_RESPONSE + 1 - len(data),
                socket.CMSG_SPACE(16 * array.array("i").itemsize),
                getattr(socket, "MSG_CMSG_CLOEXEC", 0),
            )
            invalid_control = False
            for level, kind, payload in ancdata:
                control_messages += 1
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    ints = array.array("i")
                    if len(payload) % ints.itemsize:
                        invalid_control = True
                    ints.frombytes(payload[:len(payload) - len(payload) % ints.itemsize])
                    descriptors.extend(ints)
                else:
                    invalid_control = True
            if invalid_control:
                raise ControllerUnavailable("Controller unavailable")
            if flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC):
                raise ControllerUnavailable("Controller unavailable")
            if deadline is not None:
                _remaining(deadline)
            data.extend(chunk)
            if len(data) > _MAX_RESPONSE:
                raise ControllerUnavailable("Controller unavailable")
            if keep_open and b"\n" in data:
                break
            if not chunk:
                break
        if not data.endswith(b"\n") or data.count(b"\n") != 1:
            raise ControllerUnavailable("Controller unavailable")
        response = json.loads(data, object_pairs_hook=_unique_pairs)
        if control_messages > 1:
            raise ControllerUnavailable("Controller unavailable")
        for descriptor in descriptors:
            os.set_inheritable(descriptor, False)
        return response, descriptors
    except BaseException:
        for descriptor in descriptors:
            os.close(descriptor)
        raise


def _valid_identity(env_id, incarnation, generation):
    """Validate the manager-owned fence before contacting the controller."""
    return (
        isinstance(env_id, str) and _ID.fullmatch(env_id) is not None
        and isinstance(incarnation, str) and _ID.fullmatch(incarnation) is not None
        and type(generation) is int and 1 <= generation <= 2**31 - 1
    )


def _finite_number(value):
    """Reject booleans, non-numbers and unrepresentable or nonfinite values."""
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _valid_result(result, env_id, incarnation, generation, connect, connection_id=None, authorization_deadline=None):
    """Check exact controller response schema and the requested fence."""
    if not isinstance(result, dict) or set(result) != (_BASE | _EXTRA if connect else _BASE):
        return False
    if (
        result["env_id"] != env_id or result["incarnation"] != incarnation
        or type(result["generation"]) is not int or result["generation"] != generation
        or not isinstance(result["handle"], str) or not _HANDLE.fullmatch(result["handle"])
        or not isinstance(result["image"], str) or not _IMAGE.fullmatch(result["image"])
    ):
        return False
    state = result["state"]
    endpoint = result["endpoint"]
    if state not in {"starting", "running", "stopped", "failed", "cleanup_failed"}:
        return False
    match = _ENDPOINT.fullmatch(endpoint) if isinstance(endpoint, str) else None
    if state == "running":
        if match is None or int(match.group(1)) > 65535:
            return False
    elif endpoint is not None:
        return False
    if connect:
        return (
            state == "running" and isinstance(result["connection_id"], str)
            and _ID.fullmatch(result["connection_id"]) is not None
            and result["connection_id"] == connection_id
            and type(result["protocol_version"]) is int and result["protocol_version"] == 3
            and type(result["lease_seconds"]) is int and result["lease_seconds"] == 60
            and _finite_number(result["authorization_deadline"])
            and result["authorization_deadline"] == authorization_deadline
            and isinstance(result["tls_certificate"], str)
            and isinstance(result["tls_sha256"], str)
            and _PIN.fullmatch(result["tls_sha256"]) is not None
        )
    return True


class LeasedConnection:
    """Own and revoke a TLS stream when its private control lease ends."""

    def __init__(self, control, stream, deadline):
        """Start supervising before TLS handoff; the caller retains stream until bind."""
        self._lock = threading.Lock()
        self._finished = threading.Event()
        self._closing = False
        self._failed = False
        self._control = control
        self._duplicate = stream.dup()
        self._stream = None
        self._deadline = deadline
        self._watcher = threading.Thread(target=self._watch, daemon=True)
        try:
            self._watcher.start()
        except BaseException:
            self._duplicate.close()
            raise

    def _watch(self):
        """Terminate on control data/EOF/error or the local monotonic deadline."""
        try:
            while True:
                timeout = _remaining(self._deadline)
                readable, _, _ = select.select([self._control], [], [], timeout)
                if readable:
                    self.close()
                    return
        except (OSError, ValueError, TimeoutError, ControllerUnavailable):
            try:
                self.close()
            except ControllerUnavailable:
                _LOG.warning("Controller lease closure failed")

    def bind(self, stream):
        """Transfer TLS socket ownership only while the control lease is live."""
        with self._lock:
            if (
                self._closing or time.monotonic() >= self._deadline
                or select.select([self._control], [], [], 0)[0]
            ):
                raise ControllerUnavailable("Controller unavailable")
            self._stream = stream

    @property
    def stream(self):
        """Return the owned TLS stream only while locally authorized to use it."""
        with self._lock:
            try:
                usable = (
                    not self._closing and self._stream is not None
                    and time.monotonic() < self._deadline
                    and not select.select([self._control], [], [], 0)[0]
                )
            except (OSError, ValueError):
                usable = False
            stream = self._stream
        if not usable:
            self.close()
            raise ControllerUnavailable("Controller unavailable")
        return stream

    def close(self):
        """Shutdown all owned sockets; concurrent callers wait for completion."""
        with self._lock:
            owner = not self._closing
            if owner:
                self._closing = True
                sockets = (self._control, self._duplicate, self._stream)
        if owner:
            failed = True
            try:
                errors = False
                for item in sockets:
                    if item is None:
                        continue
                    try:
                        item.shutdown(socket.SHUT_RDWR)
                    except OSError as exc:
                        if exc.errno != errno.ENOTCONN:
                            errors = True
                    except ValueError:
                        errors = True
                    try:
                        item.close()
                    except (OSError, ValueError):
                        errors = True
                failed = errors
            finally:
                self._failed = failed
                self._finished.set()
        else:
            self._finished.wait()
        if self._failed:
            raise ControllerUnavailable("Controller lease closure failed")


class ControllerClient:
    """Private, synchronous controller RPC client with no user authorization."""

    def __init__(self, path="/run/lm-sandbox/control.sock", timeout=5):
        """Use a protected local Unix socket, never a browser-provided path."""
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or not 0 < timeout <= 5:
            raise ValueError("Invalid controller timeout")
        self.path = Path(path)
        self.timeout = timeout

    def _rpc(self, request, deadline, *, keep_open=False):
        """Authenticate the controller and receive one bounded response."""
        uid = os.geteuid()
        if uid in (0, 65532):
            raise ControllerUnavailable("Controller unavailable")
        control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            control.settimeout(_remaining(deadline))
            before = _verify_path(self.path, uid)
            control.connect(str(self.path))
            _verify_peer(control)
            if _verify_path(self.path, uid) != before:
                raise ControllerUnavailable("Controller unavailable")
            control.settimeout(_remaining(deadline))
            control.sendall(json.dumps(request, separators=(",", ":")).encode() + b"\n")
            response, descriptors = _receive(control, deadline, keep_open=keep_open)
            if keep_open:
                return response, descriptors, control
            control.close()
            return response, descriptors
        except BaseException:
            control.close()
            raise

    def release(self, env_id, incarnation, generation, connection_id):
        """Ask the controller to revoke a previously acquired connection."""
        if not _valid_identity(env_id, incarnation, generation) or not isinstance(connection_id, str) or not _ID.fullmatch(connection_id):
            raise ControllerUnavailable("Controller unavailable")
        descriptors = []
        try:
            response, descriptors = self._rpc({
                "operation": "release", "env_id": env_id, "incarnation": incarnation,
                "generation": generation, "connection_id": connection_id,
            }, time.monotonic() + self.timeout)
            if descriptors or not isinstance(response, dict) or set(response) != {"ok", "result"} or response["ok"] is not True:
                raise ControllerUnavailable("Controller unavailable")
            if not _valid_result(response["result"], env_id, incarnation, generation, False):
                raise ControllerUnavailable("Controller unavailable")
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise ControllerUnavailable("Controller unavailable") from exc
        finally:
            for descriptor in descriptors:
                os.close(descriptor)

    def connect(self, env_id, incarnation, generation, *, connection_id=None, authorization_deadline=None):
        """Acquire a supervised TLS lease, without granting user access.

        The deadline must come from a trusted same-host authorization decision.
        Caller must authenticate and authorize before calling, own the returned
        lease, and close it on user/session revocation. This is not a gateway.
        """
        started = time.monotonic()
        if (
            not _valid_identity(env_id, incarnation, generation)
            or not isinstance(connection_id, str)
            or _ID.fullmatch(connection_id) is None
            or not _finite_number(authorization_deadline)
            or authorization_deadline <= started
            or authorization_deadline > started + 60
        ):
            raise ControllerUnavailable("Controller unavailable")
        descriptors = []
        stream = None
        control = None
        lease = None
        succeeded = False
        deadline = min(started + self.timeout, authorization_deadline)
        try:
            response, descriptors, control = self._rpc({
                "operation": "connect", "env_id": env_id,
                "incarnation": incarnation, "generation": generation,
                "protocol_version": 3, "connection_id": connection_id,
                "authorization_deadline": authorization_deadline,
            }, deadline, keep_open=True)
            if not isinstance(response, dict) or set(response) != {"ok", "result"} or response["ok"] is not True:
                raise ControllerUnavailable("Controller unavailable")
            result = response["result"]
            if not _valid_result(result, env_id, incarnation, generation, True, connection_id, authorization_deadline):
                raise ControllerUnavailable("Controller unavailable")
            if len(descriptors) != 1:
                raise ControllerUnavailable("Controller unavailable")
            stream = socket.socket(fileno=descriptors[-1])
            descriptors.pop()
            lease = LeasedConnection(control, stream, min(started + result["lease_seconds"], authorization_deadline))
            control = None
            stream.settimeout(_remaining(deadline))
            endpoint = _ENDPOINT.fullmatch(result["endpoint"])
            if stream.family != socket.AF_INET or stream.type & socket.SOCK_STREAM != socket.SOCK_STREAM or stream.getpeername() != ("127.0.0.1", int(endpoint.group(1))):
                raise ControllerUnavailable("Controller unavailable")
            der = ssl.PEM_cert_to_DER_cert(result["tls_certificate"])
            if not hmac.compare_digest(hashlib.sha256(der).hexdigest(), result["tls_sha256"]):
                raise ControllerUnavailable("Controller unavailable")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cadata=result["tls_certificate"])
            stream.settimeout(_remaining(deadline))
            stream = context.wrap_socket(stream, server_hostname="127.0.0.1")
            if not hmac.compare_digest(hashlib.sha256(stream.getpeercert(binary_form=True)).hexdigest(), result["tls_sha256"]):
                raise ControllerUnavailable("Controller unavailable")
            _remaining(deadline)
            lease.bind(stream)
            stream = None
            succeeded = True
            return connection_id, lease
        except (OSError, ValueError, TypeError, json.JSONDecodeError, ssl.SSLError) as exc:
            raise ControllerUnavailable("Controller unavailable") from exc
        finally:
            if stream is not None:
                stream.close()
            if control is not None:
                control.close()
            for descriptor in descriptors:
                os.close(descriptor)
            if lease is not None and not succeeded:
                lease.close()
