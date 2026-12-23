"""Private controller descriptor receiver; not an ingress or authorization API."""

import array
import hashlib
import hmac
import json
import logging
import math
import os
import re
import socket
import ssl
import stat
import struct
import time
from pathlib import Path


_LOG = logging.getLogger(__name__)
_ID = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)
_HANDLE = re.compile(r"[0-9a-f]{24}\Z", re.ASCII)
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z", re.ASCII)
_PIN = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_ENDPOINT = re.compile(r"https://127\.0\.0\.1:([1-9][0-9]{0,4})\Z", re.ASCII)
_BASE = {"handle", "env_id", "incarnation", "generation", "state", "image", "endpoint"}
_EXTRA = {"connection_id", "tls_certificate", "tls_sha256"}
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
    """Require the Linux Unix-domain peer to be root."""
    if not hasattr(socket, "SO_PEERCRED"):
        raise ControllerUnavailable("Controller unavailable")
    _pid, uid, _gid = struct.unpack("3i", control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if uid != 0:
        raise ControllerUnavailable("Controller unavailable")


def _remaining(deadline):
    """Return remaining monotonic time or fail once the total deadline expires."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Controller deadline expired")
    return remaining


def _receive(control, deadline=None):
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


def _valid_result(result, env_id, incarnation, generation, connect):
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
            and isinstance(result["tls_certificate"], str)
            and isinstance(result["tls_sha256"], str)
            and _PIN.fullmatch(result["tls_sha256"]) is not None
        )
    return True


class ControllerClient:
    """Private, synchronous controller RPC client with no user authorization."""

    def __init__(self, path="/run/lm-sandbox/control.sock", timeout=5):
        """Use a protected local Unix socket, never a browser-provided path."""
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or not 0 < timeout <= 5:
            raise ValueError("Invalid controller timeout")
        self.path = Path(path)
        self.timeout = timeout

    def _rpc(self, request, deadline):
        """Authenticate the controller and receive one bounded response."""
        uid = os.geteuid()
        if uid in (0, 65532):
            raise ControllerUnavailable("Controller unavailable")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
            control.settimeout(_remaining(deadline))
            before = _verify_path(self.path, uid)
            control.connect(str(self.path))
            _verify_peer(control)
            if _verify_path(self.path, uid) != before:
                raise ControllerUnavailable("Controller unavailable")
            control.settimeout(_remaining(deadline))
            control.sendall(json.dumps(request, separators=(",", ":")).encode() + b"\n")
            return _receive(control, deadline)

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

    def connect(self, env_id, incarnation, generation):
        """Acquire verified TLS over a brokered FD, without granting user access.

        Caller owns the returned TLS socket and must close and release it.
        No automatic expiry or user/session revocation is provided here.
        """
        if not _valid_identity(env_id, incarnation, generation):
            raise ControllerUnavailable("Controller unavailable")
        descriptors = []
        stream = None
        connection_id = None
        succeeded = False
        deadline = time.monotonic() + self.timeout
        try:
            response, descriptors = self._rpc({
                "operation": "connect", "env_id": env_id,
                "incarnation": incarnation, "generation": generation,
            }, deadline)
            if not isinstance(response, dict) or set(response) != {"ok", "result"} or response["ok"] is not True:
                raise ControllerUnavailable("Controller unavailable")
            result = response["result"]
            if (
                isinstance(result, dict) and result.get("env_id") == env_id
                and result.get("incarnation") == incarnation
                and type(result.get("generation")) is int and result["generation"] == generation
                and isinstance(result.get("connection_id"), str)
                and _ID.fullmatch(result["connection_id"])
            ):
                connection_id = result["connection_id"]
            if not _valid_result(result, env_id, incarnation, generation, True):
                raise ControllerUnavailable("Controller unavailable")
            if len(descriptors) != 1:
                raise ControllerUnavailable("Controller unavailable")
            stream = socket.socket(fileno=descriptors[-1])
            descriptors.pop()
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
            owned = stream
            stream = None
            succeeded = True
            return connection_id, owned
        except (OSError, ValueError, TypeError, json.JSONDecodeError, ssl.SSLError) as exc:
            raise ControllerUnavailable("Controller unavailable") from exc
        finally:
            if stream is not None:
                stream.close()
            for descriptor in descriptors:
                os.close(descriptor)
            if connection_id is not None and not succeeded:
                try:
                    self.release(env_id, incarnation, generation, connection_id)
                except ControllerUnavailable:
                    _LOG.warning("Controller connection release failed")
