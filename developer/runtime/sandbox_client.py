"""Private manager client for the root-owned sandbox controller.

An endpoint returned by this client is status metadata, not permission to
connect. Runtime traffic requires a separate generation-bound connection
mechanism; this client does not make an environment ready.
"""

import json
import os
import re
import socket
import stat
import struct
from urllib.parse import urlsplit

_ID = re.compile(r"[0-9a-f]{32}\Z")
_HANDLE = re.compile(r"[0-9a-f]{24}\Z")
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z")
_STATES = frozenset({"starting", "running", "stopped", "failed", "cleanup_failed"})
_LIMIT = 16384


class SandboxControllerError(Exception):
    """Report a sanitized controller rejection or availability failure."""

    def __init__(self, category):
        self.category = category
        super().__init__(f"Sandbox controller {category}")


def _pairs(pairs):
    """Reject ambiguous controller response objects."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate response key")
        result[key] = value
    return result


def _identity(env_id, incarnation, generation):
    """Validate the manager-owned resource identity."""
    if (not isinstance(env_id, str) or not _ID.fullmatch(env_id)
            or not isinstance(incarnation, str) or not _ID.fullmatch(incarnation)
            or type(generation) is not int or not 1 <= generation <= 2**31 - 1):
        raise ValueError("Invalid sandbox identity")


def _endpoint(value):
    """Accept only a controller-reported HTTPS loopback endpoint."""
    if not isinstance(value, str):
        return False
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return False
    return (parts.scheme == "https" and parts.hostname == "127.0.0.1"
            and parts.username is None and parts.password is None
            and not parts.path and not parts.query and not parts.fragment
            and port is not None and 1 <= port <= 65535
            and value == f"https://127.0.0.1:{port}")


class SandboxClient:
    """Use a fixed private socket and authenticate the controller's OS identity."""

    def __init__(self, path="/run/lm-sandbox/control.sock", timeout=5):
        if not isinstance(path, str) or not os.path.isabs(path):
            raise ValueError("Invalid controller socket path")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 30:
            raise ValueError("Invalid controller timeout")
        self.path = path
        self.timeout = timeout

    def _check_socket(self):
        """Reject an unsafe socket or writable controller directory."""
        parent = os.lstat(os.path.dirname(self.path))
        endpoint = os.lstat(self.path)
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
                or parent.st_mode & 0o022 or not stat.S_ISSOCK(endpoint.st_mode)
                or endpoint.st_uid != os.geteuid() or endpoint.st_mode & 0o077):
            raise OSError("Unsafe controller socket")

    def _call(self, operation, env_id, incarnation, generation, image=None):
        """Exchange one bounded request after verifying the root controller."""
        _identity(env_id, incarnation, generation)
        request = {"operation": operation, "env_id": env_id,
                   "incarnation": incarnation, "generation": generation}
        if operation == "start":
            if not isinstance(image, str) or not _IMAGE.fullmatch(image):
                raise ValueError("Invalid sandbox image digest")
            request["immutable_artifact_digest"] = image
        raw_request = json.dumps(request, separators=(",", ":")).encode() + b"\n"
        try:
            self._check_socket()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self.timeout)
                connection.connect(self.path)
                if not hasattr(socket, "SO_PEERCRED"):
                    raise OSError("Peer credentials are unavailable")
                credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                     struct.calcsize("3i"))
                pid, uid, _gid = struct.unpack("3i", credentials)
                if pid <= 0 or uid != 0:
                    raise OSError("Untrusted controller peer")
                connection.sendall(raw_request)
                raw = bytearray()
                while b"\n" not in raw:
                    chunk = connection.recv(min(4096, _LIMIT + 1 - len(raw)))
                    if not chunk:
                        raise ValueError("Incomplete controller response")
                    raw.extend(chunk)
                    if len(raw) > _LIMIT:
                        raise ValueError("Controller response too large")
                if not raw.endswith(b"\n") or raw.count(b"\n") != 1:
                    raise ValueError("Invalid controller framing")
                response = json.loads(raw, object_pairs_hook=_pairs)
            if not isinstance(response, dict) or type(response.get("ok")) is not bool:
                raise ValueError("Invalid controller response")
            if response["ok"] is False:
                if (set(response) != {"ok", "category", "error"}
                        or response["category"] not in ("rejected", "unavailable")
                        or not isinstance(response["error"], str)):
                    raise ValueError("Invalid controller error")
                raise SandboxControllerError(response["category"])
            if set(response) != {"ok", "result"}:
                raise ValueError("Invalid controller response")
            result = response["result"]
            if not isinstance(result, dict):
                raise TypeError("Invalid controller result")
            fields = {"handle", "env_id", "incarnation", "generation", "state", "image", "endpoint"}
            state = result.get("state")
            if (state not in _STATES or set(result) != fields
                    or not isinstance(result.get("handle"), str) or not _HANDLE.fullmatch(result["handle"])
                    or result.get("env_id") != env_id or result.get("incarnation") != incarnation
                    or type(result.get("generation")) is not int or result["generation"] != generation
                    or not isinstance(result.get("image"), str) or not _IMAGE.fullmatch(result["image"])
                    or (image is not None and result["image"] != image)
                    or (state == "running" and not _endpoint(result.get("endpoint")))
                    or (state != "running" and result["endpoint"] is not None)):
                raise ValueError("Invalid controller result")
            return result
        except SandboxControllerError:
            raise
        except (OSError, ValueError, TypeError, struct.error, UnicodeError, RecursionError):
            raise SandboxControllerError("unavailable") from None

    def start(self, env_id, incarnation, generation, image):
        """Request the controller's fixed sandbox launch."""
        return self._call("start", env_id, incarnation, generation, image)

    def status(self, env_id, incarnation, generation):
        """Read status without interpreting its endpoint as connect authority."""
        return self._call("status", env_id, incarnation, generation)

    def stop(self, env_id, incarnation, generation):
        """Request cleanup of exactly one sandbox generation."""
        return self._call("stop", env_id, incarnation, generation)
