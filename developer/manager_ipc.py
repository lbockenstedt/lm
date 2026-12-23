"""Unmounted private portal-to-manager RPC; no browser or network listener.

The portal must authenticate the user independently. Peer credentials identify
only the trusted portal process, never an end user. A future host integration
must provision separate UIDs and a private, non-writable socket directory.
"""

import json
import os
import re
import socket
import socketserver
import stat
import struct
import time
from pathlib import Path

_LIMIT = 16384
_ENV = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)


class ManagerUnavailable(Exception):
    """The manager could not authenticate a peer or verify its response."""


def _object(pairs):
    """Reject duplicate object keys before interpreting a request."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _parse(data):
    """Decode exactly one bounded JSON message."""
    if not data or len(data) > _LIMIT or not data.endswith(b"\n") or data.count(b"\n") != 1:
        raise ValueError("invalid message")
    result = json.loads(data, object_pairs_hook=_object,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    if not isinstance(result, dict):
        raise TypeError("invalid message")
    return result


def _peer_uid(connection):
    """Read Linux kernel peer credentials; never trust a request field."""
    if not hasattr(socket, "SO_PEERCRED"):
        raise ManagerUnavailable("Manager unavailable")
    _, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return uid


def _protected_parent(path, manager_uid):
    """Require absolute socket path under non-writable manager/root ancestors."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise ManagerUnavailable("Manager unavailable")
    for parent in (path.parent, *path.parent.parents):
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, manager_uid)
                or info.st_mode & 0o022):
            raise ManagerUnavailable("Manager unavailable")
    return path


class ManagerDispatcher:
    """Bridge authenticated portal-process calls to trusted manager state."""

    def __init__(self, store, repository):
        """Bind one operator-selected repository, never a browser-selected one."""
        if (not isinstance(repository, str)
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,38}/[a-z0-9_.-]{1,100}", repository)):
            raise ValueError("invalid manager repository")
        self.store = store
        self.repository = repository

    def dispatch(self, request):
        """Execute an exact operation shape; caller authenticates the portal UID."""
        if not isinstance(request, dict) or not isinstance(request.get("op"), str):
            raise TypeError("invalid request")
        op = request["op"]
        keys = {
            "snapshot": {"op", "environment_id"},
            "begin": {"op", "environment_id", "actor", "generation", "version", "base_sha"},
            "claim": {"op", "environment_id", "actor", "generation", "version", "operation_id", "intent"},
            "finish": {"op", "environment_id", "operation_id", "intent", "status"},
        }
        env_id = request.get("environment_id")
        if (op not in keys or set(request) != keys[op] or not isinstance(env_id, str)
                or not _ENV.fullmatch(env_id)):
            raise ValueError("invalid request")
        if op == "snapshot":
            return {"environment": self.store.get(env_id), "repository": self.repository}
        if op == "begin":
            # Owner cannot be modified by a store API; generation/version are
            # checked atomically by begin before this one attempt is recorded.
            if self.store.get(env_id).get("owner") != request["actor"]:
                raise PermissionError("actor mismatch")
            return self.store.begin_ab_branch_creation(
                env_id, request["generation"], request["version"], self.repository, request["base_sha"])
        if op == "claim":
            return self.store.claim_ab_branch_dispatch(
                env_id, request["operation_id"], request["actor"], request["intent"],
                request["generation"], request["version"])
        return self.store.finish_ab_branch_creation(
            env_id, request["operation_id"], request["intent"], request["status"])


class _Handler(socketserver.BaseRequestHandler):
    """Authenticate the portal UID before reading a bounded single request."""

    def handle(self):
        try:
            if _peer_uid(self.request) != self.server.portal_uid:
                return
            deadline = time.monotonic() + 5
            data = bytearray()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                self.request.settimeout(remaining)
                chunk = self.request.recv(_LIMIT + 1 - len(data))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > _LIMIT:
                    raise ValueError("invalid message")
            request = _parse(bytes(data))
            result = self.server.dispatcher.dispatch(request)
            response = {"ok": True, "result": result}
        except (OSError, ValueError, TypeError, KeyError, PermissionError, RecursionError,
                struct.error, ManagerUnavailable):
            response = {"ok": False}
        raw = json.dumps(response, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"
        if len(raw) > _LIMIT:
            raw = b'{"ok":false}\n'
        try:
            self.request.sendall(raw)
        except OSError:
            pass


class ManagerServer(socketserver.UnixStreamServer):
    """A prototype socket server; the application does not install or start it."""

    def __init__(self, path, portal_uid, socket_gid, dispatcher):
        manager_uid = os.geteuid()
        if (manager_uid in (0, 65532) or type(portal_uid) is not int or portal_uid < 1
                or portal_uid in (65532, manager_uid)
                or type(socket_gid) is not int or socket_gid < 1):
            raise ValueError("invalid service identities")
        self.path = _protected_parent(path, manager_uid)
        self.portal_uid = portal_uid
        self.dispatcher = dispatcher
        super().__init__(str(self.path), _Handler)
        try:
            info = self.path.lstat()
            self._identity = (info.st_dev, info.st_ino)
            os.chown(self.path, manager_uid, socket_gid)
            os.chmod(self.path, 0o660)
            info = self.path.lstat()
            self._identity = (info.st_dev, info.st_ino)
        except OSError:
            if hasattr(self, "_identity"):
                self.server_close()
            else:
                super().server_close()
            raise

    def server_close(self):
        """Remove only the socket this server actually created."""
        super().server_close()
        try:
            info = self.path.lstat()
            if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == self._identity:
                self.path.unlink()
        except FileNotFoundError:
            pass


class ManagerClient:
    """Portal-side RPC client; no user identity comes from the socket."""

    def __init__(self, path, manager_uid, socket_gid, timeout=5):
        if (type(manager_uid) is not int or manager_uid < 1 or manager_uid in (65532, os.geteuid())
                or type(socket_gid) is not int or socket_gid < 1
                or isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not 0 < timeout <= 5):
            raise ValueError("invalid manager connection")
        self.path = Path(path)
        self.manager_uid = manager_uid
        self.socket_gid = socket_gid
        self.timeout = float(timeout)

    def _socket_identity(self):
        """Check ownership, socket mode and protected path without symlinks."""
        path = _protected_parent(self.path, self.manager_uid)
        info = path.lstat()
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != self.manager_uid
                or info.st_gid != self.socket_gid or stat.S_IMODE(info.st_mode) != 0o660):
            raise ManagerUnavailable("Manager unavailable")
        return info.st_dev, info.st_ino

    def call(self, request):
        """Send one request without retrying an ambiguous mutation."""
        try:
            raw = json.dumps(request, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"
            if len(raw) > _LIMIT:
                raise ValueError
            deadline = time.monotonic() + self.timeout
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                peer.settimeout(self.timeout)
                before = self._socket_identity()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                peer.settimeout(remaining)
                peer.connect(str(self.path))
                if _peer_uid(peer) != self.manager_uid or self._socket_identity() != before:
                    raise ManagerUnavailable("Manager unavailable")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                peer.settimeout(remaining)
                peer.sendall(raw)
                peer.shutdown(socket.SHUT_WR)
                data = bytearray()
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    peer.settimeout(remaining)
                    chunk = peer.recv(_LIMIT + 1 - len(data))
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > _LIMIT:
                        raise ValueError
                result = _parse(bytes(data))
                if (set(result) != {"ok", "result"} or result["ok"] is not True
                        or not isinstance(result["result"], dict)):
                    raise ValueError
                return result["result"]
        except (OSError, ValueError, TypeError, KeyError, RecursionError, struct.error):
            raise ManagerUnavailable("Manager unavailable") from None
