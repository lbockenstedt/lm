"""Linux peer-credential authenticated local RPC; never a browser-facing API."""

import array
import json
import logging
import os
import socket
import struct
import sys
from pathlib import Path

from .controller import Config, Controller, SandboxError, private_json, protected_path

logger = logging.getLogger("DeveloperSandbox")


def dispatch(controller: Controller, request: dict) -> dict:
    """Allow only fixed lifecycle fields, rejecting paths/options/commands."""
    if not isinstance(request, dict):
        raise SandboxError("request must be an object")
    operation = request.get("operation")
    fields = {"operation", "env_id", "incarnation", "generation"}
    if operation == "start":
        fields.add("immutable_artifact_digest")
    if operation == "release":
        fields.add("connection_id")
    if operation not in ("start", "status", "stop", "connect", "release") or set(request) != fields:
        raise SandboxError("unsupported operation or request fields")
    arguments = [request["env_id"], request["incarnation"], request["generation"]]
    if operation == "start":
        return controller.start(*arguments, request["immutable_artifact_digest"])
    if operation == "status":
        return controller.status(*arguments)
    if operation == "release":
        return controller.release(*arguments, request["connection_id"])
    if operation == "connect":
        raise SandboxError("connect requires fenced descriptor handoff")
    return controller.stop(*arguments)

def serialized_response(response: dict) -> bytes:
    """Apply the same bounded newline framing to ordinary and descriptor replies."""
    serialized = json.dumps(response, separators=(",", ":")).encode() + b"\n"
    if len(serialized) > 16384:
        raise SandboxError("controller response exceeds limit")
    return serialized


def handle_connection(controller: Controller, connection: socket.socket, manager_uid: int) -> None:
    """Authorize SO_PEERCRED before reading one bounded newline-delimited request."""
    connection.settimeout(5)
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    _pid, uid, _gid = struct.unpack("3i", credentials)
    if uid != manager_uid:
        raise SandboxError("controller peer not authorized")
    handoff_started = False
    try:
        with connection.makefile("rb") as stream:
            line = stream.readline(4097)
        if len(line) > 4096 or not line.endswith(b"\n"):
            raise SandboxError("request exceeds limit or is incomplete")
        request = json.loads(line)
        if isinstance(request, dict) and request.get("operation") == "connect":
            fields = {"operation", "env_id", "incarnation", "generation"}
            if set(request) != fields:
                raise SandboxError("unsupported connect request fields")
            with controller.connect(request["env_id"], request["incarnation"],
                                    request["generation"]) as (result, stream_socket):
                response = serialized_response({"ok": True, "result": result})
                rights = array.array("i", [stream_socket.fileno()])
                handoff_started = True
                count = connection.sendmsg([response], [
                    (socket.SOL_SOCKET, socket.SCM_RIGHTS, rights.tobytes())])
                if count != len(response):
                    raise SandboxError("incomplete descriptor handoff")
            return
        response = {"ok": True, "result": dispatch(controller, request)}
    except (SandboxError, OSError, ValueError, TypeError) as exc:
        logger.warning("Sandbox request failed: %s", type(exc).__name__)
        if handoff_started:
            raise SandboxError("descriptor handoff failed; connection revoked") from exc
        response = {"ok": False, "category": "rejected" if isinstance(exc, SandboxError)
                    else "unavailable", "error": str(exc) if isinstance(exc, SandboxError)
                    else "invalid request or unavailable controller prerequisite"}
    connection.sendall(serialized_response(response))


def serve(config: Config, manager_uid: int, socket_path: Path) -> None:
    """Bind a private operator-owned directory; never unlink an existing socket."""
    if type(manager_uid) is not int or manager_uid <= 0 or manager_uid == 65532:
        raise SandboxError("dedicated non-root manager UID required")
    if not sys.platform.startswith("linux") or not hasattr(socket, "SO_PEERCRED"):
        raise SandboxError("Linux peer credentials required")
    if not socket_path.is_absolute():
        raise SandboxError("controller socket path must be absolute")
    protected_path(socket_path.parent, directory=True)
    controller = Controller(config)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        # Existing sockets require explicit operator recovery; blind unlinking
        # could redirect the manager while another controller still owns it.
        listener.bind(str(socket_path))
        metadata = socket_path.lstat()
        try:
            socket_path.chmod(0o600)
            os.chown(socket_path, manager_uid, 0)
            listener.listen(8)
            listener.settimeout(1)
            controller.reconcile(recovering=True)
            while True:
                try:
                    connection, _address = listener.accept()
                except TimeoutError:
                    controller.reconcile()
                    continue
                with connection:
                    try:
                        handle_connection(controller, connection, manager_uid)
                    except (SandboxError, OSError):
                        logger.warning("Rejected or disconnected sandbox peer")
                controller.reconcile()
        finally:
            if socket_path.exists() and socket_path.lstat().st_ino == metadata.st_ino:
                socket_path.unlink()


def main() -> None:
    """Load private operator configuration for a separately installed root unit."""
    if len(sys.argv) != 2:
        raise SandboxError("usage: python -m developer.sandbox.server /absolute/config.json")
    document = private_json(Path(sys.argv[1]))
    required = {"state_root", "approval_file", "ingress_uid", "manager_uid", "socket_path"}
    optional = {"first_port", "port_count"}
    if not required <= set(document) or set(document) - required - optional:
        raise SandboxError("invalid sandbox service configuration fields")
    config = Config(Path(document["state_root"]), Path(document["approval_file"]),
                    document["ingress_uid"], first_port=document.get("first_port", 4001),
                    port_count=document.get("port_count", 1))
    serve(config, document["manager_uid"], Path(document["socket_path"]))


if __name__ == "__main__":
    main()
