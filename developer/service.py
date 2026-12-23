"""Local-only first-stage Developer request service.

The Unix socket is an operator interface, not the Developer portal. Requests
are recorded but do not create branches or start environments.
"""

import argparse
import json
import logging
import os
import socket
import socketserver
import stat
from http.server import BaseHTTPRequestHandler

from dev_environment_store import DevelopmentEnvironmentStore, RequestConflict

_LOG = logging.getLogger("lm-developer")
_MAX_BODY = 8192


class _Handler(BaseHTTPRequestHandler):
    """Expose health and request records only on the private operator socket."""

    def log_message(self, fmt, *args):
        """Do not log request content or headers."""
        _LOG.info("Operator request completed")

    def _reply(self, status, value):
        body = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        """Report bootstrap capabilities or list persisted requests."""
        if self.path == "/health":
            self._reply(200, {
                "status": "ok",
                "stage": "bootstrap",
                "portal_available": False,
                "environment_provisioning_available": False,
                "feed_available": False,
            })
        elif self.path == "/api/requests":
            try:
                records = self.server.store.list()
            except (OSError, ValueError, TypeError, KeyError, RecursionError):
                _LOG.exception("Unable to read Developer requests")
                self._reply(503, {"error": "Request store unavailable"})
                return
            self._reply(200, {"requests": records, "provisioning_available": False})
        else:
            self._reply(404, {"error": "Not found"})

    def do_POST(self):
        """Queue an operator request without claiming an environment was created."""
        if self.path != "/api/requests":
            self._reply(404, {"error": "Not found"})
            return
        length = self.headers.get("Content-Length", "")
        if (self.headers.get("Transfer-Encoding") is not None
                or not length.isascii() or not length.isdecimal()
                or len(length) > 5
                or not 0 < int(length) <= _MAX_BODY):
            self._reply(400, {"error": "Invalid request length"})
            return
        try:
            body = json.loads(self.rfile.read(int(length)))
            if not isinstance(body, dict) or set(body) - {
                "actor", "idempotency_key", "mode", "branch", "base_branch"
            }:
                raise ValueError("Invalid request")
            record, created = self.server.store.create(
                body.get("actor"), body.get("idempotency_key"), body.get("mode"),
                body.get("branch"), body.get("base_branch"),
            )
        except RequestConflict:
            self._reply(409, {"error": "Conflicting request"})
            return
        except (ValueError, TypeError, UnicodeError, RecursionError):
            self._reply(400, {"error": "Invalid request"})
            return
        except (OSError, RuntimeError, KeyError):
            _LOG.exception("Unable to persist Developer request")
            self._reply(503, {"error": "Request store unavailable"})
            return
        self._reply(201 if created else 200, {
            "request": record, "provisioning_available": False,
        })


class DeveloperServer(socketserver.UnixStreamServer):
    """Bind the operator API to a private socket in a private runtime directory."""

    def __init__(self, state_dir, socket_path):
        self.store = DevelopmentEnvironmentStore(state_dir)
        self.socket_path = os.path.abspath(socket_path)
        parent = os.path.dirname(self.socket_path)
        info = os.lstat(parent)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise PermissionError("Developer runtime directory must be private")
        try:
            old = os.lstat(self.socket_path)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.geteuid():
                raise PermissionError("Unexpected Developer socket path")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(1)
                try:
                    probe.connect(self.socket_path)
                except ConnectionRefusedError:
                    os.unlink(self.socket_path)
                else:
                    raise RuntimeError("Developer service is already running")
        super().__init__(self.socket_path, _Handler)
        try:
            os.chmod(self.socket_path, 0o600)
            self._socket_identity = os.lstat(self.socket_path)
        except OSError:
            super().server_close()
            raise

    def server_close(self):
        """Close the socket and remove only the socket owned by this service."""
        super().server_close()
        try:
            info = os.lstat(self.socket_path)
            if (stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid()
                    and (info.st_dev, info.st_ino)
                    == (self._socket_identity.st_dev, self._socket_identity.st_ino)):
                os.unlink(self.socket_path)
        except FileNotFoundError:
            pass


def main():
    """Run the limited operator API until systemd stops it."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--socket", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    with DeveloperServer(args.state_dir, args.socket) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
