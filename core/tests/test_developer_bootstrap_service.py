"""Exercise the Developer bootstrap operator API over its actual Unix socket."""

import http.client
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "developer"))
from service import DeveloperServer


class _Connection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self._socket_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._socket_path)


@pytest.fixture
def running_server():
    with tempfile.TemporaryDirectory(prefix="lmdev-", dir="/tmp") as directory:
        runtime = Path(directory) / "run"
        runtime.mkdir(mode=0o700)
        path = str(runtime / "control.sock")
        server = DeveloperServer(str(Path(directory) / "state"), path)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server, path
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()


def _request(path, method, url, body=None, headers=None):
    connection = _Connection(path)
    if isinstance(body, dict):
        body = json.dumps(body)
    try:
        connection.request(method, url, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def test_health_explicitly_reports_bootstrap_only(running_server):
    _, path = running_server
    status, health = _request(path, "GET", "/health")
    assert status == 200 and health == {
        "status": "ok", "stage": "bootstrap", "portal_available": False,
        "environment_provisioning_available": False, "feed_available": False,
    }
    assert os.stat(path).st_mode & 0o777 == 0o600


def test_installer_accepts_actual_service_health(running_server, monkeypatch):
    _, path = running_server
    installer_path = Path(__file__).resolve().parents[2] / "developer/install.py"
    spec = importlib.util.spec_from_file_location("bootstrap_install_health", installer_path)
    installer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(installer)
    monkeypatch.setattr(installer, "SOCKET", path)
    installer.verify_health()


def test_requests_persist_without_claiming_an_environment(running_server):
    server, path = running_server
    request = {"actor": "alice", "idempotency_key": "one",
               "mode": "existing", "branch": "feature/example"}
    status, created = _request(path, "POST", "/api/requests", request)
    assert status == 201 and created["provisioning_available"] is False
    assert created["request"]["observed"] == "queued"
    assert "idempotency_key" not in created["request"]
    status, repeated = _request(path, "POST", "/api/requests", request)
    assert status == 200 and repeated == created
    status, listing = _request(path, "GET", "/api/requests")
    assert status == 200 and listing["requests"] == [created["request"]]
    with pytest.raises(RuntimeError, match="already running"):
        DeveloperServer(server.store.directory, path)


def test_rejects_bad_or_conflicting_requests(running_server):
    _, path = running_server
    request = {"actor": "alice", "idempotency_key": "one",
               "mode": "existing", "branch": "feature/example"}
    assert _request(path, "POST", "/api/requests", request)[0] == 201
    request["branch"] = "feature/other"
    assert _request(path, "POST", "/api/requests", request)[0] == 409
    request["idempotency_key"] = "two"
    request["branch"] = "../bad"
    assert _request(path, "POST", "/api/requests", request)[0] == 400
    assert _request(path, "GET", "/api/environments")[0] == 404
    assert _request(path, "POST", "/api/requests", "", {"Content-Length": "8193"})[0] == 400


def test_refuses_insecure_runtime_directory(tmp_path):
    runtime = tmp_path / "run"
    runtime.mkdir(mode=0o755)
    with pytest.raises(PermissionError):
        DeveloperServer(str(tmp_path / "state"), str(runtime / "socket"))
