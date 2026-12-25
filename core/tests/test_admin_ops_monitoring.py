"""Loopback monitoring operations preserve config patches and expose safe checks."""
import asyncio

import pytest
from fastapi import HTTPException

from routes import admin_ops
from test_admin_ops_guard import _FakeApp, _FakeRequest


class _State:
    """Minimal hub state with an existing monitoring config."""
    def __init__(self, data_dir, monitoring):
        self.data_dir = data_dir
        self.system_state = {"global_config": {"monitoring": monitoring}}

    def get_global_config(self):
        """Return the global configuration."""
        return self.system_state["global_config"]

    def update_global_config(self, update):
        """Apply the same top-level merge as the real state manager."""
        self.system_state["global_config"].update(update)


class _Hub:
    """Capture monitoring requests without connecting to a spoke."""
    def __init__(self, data_dir, monitoring=None):
        self.state = _State(data_dir, monitoring or {})
        self.requests = []
        self.pushes = []

    def get_spoke_by_type(self, module_type):
        """Return a fake connected spoke for monitoring."""
        return "monitoring-test" if module_type == "monitoring" else None

    async def push_config_to_spoke(self, spoke_id):
        """Record a config push."""
        self.pushes.append(spoke_id)

    async def request_response(self, spoke_id, command, payload, timeout):
        """Record a read-only or dry-run command."""
        self.requests.append((spoke_id, command, payload, timeout))
        return {"status": "SUCCESS", "dry_run": payload.get("dry_run", False)}


def _route(tmp_path, hub, body):
    """Register the route and call it with the loopback token."""
    app = _FakeApp()
    admin_ops.register(app, hub, ctx=None)
    token = (tmp_path / "admin_ops_token").read_text().strip()
    request = _FakeRequest("127.0.0.1", token)
    request.url = type("URL", (), {"path": "/admin/ops/monitoring"})()

    async def json_body():
        """Return this test's request body."""
        return body

    request.json = json_body
    return app.routes[("POST", "/admin/ops/monitoring")], request


def test_url_only_update_preserves_monitoring_settings(tmp_path):
    """Changing the API URL retains auth, TLS, and synchronization settings."""
    current = {"url": "https://old.example.net", "token": "test-token",
               "verify_tls": True, "templates": {"switch": "T"}, "read_only": True}
    hub = _Hub(str(tmp_path), current)
    route, request = _route(tmp_path, hub, {
        "command": "UPDATE_CONFIG",
        "config": {"url": "https://new.example.net"},
    })

    result = asyncio.run(route(request))

    saved = hub.state.get_global_config()["monitoring"]
    assert saved == {**current, "url": "https://new.example.net"}
    assert hub.pushes == ["monitoring-test"]
    assert "token" not in result and "config" not in result


@pytest.mark.parametrize("url", ["http://new.example.net", "", None])
def test_monitoring_config_rejects_non_https_endpoint(tmp_path, url):
    """The config patch cannot disable transport security for the API endpoint."""
    hub = _Hub(str(tmp_path), {"url": "https://old.example.net"})
    route, request = _route(tmp_path, hub, {
        "command": "UPDATE_CONFIG", "config": {"url": url},
    })

    with pytest.raises(HTTPException) as exc:
        asyncio.run(route(request))

    assert exc.value.status_code == 400
    assert hub.pushes == []
    assert hub.state.get_global_config()["monitoring"]["url"].startswith("https://old.")


@pytest.mark.parametrize("url", ["https://zabbix.internal", "https://10.0.0.5",
                                 "https://192.168.1.1", "https://127.0.0.1:8443"])
def test_monitoring_config_allows_internal_host(tmp_path, url):
    """The SPOKE dials the Zabbix URL (the hub never fetches it), so an
    internal host is accepted — the internal-host rejection of
    safe_external_url does not apply to spoke-dialed URLs."""
    hub = _Hub(str(tmp_path), {"url": "https://old.example.net"})
    route, request = _route(tmp_path, hub, {
        "command": "UPDATE_CONFIG", "config": {"url": url},
    })

    asyncio.run(route(request))

    assert hub.state.get_global_config()["monitoring"]["url"] == url
    assert hub.pushes == ["monitoring-test"]


@pytest.mark.parametrize("url", ["https://169.254.169.254", "https://0.0.0.0",
                                 "ftp://zabbix.internal", "not-a-url"])
def test_monitoring_config_rejects_metadata_and_bad_schemes(tmp_path, url):
    """Cloud-metadata / unspecified addresses and non-http schemes are still
    refused even though internal hosts are allowed."""
    hub = _Hub(str(tmp_path), {"url": "https://old.example.net"})
    route, request = _route(tmp_path, hub, {
        "command": "UPDATE_CONFIG", "config": {"url": url},
    })

    with pytest.raises(HTTPException) as exc:
        asyncio.run(route(request))

    assert exc.value.status_code == 400
    assert hub.pushes == []


def test_status_and_dry_run_are_available_without_a_real_spoke(tmp_path):
    """The supported diagnostic commands send status and a write-free sync preview."""
    hub = _Hub(str(tmp_path))
    status_route, status_request = _route(tmp_path, hub, {"command": "MON_STATUS"})
    sync_route, sync_request = _route(tmp_path, hub, {
        "command": "MON_SYNC", "devices": [], "dry_run": True,
    })

    status = asyncio.run(status_route(status_request))
    preview = asyncio.run(sync_route(sync_request))

    assert status["result"]["status"] == "SUCCESS"
    assert preview["result"]["status"] == "SUCCESS"
    assert preview["result"]["dry_run"] is True
    assert [(command, payload) for _sid, command, payload, _timeout in hub.requests] == [
        ("MON_STATUS", {}),
        ("MON_SYNC", {"devices": [], "dry_run": True}),
    ]
