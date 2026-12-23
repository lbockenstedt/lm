"""Tests for dependency-free Developer portal bootstrap and setup APIs."""

import http.client
import json
import os
import stat
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from developer.portal import setup_server
from developer.portal.setup_server import (
    LoopbackSetupServer,
    SetupError,
    complete_enrollment,
    create_login_session,
    get_setup_status,
    issue_enrollment_proof,
    validate_azure_config,
    validate_session,
)

TENANT = "10000000-0000-0000-0000-000000000001"
CLIENT = "10000000-0000-0000-0000-000000000002"
DEV_GROUP = "20000000-0000-0000-0000-000000000001"


def _state_path(directory):
    """Return a state path below a private temporary directory."""
    return str(Path(directory) / "portal-state.json")


def _pem_file(directory, name, content, mode):
    """Write a small PEM-shaped test file with explicit permissions."""
    path = Path(directory) / name
    path.write_text(content)
    path.chmod(mode)
    return str(path)


def test_setup_server_restarts_after_a_request_without_sharing_listener(tmp_path):
    """A recent health check must not block a restart or allow a second listener."""
    state_path = _state_path(tmp_path)
    server = LoopbackSetupServer(("127.0.0.1", 0), state_path)
    address = server.server_address
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        with pytest.raises(OSError):
            LoopbackSetupServer(address, state_path)
        connection = http.client.HTTPConnection(*address, timeout=5)
        connection.request("GET", "/api/setup/status")
        response = connection.getresponse()
        assert response.status == 200
        response.read()
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
    assert not worker.is_alive()
    with LoopbackSetupServer(address, state_path):
        pass


def test_enrollment_proof_is_expiring_single_use_and_password_is_hashed(tmp_path):
    """Bootstrap proof expires, is consumed once, and never appears in state."""
    state_path = _state_path(tmp_path)
    proof = issue_enrollment_proof(state_path, now=1000)
    state = Path(state_path).read_text()
    assert proof not in state
    assert stat.S_IMODE(Path(state_path).stat().st_mode) == 0o600
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700

    session, csrf = complete_enrollment(
        state_path, proof, "correct horse battery staple 123", now=1001
    )
    assert validate_session(state_path, session, now=1002)
    assert validate_session(state_path, session, csrf, require_csrf=True, now=1002)
    assert not validate_session(state_path, session, "wrong", require_csrf=True, now=1002)
    assert "correct horse battery staple 123" not in Path(state_path).read_text()
    assert get_setup_status(state_path)["setup_required"] is False
    with pytest.raises(SetupError, match="already configured"):
        issue_enrollment_proof(state_path, now=1003)
    with pytest.raises(SetupError, match="invalid, expired, or already used"):
        complete_enrollment(state_path, proof, "another valid password 123", now=1003)


def test_enrollment_rejects_expired_proof_and_short_password(tmp_path):
    """Expired proof and weak passwords cannot establish the initial account."""
    state_path = _state_path(tmp_path)
    proof = issue_enrollment_proof(state_path, now=1000)
    with pytest.raises(SetupError, match="14"):
        complete_enrollment(state_path, proof, "too short", now=1001)
    with pytest.raises(SetupError, match="invalid, expired, or already used"):
        complete_enrollment(
            state_path, proof, "correct horse battery staple 123", now=1000 + 15 * 60
        )
    assert get_setup_status(state_path)["setup_required"] is True


def test_fresh_state_paths_do_not_share_default_sessions(tmp_path):
    """Missing and incomplete state files must get independent session maps."""
    first = setup_server._read_state(tmp_path / "first.json")
    first["sessions"]["other-session"] = {"expires_at": 2000}
    second = setup_server._read_state(tmp_path / "second.json")
    partial_path = tmp_path / "partial.json"
    partial_path.write_text('{"version":1}')
    partial_path.chmod(0o600)
    partial = setup_server._read_state(partial_path)
    assert second["sessions"] == {}
    assert partial["sessions"] == {}
    second["sessions"]["second-session"] = {"expires_at": 2000}
    assert "second-session" not in partial["sessions"]


def test_enrollment_checks_expiry_after_lock_acquired(tmp_path, monkeypatch):
    """A proof expiring while queued for the state lock cannot enroll."""
    state_path = _state_path(tmp_path)
    proof = issue_enrollment_proof(state_path, now=1000)
    lock = setup_server._lock_for(Path(state_path))
    waiting = threading.Event()
    clock = [1899]
    original_lock_for = setup_server._lock_for

    def signal_lock_request(path):
        """Signal that the enrollment thread is about to wait for the lock."""
        waiting.set()
        return original_lock_for(path)

    monkeypatch.setattr(setup_server, "_lock_for", signal_lock_request)
    monkeypatch.setattr(setup_server.time, "time", lambda: clock[0])
    results = []

    def enroll():
        """Capture the enrollment result without losing thread exceptions."""
        try:
            complete_enrollment(state_path, proof, "correct horse battery staple 123")
            results.append("accepted")
        except SetupError as exc:
            results.append(exc)

    with lock:
        worker = threading.Thread(target=enroll, daemon=True)
        worker.start()
        assert waiting.wait(timeout=5)
        clock[0] = 1900
    worker.join(timeout=5)
    assert not worker.is_alive()
    assert len(results) == 1
    assert isinstance(results[0], SetupError)
    assert "expired" in str(results[0])
    assert get_setup_status(state_path)["setup_required"] is True

    session, _ = complete_enrollment(
        state_path, proof, "correct horse battery staple 123", now=1899
    )
    assert validate_session(state_path, session, now=1900)


def test_password_login_lockout_persists_and_recovers(tmp_path):
    """Failed passwords persist a lockout; a correct password works afterward."""
    state_path = _state_path(tmp_path)
    proof = issue_enrollment_proof(state_path, now=1000)
    complete_enrollment(state_path, proof, "correct horse battery staple 123", now=1001)
    for attempt in range(5):
        with pytest.raises(SetupError):
            create_login_session(state_path, "wrong password", now=1002 + attempt)
    with pytest.raises(SetupError, match="locked"):
        create_login_session(state_path, "correct horse battery staple 123", now=1008)
    session, _csrf = create_login_session(
        state_path, "correct horse battery staple 123", now=1307
    )
    assert validate_session(state_path, session, now=1308)


def test_azure_config_requires_guid_ids_https_allowlist_and_readable_pem_paths(tmp_path):
    """Nonsecret Azure config is validated without reading key material into responses."""
    key_path = _pem_file(
        tmp_path, "client-key.pem", "-----BEGIN PRIVATE KEY-----\nredacted\n", 0o600
    )
    cert_path = _pem_file(
        tmp_path, "client-cert.pem", "-----BEGIN CERTIFICATE-----\nredacted\n", 0o644
    )
    config = {
        "tenant_id": TENANT,
        "client_id": CLIENT,
        "redirect_uri": "https://portal.example.test/auth/callback",
        "redirect_uris": ["https://portal.example.test/auth/callback"],
        "developer_group_id": DEV_GROUP,
        "admin_group_id": "",
        "key_path": key_path,
        "cert_path": cert_path,
    }
    validated = validate_azure_config(config)
    assert validated["state"] == "saved"
    assert validated["auth_available"] is False
    assert "redacted" not in json.dumps(validated)

    config["redirect_uri"] = "https://portal.example.test:invalid/auth/callback"
    with pytest.raises(SetupError, match="authority"):
        validate_azure_config(config)
    config["redirect_uri"] = "https://portal.example.test\\@evil.example/auth/callback"
    with pytest.raises(SetupError, match="HTTPS"):
        validate_azure_config(config)
    config["redirect_uri"] = "http://portal.example.test/auth/callback"
    with pytest.raises(SetupError, match="HTTPS"):
        validate_azure_config(config)


def test_key_must_be_readable_by_the_service_and_not_world_readable(tmp_path):
    """Key readability is tested as the service user, not inferred from owner."""
    if os.geteuid() == 0:
        pytest.skip("root can read mode-000 files; service-user ACL behavior needs a non-root runner")
    key_path = _pem_file(
        tmp_path, "client-key.pem", "-----BEGIN PRIVATE KEY-----\nredacted\n", 0o000
    )
    cert_path = _pem_file(
        tmp_path, "client-cert.pem", "-----BEGIN CERTIFICATE-----\nredacted\n", 0o644
    )
    config = {
        "tenant_id": TENANT,
        "client_id": CLIENT,
        "redirect_uri": "https://portal.example.test/auth/callback",
        "redirect_uris": ["https://portal.example.test/auth/callback"],
        "developer_group_id": DEV_GROUP,
        "admin_group_id": "",
        "key_path": key_path,
        "cert_path": cert_path,
    }
    with pytest.raises(SetupError, match="unreadable"):
        validate_azure_config(config)


def test_loopback_server_serves_status_and_first_login_only_on_local_origin(tmp_path):
    """The standard-library service supports tunneled setup with same-origin checks."""
    state_path = _state_path(tmp_path)
    proof = issue_enrollment_proof(state_path)
    server = LoopbackSetupServer(("127.0.0.1", 0), state_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    try:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        connection.request("GET", "/api/setup/status")
        status = connection.getresponse()
        assert status.status == 200
        assert json.loads(status.read())["setup_required"] is True

        payload = json.dumps({
            "proof": proof,
            "password": "correct horse battery staple 123",
            "password_confirm": "correct horse battery staple 123",
        })
        connection.request(
            "POST",
            "/api/setup/enroll",
            body=payload,
            headers={"Origin": "https://evil.example", "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        assert response.status == 403
        response.read()
        connection.close()

        # A new empty state exercises successful one-time enrollment.
        state_path = _state_path(tmp_path / "success")
        Path(state_path).parent.mkdir(mode=0o700)
        proof = issue_enrollment_proof(state_path)
        server.state_path = state_path
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        payload = json.dumps({
            "proof": proof,
            "password": "correct horse battery staple 123",
            "password_confirm": "correct horse battery staple 123",
        })
        connection.request(
            "POST",
            "/api/setup/enroll",
            body=payload,
            headers={"Origin": origin, "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        assert response.status == 201
        result = json.loads(response.read())
        assert result["authenticated"] is True
        cookie_header = "; ".join(
            value.split(";", 1)[0]
            for name, value in response.getheaders()
            if name.lower() == "set-cookie"
        )
        assert all("HttpOnly" in value or "SameSite=Strict" in value
                   for name, value in response.getheaders() if name.lower() == "set-cookie")
        connection.request(
            "GET",
            "/api/setup/session",
            headers={"Cookie": cookie_header},
        )
        session_response = connection.getresponse()
        assert session_response.status == 200
        csrf = json.loads(session_response.read())["csrf_token"]

        key_path = _pem_file(
            Path(state_path).parent,
            "client-key.pem",
            "-----BEGIN PRIVATE KEY-----\nredacted\n",
            0o600,
        )
        cert_path = _pem_file(
            Path(state_path).parent,
            "client-cert.pem",
            "-----BEGIN CERTIFICATE-----\nredacted\n",
            0o644,
        )
        config = {
            "tenant_id": TENANT,
            "client_id": CLIENT,
            "redirect_uri": "https://portal.example.test/auth/callback",
            "redirect_uris": ["https://portal.example.test/auth/callback"],
            "developer_group_id": DEV_GROUP,
            "admin_group_id": "",
            "key_path": key_path,
            "cert_path": cert_path,
        }
        config_json = json.dumps(config)
        connection.request(
            "PUT",
            "/api/setup/azure-config",
            body=config_json,
            headers={
                "Origin": "https://evil.example",
                "Cookie": cookie_header,
                "X-CSRF-Token": csrf,
                "Content-Type": "application/json",
            },
        )
        denied = connection.getresponse()
        assert denied.status == 403
        denied.read()
        connection.request(
            "PUT",
            "/api/setup/azure-config",
            body=config_json,
            headers={
                "Origin": origin,
                "Cookie": cookie_header,
                "X-CSRF-Token": csrf,
                "Content-Type": "application/json",
            },
        )
        saved = connection.getresponse()
        assert saved.status == 200
        saved_body = json.loads(saved.read())
        assert saved_body["saved"] is True
        assert saved_body["auth_available"] is False
        assert get_setup_status(state_path)["entra_auth_available"] is False
        session_token = cookie_header.split("; ", 1)[0].split("=", 1)[1]
        connection.request(
            "POST",
            "/api/setup/logout",
            body="{}",
            headers={
                "Origin": origin,
                "Cookie": cookie_header,
                "X-CSRF-Token": csrf,
                "Content-Type": "application/json",
            },
        )
        logged_out = connection.getresponse()
        assert logged_out.status == 204
        assert not validate_session(state_path, session_token)
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
