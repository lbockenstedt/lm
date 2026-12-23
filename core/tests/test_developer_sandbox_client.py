"""Tests for the private manager-to-sandbox controller client."""

import json
import os
import stat
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from developer.runtime import sandbox_client as client

ENV = "a" * 32
INCARNATION = "b" * 32
IMAGE = "sha256:" + "c" * 64


def _result(**changes):
    value = {"handle": "d" * 24, "env_id": ENV, "incarnation": INCARNATION,
             "generation": 1, "state": "running", "image": IMAGE,
             "endpoint": "https://127.0.0.1:23456"}
    value.update(changes)
    return value


class FakeSocket:
    """Emulate one private controller exchange and record sent requests."""

    def __init__(self, response, uid=0):
        self.response = response
        self.uid = uid
        self.sent = b""

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def settimeout(self, _timeout):
        pass

    def connect(self, _path):
        pass

    def getsockopt(self, *_args):
        return struct.pack("3i", 123, self.uid, 0)

    def sendall(self, value):
        self.sent += value

    def recv(self, size):
        chunk, self.response = self.response[:size], self.response[size:]
        return chunk


def _client(monkeypatch, response, *, uid=0):
    sock = FakeSocket(response, uid)
    monkeypatch.setattr(client.socket, "SO_PEERCRED", 17, raising=False)
    monkeypatch.setattr(client.socket, "socket", lambda *_args: sock)
    monkeypatch.setattr(client.SandboxClient, "_check_socket", lambda _self: None)
    return client.SandboxClient(), sock


def test_authenticated_controller_receives_only_fixed_start_fields(monkeypatch):
    payload = json.dumps({"ok": True, "result": _result()}).encode() + b"\n"
    sandbox, sock = _client(monkeypatch, payload)
    assert sandbox.start(ENV, INCARNATION, 1, IMAGE) == _result()
    assert json.loads(sock.sent) == {
        "operation": "start", "env_id": ENV, "incarnation": INCARNATION,
        "generation": 1, "immutable_artifact_digest": IMAGE,
    }


def test_untrusted_peer_cannot_receive_requests(monkeypatch):
    sandbox, sock = _client(monkeypatch, b"", uid=1234)
    with pytest.raises(client.SandboxControllerError, match="unavailable"):
        sandbox.status(ENV, INCARNATION, 1)
    assert sock.sent == b""


@pytest.mark.parametrize("raw", [
    b'{"ok":true,"ok":true}\n',
    b'{"ok":true}\nextra',
    b'{"ok":true}',
    b"x" * 16385,
])
def test_bad_framing_duplicate_keys_or_large_responses_fail_closed(monkeypatch, raw):
    sandbox, _ = _client(monkeypatch, raw)
    with pytest.raises(client.SandboxControllerError, match="unavailable"):
        sandbox.status(ENV, INCARNATION, 1)


@pytest.mark.parametrize("changes", [
    {"env_id": "e" * 32}, {"incarnation": "e" * 32}, {"generation": True},
    {"state": "running", "endpoint": "https://example.com:23456"},
    {"state": "running", "endpoint": "http://127.0.0.1:23456"},
    {"state": "running", "endpoint": "https://127.0.0.1:23456/path"},
    {"handle": "bad"}, {"image": "sha256:" + "f" * 64},
])
def test_mismatched_results_never_reach_the_manager(monkeypatch, changes):
    payload = json.dumps({"ok": True, "result": _result(**changes)}).encode() + b"\n"
    sandbox, _ = _client(monkeypatch, payload)
    with pytest.raises(client.SandboxControllerError, match="unavailable"):
        sandbox.start(ENV, INCARNATION, 1, IMAGE)


def test_controller_errors_are_sanitized(monkeypatch):
    raw = json.dumps({"ok": False, "category": "rejected",
                      "error": "private controller detail"}).encode() + b"\n"
    sandbox, _ = _client(monkeypatch, raw)
    with pytest.raises(client.SandboxControllerError) as error:
        sandbox.status(ENV, INCARNATION, 1)
    assert error.value.category == "rejected"
    assert "private" not in str(error.value)


@pytest.mark.parametrize("state", ["starting", "stopped", "failed", "cleanup_failed"])
def test_nonrunning_controller_result_requires_null_endpoint(monkeypatch, state):
    payload = json.dumps({"ok": True, "result": _result(state=state, endpoint=None)}).encode() + b"\n"
    sandbox, _ = _client(monkeypatch, payload)
    assert sandbox.status(ENV, INCARNATION, 1)["endpoint"] is None


def test_invalid_identity_is_rejected_before_connection(monkeypatch):
    sandbox, sock = _client(monkeypatch, b"")
    with pytest.raises(ValueError):
        sandbox.start(ENV, INCARNATION, True, IMAGE)
    with pytest.raises(ValueError):
        sandbox.start(ENV, INCARNATION, 1, "invalid")
    assert sock.sent == b""


def test_socket_path_requires_private_manager_socket_and_root_directory(monkeypatch):
    parent = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
    endpoint = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=os.geteuid())
    monkeypatch.setattr(client.os, "lstat",
                        lambda path: endpoint if path.endswith("control.sock") else parent)
    sandbox = client.SandboxClient()
    sandbox._check_socket()
    parent.st_mode |= 0o002
    with pytest.raises(OSError):
        sandbox._check_socket()
    parent.st_mode &= ~0o002
    endpoint.st_mode |= 0o040
    with pytest.raises(OSError):
        sandbox._check_socket()
