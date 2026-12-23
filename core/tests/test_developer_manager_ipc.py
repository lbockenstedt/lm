"""Offline tests for the unmounted manager IPC boundary."""

import asyncio
import json
import socket
import stat
import tempfile
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.src.dev_environment_store import DevelopmentEnvironmentStore
from developer import manager_ipc as module
from developer.portal.ab_head_gate import ABHeadGate
from developer.portal.authorization import VerifiedEntraIdentity
from developer.portal.delegation import VerifiedUserAccess
from developer.portal.manager_head_provider import ManagerHeadProvider
from developer.portal.session_authority import SessionAuthority

OWNER = "10000000-0000-0000-0000-000000000001:20000000-0000-0000-0000-000000000002"
SHA = "a" * 40


def _request(op, env, **kwargs):
    return {"op": op, "environment_id": env, **kwargs}


def test_dispatcher_binds_trusted_repo_and_claims_exact_intent_once(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create(OWNER, "request", "new", "lrb", "dev")
    env = record["id"]
    dispatcher = module.ManagerDispatcher(store, "owner/repo")
    assert dispatcher.dispatch(_request("snapshot", env)) == {
        "environment": record, "repository": "owner/repo",
    }
    with pytest.raises(PermissionError):
        dispatcher.dispatch(_request("begin", env, actor="bad", generation=1, version=0, base_sha=SHA))
    with pytest.raises(ValueError):
        dispatcher.dispatch(_request("begin", env, actor=OWNER, generation=1, version=0,
                                     base_sha=SHA, repository="other/repo"))
    record = dispatcher.dispatch(_request("begin", env, actor=OWNER, generation=1, version=0, base_sha=SHA))
    attempt = record["branch_creation"]
    operation = str(uuid.UUID(hex=attempt["id"]))
    claim = _request("claim", env, actor=OWNER, generation=1, version=1,
                     operation_id=operation, intent=attempt["intent"])
    claimed = dispatcher.dispatch(claim)
    assert claimed["branch_creation"]["state"] == "dispatching"
    with pytest.raises(ValueError):
        dispatcher.dispatch(claim)
    finished = dispatcher.dispatch(_request(
        "finish", env, operation_id=operation, intent=attempt["intent"], status="created"))
    assert finished["branch_creation"]["state"] == "created"


@pytest.mark.parametrize("raw", [
    b'{"op":"snapshot","op":"finish"}\n', b"{}\n{}\n",
    b'{"x":NaN}\n', b"x" * (module._LIMIT + 1), b"{}\nextra",
])
def test_ambiguous_or_oversized_messages_fail_closed(raw):
    with pytest.raises(ValueError):
        module._parse(raw)


def test_untrusted_or_traversing_socket_paths_fail_closed():
    with pytest.raises(module.ManagerUnavailable):
        module._protected_parent("/tmp/../other/sock", 123)
    with pytest.raises(module.ManagerUnavailable):
        module._protected_parent("relative.sock", 123)


def test_linux_peer_credentials_are_required(monkeypatch):
    monkeypatch.delattr(socket, "SO_PEERCRED", raising=False)
    with pytest.raises(module.ManagerUnavailable):
        module._peer_uid(object())


@pytest.mark.parametrize("parent_mode,owner", [
    (stat.S_IFLNK | 0o777, 0), (stat.S_IFDIR | 0o777, 0), (stat.S_IFDIR | 0o755, 9999),
])
def test_parent_path_must_be_owned_and_nonwritable(monkeypatch, parent_mode, owner):
    def fake_stat(path):
        if str(path) == "/run/manager":
            return SimpleNamespace(st_mode=parent_mode, st_uid=owner)
        return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)

    monkeypatch.setattr(Path, "lstat", fake_stat)
    with pytest.raises(module.ManagerUnavailable):
        module._protected_parent("/run/manager/control.sock", 1234)


@pytest.mark.parametrize("mode,owner,group", [
    (stat.S_IFLNK | 0o660, 1234, 2000), (stat.S_IFSOCK | 0o666, 1234, 2000),
    (stat.S_IFSOCK | 0o660, 9999, 2000), (stat.S_IFSOCK | 0o660, 1234, 9999),
])
def test_client_rejects_bad_socket_identity(monkeypatch, mode, owner, group):
    monkeypatch.setattr(module, "_protected_parent", lambda path, _: Path(path))
    monkeypatch.setattr(module.os, "geteuid", lambda: 4321)
    monkeypatch.setattr(Path, "lstat", lambda _: SimpleNamespace(
        st_mode=mode, st_uid=owner, st_gid=group, st_dev=1, st_ino=2))
    client = module.ManagerClient("/run/manager/control.sock", manager_uid=1234, socket_gid=2000)
    with pytest.raises(module.ManagerUnavailable):
        client._socket_identity()


def test_local_socket_roundtrip_rejects_bad_uid(tmp_path, monkeypatch):
    """Use a real Unix socket with simulated Linux peer/path checks on macOS."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    store = DevelopmentEnvironmentStore(state)
    record, _ = store.create(OWNER, "request", "new", "lrb", "dev")
    temporary = tempfile.TemporaryDirectory(prefix="lm-ipc-", dir="/tmp")
    path = Path(temporary.name) / "manager.sock"
    monkeypatch.setattr(module, "_protected_parent", lambda path, _: Path(path))
    monkeypatch.setattr(module.os, "chown", lambda *_: None)
    monkeypatch.setattr(module.os, "geteuid", lambda: 1234)
    server = module.ManagerServer(path, portal_uid=4321, socket_gid=1,
                                  dispatcher=module.ManagerDispatcher(store, "owner/repo"))
    denied = [False]
    wrong_manager = [False]

    def peer_uid(_):
        if threading.current_thread() is thread:
            return 9999 if denied[0] else 4321
        return 9999 if wrong_manager[0] else 1234

    monkeypatch.setattr(module, "_peer_uid", peer_uid)
    monkeypatch.setattr(module.os, "geteuid", lambda: 4321)
    client = module.ManagerClient(path, manager_uid=1234, socket_gid=1)
    monkeypatch.setattr(client, "_socket_identity", lambda: (1, 2))
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        wrong_manager[0] = True
        with pytest.raises(module.ManagerUnavailable):
            client.call(_request("snapshot", record["id"]))
        wrong_manager[0] = False
        result = client.call(_request("snapshot", record["id"]))
        assert result["environment"]["owner"] == OWNER
        assert result["repository"] == "owner/repo"

        async def head_roundtrip():
            tenant, user = OWNER.split(":")
            group = "30000000-0000-0000-0000-000000000003"
            identity = VerifiedEntraIdentity(tenant, user, frozenset({group}))

            async def resolve(token):
                assert token == "local-token"
                return VerifiedUserAccess(identity, int(time.time()) + 300)

            async def resource(_):
                raise AssertionError("head lookup must not authorize streams")

            class AB:
                async def dev_head(self, token, repository):
                    assert (token, repository) == ("local-token", "owner/repo")
                    return identity, SHA

            sessions = SessionAuthority(
                resolve_user=resolve, get_resource=resource, notify_revocation=lambda _: None,
                tenant_id=tenant, developer_group_id=group, max_lease_seconds=10)
            gate = ABHeadGate(sessions=sessions, get_snapshot=ManagerHeadProvider(client).get_snapshot, ab=AB())
            session = await sessions.open_session("local-token")
            return await gate.dev_head(session, record["id"])

        head = asyncio.run(head_roundtrip())
        assert (head.environment_id, head.sha, head.actor) == (record["id"], SHA, OWNER)
        started = client.call(_request(
            "begin", record["id"], actor=OWNER, generation=1, version=0, base_sha=SHA))
        attempt = started["branch_creation"]
        operation = str(uuid.UUID(hex=attempt["id"]))
        claim = _request("claim", record["id"], actor=OWNER, generation=1, version=1,
                         operation_id=operation, intent=attempt["intent"])
        assert client.call(claim)["branch_creation"]["state"] == "dispatching"
        with pytest.raises(module.ManagerUnavailable):
            client.call(claim)
        assert client.call(_request(
            "finish", record["id"], operation_id=operation, intent=attempt["intent"],
            status="unknown"))["branch_creation"]["state"] == "unknown"
        denied[0] = True
        with pytest.raises(module.ManagerUnavailable):
            client.call(_request("snapshot", record["id"]))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
        temporary.cleanup()
    assert not thread.is_alive()
    assert not path.exists()


def test_snapshot_does_not_expose_request_idempotency_key(tmp_path):
    store = DevelopmentEnvironmentStore(tmp_path)
    record, _ = store.create(OWNER, "private-key", "new", "lrb", "dev")
    response = module.ManagerDispatcher(store, "owner/repo").dispatch(_request("snapshot", record["id"]))
    assert "private-key" not in json.dumps(response)
