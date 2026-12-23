"""Tests for relay credential persistence; only synthetic credentials are used."""

import fcntl
import multiprocessing
import os
from concurrent.futures import ThreadPoolExecutor

import pytest
from dev_feed_credential_store import RelayCredentialStore
from dev_feed_relay import RelayError
from test_dev_feed_relay import Source, make


def _lock_is_held(path, result):
    """Try acquiring the credential lock in a separate process."""
    fd = os.open(path, os.O_RDWR)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            result.put(True)
        else:
            result.put(False)
    finally:
        os.close(fd)


@pytest.fixture
def store(tmp_path):
    directory = tmp_path / "relay"
    directory.mkdir(mode=0o700)
    return RelayCredentialStore(directory), directory


def test_record_is_private_persistent_and_transaction_cannot_escape(store):
    credentials, directory = store
    with credentials.exclusive() as transaction:
        transaction.write({"access_token": "synthetic-token"})
        assert transaction.read() == {"access_token": "synthetic-token"}
    assert (directory / "credentials.json").stat().st_mode & 0o777 == 0o600
    assert (directory / ".credentials.lock").stat().st_mode & 0o777 == 0o600
    with pytest.raises(RuntimeError, match="closed"):
        transaction.read()
    with RelayCredentialStore(directory).exclusive() as transaction:
        assert transaction.read() == {"access_token": "synthetic-token"}


def test_lock_serializes_other_processes(store):
    credentials, directory = store
    ctx = multiprocessing.get_context("spawn")
    result = ctx.Queue()
    with credentials.exclusive():
        process = ctx.Process(target=_lock_is_held, args=(directory / ".credentials.lock", result))
        process.start()
        try:
            assert result.get(timeout=15) is True
        finally:
            process.join(timeout=15)
            if process.is_alive():
                process.terminate()
                process.join()
    assert process.exitcode == 0
    result.close()


def test_rejects_nonprivate_directory_and_file(store):
    credentials, directory = store
    directory.chmod(0o755)
    with pytest.raises(PermissionError), credentials.exclusive():
        pass
    directory.chmod(0o700)
    with credentials.exclusive() as transaction:
        transaction.write({"access_token": "synthetic-token"})
    (directory / "credentials.json").chmod(0o644)
    with credentials.exclusive() as transaction, pytest.raises(PermissionError):
        transaction.read()


@pytest.mark.parametrize("filename", [".credentials.lock", "credentials.json"])
def test_rejects_symlinked_files(store, tmp_path, filename):
    credentials, directory = store
    target = tmp_path / "outside"
    target.write_text("{}")
    (directory / filename).symlink_to(target)
    with pytest.raises(OSError), credentials.exclusive() as transaction:
        transaction.read()
    assert target.read_text() == "{}"


def test_failed_replace_preserves_previous_record(store, monkeypatch):
    credentials, directory = store
    with credentials.exclusive() as transaction:
        transaction.write({"access_token": "before"})
        def fail_replace(*args, **kwargs):
            raise OSError("synthetic failure")
        monkeypatch.setattr(os, "replace", fail_replace)
        with pytest.raises(OSError):
            transaction.write({"access_token": "after"})
        assert transaction.read() == {"access_token": "before"}
    assert sorted(p.name for p in directory.iterdir()) == [".credentials.lock", "credentials.json"]


def test_rejects_directory_symlink_and_hardlinked_credentials(store, tmp_path):
    credentials, directory = store
    alias = tmp_path / "alias"
    alias.symlink_to(directory, target_is_directory=True)
    with pytest.raises(OSError), RelayCredentialStore(alias).exclusive():
        pass
    with credentials.exclusive() as transaction:
        transaction.write({"access_token": "synthetic-token"})
    os.link(directory / "credentials.json", tmp_path / "hardlink")
    with credentials.exclusive() as transaction, pytest.raises(PermissionError):
        transaction.read()


def test_failed_refresh_leaves_pending_record_for_operator_recovery(store):
    credentials, _ = store
    with credentials.exclusive() as transaction:
        transaction.write({"access_token": "old-access", "refresh_token": "old-refresh",
                           "expires_at": 100, "pending": False})
    source = Source()
    source.raise_refresh = True
    with pytest.raises(RelayError, match="Source request failed"):
        make(store=credentials, source=source).poll()
    with credentials.exclusive() as transaction:
        assert transaction.read()["pending"] is True
    with pytest.raises(RelayError, match="Credential store unavailable"):
        make(store=credentials, source=source).poll()
    assert [call[0] for call in source.calls] == ["POST"]


def test_real_store_serializes_relay_refresh(store):
    credentials, _ = store
    with credentials.exclusive() as transaction:
        transaction.write({"access_token": "old-access", "refresh_token": "old-refresh",
                           "expires_at": 100, "pending": False})
    source = Source()
    relays = [make(store=credentials, source=source), make(store=credentials, source=source)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda relay: relay.poll(), relays))
    assert results[0] == results[1]
    assert [call[0] for call in source.calls].count("POST") == 1
    with credentials.exclusive() as transaction:
        assert transaction.read()["refresh_token"] == "new-refresh"
