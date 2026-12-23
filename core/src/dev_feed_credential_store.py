"""Private file-backed credential transactions for the trusted feed relay.

The directory must already be owned by the relay's dedicated service account
and inaccessible to branch containers. File permissions are not encryption or
a substitute for that service and host isolation.
"""

import fcntl
import json
import os
import stat
import uuid
from contextlib import contextmanager

_LIMIT = 65536
_FLAGS = os.O_CLOEXEC | os.O_NOFOLLOW


def _private_file(fd):
    """Reject links, non-regular files and files accessible by other users."""
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_nlink != 1):
        raise PermissionError("Relay credential file is not private")


class _Transaction:
    """Read and atomically replace a credential record while the lock is held."""

    def __init__(self, directory_fd):
        self._directory_fd = directory_fd
        self._active = True

    def _check(self):
        if not self._active:
            raise RuntimeError("Credential transaction is closed")

    def read(self):
        """Return the credential record; absent or invalid records fail."""
        self._check()
        fd = os.open("credentials.json", os.O_RDONLY | os.O_NONBLOCK | _FLAGS,
                     dir_fd=self._directory_fd)
        try:
            _private_file(fd)
            with os.fdopen(fd, "rb", closefd=False) as file:
                data = file.read(_LIMIT + 1)
            if len(data) > _LIMIT:
                raise ValueError("Relay credential record is too large")
            record = json.loads(data)
            if not isinstance(record, dict):
                raise TypeError("Invalid relay credential record")
            return record
        finally:
            os.close(fd)

    def write(self, record):
        """Durably replace the record before returning, without partial writes."""
        self._check()
        if not isinstance(record, dict):
            raise TypeError("Invalid relay credential record")
        data = json.dumps(record, separators=(",", ":"), allow_nan=False).encode()
        if len(data) > _LIMIT:
            raise ValueError("Relay credential record is too large")
        name = ".credentials-" + uuid.uuid4().hex
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FLAGS, 0o600,
                     dir_fd=self._directory_fd)
        try:
            with os.fdopen(fd, "wb", closefd=False) as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            os.replace(name, "credentials.json", src_dir_fd=self._directory_fd,
                       dst_dir_fd=self._directory_fd)
            os.fsync(self._directory_fd)
        finally:
            os.close(fd)
            try:
                os.unlink(name, dir_fd=self._directory_fd)
            except FileNotFoundError:
                pass


class RelayCredentialStore:
    """Serialize relay token operations in one pre-provisioned private directory."""

    def __init__(self, directory):
        self._directory = os.path.abspath(os.fspath(directory))

    @contextmanager
    def exclusive(self):
        """Hold an interprocess lock through reads, refreshes and durable writes."""
        directory_fd = os.open(self._directory, os.O_RDONLY | os.O_DIRECTORY | _FLAGS)
        lock_fd = None
        transaction = None
        try:
            info = os.fstat(directory_fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077):
                raise PermissionError("Relay credential directory is not private")
            lock_fd = os.open(".credentials.lock",
                              os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | _FLAGS,
                              0o600, dir_fd=directory_fd)
            _private_file(lock_fd)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            transaction = _Transaction(directory_fd)
            yield transaction
        finally:
            if transaction is not None:
                transaction._active = False
            if lock_fd is not None:
                os.close(lock_fd)
            os.close(directory_fd)
