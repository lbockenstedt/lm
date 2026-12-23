"""Default-off offline v4 state machine, NOT a mounted controller or execution grant.

Only trusted test/integration code supplies peer, authority and withdrawal
adapters. No image/worker commands or real-data publication occur here.
"""

import fcntl
import json
import logging
import math
import os
import re
import secrets
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from threading import Event, RLock, Thread, current_thread, local
from typing import Protocol

from .controller import IDENTIFIER, SandboxError

logger = logging.getLogger("DeveloperSandboxAdmissionPrototype")
MAX_SEQUENCE = (1 << 64) - 1
EPOCH = re.compile(r"[0-9a-f]{64}")


class Peer(Protocol):
    """Private adapter contract; synthetic peers are never production identity evidence."""

    def process_alive(self) -> bool:
        """Check the original process object."""

    def same_process(self, other: "Peer") -> bool:
        """Compare two still-live original process objects."""

    def assert_live(self) -> None:
        """Reject original-process death and lifetime-control failure."""

    def wait_failure(self, timeout: float) -> bool:
        """Wait for process death or any EOF/error/junk on the control."""

    def close_control(self) -> None:
        """Close control without losing the former owner's original process identity."""

    def close(self) -> None:
        """Release the peer's owned control and original-process descriptor."""


@dataclass(frozen=True)
class Fence:
    """Exact developer environment identity, never an arbitrary host resource selector."""

    env_id: str
    incarnation: str
    generation: int

    def __post_init__(self) -> None:
        """Reject ambiguous identity/generation shapes."""
        if any(type(value) is not str or not IDENTIFIER.fullmatch(value)
               for value in (self.env_id, self.incarnation)):
            raise SandboxError("invalid developer environment identity")
        if type(self.generation) is not int or not 1 <= self.generation < (1 << 31):
            raise SandboxError("invalid developer environment generation")

    @property
    def key(self) -> str:
        """Serialize the validated fence without collisions."""
        return f"{self.env_id}:{self.incarnation}:{self.generation}"


def sequence_number(value: str) -> int:
    """Accept only canonical uint64 decimal strings, never JSON numeric coercions."""
    if (type(value) is not str or not re.fullmatch(r"[1-9][0-9]{0,19}", value)
            or int(value) > MAX_SEQUENCE):
        raise SandboxError("invalid canonical admission sequence")
    return int(value)


@dataclass(frozen=True)
class Ticket:
    """Creation identity; a private in-process reservation, not transport authorization."""

    fence: Fence
    controller_epoch: str
    admission_sequence: str
    connection_id: str
    authorization_deadline: int | float


class CallbackScope:
    """Private adapter error/reentry boundary, not an untrusted Python sandbox."""

    def __init__(self, controller: "OfflineAdmission"):
        """Bind one invocation to this prototype only."""
        self.controller = controller

    def __enter__(self) -> None:
        """Block lifecycle reentry in every thread while permitting same-thread reads."""
        with self.controller._callback_lock:
            self.controller._callbacks += 1
            self.controller._callback_depth.value = getattr(self.controller._callback_depth, "value", 0) + 1

    def __exit__(self, _kind, error, _traceback) -> bool:
        """Translate exceptional adapter exits into logged denial, preserving their cause."""
        with self.controller._callback_lock:
            self.controller._callbacks -= 1
            self.controller._callback_depth.value -= 1
        if isinstance(error, Exception):
            logger.error("Private offline admission adapter failed; no success assumed")
            raise SandboxError("private offline admission adapter failed") from error
        return False


class OfflineAdmission:
    """Exercise epoch/replay ordering with explicit adapters and a separate private store."""

    def __init__(self, directory: Path, *, recover: Callable[[], None],
                 withdraw: Callable[[tuple[Ticket, ...]], None],
                 authority_ready: Callable[[str], None],
                 fence_current: Callable[[Fence], bool], enabled: bool = False):
        """Reject disabled use before I/O; never resume a saved active/pending epoch."""
        if enabled is not True:
            raise SandboxError("offline v4 prototype disabled")
        self._lock = RLock()
        self._transition = RLock()
        self._callback_lock = RLock()
        self._callback_depth = local()
        self._callbacks = 0
        self._owner: Peer | None = None
        self._tickets: dict[str, tuple[Ticket, Peer, Event]] = {}
        self._handoffs: set[str] = set()
        self._stop = Event()
        self._finalizer: Thread | None = None
        self._owner_cancel = Event()
        self._failure = Event()
        self._cleanup_verified = False
        self._closed = False
        self._poisoned = False
        self._recover, self._withdraw = recover, withdraw
        self._authority_ready, self._fence_current = authority_ready, fence_current
        self._directory = directory
        self._dirfd = self._lockfd = -1
        self._record = {"schema_version": 4, "state": "blocked", "controller_epoch": None, "floors": {}}
        try:
            self._open_store()
            self._load()
            self._save()
            self._void(recover)
            self._supervisor = Thread(target=self._supervise, name="offline-v4-admission", daemon=True)
            self._supervisor.start()
        except (SandboxError, OSError, ValueError) as exc:
            self._close_store()
            raise SandboxError("offline prototype recovery/store unavailable") from exc

    def _open_store(self) -> None:
        """Hold a private directory and an exclusive process-lifetime lock, without migration."""
        if not isinstance(self._directory, Path) or not self._directory.is_absolute():
            raise SandboxError("absolute separate prototype directory required")
        self._dirfd = os.open(self._directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        metadata = os.fstat(self._dirfd)
        if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
            raise SandboxError("prototype directory must be operator-owned and private")
        if set(os.listdir(self._dirfd)) - {"admission-v4.json", "admission-v4.lock"}:
            raise SandboxError("refusing existing/unrelated state directory")
        self._lockfd = os.open("admission-v4.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                               0o600, dir_fd=self._dirfd)
        self._check_file(self._lockfd)
        fcntl.flock(self._lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    @staticmethod
    def _check_file(descriptor: int) -> None:
        """Reject linked, nonregular, foreign-owned or exposed prototype files."""
        metadata = os.fstat(descriptor)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077):
            raise SandboxError("invalid private prototype file")

    def _load(self) -> None:
        """Validate prior state but never trust it to restore a live authority epoch."""
        try:
            descriptor = os.open("admission-v4.json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self._dirfd)
        except FileNotFoundError:
            return
        with os.fdopen(descriptor, "rb") as stream:
            self._check_file(stream.fileno())
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise SandboxError("prototype state too large")
        record = json.loads(raw)
        if (type(record) is not dict
                or set(record) != {"schema_version", "state", "controller_epoch", "floors"}
                or type(record["schema_version"]) is not int or record["schema_version"] != 4
                or record["state"] not in ("blocked", "pending", "active")
                or (record["controller_epoch"] is not None and (
                    type(record["controller_epoch"]) is not str
                    or not EPOCH.fullmatch(record["controller_epoch"])))
                or type(record["floors"]) is not dict or len(record["floors"]) > 32):
            raise SandboxError("invalid prototype state")
        if record["controller_epoch"] is None and (record["state"] != "blocked" or record["floors"]):
            raise SandboxError("saved prototype epoch missing")
        for key, value in record["floors"].items():
            if type(key) is not str or not re.fullmatch(r"[0-9a-f]{32}:[0-9a-f]{32}:[1-9][0-9]{0,9}", key):
                raise SandboxError("invalid saved developer fence")
            env_id, incarnation, generation = key.split(":")
            Fence(env_id, incarnation, int(generation))
            sequence_number(value)

    def _save(self) -> None:
        """Durably replace complete state; any uncertain write poisons this instance."""
        temporary = f".admission-{secrets.token_hex(16)}"
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=self._dirfd)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(json.dumps(self._record, sort_keys=True).encode("ascii"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, "admission-v4.json", src_dir_fd=self._dirfd, dst_dir_fd=self._dirfd)
            os.fsync(self._dirfd)
        except OSError as exc:
            self._poisoned = True
            self._record["state"] = "blocked"
            raise SandboxError("prototype persistence uncertain; restart/recovery required") from exc
        finally:
            try:
                os.unlink(temporary, dir_fd=self._dirfd)
            except FileNotFoundError:
                pass

    def _usable(self, *, allow_denied: bool = False) -> None:
        """Deny every new effect after shutdown or uncertain durable state."""
        if self._closed or self._poisoned:
            raise SandboxError("prototype closed or persistence uncertain")
        if self._failure.is_set() and not allow_denied:
            raise SandboxError("prototype denial latched; withdrawal/recovery required")

    def _no_callback(self, *, readonly: bool = False) -> None:
        """Reject cross-thread callback dispatch before it can wait on lifecycle locks."""
        with self._callback_lock:
            if self._callbacks and not (readonly and getattr(self._callback_depth, "value", 0)):
                raise SandboxError("lifecycle calls during an adapter callback are prohibited")

    def _invoke(self, callback, *args):
        """Apply the same fail-closed scope to every private adapter."""
        with CallbackScope(self):
            return callback(*args)

    def _void(self, callback, *args) -> None:
        """Require verified completion, never a truthy success-shaped fallback receipt."""
        if self._invoke(callback, *args) is not None:
            raise SandboxError("private adapter must return no receipt after verified completion")

    def _boolean(self, callback, *args) -> bool:
        """Reject ambiguous identity/current-fence signals."""
        result = self._invoke(callback, *args)
        if type(result) is not bool:
            raise SandboxError("private adapter must return an exact boolean")
        return result

    def _owner_matches(self, peer: Peer, *, allow_denied: bool = False) -> None:
        """Check both process identity and the lifetime owner channel synchronously."""
        self._usable(allow_denied=allow_denied)
        if self._owner is None or not self._boolean(peer.same_process, self._owner):
            raise SandboxError("wrong admission owner")
        self._void(self._owner.assert_live)
        self._void(peer.assert_live)

    def _block(self, expected: Peer | None = None, *, failure: Event | None = None) -> None:
        """Persist denial before withdrawal, retaining exact tickets on failed containment."""
        self._no_callback()
        with self._transition:
            with self._lock:
                if expected is not None and self._stop.is_set():
                    return
                if expected is not None and self._owner is not expected:
                    return
                if failure is not None and self._failure is not failure:
                    return
                self._failure.set()
                self._cleanup_verified = False
                self._record["state"] = "blocked"
                self._owner_cancel.set()
                tickets = tuple(item[0] for item in self._tickets.values())
                for _ticket, _peer, cancel in self._tickets.values():
                    cancel.set()
                persistence_error = None
                try:
                    self._save()
                except SandboxError as exc:
                    persistence_error = exc
            # Withdrawal may block; all admissions remain denied, outside the lifecycle lock.
            self._void(self._withdraw, tickets)
            for ticket in tickets:
                with self._lock:
                    entry = self._tickets.get(ticket.connection_id)
                    if entry is None or entry[0] is not ticket:
                        continue
                if entry[1] is not self._owner:
                    self._void(entry[1].close)
            with self._lock:
                for ticket in tickets:
                    entry = self._tickets.get(ticket.connection_id)
                    if entry is not None and entry[0] is ticket:
                        self._tickets.pop(ticket.connection_id)
                        self._handoffs.discard(ticket.connection_id)
                self._cleanup_verified = True
            if persistence_error is not None:
                raise persistence_error

    def claim(self, peer: Peer) -> str:
        """Fresh claim after verified withdrawal; a different still-live process cannot replace."""
        self._no_callback()
        with self._transition:
            with self._lock:
                self._usable(allow_denied=True)
                self._void(peer.assert_live)
                if (self._owner is not None and self._boolean(self._owner.process_alive)
                        and not self._boolean(peer.same_process, self._owner)):
                    raise SandboxError("another live process owns admissions")
            self._block()
            with self._lock:
                self._usable(allow_denied=True)
                self._void(peer.assert_live)
                old_owner = self._owner
                self._owner = peer
                if old_owner is not None and old_owner is not peer:
                    self._void(old_owner.close)
                self._record = {"schema_version": 4, "state": "pending",
                                "controller_epoch": secrets.token_hex(32), "floors": {}}
                self._save()
                self._failure = Event()
                self._cleanup_verified = False
                self._owner_cancel = Event()
                return self._record["controller_epoch"]

    def activate(self, peer: Peer, epoch: str) -> None:
        """Use a private authoritative reconciliation callback, never a client readiness boolean."""
        self._no_callback()
        with self._transition:
            with self._lock:
                self._owner_matches(peer)
                if epoch != self._record["controller_epoch"] or self._record["state"] != "pending":
                    raise SandboxError("stale/nonpending admission epoch")
            self._void(self._authority_ready, epoch)
            with self._lock:
                self._owner_matches(peer)
                if epoch != self._record["controller_epoch"] or self._record["state"] != "pending":
                    raise SandboxError("authority reconciliation epoch changed")
                self._record["state"] = "active"
                self._save()

    def rotate(self, peer: Peer, epoch: str) -> str:
        """Provisional developer-only global interruption, not publication revocation semantics."""
        self._no_callback()
        with self._transition:
            with self._lock:
                self._owner_matches(peer, allow_denied=True)
                if epoch != self._record["controller_epoch"]:
                    raise SandboxError("stale rotation epoch")
            return self.claim(peer)

    def state(self, peer: Peer) -> dict:
        """Authenticated reconciliation of a known live owner; never execution readiness."""
        self._no_callback(readonly=True)
        with self._lock:
            self._owner_matches(peer, allow_denied=True)
            state = "blocked" if self._failure.is_set() else self._record["state"]
            return {**self._record, "state": state, "floors": dict(self._record["floors"]),
                    "execution_authorized": False}

    def consume(self, peer: Peer, ticket: Ticket) -> Ticket:
        """Consume a strictly increasing floor durably before any caller opens a stream."""
        self._no_callback()
        with self._lock:
            self._owner_matches(peer)
            if (type(ticket) is not Ticket or self._record["state"] != "active"
                    or ticket.controller_epoch != self._record["controller_epoch"]):
                raise SandboxError("inactive/stale admission epoch")
            sequence = sequence_number(ticket.admission_sequence)
            if type(ticket.fence) is not Fence or not self._boolean(self._fence_current, ticket.fence):
                raise SandboxError("stale developer environment fence")
            if type(ticket.connection_id) is not str or not IDENTIFIER.fullmatch(ticket.connection_id):
                raise SandboxError("invalid connection identity")
            self._deadline(ticket)
            floors = self._record["floors"]
            if sequence <= int(floors.get(ticket.fence.key, "0")):
                raise SandboxError("admission replay or out-of-order sequence")
            if ticket.fence.key not in floors and len(floors) >= 32:
                raise SandboxError("prototype environment floor capacity exhausted")
            if len(self._tickets) >= 16 or ticket.connection_id in self._tickets:
                raise SandboxError("prototype simultaneous admission capacity exhausted")
            self._usable()
            floors[ticket.fence.key] = ticket.admission_sequence
            self._save()
            cancel = Event()
            self._tickets[ticket.connection_id] = (ticket, peer, cancel)
            return ticket

    @staticmethod
    def _deadline(ticket: Ticket) -> None:
        """Preserve finite exact monotonic deadlines; no renewable timer or coercion."""
        deadline = ticket.authorization_deadline
        now = time.monotonic()
        if type(deadline) not in (int, float) or not now < deadline <= now + 60 or not math.isfinite(deadline):
            raise SandboxError("invalid/expired admission deadline")

    def handoff(self, ticket: Ticket, send_nonblocking: Callable[[], None]) -> None:
        """Serialize an explicit trusted nonblocking effect against epoch invalidation."""
        self._no_callback()
        attempted = completed = False
        failure = self._failure
        try:
            with self._lock:
                entry = self._tickets.get(ticket.connection_id)
                if (entry is None or entry[0] is not ticket or entry[2].is_set()
                        or ticket.connection_id in self._handoffs):
                    raise SandboxError("unknown/withdrawn/already-attempted reservation")
                self._owner_matches(entry[1])
                if (self._record["state"] != "active"
                        or ticket.controller_epoch != self._record["controller_epoch"]
                        or not self._boolean(self._fence_current, ticket.fence)):
                    raise SandboxError("stale reservation")
                self._deadline(ticket)
                self._usable()
                failure = self._failure
                self._handoffs.add(ticket.connection_id)
                attempted = True
                self._void(send_nonblocking)
                completed = True
        finally:
            if attempted and not completed:
                with self._lock:
                    entry = self._tickets.get(ticket.connection_id)
                    if entry is not None and entry[0] is ticket:
                        entry[2].set()
                try:
                    self._revoke_ticket(ticket)
                except (SandboxError, OSError):
                    failure.set()
                    raise

    def release(self, peer: Peer, ticket: Ticket) -> None:
        """Exact creation tuple/object prevents delayed release from touching ID reuse."""
        self._no_callback()
        with self._transition:
            with self._lock:
                self._owner_matches(peer, allow_denied=True)
                entry = self._tickets.get(ticket.connection_id)
                if entry is None or entry[0] != ticket:
                    raise SandboxError("unknown/stale release identity")
            self._revoke_ticket(entry[0])

    def _revoke_ticket(self, ticket: Ticket) -> None:
        """Fence every asynchronous withdrawal and retain retryable failures."""
        self._no_callback()
        with self._transition:
            with self._lock:
                entry = self._tickets.get(ticket.connection_id)
                if entry is None or entry[0] is not ticket:
                    return
                entry[2].set()
                failure = self._failure
            try:
                self._void(self._withdraw, (ticket,))
                with self._lock:
                    if self._tickets.get(ticket.connection_id) is not entry:
                        return
                if entry[1] is not self._owner:
                    self._void(entry[1].close)
            except (SandboxError, OSError):
                failure.set()
                with self._lock:
                    self._record["state"] = "blocked"
                    self._save()
                raise
            with self._lock:
                if self._tickets.get(ticket.connection_id) is entry:
                    self._tickets.pop(ticket.connection_id)
                    self._handoffs.discard(ticket.connection_id)

    def _supervise(self) -> None:
        """One bounded watcher retries exact cleanup without a later manager RPC."""
        while not self._stop.wait(0.05):
            with self._lock:
                owner = self._owner
                entries = tuple(self._tickets.values())
                check_owner = not self._owner_cancel.is_set() or bool(entries)
                denied = self._record["state"] == "blocked" and bool(entries)
                closing = self._closed
                failure = self._failure
                cleanup_verified = self._cleanup_verified
            try:
                if closing:
                    self.close()
                    return
                if owner is not None and (
                        (check_owner and self._boolean(owner.wait_failure, 0))
                        or (not cleanup_verified and (self._poisoned or denied or failure.is_set()))):
                    self._block(owner, failure=failure)
                for ticket, peer, cancel in entries:
                    if (cancel.is_set() or time.monotonic() >= ticket.authorization_deadline
                            or self._boolean(peer.wait_failure, 0)
                            or not self._boolean(self._fence_current, ticket.fence)):
                        self._revoke_ticket(ticket)
            except (SandboxError, OSError):
                failure.set()
                logger.error("Offline admission withdrawal incomplete; denied and retrying")
                try:
                    self._block(owner, failure=failure)
                except (SandboxError, OSError):
                    logger.error("Offline admission containment incomplete; retry retained")

    def _close_store(self) -> None:
        """Release only descriptors owned by this prototype instance."""
        for name in ("_lockfd", "_dirfd"):
            descriptor = getattr(self, name)
            if descriptor >= 0:
                os.close(descriptor)
                setattr(self, name, -1)

    def close(self) -> None:
        """Deny new work and withdraw before releasing the separate store lock."""
        self._no_callback()
        with self._transition:
            with self._lock:
                if self._closed and self._dirfd < 0:
                    return
                self._closed = True
            self._block()
            if self._owner is not None:
                self._void(self._owner.close)
            self._stop.set()
        if self._supervisor is current_thread():
            with self._lock:
                if self._finalizer is None:
                    self._finalizer = Thread(target=self._finish_shutdown,
                                             name="offline-v4-shutdown", daemon=True)
                    self._finalizer.start()
            return
        self._supervisor.join(timeout=1)
        if self._supervisor.is_alive():
            raise SandboxError("prototype supervisor shutdown incomplete; store lock retained")
        with self._transition:
            self._close_store()
        if self._finalizer is not None:
            self._finalizer.join(timeout=1)

    def _finish_shutdown(self) -> None:
        """Release the private store only after the retry supervisor actually terminates."""
        self._supervisor.join()
        with self._transition:
            self._close_store()
