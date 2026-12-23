"""Offline grant-binding model; this module does not authorize or open streams.

No IPC, peer authentication, controller, durable state, or containment adapter is
provided. Handles and grants are caller-supplied data, not authenticated
identities. The model neither checks the live resource fence nor observes
revocation until its caller invokes ``block``. Matching a tuple is not an
authorization, revocation acknowledgment, or evidence of remote containment.
"""

import math
import re
import secrets
import time
from dataclasses import dataclass
from threading import RLock

from .portal.session_authority import ResourceFence
from .sandbox.admission import EPOCH, MAX_SEQUENCE, sequence_number
from .sandbox.controller import SandboxError

_ID = re.compile(r"[0-9a-f]{32}\Z")
_AUTHORITY = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_LIMIT = 1024


class OfflineChannelError(Exception):
    """The offline channel model is disabled, blocked, or received invalid state."""


@dataclass(frozen=True, slots=True)
class Reservation:
    """An exact manager-minted tuple, including the complete policy fence."""

    fence: ResourceFence
    controller_epoch: str
    sequence: str
    connection_id: str
    authorization_deadline: float

    def __post_init__(self):
        """Reject ambiguous tuple representations before they reach a binder."""
        try:
            sequence_number(self.sequence)
        except SandboxError as exc:
            raise ValueError("invalid reservation sequence") from exc
        if (
            type(self.fence) is not ResourceFence
            or type(self.controller_epoch) is not str
            or EPOCH.fullmatch(self.controller_epoch) is None
            or type(self.connection_id) is not str
            or _ID.fullmatch(self.connection_id) is None
            or type(self.authorization_deadline) is not float
            or not math.isfinite(self.authorization_deadline)
            or self.authorization_deadline <= 0
        ):
            raise ValueError("invalid reservation")


@dataclass(frozen=True, slots=True)
class BoundGrant:
    """Offline binding, not a credential or proof of peer authentication."""

    reservation: Reservation
    authority_epoch: str
    session_handle: str
    lease_handle: str

    def __post_init__(self):
        """Keep all authority handles bounded and distinct from browser credentials."""
        if (
            type(self.reservation) is not Reservation
            or type(self.authority_epoch) is not str
            or _AUTHORITY.fullmatch(self.authority_epoch) is None
            or any(type(value) is not str or _ID.fullmatch(value) is None
                   for value in (self.session_handle, self.lease_handle))
            or self.session_handle == self.lease_handle
        ):
            raise ValueError("invalid grant binding")


@dataclass(frozen=True, slots=True)
class _Draft:
    """Private, one-use manager allocation before the decision deadline is known."""

    fence: ResourceFence
    controller_epoch: str
    sequence: str
    connection_id: str


class OfflineGrantRegistry:
    """Match tuples in memory; no external state or caller is authenticated.

    All entries are retained for the model's lifetime. Capacity exhaustion or
    invalid input blocks the entire model; there is no recovery or reactivation.
    """

    def __init__(self, controller_epoch, authority_epoch, *, enabled=False, clock=time.monotonic):
        """Require explicit opt-in; callers must supply fresh epochs after restart."""
        if enabled is not True:
            raise OfflineChannelError("offline authority model disabled")
        if (
            type(controller_epoch) is not str or EPOCH.fullmatch(controller_epoch) is None
            or type(authority_epoch) is not str or _AUTHORITY.fullmatch(authority_epoch) is None
            or not callable(clock)
        ):
            raise ValueError("invalid offline authority configuration")
        self._controller_epoch = controller_epoch
        self._authority_epoch = authority_epoch
        self._clock = clock
        self._lock = RLock()
        self._entries = {}
        self._lease_handles = set()
        self._sequence = 0
        self._blocked = False
        self._last_clock = None

    def _deny(self):
        """Permanently block this model on an ambiguous or invalid operation."""
        self._blocked = True
        raise OfflineChannelError("offline authority model blocked")

    def _now(self):
        """Reject invalid clocks rather than accepting an unbounded deadline."""
        try:
            now = self._clock()
        except Exception as exc:
            self._blocked = True
            raise OfflineChannelError("offline authority clock unavailable") from exc
        if (type(now) not in (int, float) or not math.isfinite(now)
                or now < 0 or (self._last_clock is not None and now < self._last_clock)):
            self._deny()
        self._last_clock = now
        return now

    def prepare(self, fence):
        """Allocate one connection and sequence without reserving or opening a stream."""
        with self._lock:
            if self._blocked or type(fence) is not ResourceFence or len(self._entries) >= _LIMIT:
                self._deny()
            if self._sequence >= MAX_SEQUENCE:
                self._deny()
            connection_id = secrets.token_hex(16)
            if connection_id in self._entries:
                self._deny()
            self._sequence += 1
            draft = _Draft(fence, self._controller_epoch, str(self._sequence), connection_id)
            self._entries[connection_id] = draft
            return draft

    def finalize(self, draft, authorization_deadline):
        """Bind the exact decision deadline to a previously minted connection."""
        with self._lock:
            if (
                self._blocked or type(draft) is not _Draft
                or self._entries.get(draft.connection_id) is not draft
                or type(authorization_deadline) is not float
                or not math.isfinite(authorization_deadline)
            ):
                self._deny()
            now = self._now()
            if not now < authorization_deadline <= now + 60:
                self._deny()
            reservation = Reservation(
                draft.fence, draft.controller_epoch, draft.sequence, draft.connection_id,
                authorization_deadline,
            )
            self._entries[draft.connection_id] = reservation
            return reservation

    def record(self, grant):
        """Consume an exact offline grant once; never produce admission authority."""
        with self._lock:
            if self._blocked or type(grant) is not BoundGrant:
                self._deny()
            reservation = grant.reservation
            if (
                self._entries.get(reservation.connection_id) != reservation
                or grant.authority_epoch != self._authority_epoch
                or grant.lease_handle in self._lease_handles
                or self._now() >= reservation.authorization_deadline
            ):
                self._deny()
            self._lease_handles.add(grant.lease_handle)
            self._entries[reservation.connection_id] = grant

    def block(self):
        """Block future bindings without claiming streams were contained."""
        with self._lock:
            self._blocked = True

    def state(self):
        """Report only offline state, never readiness or a closure acknowledgment."""
        with self._lock:
            return {
                "blocked": self._blocked,
                "execution_authorized": False,
                "containment_verified": False,
            }
