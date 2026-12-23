"""Unmounted, in-process prototype for revocable Developer connection decisions.

This is not a browser session handler, IPC service, revocation channel, or stream
guard. Only a trusted host may call it, on one event loop, with server-held
tokens and an authoritative resource provider. Nothing here opens a route.
"""

from __future__ import annotations

import asyncio
import inspect
import math
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from .authorization import (
    PortalAuthorizationError,
    may_manage_environment,
    require_developer,
)
from .delegation import DelegationDenied, VerifiedUserAccess

_MAX_LEASE_SECONDS = 60.0
_MAX_SESSION_SECONDS = 3600.0
_RESOLUTION_TIMEOUT_SECONDS = 10.0
_MAX_CONCURRENT_RESOLUTIONS = 8
_OPAQUE_ID = re.compile(r"[0-9a-f]{32}")
_MAX_CLOCK_DRIFT_SECONDS = 1.0


class SessionDenied(Exception):
    """A session, resource or lease cannot authorize this connection."""


class SessionUnavailable(Exception):
    """The authority or a required identity dependency is unavailable."""


@dataclass(frozen=True, slots=True)
class ResourceFence:
    """Manager-owned resource revision, including owner-policy changes."""

    environment_id: str
    incarnation: str
    generation: int
    policy_revision: str

    def __post_init__(self) -> None:
        """Reject ambiguous or malformed resource bindings."""
        values = (self.environment_id, self.incarnation, self.policy_revision)
        if (
            any(not _identifier(value) for value in values)
            or not _OPAQUE_ID.fullmatch(self.environment_id)
            or not _OPAQUE_ID.fullmatch(self.incarnation)
            or type(self.generation) is not int
            or not 1 <= self.generation <= 2**31 - 1
        ):
            raise ValueError("invalid resource fence")


@dataclass(frozen=True, slots=True)
class ResourceSnapshot:
    """Authoritative manager lookup, never a browser-provided owner."""

    fence: ResourceFence
    owner: str


@dataclass(frozen=True, slots=True)
class StreamDecision:
    """A local decision that is not independently usable as an IPC credential."""

    authority_epoch: str
    session_epoch: str
    session_ref: str = field(repr=False)
    lease_id: str = field(repr=False)
    actor: str
    fence: ResourceFence
    connection_id: str
    permission: str = field(default="connect", init=False)
    audience: str = field(default="private-manager", init=False)
    expires_at: float
    expires_monotonic: float


@dataclass(frozen=True, slots=True)
class SessionInfo:
    """Verified identity and deadlines without exposing the server-held token."""

    identity_key: tuple[str, str]
    expires_at: float
    expires_monotonic: float


@dataclass(frozen=True, slots=True)
class Revocation:
    """In-process notification; a real authenticated distributor is still required."""

    authority_epoch: str
    sequence: int
    session_ref: str = field(repr=False)
    lease_ids: tuple[str, ...] = field(repr=False)
    reason: str


@dataclass(slots=True)
class _Session:
    """Server-only token and immutable identity anchor for one local session."""

    token: str = field(repr=False)
    identity_key: tuple[str, str]
    token_expires_at: int
    session_epoch: str
    expires_at: float
    expires_monotonic: float


def _identifier(value: object) -> bool:
    """Bound internal identifiers and reject controls."""
    return (
        isinstance(value, str) and 0 < len(value) <= 256
        and all(33 <= ord(char) <= 126 for char in value)
    )


def _system_clock() -> tuple[float, float]:
    """Return wall time and the local monotonic clock."""
    return time.time(), time.monotonic()


class SessionAuthority:
    """Own in-memory tokens and current, resource-bound connection decisions."""

    def __init__(
        self,
        *,
        resolve_user: Callable[[str], Awaitable[VerifiedUserAccess]],
        get_resource: Callable[[str], Awaitable[ResourceSnapshot | None]],
        notify_revocation: Callable[[Revocation], None],
        tenant_id: str,
        developer_group_id: str,
        admin_group_id: str = "",
        max_lease_seconds: float,
        clock: Callable[[], tuple[float, float]] = _system_clock,
    ) -> None:
        """Require trusted providers and a short operator-selected lease maximum."""
        if (
            not all(callable(value) for value in (resolve_user, get_resource, notify_revocation, clock))
            or isinstance(max_lease_seconds, bool)
            or not isinstance(max_lease_seconds, (int, float))
            or not math.isfinite(max_lease_seconds)
            or not 0 < max_lease_seconds <= _MAX_LEASE_SECONDS
        ):
            raise ValueError("invalid session authority configuration")
        self._resolve_user = resolve_user
        self._get_resource = get_resource
        self._notify = notify_revocation
        self._tenant_id = tenant_id
        self._developer_group_id = developer_group_id
        self._admin_group_id = admin_group_id
        self._lease_seconds = float(max_lease_seconds)
        self._clock = clock
        self._epoch = secrets.token_urlsafe(32)
        self._sequence = 0
        self._publishing: Revocation | None = None
        self._sessions: dict[str, _Session] = {}
        self._leases: dict[str, StreamDecision] = {}
        self._semaphore = asyncio.Semaphore(_MAX_CONCURRENT_RESOLUTIONS)
        self._loop = None
        self._last_clock: tuple[float, float] | None = None
        self._healthy = True
        self._unhealthy = asyncio.Event()

    @property
    def healthy(self) -> bool:
        """Report local health; integrations must also supervise their channel."""
        return self._healthy

    async def wait_unhealthy(self) -> None:
        """Wake all local observers permanently if authority supervision fails."""
        loop = asyncio.get_running_loop()
        if self._loop is not None and loop is not self._loop:
            raise SessionUnavailable("Session authority unavailable")
        if self._loop is None:
            self._loop = loop
        await self._unhealthy.wait()

    def _mark_unhealthy(self) -> None:
        """Make authority-wide invalidation observable before dropping state."""
        self._healthy = False
        self._unhealthy.set()

    def _now(self) -> tuple[float, float]:
        """Reject authority-loop changes and backward or invalid clocks."""
        try:
            loop = asyncio.get_running_loop()
            wall, monotonic = self._clock()
            valid = all(
                not isinstance(value, bool) and isinstance(value, (int, float))
                and math.isfinite(value) for value in (wall, monotonic)
            )
        except Exception:  # noqa: BLE001 - clock provider failure invalidates all sessions
            self._invalidate_all("clock_or_loop_failure")
            raise SessionUnavailable("Session authority unavailable") from None
        if (
            not valid
            or (self._loop is not None and loop is not self._loop)
            or (self._last_clock is not None and (
                wall < self._last_clock[0] or monotonic < self._last_clock[1]
                or abs(
                    (wall - self._last_clock[0]) - (monotonic - self._last_clock[1])
                ) > _MAX_CLOCK_DRIFT_SECONDS
            ))
        ):
            self._invalidate_all("clock_or_loop_failure")
            raise SessionUnavailable("Session authority unavailable")
        self._loop = loop
        self._last_clock = (wall, monotonic)
        if not self._healthy:
            raise SessionUnavailable("Session authority unavailable")
        return wall, monotonic

    def _publish(self, event: Revocation) -> None:
        """Notify after invalidation; a delivery failure poisons the authority."""
        try:
            if self._publishing is not None:
                raise SessionUnavailable("Revocation notification reentered")
            self._publishing = event
            result = self._notify(event)
            if inspect.isawaitable(result):
                if inspect.iscoroutine(result):
                    result.close()
                raise TypeError("revocation callback must be synchronous")
        except Exception:  # noqa: BLE001 - notification failure invalidates the authority
            self._mark_unhealthy()
            self._sessions.clear()
            self._leases.clear()
            raise SessionUnavailable("Revocation notification unavailable") from None
        finally:
            if self._publishing is event:
                self._publishing = None

    def _invalidate(self, session_ref: str, reason: str) -> None:
        """Remove token and leases before notifying the in-process observer."""
        session = self._sessions.pop(session_ref, None)
        if session is None:
            return
        leases = tuple(
            lease_id for lease_id, lease in self._leases.items()
            if lease.session_ref == session_ref
        )
        for lease_id in leases:
            self._leases.pop(lease_id, None)
        self._sequence += 1
        self._publish(Revocation(self._epoch, self._sequence, session_ref, leases, reason))

    def _invalidate_all(self, reason: str) -> None:
        """Invalidate all sessions even when a notification cannot be delivered."""
        self._mark_unhealthy()
        sessions = list(self._sessions)
        for session_ref in sessions:
            try:
                self._invalidate(session_ref, reason)
            except SessionUnavailable:
                self._mark_unhealthy()
        self._sessions.clear()
        self._leases.clear()

    def _active(self, session_ref: str, wall: float, monotonic: float) -> _Session:
        """Resolve a live server-held session without trusting caller identity."""
        if not _identifier(session_ref):
            raise SessionDenied("Session unavailable")
        session = self._sessions.get(session_ref)
        if session is None:
            raise SessionDenied("Session unavailable")
        if wall >= session.expires_at or monotonic >= session.expires_monotonic:
            self._invalidate(session_ref, "session_expired")
            raise SessionDenied("Session unavailable")
        return session

    def _check_identity(self, user: object) -> VerifiedUserAccess:
        """Require a verified token result and current Developer membership."""
        if type(user) is not VerifiedUserAccess or type(user.token_expires_at) is not int:
            raise SessionDenied("Verified Developer session required")
        try:
            require_developer(
                user.identity, tenant_id=self._tenant_id,
                developer_group_id=self._developer_group_id,
            )
        except PortalAuthorizationError:
            raise SessionDenied("Verified Developer session required") from None
        return user

    async def open_session(self, server_held_token: str) -> str:
        """Create an opaque session only for a trusted host's verified token."""
        self._now()
        try:
            async with asyncio.timeout(_RESOLUTION_TIMEOUT_SECONDS):
                async with self._semaphore:
                    user = self._check_identity(await self._resolve_user(server_held_token))
        except DelegationDenied:
            raise SessionDenied("Verified Developer session required") from None
        except SessionDenied:
            raise
        except Exception:  # noqa: BLE001 - identity provider failure must fail closed
            raise SessionUnavailable("Identity verification unavailable") from None
        wall, monotonic = self._now()
        remaining = min(_MAX_SESSION_SECONDS, user.token_expires_at - wall)
        if remaining <= 0:
            raise SessionDenied("Session unavailable")
        session_ref = secrets.token_urlsafe(32)
        self._sessions[session_ref] = _Session(
            server_held_token, user.identity.key, user.token_expires_at,
            secrets.token_urlsafe(32), wall + remaining, monotonic + remaining,
        )
        return session_ref

    async def authorize(
        self, session_ref: str, fence: ResourceFence, connection_id: str,
    ) -> StreamDecision:
        """Create a fresh local decision after current group and owner checks."""
        return await self._issue(session_ref, fence, connection_id, previous=None)

    async def renew(self, session_ref: str, lease_id: str) -> StreamDecision:
        """Revalidate the same session and fence before an existing lease expires."""
        wall, monotonic = self._now()
        self._active(session_ref, wall, monotonic)
        if not _identifier(lease_id):
            raise SessionDenied("Lease unavailable")
        previous = self._leases.get(lease_id)
        if (
            previous is None or previous.session_ref != session_ref
            or wall >= previous.expires_at or monotonic >= previous.expires_monotonic
        ):
            if previous is not None and previous.session_ref == session_ref:
                self._invalidate(session_ref, "lease_expired")
            raise SessionDenied("Lease unavailable")
        return await self._issue(session_ref, previous.fence, previous.connection_id, previous)

    async def _verified_session(self, session_ref: str) -> tuple[_Session, VerifiedUserAccess]:
        """Refresh a server-held identity without exposing it through an IPC API."""
        wall, monotonic = self._now()
        session = self._active(session_ref, wall, monotonic)
        try:
            async with asyncio.timeout(_RESOLUTION_TIMEOUT_SECONDS):
                async with self._semaphore:
                    user = self._check_identity(await self._resolve_user(session.token))
        except asyncio.CancelledError:
            self._invalidate(session_ref, "authorization_cancelled")
            raise
        except (DelegationDenied, SessionDenied):
            self._invalidate(session_ref, "membership_denied")
            raise SessionDenied("Session authorization denied") from None
        except Exception:  # noqa: BLE001 - provider failure revokes the active session
            self._invalidate(session_ref, "authorization_unavailable")
            raise SessionUnavailable("Session authorization unavailable") from None
        wall, monotonic = self._now()
        if self._active(session_ref, wall, monotonic) is not session:
            raise SessionDenied("Session unavailable")
        if (
            user.identity.key != session.identity_key
            or user.token_expires_at != session.token_expires_at
        ):
            self._invalidate(session_ref, "identity_changed")
            raise SessionDenied("Session authorization denied")
        return session, user

    async def verify_session_info(self, session_ref: str) -> SessionInfo:
        """Return current verified session metadata to trusted in-process callers."""
        session, user = await self._verified_session(session_ref)
        return SessionInfo(user.identity.key, session.expires_at, session.expires_monotonic)

    def session_info(self, session_ref: str) -> SessionInfo:
        """Check local liveness without claiming to refresh group membership."""
        wall, monotonic = self._now()
        session = self._active(session_ref, wall, monotonic)
        return SessionInfo(session.identity_key, session.expires_at, session.expires_monotonic)

    def clock_snapshot(self) -> tuple[float, float]:
        """Use the authority's loop-bound, drift-checked clock for session consumers."""
        return self._now()

    def revocation_position(self) -> tuple[str, int]:
        """Return the local event baseline without subscribing or proving delivery."""
        self._now()
        if self._publishing is not None:
            raise SessionUnavailable("Revocation notification in progress")
        return self._epoch, self._sequence

    def assert_publishing_revocation(self, event: Revocation) -> None:
        """Accept only the authority's current synchronous notification."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            raise SessionUnavailable("Session authority unavailable") from None
        if (
            type(event) is not Revocation or not self._healthy
            or loop is not self._loop or self._publishing is not event
        ):
            raise SessionDenied("Revocation unavailable")

    def assert_current_decision(self, decision: StreamDecision) -> None:
        """Reject a superseded, expired or locally revoked decision without awaiting."""
        wall, monotonic = self._now()
        if type(decision) is not StreamDecision or self._leases.get(decision.lease_id) is not decision:
            raise SessionDenied("Lease unavailable")
        session = self._active(decision.session_ref, wall, monotonic)
        if (
            decision.authority_epoch != self._epoch
            or decision.session_epoch != session.session_epoch
            or wall >= decision.expires_at
            or monotonic >= decision.expires_monotonic
        ):
            raise SessionDenied("Lease unavailable")

    async def _issue(
        self, session_ref: str, fence: ResourceFence, connection_id: str,
        previous: StreamDecision | None,
    ) -> StreamDecision:
        """Check dependencies, then atomically bind the decision to current state."""
        if (
            type(fence) is not ResourceFence or not isinstance(connection_id, str)
            or not _OPAQUE_ID.fullmatch(connection_id)
        ):
            raise SessionDenied("Invalid resource binding")
        session, user = await self._verified_session(session_ref)
        try:
            async with asyncio.timeout(_RESOLUTION_TIMEOUT_SECONDS):
                async with self._semaphore:
                    resource = await self._get_resource(fence.environment_id)
        except asyncio.CancelledError:
            self._invalidate(session_ref, "authorization_cancelled")
            raise
        except Exception:  # noqa: BLE001 - provider failure revokes the active session
            self._invalidate(session_ref, "authorization_unavailable")
            raise SessionUnavailable("Session authorization unavailable") from None
        wall, monotonic = self._now()
        if self._active(session_ref, wall, monotonic) is not session:
            raise SessionDenied("Session unavailable")
        if (
            previous is not None and (
                self._leases.get(previous.lease_id) is not previous
                or wall >= previous.expires_at
                or monotonic >= previous.expires_monotonic
            )
        ):
            self._invalidate(session_ref, "lease_expired")
            raise SessionDenied("Lease unavailable")
        if type(resource) is not ResourceSnapshot or resource.fence != fence:
            self._invalidate(session_ref, "resource_changed")
            raise SessionDenied("Resource unavailable")
        try:
            permitted = may_manage_environment(
                user.identity, {"owner": resource.owner}, admin_group_id=self._admin_group_id,
            )
        except PortalAuthorizationError:
            self._invalidate(session_ref, "policy_invalid")
            raise SessionUnavailable("Session authorization unavailable") from None
        if not permitted:
            if previous is not None:
                self._invalidate(session_ref, "policy_denied")
            raise SessionDenied("Connection is not authorized")
        if previous is None and any(
            lease.connection_id == connection_id for lease in self._leases.values()
        ):
            raise SessionDenied("Connection is already registered")
        remaining = min(
            self._lease_seconds, session.expires_at - wall,
            session.expires_monotonic - monotonic,
        )
        if remaining <= 0:
            self._invalidate(session_ref, "session_expired")
            raise SessionDenied("Session unavailable")
        lease_id = previous.lease_id if previous else secrets.token_urlsafe(32)
        decision = StreamDecision(
            self._epoch, session.session_epoch, session_ref, lease_id,
            user.identity.actor, fence, connection_id, wall + remaining, monotonic + remaining,
        )
        self._leases[lease_id] = decision
        return decision

    def revoke_session(self, session_ref: str) -> None:
        """Revoke locally before invoking the trusted notification hook."""
        self._now()
        self._invalidate(session_ref, "logout")

    def expire_due(self) -> None:
        """Invalidate expired local state; consumers still enforce their own deadlines."""
        wall, monotonic = self._now()
        for session_ref, session in list(self._sessions.items()):
            if wall >= session.expires_at or monotonic >= session.expires_monotonic:
                self._invalidate(session_ref, "session_expired")
        for lease_id, lease in list(self._leases.items()):
            if wall >= lease.expires_at or monotonic >= lease.expires_monotonic:
                self._leases.pop(lease_id, None)
                self._sequence += 1
                self._publish(Revocation(
                    self._epoch, self._sequence, lease.session_ref, (lease_id,), "lease_expired",
                ))
