"""Unmounted portal-only gate for an owner-bound AB dev-head read.

The host must authenticate every manager IPC call and map its server-held
browser session to the opaque session reference. Providers and the AB adapter
must run inside the trusted portal process; this module exposes no route.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Protocol

from .authorization import VerifiedEntraIdentity
from .session_authority import SessionAuthority, SessionDenied, SessionUnavailable

_OPAQUE_ID = re.compile(r"[0-9a-f]{32}")
_REPOSITORY = re.compile(r"[a-z0-9][a-z0-9-]{0,38}/[a-z0-9_.-]{1,100}")
_SHA = re.compile(r"[0-9a-f]{40}")
_MANAGER_TIMEOUT_SECONDS = 10.0


class HeadUnavailable(Exception):
    """The owner-bound read cannot safely be completed."""


@dataclass(frozen=True, slots=True)
class HeadSnapshot:
    """Authoritative manager snapshot and trusted, configured repository."""

    environment_id: str
    generation: int
    observation_version: int
    desired: str
    owner: str
    mode: str
    branch: str
    base_branch: str
    repository: str
    branch_creation: object


@dataclass(frozen=True, slots=True)
class HeadResult:
    """Nonsecret result bound to the manager snapshot and verified actor."""

    environment_id: str
    generation: int
    observation_version: int
    repository: str
    branch: str
    actor: str
    sha: str


class ABHeadClient(Protocol):
    """The unmounted portal-side adapter keeps both bearer tokens private."""

    async def dev_head(
        self, lm_token: str, repository: str,
    ) -> tuple[VerifiedEntraIdentity, str]:
        """Return the AB-verified actor and dev head for this token."""


def _valid_snapshot(snapshot: object, environment_id: str, actor: str) -> bool:
    """Require the manager's unchanged owner-bound, new-branch request."""
    return (
        type(snapshot) is HeadSnapshot
        and snapshot.environment_id == environment_id
        and type(snapshot.generation) is int and 1 <= snapshot.generation <= 2**31 - 1
        and type(snapshot.observation_version) is int and snapshot.observation_version >= 0
        and snapshot.desired == "running"
        and snapshot.owner == actor
        and snapshot.mode == "new"
        and isinstance(snapshot.branch, str) and 0 < len(snapshot.branch) <= 255
        and not any(ord(char) < 32 or ord(char) == 127 for char in snapshot.branch)
        and snapshot.base_branch == "dev"
        and isinstance(snapshot.repository, str) and len(snapshot.repository) <= 201
        and _REPOSITORY.fullmatch(snapshot.repository) is not None
        and snapshot.branch_creation is None
    )


class ABHeadGate:
    """Revalidate a trusted session and manager snapshot around a read-only call."""

    def __init__(
        self,
        *,
        sessions: SessionAuthority,
        get_snapshot: Callable[[str], Awaitable[HeadSnapshot | None]],
        ab: ABHeadClient,
    ) -> None:
        """Require private integration dependencies; no permissive defaults exist."""
        if type(sessions) is not SessionAuthority or not callable(get_snapshot) or not callable(getattr(ab, "dev_head", None)):
            raise ValueError("trusted portal and manager dependencies are required")
        self._sessions = sessions
        self._get_snapshot = get_snapshot
        self._ab = ab

    async def _snapshot(self, environment_id: str) -> HeadSnapshot | None:
        """Bound manager reads and suppress untrusted provider error details."""
        try:
            async with asyncio.timeout(_MANAGER_TIMEOUT_SECONDS):
                return await self._get_snapshot(environment_id)
        except Exception:  # noqa: BLE001 - provider errors cannot expose manager details
            raise HeadUnavailable("Manager snapshot unavailable") from None

    async def dev_head(self, session_ref: str, environment_id: str) -> HeadResult:
        """Read dev head only for the current owner and unchanged manager intent."""
        if not isinstance(environment_id, str) or not _OPAQUE_ID.fullmatch(environment_id):
            raise HeadUnavailable("Environment unavailable")
        try:
            session, user = await self._sessions._verified_session(session_ref)
            snapshot = await self._snapshot(environment_id)
            if not _valid_snapshot(snapshot, environment_id, user.identity.actor):
                raise HeadUnavailable("Environment unavailable")
            wall, monotonic = self._sessions._now()
            if self._sessions._active(session_ref, wall, monotonic) is not session:
                raise HeadUnavailable("Session unavailable")
            try:
                actor, sha = await self._ab.dev_head(session.token, snapshot.repository)
            except Exception:  # noqa: BLE001 - adapter errors cannot expose tokens
                raise HeadUnavailable("AB head unavailable") from None
            current_session, current_user = await self._sessions._verified_session(session_ref)
            current_snapshot = await self._snapshot(environment_id)
            wall, monotonic = self._sessions._now()
            if (
                current_session is not session
                or self._sessions._active(session_ref, wall, monotonic) is not session
                or current_user.identity.key != user.identity.key
                or type(actor) is not VerifiedEntraIdentity
                or actor.key != user.identity.key
                or type(current_snapshot) is not HeadSnapshot
                or current_snapshot != snapshot
                or not isinstance(sha, str) or not _SHA.fullmatch(sha)
            ):
                raise HeadUnavailable("AB head unavailable")
            return HeadResult(
                environment_id, snapshot.generation, snapshot.observation_version,
                snapshot.repository, snapshot.branch, user.identity.actor, sha,
            )
        except (SessionDenied, SessionUnavailable):
            raise HeadUnavailable("Session unavailable") from None
