"""Unmounted browser-session lifecycle for a trusted portal host.

This is not an OAuth callback, route, refresh-token client, or stream revocation
channel. The host must authenticate confidential browser transport and an
authorization-code/PKCE exchange before passing a server-held LM token here.
All methods run on the authority's single event loop.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import hashlib
import hmac
import math
import re
import secrets
from urllib.parse import urlsplit

from .delegation import _is_token
from .session_authority import SessionAuthority, SessionDenied, SessionUnavailable


_SECRET = re.compile(r"[A-Za-z0-9_-]{43}")
_MAX_BROWSER_SESSIONS = 1024
_MAX_PER_IDENTITY = 8
_MAX_LIFETIME = 3600.0
_COOKIE_NAME = "__Host-dev_portal_session"


class BrowserDenied(Exception):
    """The browser credential or request proof is invalid or expired."""


class BrowserUnavailable(Exception):
    """A trusted session dependency or the browser registry is unavailable."""


@dataclass(frozen=True, slots=True)
class BrowserCredentials:
    """Browser secrets returned only to the trusted HTTPS response adapter."""

    cookie: str = field(repr=False)
    csrf: str = field(repr=False)

    def __post_init__(self) -> None:
        """Reject malformed values before they can enter response headers."""
        if (
            not isinstance(self.cookie, str) or not _SECRET.fullmatch(self.cookie)
            or not isinstance(self.csrf, str) or not _SECRET.fullmatch(self.csrf)
            or self.cookie == self.csrf
        ):
            raise ValueError("invalid browser credentials")

    def cookie_header(self) -> str:
        """Create a host-only session cookie without a persistent expiry."""
        return f"{_COOKIE_NAME}={self.cookie}; Path=/; Secure; HttpOnly; SameSite=Strict"


@dataclass(frozen=True, slots=True)
class BrowserAccess:
    """Trusted in-process handle; never return it in a browser response."""

    session_ref: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class _Record:
    """Digests and a server-only authority reference for one browser session."""

    session_ref: str = field(repr=False)
    identity_key: tuple[str, str] = field(repr=False)
    csrf_digest: bytes = field(repr=False)
    expires_at: float
    expires_monotonic: float
    hard_expires_at: float
    hard_expires_monotonic: float
    refresh_token: str | None = field(default=None, repr=False)
    refresh_id: str | None = field(default=None, repr=False)


def _origin(origin: object) -> str:
    """Require one exact, configured HTTPS origin with no URL path or credentials."""
    if not isinstance(origin, str) or not origin.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in origin):
        raise ValueError("invalid browser origin")
    try:
        parsed = urlsplit(origin)
        port = parsed.port
    except ValueError:
        raise ValueError("invalid browser origin") from None
    if (
        parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
        or parsed.password is not None or parsed.path or parsed.query or parsed.fragment
        or any(char in origin for char in "\\?#")
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ValueError("invalid browser origin")
    return origin


def _digest(value: str) -> bytes:
    """Digest a high-entropy browser secret without retaining its raw value."""
    return hashlib.sha256(value.encode("ascii")).digest()


class BrowserSessions:
    """Own ephemeral browser bearers; the authority owns identity and LM tokens."""

    def __init__(self, *, authority: SessionAuthority, origin: str, max_lifetime: float) -> None:
        """Require a trusted authority, exact HTTPS origin, and bounded lifetime."""
        if (
            type(authority) is not SessionAuthority
            or isinstance(max_lifetime, bool)
            or not isinstance(max_lifetime, (int, float))
            or not math.isfinite(max_lifetime)
            or not 0 < max_lifetime <= _MAX_LIFETIME
        ):
            raise ValueError("invalid browser session configuration")
        self._authority = authority
        self._origin = _origin(origin)
        self._lifetime = float(max_lifetime)
        self._records: dict[bytes, _Record] = {}

    def _now(self) -> tuple[float, float]:
        """Use the authority's fail-closed loop and clock for every state access."""
        try:
            return self._authority.clock_snapshot()
        except SessionUnavailable:
            self._records.clear()
            raise BrowserUnavailable("Browser sessions unavailable") from None

    def _lookup(self, cookie: object, origin: object, csrf: object, mutation: bool) -> tuple[bytes, _Record]:
        """Check exact origin and CSRF before returning a server-owned mapping."""
        self._now()
        if (
            not isinstance(origin, str) or not origin.isascii() or origin != self._origin
            or not isinstance(cookie, str) or not _SECRET.fullmatch(cookie)
            or (mutation and (not isinstance(csrf, str) or not _SECRET.fullmatch(csrf)))
        ):
            raise BrowserDenied("Browser session unavailable")
        key = _digest(cookie)
        record = self._records.get(key)
        if record is None or (mutation and not hmac.compare_digest(_digest(csrf), record.csrf_digest)):
            raise BrowserDenied("Browser session unavailable")
        wall, monotonic = self._now()
        if wall >= record.expires_at or monotonic >= record.expires_monotonic:
            self._remove(key, record)
            raise BrowserDenied("Browser session unavailable")
        return key, record

    def _remove(self, key: bytes, record: _Record) -> None:
        """Remove browser access before revoking the corresponding authority session."""
        if self._records.get(key) is not record:
            return
        del self._records[key]
        try:
            self._authority.revoke_session(record.session_ref)
        except SessionUnavailable:
            self._records.clear()
            raise BrowserUnavailable("Browser sessions unavailable") from None

    async def _verified(self, key: bytes, record: _Record):
        """Revalidate current group membership and reject late results."""
        try:
            info = await self._authority.verify_session_info(record.session_ref)
        except SessionDenied:
            if self._records.get(key) is record:
                self._records.pop(key)
            raise BrowserDenied("Browser session unavailable") from None
        except SessionUnavailable:
            if not self._authority.healthy:
                self._records.clear()
            elif self._records.get(key) is record:
                self._records.pop(key)
            raise BrowserUnavailable("Browser sessions unavailable") from None
        wall, monotonic = self._now()
        if (
            self._records.get(key) is not record or info.identity_key != record.identity_key
            or wall >= record.expires_at or monotonic >= record.expires_monotonic
        ):
            if self._records.get(key) is record:
                self._remove(key, record)
            raise BrowserDenied("Browser session unavailable")
        return info

    def expire_due(self) -> None:
        """Remove expired browser mappings and revoke their authority sessions."""
        wall, monotonic = self._now()
        for key, record in list(self._records.items()):
            if wall >= record.expires_at or monotonic >= record.expires_monotonic:
                self._remove(key, record)
                continue
            try:
                self._authority.session_info(record.session_ref)
            except SessionDenied:
                self._records.pop(key, None)
            except SessionUnavailable:
                self._records.clear()
                raise BrowserUnavailable("Browser sessions unavailable") from None

    def _credentials(self) -> tuple[BrowserCredentials, bytes, bytes]:
        """Mint independent browser and CSRF values without storing either."""
        cookie, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        key = _digest(cookie)
        if key in self._records or cookie == csrf:
            raise BrowserUnavailable("Browser sessions unavailable")
        return BrowserCredentials(cookie, csrf), key, _digest(csrf)

    async def create(self, server_held_lm_token: str) -> BrowserCredentials:
        """Create a browser session after a separately authenticated code exchange."""
        return await self._create(server_held_lm_token, None, None)

    async def create_bound(
        self, server_held_lm_token: str, expected_identity: tuple[str, str],
        server_held_refresh_token: str,
    ) -> BrowserCredentials:
        """Bind verified OAuth identity and an in-memory refresh token to a session."""
        if (
            type(expected_identity) is not tuple or len(expected_identity) != 2
            or not all(isinstance(value, str) for value in expected_identity)
            or not _is_token(server_held_refresh_token)
        ):
            raise BrowserDenied("Browser session unavailable")
        return await self._create(server_held_lm_token, expected_identity, server_held_refresh_token)

    async def _create(
        self, server_held_lm_token: str, expected_identity: tuple[str, str] | None,
        refresh_token: str | None,
    ) -> BrowserCredentials:
        """Create a bounded mapping only after verifying the authority identity."""
        self.expire_due()
        if len(self._records) >= _MAX_BROWSER_SESSIONS:
            raise BrowserUnavailable("Browser sessions unavailable")
        new_ref = None
        published = False
        try:
            new_ref = await self._authority.open_session(server_held_lm_token)
            info = await self._authority.verify_session_info(new_ref)
            wall, monotonic = self._now()
            if expected_identity is not None and info.identity_key != expected_identity:
                raise BrowserDenied("Browser session unavailable")
            if (
                len(self._records) >= _MAX_BROWSER_SESSIONS
                or sum(r.identity_key == info.identity_key for r in self._records.values()) >= _MAX_PER_IDENTITY
            ):
                raise BrowserUnavailable("Browser sessions unavailable")
            credentials, key, csrf_digest = self._credentials()
            hard_wall, hard_mono = wall + self._lifetime, monotonic + self._lifetime
            record = _Record(
                new_ref, info.identity_key, csrf_digest,
                min(info.expires_at, hard_wall), min(info.expires_monotonic, hard_mono),
                hard_wall, hard_mono, refresh_token,
            )
            if wall >= record.expires_at or monotonic >= record.expires_monotonic:
                raise BrowserDenied("Browser session unavailable")
            self._records[key] = record
            published = True
            return credentials
        except SessionDenied:
            raise BrowserDenied("Browser session unavailable") from None
        except SessionUnavailable:
            if not self._authority.healthy:
                self._records.clear()
            raise BrowserUnavailable("Browser sessions unavailable") from None
        finally:
            if new_ref is not None and not published:
                try:
                    self._authority.revoke_session(new_ref)
                except SessionUnavailable:
                    self._records.clear()
                    raise BrowserUnavailable("Browser sessions unavailable") from None

    async def authenticate(
        self, cookie: str, origin: str, *, csrf: str = "", mutation: bool = False,
    ) -> BrowserAccess:
        """Revalidate a browser credential and current Entra Developer membership."""
        if type(mutation) is not bool:
            raise BrowserDenied("Browser session unavailable")
        key, record = self._lookup(cookie, origin, csrf, mutation)
        await self._verified(key, record)
        return BrowserAccess(record.session_ref)

    async def refresh(
        self, cookie: str, origin: str, csrf: str, server_held_lm_token: str,
        *, _refresh_id: str | None = None, _replacement_refresh_token: str | None = None,
    ) -> BrowserCredentials:
        """Rotate after trusted reauthentication; this does not perform OAuth refresh."""
        key, record = self._lookup(cookie, origin, csrf, True)
        if (
            (record.refresh_id is not None and (
                _refresh_id != record.refresh_id or not _is_token(_replacement_refresh_token)
            ))
            or (record.refresh_id is None and (
                _refresh_id is not None or _replacement_refresh_token is not None
            ))
        ):
            raise BrowserDenied("Browser session unavailable")
        await self._verified(key, record)
        new_ref = None
        published = False
        try:
            new_ref = await self._authority.open_session(server_held_lm_token)
            info = await self._authority.verify_session_info(new_ref)
            await self._verified(key, record)
            wall, monotonic = self._now()
            if (
                info.identity_key != record.identity_key
                or self._authority.session_info(new_ref) != info
            ):
                raise BrowserDenied("Browser session unavailable")
            credentials, new_key, csrf_digest = self._credentials()
            new_record = _Record(
                new_ref, info.identity_key, csrf_digest,
                min(info.expires_at, record.hard_expires_at),
                min(info.expires_monotonic, record.hard_expires_monotonic),
                record.hard_expires_at, record.hard_expires_monotonic,
                _replacement_refresh_token,
            )
            if wall >= new_record.expires_at or monotonic >= new_record.expires_monotonic:
                raise BrowserDenied("Browser session unavailable")
            del self._records[key]
            self._records[new_key] = new_record
            try:
                self._authority.revoke_session(record.session_ref)
            except SessionUnavailable:
                self._records.clear()
                raise BrowserUnavailable("Browser sessions unavailable") from None
            published = True
            return credentials
        except SessionDenied:
            raise BrowserDenied("Browser session unavailable") from None
        except SessionUnavailable:
            if not self._authority.healthy:
                self._records.clear()
            raise BrowserUnavailable("Browser sessions unavailable") from None
        finally:
            if new_ref is not None and not published:
                try:
                    self._authority.revoke_session(new_ref)
                except SessionUnavailable:
                    self._records.clear()
                    raise BrowserUnavailable("Browser sessions unavailable") from None

    def logout(self, cookie: str, origin: str, csrf: str) -> None:
        """Invalidate the browser mapping and locally revoke existing leases."""
        key, record = self._lookup(cookie, origin, csrf, True)
        self._remove(key, record)

    async def _take_refresh(
        self, cookie: str, origin: str, csrf: str,
    ) -> tuple[str, str, tuple[str, str]]:
        """Atomically consume one stored refresh token before any provider call."""
        key, record = self._lookup(cookie, origin, csrf, True)
        await self._verified(key, record)
        if record.refresh_id is not None or not _is_token(record.refresh_token):
            raise BrowserDenied("Browser session unavailable")
        refresh_id = secrets.token_urlsafe(32)
        self._records[key] = replace(record, refresh_token=None, refresh_id=refresh_id)
        return record.refresh_token, refresh_id, record.identity_key

    def _abort_refresh(self, cookie: str, origin: str, csrf: str, refresh_id: str) -> None:
        """Revoke only the still-current ambiguous refresh attempt."""
        try:
            key, record = self._lookup(cookie, origin, csrf, True)
        except BrowserDenied:
            return
        if record.refresh_id == refresh_id:
            self._remove(key, record)
