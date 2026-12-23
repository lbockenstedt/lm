"""Unmounted Entra authorization-code and refresh lifecycle.

The host must supply confidential HTTPS transport, enforce callback parameter
uniqueness and rate limits, and install no routes until end-to-end review. State,
browser sessions and refresh tokens are process-local and are lost on restart.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import secrets
from urllib.parse import urlencode, urlsplit

import httpx

from .authorization import PortalAuthorizationError, _guid
from .browser_sessions import (
    BrowserCredentials,
    BrowserDenied,
    BrowserSessions,
    BrowserUnavailable,
    _digest,
    _origin,
    _SECRET,
)
from .delegation import (
    DelegationBroker,
    DelegationConfig,
    DelegationDenied,
    DelegationUnavailable,
    _is_token,
    _MAX_RESPONSE_BYTES,
    _verify_entra_jwt,
)
from .session_authority import SessionAuthority, SessionUnavailable


_MAX_TRANSACTIONS = 256
_TRANSACTION_TTL = 300.0
_COOKIE = "__Host-dev_portal_oidc"


class OAuthDenied(Exception):
    """The login or refresh transaction is invalid or no longer authorized."""


class OAuthUnavailable(Exception):
    """A trusted identity dependency could not complete the transaction."""


@dataclass(frozen=True, slots=True)
class OAuthConfig:
    """Fixed portal client, callback and LM resource; never derived from Host."""

    delegation: DelegationConfig
    origin: str
    redirect_uri: str
    lm_application_id_uri: str

    def __post_init__(self) -> None:
        """Validate exact endpoints and keep portal and resource apps distinct."""
        if type(self.delegation) is not DelegationConfig:
            raise ValueError("invalid OAuth configuration")
        _origin(self.origin)
        if (
            not isinstance(self.redirect_uri, str) or not self.redirect_uri.isascii()
            or not isinstance(self.lm_application_id_uri, str)
            or not self.lm_application_id_uri.isascii()
            or not 1 <= len(self.lm_application_id_uri) <= 2048
        ):
            raise ValueError("invalid redirect URI")
        try:
            redirect = urlsplit(self.redirect_uri)
            resource = urlsplit(self.lm_application_id_uri)
            redirect_port, resource_port = redirect.port, resource.port
        except (ValueError, TypeError):
            raise ValueError("invalid OAuth configuration") from None
        if (
            f"{redirect.scheme}://{redirect.netloc}" != self.origin
            or not redirect.path.startswith("/") or redirect.path == "/"
            or redirect.query or redirect.fragment or "?" in self.redirect_uri
            or "#" in self.redirect_uri or "\\" in self.redirect_uri
            or any(ord(char) <= 32 or ord(char) == 127 for char in self.redirect_uri)
            or (redirect_port is not None and not 1 <= redirect_port <= 65535)
            or resource.scheme not in ("api", "https") or not resource.hostname
            or resource.username is not None or resource.password is not None
            or resource_port is not None or resource.query or resource.fragment
            or any(char.isspace() or char in "\\?#" for char in self.lm_application_id_uri)
            or self.delegation.allowed_client_id in (
                self.delegation.lm_client_id, self.delegation.ab_client_id,
            )
        ):
            raise ValueError("invalid OAuth configuration")

    @property
    def scope(self) -> str:
        """Request the exact LM API scope and a server-held refresh token."""
        return (
            "openid profile offline_access "
            f"{self.lm_application_id_uri.rstrip('/')}/{self.delegation.lm_scope}"
        )


@dataclass(frozen=True, slots=True)
class LoginStart:
    """Sensitive redirect and browser-binding cookie for the trusted host only."""

    authorization_url: str = field(repr=False)
    cookie: str = field(repr=False)

    def cookie_header(self) -> str:
        """Allow the configured top-level Entra callback to carry the cookie."""
        if not isinstance(self.cookie, str) or not _SECRET.fullmatch(self.cookie):
            raise ValueError("invalid transaction cookie")
        return f"{_COOKIE}={self.cookie}; Path=/; Secure; HttpOnly; SameSite=Lax"

    @staticmethod
    def clear_cookie_header() -> str:
        """Clear the callback cookie using the same host-only security attributes."""
        return f"{_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"


@dataclass(slots=True)
class _Transaction:
    """One bounded, browser-bound authorization-code exchange."""

    state_digest: bytes = field(repr=False)
    nonce: str = field(repr=False)
    verifier: str = field(repr=False)
    expires_at: float
    expires_monotonic: float
    consumed: bool = False


def _b64(value: bytes) -> str:
    """Return unpadded URL-safe encoding for an OAuth digest."""
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _object(pairs):
    """Reject duplicate provider response keys."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _token_payload(response: httpx.Response, *, require_id: bool) -> tuple[str | None, str, str]:
    """Accept only bounded bearer tokens and an explicit refresh replacement."""
    try:
        data = json.loads(
            response.content, object_pairs_hook=_object,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
    except (ValueError, UnicodeError, RecursionError):
        raise OAuthUnavailable("Identity service response invalid") from None
    if not isinstance(data, dict):
        raise OAuthUnavailable("Identity service response invalid")
    id_token, access_token, refresh_token = data.get("id_token"), data.get("access_token"), data.get("refresh_token")
    if (
        (require_id and not _is_token(id_token))
        or (id_token is not None and not _is_token(id_token))
        or not _is_token(access_token) or not _is_token(refresh_token)
        or not isinstance(data.get("token_type"), str)
        or data["token_type"].lower() != "bearer"
        or type(data.get("expires_in")) is not int or data["expires_in"] <= 0
    ):
        raise OAuthUnavailable("Identity service response invalid")
    return id_token, access_token, refresh_token


async def _token_request(client: httpx.AsyncClient, endpoint: str, payload: dict) -> httpx.Response:
    """Bound token responses and distinguish terminal reauthentication failures."""
    try:
        async with client.stream(
            "POST", endpoint, data=payload, headers={"Accept-Encoding": "identity"},
        ) as response:
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                raise OAuthUnavailable("Identity service unavailable")
            content = bytearray()
            async for chunk in response.aiter_raw():
                if len(content) + len(chunk) > _MAX_RESPONSE_BYTES:
                    raise OAuthUnavailable("Identity service unavailable")
                content.extend(chunk)
            if response.status_code != 200:
                try:
                    error = json.loads(bytes(content), object_pairs_hook=_object)
                except (ValueError, UnicodeError, RecursionError):
                    error = None
                if (
                    response.status_code == 400 and isinstance(error, dict)
                    and isinstance(error.get("error"), str) and error["error"] in {
                        "invalid_grant", "interaction_required", "login_required", "consent_required",
                    }
                ):
                    raise OAuthDenied("Reauthentication required")
                raise OAuthUnavailable("Identity service unavailable")
            return httpx.Response(response.status_code, content=bytes(content))
    except httpx.HTTPError:
        raise OAuthUnavailable("Identity service unavailable") from None


class OAuthSessions:
    """Own one-process login transactions and browser-bound refresh operations."""

    def __init__(
        self, *, config: OAuthConfig, authority: SessionAuthority,
        broker: DelegationBroker, client_assertion_provider,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """Require trusted identity dependencies; no network route is installed."""
        if (
            type(config) is not OAuthConfig or type(authority) is not SessionAuthority
            or type(broker) is not DelegationBroker or broker._config != config.delegation
            or not callable(client_assertion_provider)
        ):
            raise ValueError("invalid OAuth dependencies")
        self._config = config
        self._authority = authority
        self._broker = broker
        self._assertion = client_assertion_provider
        self._transport = transport
        self._browsers = BrowserSessions(authority=authority, origin=config.origin, max_lifetime=3600)
        self._transactions: dict[bytes, _Transaction] = {}

    def _now(self) -> tuple[float, float]:
        """Use the authority's loop-bound, drift-checked clock."""
        try:
            return self._authority.clock_snapshot()
        except SessionUnavailable:
            self._transactions.clear()
            raise OAuthUnavailable("Identity service unavailable") from None

    def expire_due(self) -> None:
        """Discard expired transactions and revoke expired local browser sessions."""
        wall, monotonic = self._now()
        for key, transaction in list(self._transactions.items()):
            if wall >= transaction.expires_at or monotonic >= transaction.expires_monotonic:
                self._transactions.pop(key)
        try:
            self._browsers.expire_due()
        except BrowserUnavailable:
            self._transactions.clear()
            raise OAuthUnavailable("Identity service unavailable") from None

    def begin(self) -> LoginStart:
        """Create a one-use authorization request before doing any network work."""
        self.expire_due()
        if len(self._transactions) >= _MAX_TRANSACTIONS:
            raise OAuthUnavailable("Identity service unavailable")
        cookie, state, nonce, verifier = (
            secrets.token_urlsafe(32), secrets.token_urlsafe(32),
            secrets.token_urlsafe(32), secrets.token_urlsafe(64),
        )
        key = _digest(cookie)
        if key in self._transactions or len({cookie, state, nonce}) != 3:
            raise OAuthUnavailable("Identity service unavailable")
        wall, monotonic = self._now()
        self._transactions[key] = _Transaction(
            _digest(state), nonce, verifier,
            wall + _TRANSACTION_TTL, monotonic + _TRANSACTION_TTL,
        )
        cfg = self._config
        params = {
            "client_id": cfg.delegation.allowed_client_id, "response_type": "code",
            "redirect_uri": cfg.redirect_uri, "response_mode": "query", "scope": cfg.scope,
            "state": state, "nonce": nonce, "code_challenge": _b64(hashlib.sha256(verifier.encode()).digest()),
            "code_challenge_method": "S256",
        }
        endpoint = f"https://login.microsoftonline.com/{cfg.delegation.tenant_id}/oauth2/v2.0/authorize"
        return LoginStart(f"{endpoint}?{urlencode(params)}", cookie)

    def _current(self, key: bytes, transaction: _Transaction) -> None:
        """Reject expired, cancelled or superseded transactions after any await."""
        wall, monotonic = self._now()
        if (
            self._transactions.get(key) is not transaction
            or wall >= transaction.expires_at or monotonic >= transaction.expires_monotonic
        ):
            raise OAuthDenied("Login unavailable")

    def cancel(self, cookie: str) -> None:
        """Cancel a transaction, including one whose provider exchange is running."""
        self._now()
        if not isinstance(cookie, str) or not _SECRET.fullmatch(cookie):
            raise OAuthDenied("Login unavailable")
        self._transactions.pop(_digest(cookie), None)

    async def _post(self, data: dict) -> tuple[str | None, str, str]:
        """Send one certificate-authenticated token request without retry."""
        cfg = self._config
        endpoint = f"https://login.microsoftonline.com/{cfg.delegation.tenant_id}/oauth2/v2.0/token"
        try:
            async with asyncio.timeout(20):
                try:
                    assertion = await self._assertion(endpoint)
                except Exception:
                    raise OAuthUnavailable("Identity service unavailable") from None
                if not _is_token(assertion):
                    raise OAuthUnavailable("Identity service unavailable")
                payload = {
                    **data, "client_id": cfg.delegation.allowed_client_id, "scope": cfg.scope,
                    "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    "client_assertion": assertion,
                }
                async with httpx.AsyncClient(
                    timeout=10.0, verify=True, trust_env=False, follow_redirects=False,
                    transport=self._transport,
                ) as client:
                    response = await _token_request(client, endpoint, payload)
                return _token_payload(response, require_id=data["grant_type"] == "authorization_code")
        except asyncio.CancelledError:
            raise
        except (DelegationUnavailable, TimeoutError):
            raise OAuthUnavailable("Identity service unavailable") from None
        except OAuthUnavailable:
            raise

    async def _verify_id(self, token: str, nonce: str, access_token: str) -> tuple[str, str]:
        """Bind the ID token and optional at_hash to this code exchange."""
        cfg = self._config.delegation
        async with httpx.AsyncClient(
            timeout=10.0, verify=True, trust_env=False, follow_redirects=False,
            transport=self._transport,
        ) as client:
            claims = await _verify_entra_jwt(
                client, token, tenant_id=cfg.tenant_id, audience=cfg.allowed_client_id,
                required=["exp", "iat", "iss", "aud", "tid", "oid", "nonce", "ver"],
            )
        try:
            tenant, actor = _guid(claims.get("tid"), "tenant"), _guid(claims.get("oid"), "actor")
            azp = claims.get("azp")
            if azp is not None:
                azp = _guid(azp, "client")
        except PortalAuthorizationError:
            raise OAuthDenied("Login unavailable") from None
        at_hash = claims.get("at_hash")
        expected_hash = _b64(hashlib.sha256(access_token.encode("ascii")).digest()[:16])
        if (
            tenant != cfg.tenant_id or claims.get("ver") != "2.0"
            or not isinstance(claims.get("nonce"), str) or not claims["nonce"].isascii()
            or not hmac.compare_digest(claims["nonce"], nonce)
            or type(claims.get("exp")) is not int
            or (azp is not None and azp != cfg.allowed_client_id)
            or (at_hash is not None and (
                not isinstance(at_hash, str) or not at_hash.isascii()
                or not hmac.compare_digest(at_hash, expected_hash)
            ))
        ):
            raise OAuthDenied("Login unavailable")
        return tenant, actor

    async def callback(self, cookie: str, state: str, code: str) -> BrowserCredentials:
        """Consume one bound transaction, verify both identities and mint a browser session."""
        self.expire_due()
        if (
            not isinstance(cookie, str) or not _SECRET.fullmatch(cookie)
            or not isinstance(state, str) or not _SECRET.fullmatch(state)
            or not _is_token(code)
        ):
            raise OAuthDenied("Login unavailable")
        key = _digest(cookie)
        transaction = self._transactions.get(key)
        if (
            transaction is None or transaction.consumed
            or not hmac.compare_digest(transaction.state_digest, _digest(state))
        ):
            raise OAuthDenied("Login unavailable")
        self._current(key, transaction)
        transaction.consumed = True
        credentials = None
        published = False
        try:
            id_token, access_token, refresh_token = await self._post({
                "grant_type": "authorization_code", "code": code,
                "redirect_uri": self._config.redirect_uri, "code_verifier": transaction.verifier,
            })
            self._current(key, transaction)
            if id_token is None:
                raise OAuthUnavailable("Identity service response invalid")
            identity = await self._verify_id(id_token, transaction.nonce, access_token)
            self._current(key, transaction)
            access = await self._broker.resolve_user_access(access_token)
            self._current(key, transaction)
            if access.identity.key != identity:
                raise OAuthDenied("Login unavailable")
            credentials = await self._browsers.create_bound(access_token, identity, refresh_token)
            self._current(key, transaction)
            published = True
            return credentials
        except (DelegationDenied, BrowserDenied):
            raise OAuthDenied("Login unavailable") from None
        except (DelegationUnavailable, BrowserUnavailable):
            raise OAuthUnavailable("Identity service unavailable") from None
        finally:
            if self._transactions.get(key) is transaction:
                self._transactions.pop(key)
            if credentials is not None and not published:
                self._browsers.logout(credentials.cookie, self._config.origin, credentials.csrf)

    async def authenticate(self, cookie: str, origin: str, *, csrf: str = "", mutation: bool = False):
        """Return a trusted in-process handle, never a browser response payload."""
        try:
            return await self._browsers.authenticate(cookie, origin, csrf=csrf, mutation=mutation)
        except BrowserDenied:
            raise OAuthDenied("Login unavailable") from None
        except BrowserUnavailable:
            raise OAuthUnavailable("Identity service unavailable") from None

    async def refresh(self, cookie: str, origin: str, csrf: str) -> BrowserCredentials:
        """Redeem a server-only refresh token once, then rotate the browser session."""
        try:
            token, refresh_id, identity = await self._browsers._take_refresh(cookie, origin, csrf)
        except BrowserDenied:
            raise OAuthDenied("Login unavailable") from None
        except BrowserUnavailable:
            raise OAuthUnavailable("Identity service unavailable") from None
        completed = False
        try:
            _, access_token, replacement = await self._post({
                "grant_type": "refresh_token", "refresh_token": token,
            })
            access = await self._broker.resolve_user_access(access_token)
            if access.identity.key != identity:
                raise OAuthDenied("Login unavailable")
            credentials = await self._browsers.refresh(
                cookie, origin, csrf, access_token, _refresh_id=refresh_id,
                _replacement_refresh_token=replacement,
            )
            completed = True
            return credentials
        except (DelegationDenied, BrowserDenied):
            raise OAuthDenied("Login unavailable") from None
        except (DelegationUnavailable, BrowserUnavailable):
            raise OAuthUnavailable("Identity service unavailable") from None
        finally:
            if not completed:
                self._browsers._abort_refresh(cookie, origin, csrf, refresh_id)

    def logout(self, cookie: str, origin: str, csrf: str) -> None:
        """Delete the local refresh token and revoke the local browser session."""
        self._browsers.logout(cookie, origin, csrf)
