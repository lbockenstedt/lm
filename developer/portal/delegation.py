"""Unwired, server-side Entra delegation boundary for the Developer portal.

The host must obtain the LM-audience user access token through its verified
authorization-code session. This module does not authenticate browser cookies
or accept an actor from a request, and it must not be used by branch runtimes.
The host supplies the existing LM certificate-assertion and Graph app-token
providers; neither credential nor token is persisted here.
"""

from __future__ import annotations

import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx
import jwt

from .authorization import (
    PortalAuthorizationError,
    VerifiedEntraIdentity,
    _guid,
    require_developer,
)

_SCOPE_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_MAX_TOKEN_LENGTH = 16384
_MAX_RESPONSE_BYTES = 262144


class DelegationDenied(Exception):
    """The supplied user identity or current membership is not authorized."""


class DelegationUnavailable(Exception):
    """A trusted identity or token service could not be evaluated."""


@dataclass(frozen=True, slots=True)
class DelegationConfig:
    """Operator-approved Entra API identities and exact delegated scope names."""

    tenant_id: str
    lm_client_id: str
    allowed_client_id: str
    lm_scope: str
    ab_client_id: str
    ab_application_id_uri: str
    ab_scope: str
    developer_group_id: str
    admin_group_id: str = ""

    def __post_init__(self) -> None:
        """Validate all security-sensitive configuration before any network call."""
        for field_name in (
            "tenant_id", "lm_client_id", "allowed_client_id",
            "ab_client_id", "developer_group_id",
        ):
            object.__setattr__(self, field_name, _guid(getattr(self, field_name), field_name))
        if self.admin_group_id:
            object.__setattr__(self, "admin_group_id", _guid(self.admin_group_id, "admin_group_id"))
        if self.lm_client_id == self.ab_client_id:
            raise ValueError("LM and AB must use distinct API audiences")
        for scope in (self.lm_scope, self.ab_scope):
            if not isinstance(scope, str) or not _SCOPE_RE.fullmatch(scope):
                raise ValueError("invalid delegated scope")
        uri = self.ab_application_id_uri
        if not isinstance(uri, str) or not uri or any(c.isspace() for c in uri):
            raise ValueError("invalid AB application ID URI")
        try:
            parsed = urlsplit(uri)
            port = parsed.port
        except ValueError as exc:
            raise ValueError("invalid AB application ID URI") from exc
        if (
            parsed.scheme not in ("api", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or port is not None
            or parsed.query
            or parsed.fragment
            or "\\" in uri
        ):
            raise ValueError("invalid AB application ID URI")


@dataclass(frozen=True, slots=True)
class DelegatedAccess:
    """Verified identity and AB token for the trusted server-side AB client only."""

    identity: VerifiedEntraIdentity
    access_token: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class VerifiedUserAccess:
    """Verified LM token identity and expiry; not a browser session or lease."""

    identity: VerifiedEntraIdentity
    token_expires_at: int


GraphTokenProvider = Callable[[], Awaitable[str]]
ClientAssertionProvider = Callable[[str], Awaitable[str]]


class DelegationBroker:
    """Validate LM user tokens, refresh group membership, and exchange for AB."""

    def __init__(
        self,
        config: DelegationConfig,
        *,
        graph_token_provider: GraphTokenProvider,
        client_assertion_provider: ClientAssertionProvider,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """Require server-owned credential providers; no auth path is enabled by default."""
        if not callable(graph_token_provider) or not callable(client_assertion_provider):
            raise TypeError("server-side credential providers are required")
        self._config = config
        self._graph_token_provider = graph_token_provider
        self._client_assertion_provider = client_assertion_provider
        self._transport = transport

    async def exchange(self, user_access_token: str) -> DelegatedAccess:
        """Authorize a server-held LM token and mint an independently checked AB token.

        This result is for a trusted server-side AB transport only. Do not send
        either token, the returned object, or credential providers to a browser,
        manager record, log, or branch runtime.
        """
        cfg = self._config
        endpoint = f"https://login.microsoftonline.com/{cfg.tenant_id}/oauth2/v2.0/token"
        async with httpx.AsyncClient(
            timeout=10.0, verify=True, trust_env=False, follow_redirects=False,
            transport=self._transport,
        ) as client:
            user = await self._resolve_user_access(client, user_access_token)
            try:
                client_assertion = await self._client_assertion_provider(endpoint)
            except Exception:  # noqa: BLE001 - provider errors may contain secrets
                raise DelegationUnavailable("Client authentication unavailable") from None
            if not _is_token(client_assertion):
                raise DelegationUnavailable("Client authentication unavailable")
            data = {
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "requested_token_use": "on_behalf_of",
                "client_id": cfg.lm_client_id,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": client_assertion,
                "assertion": user_access_token,
                "scope": f"{cfg.ab_application_id_uri.rstrip('/')}/{cfg.ab_scope}",
            }
            response = await _request(client, "POST", endpoint, data=data)
            payload = _json_object(response)
            access_token = payload.get("access_token")
            expires_in = payload.get("expires_in")
            token_type = payload.get("token_type")
            if (
                not isinstance(token_type, str) or token_type.lower() != "bearer"
                or not _is_token(access_token)
                or type(expires_in) is not int
                or expires_in <= 0
            ):
                raise DelegationUnavailable("Delegated token response invalid")
            # AB, as the resource, validates its own access token and authorization.
            return DelegatedAccess(identity=user.identity, access_token=access_token)

    async def resolve_user_access(self, user_access_token: str) -> VerifiedUserAccess:
        """Resolve a server-held LM token and fresh group membership without OBO.

        A caller must separately authenticate and revoke the browser session;
        this result is neither a stream authorization nor a revocable lease.
        """
        async with httpx.AsyncClient(
            timeout=10.0, verify=True, trust_env=False, follow_redirects=False,
            transport=self._transport,
        ) as client:
            return await self._resolve_user_access(client, user_access_token)

    async def _resolve_user_access(
        self, client: httpx.AsyncClient, user_access_token: str,
    ) -> VerifiedUserAccess:
        """Validate user identity and check Developer membership at this instant."""
        cfg = self._config
        claims = await self._verify_token(
            client, user_access_token, audience=cfg.lm_client_id,
            client_id=cfg.allowed_client_id, scope=cfg.lm_scope,
        )
        member_groups = await self._current_membership(client, claims["oid"])
        identity = VerifiedEntraIdentity(cfg.tenant_id, claims["oid"], member_groups)
        try:
            require_developer(
                identity, tenant_id=cfg.tenant_id,
                developer_group_id=cfg.developer_group_id,
            )
        except PortalAuthorizationError:
            raise DelegationDenied("Developer membership required") from None
        if claims["expires_at"] <= time.time():
            raise DelegationDenied("Delegated access token expired")
        return VerifiedUserAccess(identity=identity, token_expires_at=claims["expires_at"])

    async def _verify_token(
        self, client: httpx.AsyncClient, token: str, *, audience: str,
        client_id: str, scope: str,
    ) -> dict:
        """Verify an Entra v2 delegated access token, never an ID-token proxy."""
        cfg = self._config
        claims = await _verify_entra_jwt(
            client, token, tenant_id=cfg.tenant_id, audience=audience,
            required=["exp", "iat", "nbf", "iss", "aud", "tid", "oid", "azp", "scp", "ver"],
        )
        try:
            tenant = _guid(claims.get("tid"), "tenant id")
            oid = _guid(claims.get("oid"), "object id")
            azp = _guid(claims.get("azp"), "client id")
        except (PortalAuthorizationError, TypeError, ValueError):
            raise DelegationDenied("Invalid delegated access token") from None
        scopes = claims.get("scp")
        expires_at = claims.get("exp")
        if (
            tenant != cfg.tenant_id or azp != client_id or claims.get("ver") != "2.0"
            or not isinstance(scopes, str) or scope not in scopes.split()
            or type(expires_at) is not int
        ):
            raise DelegationDenied("Invalid delegated access token")
        return {"oid": oid, "expires_at": expires_at}

    async def _current_membership(self, client: httpx.AsyncClient, oid: str) -> frozenset[str]:
        """Check configured group memberships in Graph for every operation."""
        cfg = self._config
        try:
            graph_token = await self._graph_token_provider()
        except Exception:  # noqa: BLE001 - provider errors may contain secrets
            raise DelegationUnavailable("Directory authorization unavailable") from None
        if not _is_token(graph_token):
            raise DelegationUnavailable("Directory authorization unavailable")
        requested = [cfg.developer_group_id]
        if cfg.admin_group_id and cfg.admin_group_id not in requested:
            requested.append(cfg.admin_group_id)
        url = f"https://graph.microsoft.com/v1.0/users/{oid}/checkMemberGroups"
        response = await _request(
            client, "POST", url, headers={"Authorization": f"Bearer {graph_token}"},
            json={"groupIds": requested},
        )
        values = _json_object(response).get("value")
        if not isinstance(values, list):
            raise DelegationUnavailable("Directory authorization unavailable")
        try:
            groups = frozenset(_guid(value, "group id") for value in values)
        except PortalAuthorizationError:
            raise DelegationUnavailable("Directory authorization unavailable") from None
        if not groups.issubset(requested):
            raise DelegationUnavailable("Directory authorization unavailable")
        return groups


def _is_token(value: object) -> bool:
    """Bound secret inputs and exclude whitespace before use in HTTP."""
    return (
        isinstance(value, str) and 0 < len(value) <= _MAX_TOKEN_LENGTH
        and all(33 <= ord(char) <= 126 for char in value)
    )


async def _verify_entra_jwt(
    client: httpx.AsyncClient, token: str, *, tenant_id: str, audience: str,
    required: list[str],
) -> dict:
    """Verify one Entra v2 token with the fixed tenant metadata and signing key."""
    if not _is_token(token):
        raise DelegationDenied("Invalid identity token")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        raise DelegationDenied("Invalid identity token") from None
    kid = header.get("kid")
    if header.get("alg") != "RS256" or not isinstance(kid, str) or not 1 <= len(kid) <= 256:
        raise DelegationDenied("Invalid identity token")
    issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
    keys_url = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
    metadata = _json_object(await _request(client, "GET", f"{issuer}/.well-known/openid-configuration"))
    if metadata.get("issuer") != issuer or metadata.get("jwks_uri") != keys_url:
        raise DelegationUnavailable("Identity service metadata invalid")
    jwks = _json_object(await _request(client, "GET", keys_url)).get("keys")
    if not isinstance(jwks, list) or not jwks:
        raise DelegationUnavailable("Signing keys unavailable")
    matches = [
        key for key in jwks if isinstance(key, dict) and key.get("kid") == kid
        and key.get("kty") == "RSA" and key.get("use", "sig") == "sig"
        and key.get("alg", "RS256") == "RS256"
        and key.get("issuer", issuer) in (
            issuer, "https://login.microsoftonline.com/{tenantid}/v2.0",
        )
    ]
    if len(matches) != 1:
        raise DelegationDenied("Invalid identity token")
    try:
        key = jwt.PyJWK.from_dict(matches[0], algorithm="RS256").key
        return jwt.decode(
            token, key=key, algorithms=["RS256"], audience=audience, issuer=issuer,
            options={"require": required, "strict_aud": True},
        )
    except (jwt.PyJWTError, TypeError, ValueError, OverflowError):
        raise DelegationDenied("Invalid identity token") from None


async def _request(client: httpx.AsyncClient, method: str, url: str, **kwargs) -> httpx.Response:
    """Make one bounded HTTPS call without revealing upstream responses or tokens."""
    headers = dict(kwargs.pop("headers", {}))
    headers["Accept-Encoding"] = "identity"
    try:
        async with client.stream(method, url, headers=headers, **kwargs) as response:
            if (
                response.status_code != 200
                or response.headers.get("content-encoding", "identity").lower() != "identity"
            ):
                raise DelegationUnavailable("Identity service unavailable")
            content = bytearray()
            async for chunk in response.aiter_raw():
                if len(content) + len(chunk) > _MAX_RESPONSE_BYTES:
                    raise DelegationUnavailable("Identity service unavailable")
                content.extend(chunk)
            return httpx.Response(response.status_code, content=bytes(content))
    except httpx.HTTPError:
        raise DelegationUnavailable("Identity service unavailable") from None


def _json_object(response: httpx.Response) -> dict:
    """Reject malformed identity-provider responses rather than assuming success."""
    try:
        payload = response.json()
    except (ValueError, UnicodeDecodeError):
        raise DelegationUnavailable("Identity service response invalid") from None
    if not isinstance(payload, dict):
        raise DelegationUnavailable("Identity service response invalid")
    return payload
