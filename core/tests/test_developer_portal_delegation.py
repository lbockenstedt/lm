"""Synthetic tests for the unwired server-side delegated identity boundary."""

import asyncio
import json
import time
from urllib.parse import parse_qs

from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import jwt
import pytest

from developer.portal.delegation import (
    DelegationBroker,
    DelegationConfig,
    DelegationDenied,
    DelegationUnavailable,
)
from developer.portal import delegation


TENANT = "10000000-0000-0000-0000-000000000001"
LM_APP = "10000000-0000-0000-0000-000000000002"
INTERACTIVE_APP = "10000000-0000-0000-0000-000000000003"
AB_APP = "10000000-0000-0000-0000-000000000004"
USER = "20000000-0000-0000-0000-000000000001"
DEV_GROUP = "30000000-0000-0000-0000-000000000001"
ADMIN_GROUP = "30000000-0000-0000-0000-000000000002"


@pytest.fixture(scope="module")
def signing_key():
    """Create an ephemeral test signing key and its public JWKS document."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    public.update({"kid": "synthetic-key", "use": "sig", "alg": "RS256"})
    return key, {"keys": [public]}


def _config(**overrides):
    """Construct explicit, independent synthetic LM and AB API settings."""
    settings = {
        "tenant_id": TENANT,
        "lm_client_id": LM_APP,
        "allowed_client_id": INTERACTIVE_APP,
        "lm_scope": "Portal.Access",
        "ab_client_id": AB_APP,
        "ab_application_id_uri": f"api://{AB_APP}",
        "ab_scope": "DeveloperEnvironment.Manage",
        "developer_group_id": DEV_GROUP,
        "admin_group_id": ADMIN_GROUP,
    }
    return DelegationConfig(**(settings | overrides))


def _token(key, **overrides):
    """Issue a synthetic LM-audience delegated token, never a real credential."""
    now = int(time.time())
    claims = {
        "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
        "aud": LM_APP,
        "tid": TENANT,
        "oid": USER,
        "azp": INTERACTIVE_APP,
        "scp": "Portal.Access",
        "ver": "2.0",
        "iat": now,
        "nbf": now - 1,
        "exp": now + 300,
    }
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "synthetic-key"})


class _IdentityServices:
    """In-memory HTTPS endpoints with no access to a real tenant."""

    def __init__(self, jwks):
        self.jwks = jwks
        self.metadata = {
            "issuer": f"https://login.microsoftonline.com/{TENANT}/v2.0",
            "jwks_uri": f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys",
        }
        self.groups = [DEV_GROUP]
        self.calls = []
        self.graph_status = 200
        self.token_status = 200
        self.token_body = {
            "access_token": "synthetic-ab-token",
            "token_type": "Bearer",
            "expires_in": 300,
        }

    def handle(self, request):
        """Return synthetic JWKS, current Graph membership and OBO responses."""
        self.calls.append(request)
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return _json_response(200, self.metadata)
        if request.url.path.endswith("/discovery/v2.0/keys"):
            return _json_response(200, self.jwks)
        if request.url.host == "graph.microsoft.com":
            return _json_response(self.graph_status, {"value": self.groups})
        if request.url.path.endswith("/oauth2/v2.0/token"):
            return _json_response(self.token_status, self.token_body)
        raise AssertionError(f"unexpected synthetic service path: {request.url.path}")

    def broker(self):
        """Provide server-only fake Graph and certificate assertion providers."""
        async def graph_token():
            return "synthetic-graph-token"

        async def client_assertion(endpoint):
            assert endpoint == f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
            return "synthetic-client-assertion"

        return DelegationBroker(
            _config(), graph_token_provider=graph_token,
            client_assertion_provider=client_assertion,
            transport=httpx.MockTransport(self.handle),
        )


def _json_response(status, payload):
    """Return a streamed test response like the network transport."""
    return httpx.Response(status, stream=httpx.ByteStream(json.dumps(payload).encode()))


@pytest.mark.parametrize("encoding", ["identity", "gzip"])
def test_identity_response_stream_is_bounded_and_always_closed(encoding):
    """Oversized chunked and compressed responses are rejected without buffering."""
    class TrackedStream(httpx.AsyncByteStream):
        def __init__(self):
            self.reads = 0
            self.closed = False

        async def __aiter__(self):
            for _ in range(5):
                self.reads += 1
                yield b"x" * 100000

        async def aclose(self):
            self.closed = True

    stream = TrackedStream()

    async def exercise():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(
                    200, headers={"Content-Encoding": encoding}, stream=stream,
                )
            )
        ) as client:
            with pytest.raises(DelegationUnavailable):
                await delegation._request(client, "GET", "https://identity.example.test")

    asyncio.run(exercise())
    assert stream.closed
    assert stream.reads == (3 if encoding == "identity" else 0)


def test_verified_access_token_current_groups_and_certificate_obo(signing_key):
    """Only a verified user plus current Graph membership reaches OBO."""
    key, jwks = signing_key
    services = _IdentityServices(jwks)
    user_token = _token(key, groups=["untrusted-token-group"])
    result = asyncio.run(services.broker().exchange(user_token))
    assert result.identity.actor == f"{TENANT}:{USER}"
    assert result.identity.group_ids == frozenset({DEV_GROUP})
    assert result.access_token == "synthetic-ab-token"
    assert "synthetic-ab-token" not in repr(result)

    graph_call = services.calls[2]
    assert graph_call.url.path == f"/v1.0/users/{USER}/checkMemberGroups"
    assert json.loads(graph_call.content) == {"groupIds": [DEV_GROUP, ADMIN_GROUP]}
    token_call = services.calls[3]
    data = parse_qs(token_call.content.decode())
    assert data["assertion"] == [user_token]
    assert data["requested_token_use"] == ["on_behalf_of"]
    assert data["scope"] == [f"api://{AB_APP}/DeveloperEnvironment.Manage"]
    assert data["client_assertion"] == ["synthetic-client-assertion"]
    assert data["client_id"] == [LM_APP]


def test_user_resolution_returns_expiry_and_never_calls_obo(signing_key):
    """A fresh session decision can inspect token expiry without obtaining an AB token."""
    key, jwks = signing_key
    services = _IdentityServices(jwks)
    expiry = int(time.time()) + 300
    result = asyncio.run(services.broker().resolve_user_access(_token(key, exp=expiry)))
    assert result.identity.actor == f"{TENANT}:{USER}"
    assert result.identity.group_ids == frozenset({DEV_GROUP})
    assert result.token_expires_at == expiry
    assert not any(request.url.path.endswith("/token") for request in services.calls)


def test_user_resolution_rejects_token_that_expires_during_graph_check(signing_key, monkeypatch):
    """A token that expires during directory access cannot produce a fresh decision."""
    key, jwks = signing_key
    services = _IdentityServices(jwks)
    expiry = int(time.time()) + 300
    token = _token(key, exp=expiry)
    monkeypatch.setattr(delegation.time, "time", lambda: expiry)
    with pytest.raises(DelegationDenied, match="expired"):
        asyncio.run(services.broker().resolve_user_access(token))


@pytest.mark.parametrize("overrides", [
    {"aud": AB_APP},
    {"iss": "https://login.microsoftonline.com/other/v2.0"},
    {"tid": "10000000-0000-0000-0000-000000000099"},
    {"oid": "user@example.test"},
    {"azp": AB_APP},
    {"scp": "Portal.Access.More"},
    {"scp": None},
    {"ver": "1.0"},
    {"exp": 1},
    {"exp": "4102444800"},
    {"nbf": 4102444800},
])
def test_wrong_or_invalid_access_token_claims_never_reach_graph_or_obo(signing_key, overrides):
    """ID-token-shaped and wrong-audience, stale or unauthorized claims fail closed."""
    key, jwks = signing_key
    services = _IdentityServices(jwks)
    with pytest.raises(DelegationDenied):
        asyncio.run(services.broker().exchange(_token(key, **overrides)))
    assert len(services.calls) == 2
    assert services.calls[1].url.path.endswith("/keys")


def test_bad_signature_and_unknown_signing_key_fail_closed(signing_key):
    """A signed token must match the pinned tenant's current signing key."""
    key, jwks = signing_key
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    services = _IdentityServices(jwks)
    with pytest.raises(DelegationDenied):
        asyncio.run(services.broker().exchange(_token(other_key)))
    assert len(services.calls) == 2
    services.jwks = {"keys": []}
    with pytest.raises(DelegationUnavailable):
        asyncio.run(services.broker().exchange(_token(key)))


def test_wrong_discovery_metadata_or_key_issuer_is_rejected(signing_key):
    """Only keys authorized by the configured tenant's v2 metadata are used."""
    key, jwks = signing_key
    services = _IdentityServices(jwks)
    services.metadata["jwks_uri"] = "https://example.test/keys"
    with pytest.raises(DelegationUnavailable):
        asyncio.run(services.broker().exchange(_token(key)))
    assert len(services.calls) == 1
    services.metadata["jwks_uri"] = f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys"
    services.jwks = {"keys": [jwks["keys"][0] | {"issuer": "https://example.test/v2.0"}]}
    with pytest.raises(DelegationDenied):
        asyncio.run(services.broker().exchange(_token(key)))


def test_live_membership_is_checked_for_every_exchange(signing_key):
    """Revocation takes effect even if the signed token still claims membership."""
    key, jwks = signing_key
    services = _IdentityServices(jwks)
    token = _token(key, groups=[DEV_GROUP, ADMIN_GROUP])
    broker = services.broker()
    assert asyncio.run(broker.exchange(token)).identity.group_ids == frozenset({DEV_GROUP})
    services.groups = []
    with pytest.raises(DelegationDenied):
        asyncio.run(broker.exchange(token))
    assert sum(request.url.host == "graph.microsoft.com" for request in services.calls) == 2
    assert sum(request.url.path.endswith("/token") for request in services.calls) == 1


@pytest.mark.parametrize("groups", [None, ["not-a-guid"], [USER]])
def test_malformed_or_unexpected_graph_membership_fails_closed(signing_key, groups):
    """Partial, malformed or unexpected membership is never interpreted as authorization."""
    key, jwks = signing_key
    services = _IdentityServices(jwks)
    services.groups = groups
    with pytest.raises(DelegationUnavailable):
        asyncio.run(services.broker().exchange(_token(key)))
    assert not any(request.url.path.endswith("/token") for request in services.calls)


@pytest.mark.parametrize("failing_service", ["graph", "token"])
def test_identity_service_outages_are_explicit_and_do_not_leak_secrets(signing_key, failing_service):
    """Outages fail closed without returning token endpoint bodies or credentials."""
    key, jwks = signing_key
    services = _IdentityServices(jwks)
    if failing_service == "graph":
        services.graph_status = 503
    else:
        services.token_status = 503
        services.token_body = {"error": "synthetic-secret-in-response"}
    with pytest.raises(DelegationUnavailable) as error:
        asyncio.run(services.broker().exchange(_token(key)))
    assert "synthetic" not in str(error.value)


@pytest.mark.parametrize("token_body", [
    {"access_token": "synthetic", "token_type": None, "expires_in": 300},
    {"access_token": "", "token_type": "Bearer", "expires_in": 300},
    {"access_token": "synthetic", "token_type": "Bearer", "expires_in": True},
    {"access_token": "synthetic", "token_type": "Bearer", "expires_in": 0},
])
def test_bad_obo_responses_are_unavailable(signing_key, token_body):
    """Malformed OBO responses cannot produce a success-shaped token."""
    key, jwks = signing_key
    services = _IdentityServices(jwks)
    services.token_body = token_body
    with pytest.raises(DelegationUnavailable):
        asyncio.run(services.broker().exchange(_token(key)))


@pytest.mark.parametrize("provider", ["graph", "assertion"])
def test_provider_exceptions_do_not_expose_secrets(signing_key, provider):
    """Credential-provider exceptions are sanitized at the boundary."""
    key, jwks = signing_key
    services = _IdentityServices(jwks)

    async def broken(*args):
        raise RuntimeError("synthetic-secret-in-provider")

    broker = services.broker()
    if provider == "graph":
        broker._graph_token_provider = broken
    else:
        broker._client_assertion_provider = broken
    with pytest.raises(DelegationUnavailable) as error:
        asyncio.run(broker.exchange(_token(key)))
    assert "synthetic" not in str(error.value)


def test_configuration_rejects_shared_audience_and_invalid_scope():
    """ID-token and API audiences cannot be conflated across LM and AB."""
    with pytest.raises(ValueError):
        _config(ab_client_id=LM_APP)
    with pytest.raises(ValueError):
        _config(ab_scope="bad scope")
    with pytest.raises(ValueError):
        _config(ab_application_id_uri="https://user:secret@example.test/app")
