"""Synthetic, fully offline Entra callback and refresh integration tests."""

import asyncio
import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import jwt
import pytest

from developer.portal.ab_head_gate import ABHeadGate, HeadSnapshot, HeadUnavailable
from developer.portal.authorization import VerifiedEntraIdentity
from developer.portal.delegation import DelegationBroker, DelegationConfig
from developer.portal.oauth import OAuthConfig, OAuthDenied, OAuthSessions, OAuthUnavailable
from developer.portal.session_authority import SessionAuthority


TENANT = "10000000-0000-0000-0000-000000000001"
LM_APP = "10000000-0000-0000-0000-000000000002"
PORTAL_APP = "10000000-0000-0000-0000-000000000003"
AB_APP = "10000000-0000-0000-0000-000000000004"
USER = "20000000-0000-0000-0000-000000000001"
OTHER = "20000000-0000-0000-0000-000000000002"
GROUP = "30000000-0000-0000-0000-000000000001"
ORIGIN = "https://developer.example"


def response(status, payload):
    """Provide an unconsumed stream matching a real HTTP response."""
    data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return httpx.Response(status, stream=httpx.ByteStream(data))


@pytest.fixture(scope="module")
def signing_key():
    """Create an ephemeral key; no real identity provider is contacted."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class IdentityProvider:
    """Synthetic token endpoint, JWKS and current membership service."""

    def __init__(self, signing_key):
        self.key = signing_key
        self.now = int(time.time())
        self.wall = float(self.now)
        self.monotonic = 100.0
        self.nonce = ""
        self.id_user = USER
        self.access_user = USER
        self.access_audience = LM_APP
        self.access_expiry = self.now + 600
        self.id_nonce = None
        self.id_overrides = {}
        self.at_hash = "valid"
        self.groups = [GROUP]
        self.failure = False
        self.error_code = None
        self.duplicate = False
        self.block_grant = None
        self.started = None
        self.release = None
        self.posts = []
        self.events = []

    def access_token(self):
        claims = {
            "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
            "aud": self.access_audience, "tid": TENANT, "oid": self.access_user,
            "azp": PORTAL_APP, "scp": "Portal.Access", "ver": "2.0",
            "iat": self.now, "nbf": self.now - 1, "exp": self.access_expiry,
        }
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "synthetic"})

    def id_token(self, access):
        digest = base64.urlsafe_b64encode(hashlib.sha256(access.encode()).digest()[:16]).rstrip(b"=").decode()
        claims = {
            "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
            "aud": PORTAL_APP, "tid": TENANT, "oid": self.id_user,
            "nonce": self.nonce if self.id_nonce is None else self.id_nonce,
            "ver": "2.0", "iat": self.now, "exp": self.now + 600,
        }
        if self.at_hash is not None:
            claims["at_hash"] = digest if self.at_hash == "valid" else "wrong"
        claims.update(self.id_overrides)
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "synthetic"})

    async def handle(self, request):
        path = request.url.path
        issuer = f"https://login.microsoftonline.com/{TENANT}/v2.0"
        if path.endswith("/.well-known/openid-configuration"):
            return response(200, {
                "issuer": issuer,
                "jwks_uri": f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys",
            })
        if path.endswith("/discovery/v2.0/keys"):
            jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
            jwk.update({"kid": "synthetic", "use": "sig", "alg": "RS256"})
            return response(200, {"keys": [jwk]})
        if request.url.host == "graph.microsoft.com":
            return response(200, {"value": self.groups})
        if path.endswith("/oauth2/v2.0/token"):
            data = parse_qs(request.content.decode())
            self.posts.append(data)
            grant = data["grant_type"][0]
            if self.block_grant == grant:
                self.started.set()
                await self.release.wait()
            if self.failure:
                return response(503, {"error": "synthetic-secret"})
            if self.error_code is not None:
                return response(400, {"error": self.error_code})
            if self.duplicate:
                return response(200, b'{"access_token":"a","access_token":"b"}')
            access = self.access_token()
            result = {
                "access_token": access, "refresh_token": f"synthetic-refresh-{len(self.posts)}",
                "token_type": "Bearer", "expires_in": 600,
            }
            if grant == "authorization_code":
                result["id_token"] = self.id_token(access)
            return response(200, result)
        raise AssertionError(f"unexpected synthetic path: {path}")

    def make(self):
        cfg = DelegationConfig(
            tenant_id=TENANT, lm_client_id=LM_APP, allowed_client_id=PORTAL_APP,
            lm_scope="Portal.Access", ab_client_id=AB_APP,
            ab_application_id_uri=f"api://{AB_APP}", ab_scope="Developer.Manage",
            developer_group_id=GROUP,
        )
        transport = httpx.MockTransport(self.handle)

        async def graph_token():
            return "synthetic-graph-token"

        async def assertion(_):
            return "synthetic-client-assertion"

        broker = DelegationBroker(
            cfg, graph_token_provider=graph_token, client_assertion_provider=assertion,
            transport=transport,
        )

        async def resource(_):
            return None

        authority = SessionAuthority(
            resolve_user=broker.resolve_user_access, get_resource=resource,
            notify_revocation=self.events.append, tenant_id=TENANT,
            developer_group_id=GROUP, max_lease_seconds=20,
            clock=lambda: (self.wall, self.monotonic),
        )
        oauth = OAuthSessions(
            config=OAuthConfig(cfg, ORIGIN, f"{ORIGIN}/auth/callback", f"api://{LM_APP}"),
            authority=authority, broker=broker, client_assertion_provider=assertion,
            transport=transport,
        )
        return authority, oauth

    def start(self, oauth):
        start = oauth.begin()
        query = parse_qs(urlsplit(start.authorization_url).query)
        self.nonce = query["nonce"][0]
        return start, query


async def login(provider, oauth):
    start, query = provider.start(oauth)
    credential = await oauth.callback(start.cookie, query["state"][0], "synthetic-code")
    return start, query, credential


def test_refresh_during_head_read_revokes_old_session(signing_key):
    """A real prototype OAuth refresh invalidates an in-flight owner-bound read."""
    async def exercise():
        provider = IdentityProvider(signing_key)
        authority, oauth = provider.make()
        _, _, credentials = await login(provider, oauth)
        access = await oauth.authenticate(credentials.cookie, ORIGIN)
        env_id = "a" * 32
        snapshot = HeadSnapshot(
            env_id, 1, 0, "running", f"{TENANT}:{USER}", "new",
            "feature/name", "dev", "owner/repo", None,
        )

        async def get_snapshot(requested):
            assert requested == env_id
            return snapshot

        rotated = []

        class FakeAB:
            async def dev_head(self, _token, repository):
                assert repository == "owner/repo"
                rotated.append(await oauth.refresh(credentials.cookie, ORIGIN, credentials.csrf))
                return VerifiedEntraIdentity(TENANT, USER, frozenset({GROUP})), "b" * 40

        gate = ABHeadGate(sessions=authority, get_snapshot=get_snapshot, ab=FakeAB())
        with pytest.raises(HeadUnavailable):
            await gate.dev_head(access.session_ref, env_id)
        assert len(rotated) == 1
        assert (await oauth.authenticate(rotated[0].cookie, ORIGIN)).session_ref != access.session_ref

    asyncio.run(exercise())


def test_callback_binds_pkce_nonce_tokens_and_server_refresh(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        authority, oauth = provider.make()
        start, query, credential = await login(provider, oauth)
        post = provider.posts[0]
        verifier = post["code_verifier"][0]
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        assert query["code_challenge"] == [challenge]
        assert query["code_challenge_method"] == ["S256"]
        assert post["redirect_uri"] == [f"{ORIGIN}/auth/callback"]
        assert start.cookie_header().endswith("Path=/; Secure; HttpOnly; SameSite=Lax")
        assert start.clear_cookie_header().endswith("Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0")
        assert "synthetic" not in repr(credential) and "synthetic" not in repr(oauth._browsers._records)
        access = await oauth.authenticate(credential.cookie, ORIGIN)
        assert access.session_ref in authority._sessions
        with pytest.raises(OAuthDenied):
            await oauth.callback(start.cookie, query["state"][0], "synthetic-code")

    asyncio.run(exercise())


@pytest.mark.parametrize("change", ["nonce", "actor", "audience", "at_hash"])
def test_rejects_mismatched_identity_tokens_and_access_tokens(signing_key, change):
    async def exercise():
        provider = IdentityProvider(signing_key)
        authority, oauth = provider.make()
        if change == "nonce":
            provider.id_nonce = "wrong"
        elif change == "actor":
            provider.id_user = OTHER
        elif change == "audience":
            provider.access_audience = AB_APP
        else:
            provider.at_hash = "wrong"
        with pytest.raises(OAuthDenied):
            await login(provider, oauth)
        assert not authority._sessions and not oauth._browsers._records

    asyncio.run(exercise())


@pytest.mark.parametrize("overrides", [
    {"aud": AB_APP}, {"tid": OTHER}, {"oid": "not-a-guid"},
    {"iss": "https://login.microsoftonline.com/other/v2.0"}, {"ver": "1.0"},
    {"azp": AB_APP}, {"exp": 1}, {"nonce": "\u2603"},
])
def test_invalid_id_token_claims_never_create_session(signing_key, overrides):
    async def exercise():
        provider = IdentityProvider(signing_key)
        provider.id_overrides = overrides
        authority, oauth = provider.make()
        with pytest.raises(OAuthDenied):
            await login(provider, oauth)
        assert not authority._sessions and not oauth._browsers._records

    asyncio.run(exercise())


def test_optional_at_hash_and_distinct_browser_state(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        provider.at_hash = None
        _, oauth = provider.make()
        first, query = provider.start(oauth)
        second, _ = provider.start(oauth)
        with pytest.raises(OAuthDenied):
            await oauth.callback(second.cookie, query["state"][0], "synthetic-code")
        provider.nonce = query["nonce"][0]
        await oauth.callback(first.cookie, query["state"][0], "synthetic-code")

    asyncio.run(exercise())


def test_state_is_single_use_even_while_exchange_is_pending(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        _, oauth = provider.make()
        start, query = provider.start(oauth)
        provider.block_grant = "authorization_code"
        provider.started, provider.release = asyncio.Event(), asyncio.Event()
        pending = asyncio.create_task(oauth.callback(start.cookie, query["state"][0], "synthetic-code"))
        await provider.started.wait()
        with pytest.raises(OAuthDenied):
            await oauth.callback(start.cookie, query["state"][0], "synthetic-code")
        oauth.cancel(start.cookie)
        provider.release.set()
        with pytest.raises(OAuthDenied):
            await pending
        assert not oauth._browsers._records

    asyncio.run(exercise())


def test_cancelled_callback_never_reuses_state(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        authority, oauth = provider.make()
        start, query = provider.start(oauth)
        provider.block_grant = "authorization_code"
        provider.started, provider.release = asyncio.Event(), asyncio.Event()
        pending = asyncio.create_task(oauth.callback(start.cookie, query["state"][0], "synthetic-code"))
        await provider.started.wait()
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        with pytest.raises(OAuthDenied):
            await oauth.callback(start.cookie, query["state"][0], "synthetic-code")
        assert not authority._sessions and not oauth._browsers._records

    asyncio.run(exercise())


def test_cancel_after_session_creation_revokes_unpublished_session(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        authority, oauth = provider.make()
        start, query = provider.start(oauth)
        create = oauth._browsers.create_bound

        async def create_then_cancel(*args):
            credential = await create(*args)
            oauth.cancel(start.cookie)
            return credential

        oauth._browsers.create_bound = create_then_cancel
        with pytest.raises(OAuthDenied):
            await oauth.callback(start.cookie, query["state"][0], "synthetic-code")
        assert not authority._sessions and not oauth._browsers._records

    asyncio.run(exercise())


def test_transaction_expiry_and_provider_failures_are_not_retried(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        _, oauth = provider.make()
        start, query = provider.start(oauth)
        provider.wall += 301
        provider.monotonic += 301
        with pytest.raises(OAuthDenied):
            await oauth.callback(start.cookie, query["state"][0], "synthetic-code")
        assert not provider.posts
        start, query = provider.start(oauth)
        provider.failure = True
        with pytest.raises(OAuthUnavailable) as error:
            await oauth.callback(start.cookie, query["state"][0], "synthetic-code")
        assert "synthetic" not in str(error.value)
        with pytest.raises(OAuthDenied):
            await oauth.callback(start.cookie, query["state"][0], "synthetic-code")
        assert len(provider.posts) == 1

    asyncio.run(exercise())


def test_duplicate_provider_fields_are_rejected(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        _, oauth = provider.make()
        provider.duplicate = True
        with pytest.raises(OAuthUnavailable):
            await login(provider, oauth)
        assert not oauth._browsers._records

    asyncio.run(exercise())


def test_refresh_rotates_session_and_does_not_send_token_to_browser(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        authority, oauth = provider.make()
        _, _, old = await login(provider, oauth)
        old_access = await oauth.authenticate(old.cookie, ORIGIN)
        new = await oauth.refresh(old.cookie, ORIGIN, old.csrf)
        assert provider.posts[-1]["refresh_token"] == ["synthetic-refresh-1"]
        assert old_access.session_ref not in authority._sessions
        with pytest.raises(OAuthDenied):
            await oauth.authenticate(old.cookie, ORIGIN)
        await oauth.authenticate(new.cookie, ORIGIN)
        assert "synthetic-refresh" not in repr(new)
        oauth.logout(new.cookie, ORIGIN, new.csrf)
        assert not oauth._browsers._records and not authority._sessions

    asyncio.run(exercise())


def test_refresh_survives_old_access_expiry_but_not_absolute_lifetime(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        provider.access_expiry = provider.now + 120
        _, oauth = provider.make()
        _, _, old = await login(provider, oauth)
        provider.wall += 100
        provider.monotonic += 100
        provider.access_expiry = provider.now + 3600
        new = await oauth.refresh(old.cookie, ORIGIN, old.csrf)
        provider.wall += 30
        provider.monotonic += 30
        await oauth.authenticate(new.cookie, ORIGIN)
        provider.wall += 3470
        provider.monotonic += 3470
        with pytest.raises(OAuthDenied):
            await oauth.authenticate(new.cookie, ORIGIN)

    asyncio.run(exercise())


def test_lost_refresh_response_revokes_locally_and_never_retries(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        authority, oauth = provider.make()
        _, _, old = await login(provider, oauth)
        provider.failure = True
        with pytest.raises(OAuthUnavailable):
            await oauth.refresh(old.cookie, ORIGIN, old.csrf)
        with pytest.raises(OAuthDenied):
            await oauth.refresh(old.cookie, ORIGIN, old.csrf)
        assert len(provider.posts) == 2
        assert not authority._sessions and not oauth._browsers._records

    asyncio.run(exercise())


@pytest.mark.parametrize("error_code", ["invalid_grant", "interaction_required"])
def test_terminal_refresh_error_requires_reauthentication_without_retry(signing_key, error_code):
    async def exercise():
        provider = IdentityProvider(signing_key)
        authority, oauth = provider.make()
        _, _, old = await login(provider, oauth)
        provider.error_code = error_code
        with pytest.raises(OAuthDenied, match="Reauthentication"):
            await oauth.refresh(old.cookie, ORIGIN, old.csrf)
        with pytest.raises(OAuthDenied):
            await oauth.refresh(old.cookie, ORIGIN, old.csrf)
        assert len(provider.posts) == 2
        assert not authority._sessions and not oauth._browsers._records

    asyncio.run(exercise())


def test_refresh_actor_mismatch_revokes_session(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        authority, oauth = provider.make()
        _, _, old = await login(provider, oauth)
        provider.access_user = OTHER
        with pytest.raises(OAuthDenied):
            await oauth.refresh(old.cookie, ORIGIN, old.csrf)
        assert not authority._sessions and not oauth._browsers._records

    asyncio.run(exercise())


def test_concurrent_refresh_and_logout_cannot_resurrect_session(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        authority, oauth = provider.make()
        _, _, old = await login(provider, oauth)
        provider.block_grant = "refresh_token"
        provider.started, provider.release = asyncio.Event(), asyncio.Event()
        pending = asyncio.create_task(oauth.refresh(old.cookie, ORIGIN, old.csrf))
        await provider.started.wait()
        with pytest.raises(OAuthDenied):
            await oauth.refresh(old.cookie, ORIGIN, old.csrf)
        oauth.logout(old.cookie, ORIGIN, old.csrf)
        provider.release.set()
        with pytest.raises(OAuthDenied):
            await pending
        assert not authority._sessions and not oauth._browsers._records
        assert len(provider.posts) == 2

    asyncio.run(exercise())


def test_cancelled_refresh_discards_refresh_and_session(signing_key):
    async def exercise():
        provider = IdentityProvider(signing_key)
        authority, oauth = provider.make()
        _, _, old = await login(provider, oauth)
        provider.block_grant = "refresh_token"
        provider.started, provider.release = asyncio.Event(), asyncio.Event()
        pending = asyncio.create_task(oauth.refresh(old.cookie, ORIGIN, old.csrf))
        await provider.started.wait()
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        assert not authority._sessions and not oauth._browsers._records

    asyncio.run(exercise())
