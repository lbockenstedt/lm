"""OIDC (Azure Entra ID) login regressions.

Covers the pure helpers in ``security.oidc`` (cert client-assertion signing,
id-token verification + MFA hard-enforcement, state-cookie HMAC, provisioning +
re-sync with session invalidation, group→tenant mapping) and the callback flow
end-to-end through the real ``create_app`` stack with the Entra token endpoint
+ JWKS stubbed via ``httpx.MockTransport``.

Models the token-exchange stubbing on ``test_central_aruba_hub.py`` and the
auth-flow stand-in on ``test_auth_session_security.py``.
"""
import asyncio
import base64
import json
import os
import sys
import tempfile
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import api as api_mod
from access import groups_and_tenants_for_membership
import security.oidc as oidc


# ── test fixtures: RSA key pair + JWKS + signed id_token ────────────────────

@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def rsa_cert(rsa_key):
    """Self-signed cert PEM for rsa_key — build_client_assertion needs it to set
    the Entra x5t header."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    import datetime as _dt
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lm-hub-oidc-test")])
    now = _dt.datetime.now(_dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(rsa_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=5))
            .not_valid_after(now + _dt.timedelta(days=365))
            .sign(rsa_key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


def _write_keypair(tmp_path, rsa_key, rsa_cert):
    """Write key + cert to tmp_path, return (key_path, cert_path) as strings."""
    key_path = tmp_path / "client.key"
    key_path.write_bytes(rsa_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    cert_path = tmp_path / "client.crt"
    cert_path.write_bytes(rsa_cert)
    return str(key_path), str(cert_path)


@pytest.fixture(scope="module")
def jwks(rsa_key):
    pub = rsa_key.public_key().public_numbers()
    def _b64u(n):
        return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()
    return [{
        "kty": "RSA", "kid": "test-kid", "use": "sig", "alg": "RS256",
        "n": _b64u(pub.n), "e": _b64u(pub.e),
    }]


def _make_id_token(rsa_key, *, aud="cid", iss="https://login.microsoftonline.com/tid/v2.0",
                   nonce="nonce-xyz", amr=("mfa", "pwd"), groups=("g-noc",),
                   oid="user-oid-1", email="alice@example.com", name="Alice",
                   tid="tid", exp_delta=300, extra=None):
    now = int(time.time())
    payload = {
        "iss": iss, "aud": aud, "sub": oid, "oid": oid, "tid": tid,
        "nonce": nonce, "email": email, "name": name,
        "amr": list(amr), "groups": list(groups),
        "iat": now, "exp": now + exp_delta,
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, rsa_key, algorithm="RS256", headers={"kid": "test-kid"})


# ── fakes ────────────────────────────────────────────────────────────────────

class _KM:
    """Minimal key_manager stand-in (hub_secrets for the state-cookie HMAC)."""
    def __init__(self):
        self.hub_secrets = ["hub-secret-test"]


class _FakeState:
    def __init__(self, system_state=None):
        self.system_state = system_state or {}
        self.tenant_state = {"tenants": {"t-tenant-a": {"id": "t-tenant-a"},
                                          "t-tenant-b": {"id": "t-tenant-b"}}}
        # A REAL writable dir, not None: admin_ops.register (reached on the
        # callback happy path) derives its token path from data_dir, so None
        # raised "expected str, bytes or os.PathLike object, not NoneType" and
        # every _build-based test failed before its assertions.
        self.data_dir = tempfile.mkdtemp(prefix="lm-oidc-test-")

    def save_state(self):
        pass

    def _mark_dirty(self):  # parity with StateManager dirty-flag persistence
        pass

    async def save_state_now(self):
        self.save_state()

    def ensure_admin_lockout(self):
        return False

    def get_tenant(self, tid):
        return self.tenant_state.get("tenants", {}).get(tid)


class _FakeHub:
    def __init__(self, system_state=None):
        self.state = _FakeState(system_state)
        self.key_manager = _KM()
        self.simulations_store = type("_Store", (), {})()
        self.simulations_cache = {}
        self.active_connections = set()
        self.approved_modules = {}
        self.spoke_module_types = {}
        self._spokes_by_type = {}

    def get_spoke_by_type(self, t):
        return self._spokes_by_type.get(t)

    async def request_response(self, spoke_id, cmd, data, timeout=30.0):
        return {"payload": {"data": []}}


class _FakeRequest:
    """Minimal stand-in for a Starlette Request exposing the case-insensitive
    ``.headers`` and ``.url.scheme`` that _pick_redirect_uri reads."""
    def __init__(self, headers=None, scheme="https"):
        lower = {k.lower(): v for k, v in (headers or {}).items()}
        self.headers = type("_H", (), {"get": lambda _s, k, d=None: lower.get(k.lower(), d)})()
        self.url = type("_U", (), {"scheme": scheme})()


def _groups_state():
    """permission_groups: noc → tenant-a, certs → tenant-b + tenant-a."""
    return {
        "noc":   {"name": "NOC", "permissions": {"nw": True, "ipam": True},
                  "ldap_group": "g-noc", "tenants": ["t-tenant-a"]},
        "certs": {"name": "Certs", "permissions": {"le": True},
                  "ldap_group": "g-certs", "tenants": ["t-tenant-b", "t-tenant-a"]},
    }


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    api_mod._sessions.clear()
    oidc._discovery_cache.clear()
    for v in ("LM_TLS_CERT", "LM_TLS_KEY", "LM_CORS_ORIGINS", "LM_OIDC_STATE_SECRET",
              "LM_OIDC_TENANT_ID", "LM_OIDC_CLIENT_ID", "LM_OIDC_CLIENT_KEY",
              "LM_OIDC_ENABLED", "LM_FERNET_KEY"):
        monkeypatch.delenv(v, raising=False)
    # A VALID throwaway Fernet key, not a placeholder: create_app now builds the
    # at-rest Fernet eagerly from LM_FERNET_KEY, so a structurally-invalid value
    # ("z"*44 decodes to 24 bytes) makes create_app raise before any test logic
    # runs. Generated per test so no literal key is committed (secret scanners
    # flag structurally-valid keys); tests only round-trip within one run.
    from cryptography.fernet import Fernet as _Fernet
    monkeypatch.setenv("LM_FERNET_KEY", _Fernet.generate_key().decode())


def _build(system_state):
    hub = _FakeHub(system_state)
    app = api_mod.create_app(hub)
    return TestClient(app), hub


# ── pure helper unit tests ──────────────────────────────────────────────────

def test_state_cookie_round_trips(hub_none=None):
    hub = _FakeHub({"permission_groups": _groups_state()})
    cookie = oidc.sign_state_cookie(hub, "st", "nc", "cv")
    assert oidc.verify_state_cookie(hub, cookie) == ("st", "nc", "cv", "")


def test_state_cookie_round_trips_with_redirect_uri():
    hub = _FakeHub({})
    ruri = "https://local-proxy.example.com/auth/oidc/callback"
    cookie = oidc.sign_state_cookie(hub, "st", "nc", "cv", ruri)
    assert oidc.verify_state_cookie(hub, cookie) == ("st", "nc", "cv", ruri)


# ── dynamic per-proxy redirect_uri selection ────────────────────────────────

def test_parse_redirect_uris_dedups_and_includes_primary():
    got = oidc._parse_redirect_uris(
        "https://c/cb  https://a/cb",           # env (whitespace-delimited)
        ["https://b/cb", "https://a/cb"],        # stored (list, dup of env)
        "https://a/cb")                          # primary/default
    assert got == ["https://a/cb", "https://b/cb", "https://c/cb"]


def test_parse_redirect_uris_accepts_delimited_string():
    got = oidc._parse_redirect_uris(None, "https://b/cb, https://c/cb", "https://a/cb")
    assert got == ["https://a/cb", "https://b/cb", "https://c/cb"]


def test_authorize_url_uses_override_redirect():
    cfg = oidc.OidcConfig({"tenant_id": "t", "client_id": "c",
                           "redirect_uri": "https://hub/cb"})
    url = oidc.authorize_url(cfg, {}, "st", "nc", "chal",
                             redirect_uri="https://local-proxy/cb")
    assert "redirect_uri=https%3A%2F%2Flocal-proxy%2Fcb" in url
    # default is used when no override is passed
    url2 = oidc.authorize_url(cfg, {}, "st", "nc", "chal")
    assert "redirect_uri=https%3A%2F%2Fhub%2Fcb" in url2


def test_pick_redirect_uri_honors_forwarded_host_when_allowlisted():
    import routes.oidc as roidc
    cfg = oidc.OidcConfig({
        "tenant_id": "t", "client_id": "c",
        "redirect_uri": "https://hub.example.com/auth/oidc/callback",
        "redirect_uris": ["https://proxy.lan/auth/oidc/callback"],
    })
    req = _FakeRequest({"x-forwarded-host": "proxy.lan", "x-forwarded-proto": "https"})
    assert roidc._pick_redirect_uri(cfg, req) == "https://proxy.lan/auth/oidc/callback"


def test_pick_redirect_uri_falls_back_when_host_not_allowlisted():
    import routes.oidc as roidc
    cfg = oidc.OidcConfig({
        "tenant_id": "t", "client_id": "c",
        "redirect_uri": "https://hub.example.com/auth/oidc/callback",
        "redirect_uris": ["https://proxy.lan/auth/oidc/callback"],
    })
    # A spoofed / unregistered host must NOT be honored (open-redirect guard).
    req = _FakeRequest({"x-forwarded-host": "evil.example.com", "x-forwarded-proto": "https"})
    assert roidc._pick_redirect_uri(cfg, req) == "https://hub.example.com/auth/oidc/callback"


def test_state_cookie_rejects_tamper():
    hub = _FakeHub({})
    cookie = oidc.sign_state_cookie(hub, "st", "nc", "cv")
    # Flip the last HMAC nibble to a DIFFERENT value. The previous form,
    # cookie[:-2] + "00", was a no-op whenever the signature already ended in
    # "00" — the "tampered" cookie was then byte-identical to the valid one and
    # verified correctly, failing this test on ~0.4% (1/256) of CI runs.
    bad = cookie[:-1] + ("1" if cookie[-1] == "0" else "0")
    assert bad != cookie, "the tamper must actually change the cookie"
    assert oidc.verify_state_cookie(hub, bad) is None


def test_state_cookie_rejects_expired(monkeypatch):
    hub = _FakeHub({})
    cookie = oidc.sign_state_cookie(hub, "st", "nc", "cv")
    # Warp time past the TTL: re-sign with an old timestamp via direct build.
    old = int(time.time()) - (oidc._STATE_TTL_S + 60)
    payload = f"st:nc:cv:{old}"
    sig = __import__("hmac").new(
        oidc._state_secret(hub), payload.encode(), __import__("hashlib").sha256).hexdigest()
    assert oidc.verify_state_cookie(hub, f"{payload}.{sig}") is None


def test_state_cookie_accepts_rotation_history(monkeypatch):
    # A state cookie signed with the OLD secret verifies against the hub_secrets
    # history (rotation mid-round-trip).
    hub = _FakeHub({})
    hub.key_manager.hub_secrets = ["new-secret", "old-secret"]
    old_payload = f"st:nc:cv:{int(time.time())}"
    import hmac, hashlib
    sig = hmac.new(b"old-secret", old_payload.encode(), hashlib.sha256).hexdigest()
    assert oidc.verify_state_cookie(hub, f"{old_payload}.{sig}") == ("st", "nc", "cv", "")


def test_client_assertion_is_valid_rs256_jwt(rsa_key, rsa_cert, tmp_path):
    key_path, cert_path = _write_keypair(tmp_path, rsa_key, rsa_cert)
    cfg = oidc.OidcConfig({"tenant_id": "tid", "client_id": "cid",
                           "key_path": key_path, "cert_path": cert_path})
    tok_endpoint = "https://login.microsoftonline.com/tid/oauth2/v2.0/token"
    assertion = oidc.build_client_assertion(cfg, tok_endpoint)
    # Entra requires the cert thumbprint in the header.
    assert jwt.get_unverified_header(assertion).get("x5t") == \
        oidc.cert_thumbprint_x5t(rsa_cert)
    decoded = jwt.decode(assertion, rsa_key.public_key(), algorithms=["RS256"],
                          audience=tok_endpoint)
    assert decoded["iss"] == "cid" and decoded["sub"] == "cid"
    assert decoded["aud"] == tok_endpoint
    assert "exp" in decoded and "jti" in decoded


def test_verify_id_token_does_not_check_mfa(rsa_key, jwks):
    # MFA is enforced by Entra Conditional Access, not in-token — a token with no
    # mfa amr (or empty amr) is accepted; Entra having issued it means it let the
    # user through.
    cfg = oidc.OidcConfig({"tenant_id": "tid", "client_id": "cid", "key_path": "/k"})
    for amr in (["pwd"], [], ["mfa", "pwd"]):
        tok = _make_id_token(rsa_key, aud="cid", nonce="n1", amr=amr)
        assert oidc.verify_id_token(cfg, tok, "n1", jwks)["oid"] == "user-oid-1"


def test_verify_id_token_rejects_nonce_mismatch(rsa_key, jwks):
    cfg = oidc.OidcConfig({"tenant_id": "tid", "client_id": "cid", "key_path": "/k"})
    tok = _make_id_token(rsa_key, aud="cid", nonce="n1")
    with pytest.raises(oidc.OidcError, match="nonce"):
        oidc.verify_id_token(cfg, tok, "WRONG", jwks)


def test_verify_id_token_rejects_wrong_audience(rsa_key, jwks):
    cfg = oidc.OidcConfig({"tenant_id": "tid", "client_id": "cid", "key_path": "/k"})
    tok = _make_id_token(rsa_key, aud="someone-else", nonce="n1")
    with pytest.raises(oidc.OidcError):
        oidc.verify_id_token(cfg, tok, "n1", jwks)


def test_verify_id_token_rejects_wrong_issuer(rsa_key, jwks):
    cfg = oidc.OidcConfig({"tenant_id": "tid", "client_id": "cid", "key_path": "/k"})
    tok = _make_id_token(rsa_key, iss="https://login.microsoftonline.com/other/v2.0",
                        nonce="n1")
    with pytest.raises(oidc.OidcError):
        oidc.verify_id_token(cfg, tok, "n1", jwks)


def test_provision_auto_provisions_and_maps_tenants():
    hub = _FakeHub({"permission_groups": _groups_state()})
    rec = oidc.provision_or_sync_entra_user(
        hub, "user-oid-1", "alice@example.com", "Alice", ["g-noc"], "")
    assert rec["auth_type"] == "entra"
    assert rec["groups"] == ["noc"]
    assert rec["tenants"] == ["t-tenant-a"]
    assert "password_hash" not in rec
    assert hub.state.system_state["users"]["user-oid-1"] is rec


def test_provision_allowed_group_gate_refuses():
    hub = _FakeHub({"permission_groups": _groups_state()})
    with pytest.raises(oidc.OidcError, match="allowed group"):
        oidc.provision_or_sync_entra_user(
            hub, "user-oid-1", "a@x", "A", ["g-noc"], allowed_group="g-admins")


def test_provision_resync_invalidates_on_change():
    hub = _FakeHub({"permission_groups": _groups_state(), "users": {
        "user-oid-1": {"auth_type": "entra", "groups": ["noc"],
                       "tenants": ["t-tenant-a"], "permissions": {}}}})
    # Mint a live session for the user so invalidation has something to drop.
    api_mod._record_session(hub, {"user_id": "user-oid-1", "auth_type": "entra",
                                   "permissions": {}, "tenants": ["t-tenant-a"],
                                   "tenant_id": "t-tenant-a", "protected": False})
    assert any(s.get("user_id") == "user-oid-1" for s in api_mod._sessions.values())
    # Re-sync with a NEW group → tenant set changes → sessions invalidated.
    oidc.provision_or_sync_entra_user(
        hub, "user-oid-1", "alice@example.com", "Alice", ["g-noc", "g-certs"], "")
    rec = hub.state.system_state["users"]["user-oid-1"]
    assert set(rec["groups"]) == {"noc", "certs"}
    assert set(rec["tenants"]) == {"t-tenant-a", "t-tenant-b"}
    assert not any(s.get("user_id") == "user-oid-1" for s in api_mod._sessions.values())


def test_provision_resync_no_change_keeps_sessions():
    hub = _FakeHub({"permission_groups": _groups_state(), "users": {
        "user-oid-1": {"auth_type": "entra", "groups": ["noc"],
                       "tenants": ["t-tenant-a"], "permissions": {}}}})
    api_mod._record_session(hub, {"user_id": "user-oid-1", "auth_type": "entra",
                                   "permissions": {}, "tenants": ["t-tenant-a"],
                                   "tenant_id": "t-tenant-a", "protected": False})
    # Same groups/tenants → no change → sessions survive.
    oidc.provision_or_sync_entra_user(
        hub, "user-oid-1", "a@x", "A", ["g-noc"], "")
    assert any(s.get("user_id") == "user-oid-1" for s in api_mod._sessions.values())


@pytest.mark.asyncio
@pytest.mark.parametrize("change,fail_write", [(False, False), (True, False), (True, True)])
async def test_entra_resync_guard_revokes_only_changed_identity(
        tmp_path, monkeypatch, change, fail_write):
    """Revoke changed grants before updating them; preserve unchanged tokens."""
    import api_token_store
    import api_tokens

    hub = _FakeHub({"permission_groups": _groups_state(), "users": {
        "user-oid-1": {"auth_type": "entra", "groups": ["noc"],
                       "tenants": ["t-tenant-a"], "permissions": {}}}})
    hub.state.data_dir = str(tmp_path)
    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    member_of = ["g-noc", "g-certs"] if change else ["g-noc"]
    try:
        await api_tokens.start_durable(hub)
        token, _, _ = await api_tokens.issue_pair_durable(
            hub, lambda: ("user-oid-1", {"user_id": "user-oid-1"}))
        if fail_write:
            def reject_write(_path, _data):
                raise OSError("simulated disk failure")

            monkeypatch.setattr(api_token_store, "write_local", reject_write)

        async def sync():
            async with api_tokens.principal_change(
                    hub, targets=lambda: oidc.entra_sync_targets(
                        hub, "user-oid-1", member_of, "")):
                oidc.provision_or_sync_entra_user(
                    hub, "user-oid-1", "a@x", "A", member_of, "", _token_guarded=True)

        if fail_write:
            with pytest.raises(OSError):
                await sync()
            assert hub.state.system_state["users"]["user-oid-1"]["groups"] == ["noc"]
        else:
            await sync()
            await api_tokens.start_durable(hub)
            assert (api_tokens._hash(token) in api_tokens._access) is not change
    finally:
        api_tokens._access.clear()
        api_tokens._refresh.clear()


def test_build_user_data_drops_blank_tenant_grants():
    # A blank grant stored before the routes refused one names no tenant.
    hub = _FakeHub({"permission_groups": _groups_state(), "users": {
        "u": {"auth_type": "entra", "groups": [], "tenants": [" ", "t-a", ""],
              "permissions": {}}}})
    ud = oidc.build_user_data(hub, hub.state.system_state["users"]["u"], "u")
    assert (ud["tenants"], ud["tenant_id"]) == (["t-a"], "t-a")


def test_build_user_data_carries_perms_and_tenants():
    hub = _FakeHub({"permission_groups": _groups_state(), "users": {
        "user-oid-1": {"auth_type": "entra", "groups": ["noc", "certs"],
                       "tenants": ["t-tenant-a", "t-tenant-b"], "permissions": {}}}})
    rec = hub.state.system_state["users"]["user-oid-1"]
    ud = oidc.build_user_data(hub, rec, "user-oid-1")
    assert ud["auth_type"] == "entra"
    assert ud["protected"] is False
    assert ud["user_id"] == "user-oid-1"
    assert ud["tenant_id"] == "t-tenant-a"  # first tenant
    assert ud["permissions"].get("nw") and ud["permissions"].get("le")
    assert set(ud["tenants"]) == {"t-tenant-a", "t-tenant-b"}


# ── callback flow end-to-end (MockTransport for Entra) ──────────────────────

def _mount_oidc_config(hub, **kw):
    hub.state.system_state.setdefault("global_config", {})["oidc"] = {
        "enabled": True, "tenant_id": "tid", "client_id": "cid",
        "redirect_uri": "https://hub.example/auth/oidc/callback",
        "key_path": kw["key_path"], "cert_path": kw.get("cert_path", ""),
        "allowed_group": kw.get("allowed_group", ""),
        "require_mfa": kw.get("require_mfa", True),
    }


def _mock_transport(rsa_key, jwks, *, id_token_factory, access_token="at",
                    token_status=200, token_json=None):
    """MockTransport handling discovery + token endpoint + JWKS.

    ``id_token_factory`` is a callable returning the id_token string, invoked
    at token-endpoint time so the test can bake in the nonce captured from the
    login redirect (the route generates a random nonce). A mutable holder lets
    the test set the factory AFTER the login request. ``token_json`` overrides
    the token-endpoint body (e.g. an Entra AADSTS error) when non-None."""
    disc = {
        "issuer": "https://login.microsoftonline.com/tid/v2.0",
        "authorization_endpoint": "https://login.microsoftonline.com/tid/oauth2/v2.0/authorize",
        "token_endpoint": "https://login.microsoftonline.com/tid/oauth2/v2.0/token",
        "jwks_uri": "https://login.microsoftonline.com/tid/discovery/v2.0/keys",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if u.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json=disc)
        if u.endswith("/discovery/v2.0/keys"):
            return httpx.Response(200, json={"keys": jwks})
        if u.endswith("/oauth2/v2.0/token"):
            if token_json is not None:
                return httpx.Response(token_status, json=token_json)
            return httpx.Response(token_status, json={"id_token": id_token_factory(),
                                                       "access_token": access_token})
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def _parse_nonce_from_redirect(location: str) -> str:
    from urllib.parse import urlparse, parse_qs
    return parse_qs(urlparse(location).query)["nonce"][0]


def test_callback_happy_path_provisions_and_sets_cookie(rsa_key, rsa_cert, jwks, tmp_path, monkeypatch):
    key_path, cert_path = _write_keypair(tmp_path, rsa_key, rsa_cert)
    system_state = {"permission_groups": _groups_state()}
    client, hub = _build(system_state)
    _mount_oidc_config(hub, key_path=key_path, cert_path=cert_path)

    # Stub the module-level httpx clients the routes use to hit the MockTransport.
    holder = {"nonce": None}
    transport = _mock_transport(rsa_key, jwks,
        id_token_factory=lambda: _make_id_token(
            rsa_key, nonce=holder["nonce"], amr=["mfa"], groups=["g-noc"]))

    class _PatchedClient(httpx.AsyncClient):
        def __init__(self, *a, **k):
            k["transport"] = transport
            super().__init__(*a, **k)

    monkeypatch.setattr(oidc.httpx, "AsyncClient", _PatchedClient)

    # Simulate the browser round-trip: GET /auth/oidc/login captures the state
    # cookie + nonce, then GET /auth/oidc/callback replays it with ?code&state.
    r1 = client.get("/auth/oidc/login", follow_redirects=False)
    assert r1.status_code == 302
    assert "login.microsoftonline.com" in r1.headers["location"]
    state_cookie = r1.cookies.get("lm_oidc_state")
    assert state_cookie
    # Extract the state + nonce we signed so the callback query + id_token match.
    st, nonce, _cv, _ru = oidc.verify_state_cookie(hub, state_cookie)
    holder["nonce"] = _parse_nonce_from_redirect(r1.headers["location"])
    assert holder["nonce"] == nonce

    r2 = client.get("/auth/oidc/callback", params={"code": "ac", "state": st},
                    cookies={"lm_oidc_state": state_cookie}, follow_redirects=False)
    assert r2.status_code == 302, r2.text
    assert r2.headers["location"] == "/"
    sess_cookie = r2.cookies.get("lm_session")
    assert sess_cookie, "callback must set the lm_session cookie"
    # The user was auto-provisioned with the group-derived tenant.
    rec = hub.state.system_state["users"]["user-oid-1"]
    assert rec["auth_type"] == "entra" and rec["tenants"] == ["t-tenant-a"]
    # The session cookie authenticates.
    me = client.get("/auth/me", cookies={"lm_session": sess_cookie})
    assert me.status_code == 200
    body = me.json()
    assert body["user_id"] == "user-oid-1"
    assert body["auth_type"] == "entra"
    assert set(body["tenants"]) == {"t-tenant-a"}
    assert body["permissions"].get("nw")


def test_callback_succeeds_without_mfa_claim(rsa_key, rsa_cert, jwks, tmp_path, monkeypatch):
    # MFA is enforced by Entra CA, not in-token — a token with amr=["pwd"] (or
    # empty) must NOT be refused by the hub.
    key_path, cert_path = _write_keypair(tmp_path, rsa_key, rsa_cert)
    client, hub = _build({"permission_groups": _groups_state()})
    _mount_oidc_config(hub, key_path=key_path, cert_path=cert_path)
    holder = {"nonce": None}
    transport = _mock_transport(rsa_key, jwks,
        id_token_factory=lambda: _make_id_token(
            rsa_key, nonce=holder["nonce"], amr=["pwd"], groups=["g-noc"]))

    class _PatchedClient(httpx.AsyncClient):
        def __init__(self, *a, **k):
            k["transport"] = transport
            super().__init__(*a, **k)
    monkeypatch.setattr(oidc.httpx, "AsyncClient", _PatchedClient)

    r1 = client.get("/auth/oidc/login", follow_redirects=False)
    state_cookie = r1.cookies.get("lm_oidc_state")
    st, nonce, _cv, _ru = oidc.verify_state_cookie(hub, state_cookie)
    holder["nonce"] = nonce
    r2 = client.get("/auth/oidc/callback", params={"code": "ac", "state": st},
                    cookies={"lm_oidc_state": state_cookie}, follow_redirects=False)
    assert r2.status_code == 302, r2.text
    assert r2.cookies.get("lm_session")


def test_callback_rejects_state_mismatch(rsa_key, rsa_cert, jwks, tmp_path, monkeypatch):
    # A PRESENT-but-mismatched state (cookie valid, ?state= differs) is a hard
    # 400 reject (possible CSRF) — NOT the benign auto-restart the missing/expired
    # cookie gets. Mock discovery so login mints a real state cookie, then replay
    # the callback with a wrong ?state.
    key_path, cert_path = _write_keypair(tmp_path, rsa_key, rsa_cert)
    client, hub = _build({"permission_groups": _groups_state()})
    _mount_oidc_config(hub, key_path=key_path, cert_path=cert_path)
    transport = _mock_transport(rsa_key, jwks, id_token_factory=lambda: "")

    class _PatchedClient(httpx.AsyncClient):
        def __init__(self, *a, **k):
            k["transport"] = transport
            super().__init__(*a, **k)
    monkeypatch.setattr(oidc.httpx, "AsyncClient", _PatchedClient)

    r1 = client.get("/auth/oidc/login", follow_redirects=False)
    state_cookie = r1.cookies.get("lm_oidc_state")
    assert state_cookie, "login must mint a state cookie"
    r2 = client.get("/auth/oidc/callback", params={"code": "ac", "state": "WRONG"},
                    cookies={"lm_oidc_state": state_cookie}, follow_redirects=False)
    assert r2.status_code == 400


def test_callback_missing_state_cookie_auto_restarts_then_errors(rsa_key, jwks, tmp_path):
    # An expired/missing state cookie (e.g. the hub-down splash sat on the
    # callback URL past the 300s cookie TTL) auto-restarts the login flow ONCE
    # to mint a fresh state+code, then — guarded by lm_oidc_retry — shows the
    # error rather than looping.
    key_path = tmp_path / "client.key"
    key_path.write_bytes(rsa_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    client, hub = _build({"permission_groups": _groups_state()})
    _mount_oidc_config(hub, key_path=str(key_path))
    # First hit, no retry guard → 302 back into the login flow + guard cookie.
    r1 = client.get("/auth/oidc/callback", params={"code": "ac", "state": "x"},
                    follow_redirects=False)
    assert r1.status_code == 302
    assert r1.headers["location"] == "/auth/oidc/login"
    assert r1.cookies.get("lm_oidc_retry") == "1"
    # Second hit WITH the guard → error page (no infinite loop).
    r2 = client.get("/auth/oidc/callback", params={"code": "ac", "state": "x"},
                    cookies={"lm_oidc_retry": "1"}, follow_redirects=False)
    assert r2.status_code == 400


def test_callback_stale_code_auto_restarts_then_errors(rsa_key, rsa_cert, jwks, tmp_path, monkeypatch):
    # A replayed single-use code (Entra AADSTS54005 "already redeemed") must
    # auto-restart the flow once — not dead-end at "Microsoft rejected the
    # sign-in" — then show the error on the second failure.
    key_path, cert_path = _write_keypair(tmp_path, rsa_key, rsa_cert)
    client, hub = _build({"permission_groups": _groups_state()})
    _mount_oidc_config(hub, key_path=key_path, cert_path=cert_path)
    transport = _mock_transport(rsa_key, jwks, id_token_factory=lambda: "",
        token_status=400,
        token_json={"error": "invalid_grant",
                    "error_description": "AADSTS54005: OAuth2 Authorization "
                                         "code was already redeemed."})

    class _PatchedClient(httpx.AsyncClient):
        def __init__(self, *a, **k):
            k["transport"] = transport
            super().__init__(*a, **k)
    monkeypatch.setattr(oidc.httpx, "AsyncClient", _PatchedClient)

    r1 = client.get("/auth/oidc/login", follow_redirects=False)
    state_cookie = r1.cookies.get("lm_oidc_state")
    st, _nonce, _cv, _ru = oidc.verify_state_cookie(hub, state_cookie)
    # First replay → auto-restart to /auth/oidc/login + guard cookie.
    r2 = client.get("/auth/oidc/callback", params={"code": "ac", "state": st},
                    cookies={"lm_oidc_state": state_cookie}, follow_redirects=False)
    assert r2.status_code == 302
    assert r2.headers["location"] == "/auth/oidc/login"
    assert r2.cookies.get("lm_oidc_retry") == "1"
    # Second replay WITH guard → error page, guard cleared.
    r3 = client.get("/auth/oidc/callback", params={"code": "ac", "state": st},
                    cookies={"lm_oidc_state": state_cookie, "lm_oidc_retry": "1"},
                    follow_redirects=False)
    assert r3.status_code == 401


def test_oidc_enabled_endpoint_reports_enabled(tmp_path):
    client, hub = _build({"permission_groups": _groups_state()})
    # Not configured → disabled.
    assert client.get("/auth/oidc/enabled").json() == {"enabled": False}
    _mount_oidc_config(hub, key_path="/nonexistent.key")
    assert client.get("/auth/oidc/enabled").json() == {"enabled": True}


def test_setup_oidc_config_admin_only_and_persists(tmp_path):
    admin = {"admin": {"auth_type": "local",
                       "password_hash": api_mod._hash_password("pass1234"),
                       "permissions": {"role": "admin", "admin": True},
                       "tenants": [], "protected": False}}
    client, hub = _build({"users": admin})
    # Unauthenticated → 401 (middleware gate, not the route body).
    assert client.get("/setup/oidc-config").status_code == 401
    # Log in as admin, then read/write the config.
    r = client.post("/auth/login", json={"username": "admin", "password": "pass1234"})
    assert r.status_code == 200
    ck = r.cookies.get("lm_session")
    got = client.get("/setup/oidc-config", cookies={"lm_session": ck})
    assert got.status_code == 200
    gj = got.json()
    assert gj["config"] == {}
    # New: the GET also reports cert/key presence so the form can prompt to
    # generate. Nothing on disk here → both absent.
    assert gj["cert_status"]["key_present"] is False
    assert gj["cert_status"]["cert_present"] is False
    r2 = client.post("/setup/oidc-config", cookies={"lm_session": ck},
                     json={"config": {"enabled": True, "tenant_id": "tid",
                                      "client_id": "cid", "redirect_uri": "u",
                                      "key_path": "/k", "require_mfa": True}})
    assert r2.status_code == 200
    assert hub.state.system_state["global_config"]["oidc"]["tenant_id"] == "tid"
    assert hub.state.system_state["global_config"]["oidc"]["enabled"] is True
    # The key material itself is never stored (only the path ref — and not echoed
    # as a secret): confirm no surprise secret fields appear.
    assert "client_secret" not in hub.state.system_state["global_config"]["oidc"]


def test_generate_cert_unwritable_dir_names_the_key_path(tmp_path, monkeypatch):
    """A hub that can't write its OIDC dir gets a 500 naming the key path it
    tried, not an unhandled error from the PermissionError handler."""
    import routes.oidc as roidc
    monkeypatch.setenv("LM_OIDC_DIR", str(tmp_path / "oidc"))

    def _deny(**_kw):
        raise PermissionError("denied")

    monkeypatch.setattr(roidc, "generate_client_cert", _deny)
    admin = {"admin": {"auth_type": "local",
                       "password_hash": api_mod._hash_password("pass1234"),
                       "permissions": {"role": "admin", "admin": True},
                       "tenants": [], "protected": False}}
    client, _hub = _build({"users": admin})
    ck = client.post("/auth/login", json={"username": "admin", "password": "pass1234"}
                     ).cookies.get("lm_session")
    r = client.post("/setup/oidc-config/generate-cert", cookies={"lm_session": ck}, json={})
    assert r.status_code == 500
    assert str(tmp_path / "oidc" / "client-key.pem") in r.json()["detail"]

def test_default_oidc_dir_uses_hub_data_dir(monkeypatch, tmp_path):
    """Default cert dir derives from the hub's WRITABLE state data_dir (not the
    non-writable /etc/lm), with LM_OIDC_DIR overriding."""
    monkeypatch.delenv("LM_OIDC_DIR", raising=False)

    class _S:
        data_dir = str(tmp_path / "state")

    class _H:
        state = _S()

    assert oidc.default_oidc_dir(_H()) == str(tmp_path / "state" / "oidc")
    monkeypatch.setenv("LM_OIDC_DIR", "/custom/oidc")
    assert oidc.default_oidc_dir(_H()) == "/custom/oidc"


def test_generate_client_cert_writes_and_refuses_overwrite(tmp_path, monkeypatch):
    monkeypatch.delenv("LM_OIDC_DIR", raising=False)
    kp = tmp_path / "d" / "key.pem"
    cp = tmp_path / "d" / "cert.pem"
    res = oidc.generate_client_cert(key_path=str(kp), cert_path=str(cp))
    assert kp.exists() and cp.exists()
    assert res["key_path"] == str(kp) and res["cert_path"] == str(cp)
    assert res["thumbprint"] == oidc.cert_thumbprint_x5t(cp.read_bytes())
    # 0600 on the key.
    assert (kp.stat().st_mode & 0o777) == 0o600
    # Refuses to clobber an existing key without force.
    with pytest.raises(oidc.OidcError):
        oidc.generate_client_cert(key_path=str(kp), cert_path=str(cp))
    # force overwrites.
    oidc.generate_client_cert(key_path=str(kp), cert_path=str(cp), force=True)
