"""Azure Entra ID (OIDC) login provider for the LM hub.

Authorization-Code flow with PKCE for a **confidential client** that
authenticates to Entra with a **certificate** (a JWT ``client_assertion``
signed RS256 by the cert's private key — no client secret). The id-token is
verified against the Entra JWKS, MFA is **hard-enforced** via the ``amr``
claim, and the user's Entra group memberships drive BOTH RBAC permissions AND
tenant scope (``access.groups_and_tenants_for_membership``).

Design notes
------------
* Hand-rolled with ``httpx`` + ``pyjwt`` (matches the existing Aruba Central
  OAuth client in ``simulations/aruba.py``; no ``msal`` dependency).
* OIDC discovery (``/.well-known/openid-configuration``) is fetched + cached
  so JWKS key rotation is automatic.
* The HTTP-touching entry points (``discover``, ``exchange_code``,
  ``fetch_jwks``) accept an optional ``httpx.AsyncClient`` so tests inject a
  ``MockTransport``; production uses a short-lived client.
* ``verify_id_token`` accepts the JWKS keys directly (or fetches them) so the
  MFA / nonce / claim extraction logic is unit-testable without a network.

This module is stateless except for the discovery-cache and the in-memory
app-token cache (see ``fetch_app_token``; tokens are never logged or written to
disk).
The client private key is read from ``key_path`` — never stored in
``global_config`` — and resolved through ``security.credential_store`` so it
may be a filesystem path OR a Key Vault reference (``kv:<secret-name>``).
"""
# Allow modern type-hint syntax on older Pythons.
from __future__ import annotations

# Standard-library helpers: encoding, hashing/HMAC, JSON, logging, env, regex, time, URL quoting.
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import time
from urllib.parse import quote as _url_quote

# httpx is the async HTTP client used to talk to Entra and Graph.
import httpx

# shared_client reuses an injected client or opens a short-lived one; jwt signs/verifies tokens.
from http_client import shared_client
import jwt
# serialization loads and writes PEM keys and certificates.
from cryptography.hazmat.primitives import serialization

# Helpers that turn Entra group membership into LM groups, tenants and permissions.
from access import granted_tenants, groups_and_tenants_for_membership, resolve_effective_permissions

# Shared hub logger.
logger = logging.getLogger("Hub")

# ── config ──────────────────────────────────────────────────────────────────

# Scopes requested at login, and how long the login round-trip may take.
_DEFAULT_SCOPE = "openid profile email offline_access"
_STATE_TTL_S = 300  # the OIDC round-trip must complete within 5 minutes

# Default on-host location for the Entra client cert + key — used when the admin
# hasn't set a path (auto-detect) and as the target of "Generate certificate"
# (auto-create). It MUST be writable by the hub's service user, which does NOT
# own /etc/lm, so the default is derived from the hub's own (write-tested) state
# data_dir — see ``default_oidc_dir``. LM_OIDC_DIR overrides everything. The
# module-level ``_OIDC_DIR`` is only the no-hub fallback (tests / bare imports).
_OIDC_DIR = (os.environ.get("LM_OIDC_DIR") or "/var/lib/lm/oidc").strip() or "/var/lib/lm/oidc"


def default_oidc_dir(hub=None) -> str:
    """Resolve the writable directory for the OIDC cert/key.

    Precedence: ``LM_OIDC_DIR`` env → ``<hub state data_dir>/oidc`` (guaranteed
    writable — the state manager write-tests it with a home-dir fallback) →
    ``_OIDC_DIR``. Deriving from ``data_dir`` is what keeps "Generate certificate"
    from hitting EACCES on ``/etc/lm`` for a non-root hub."""
    # An explicit env override wins.
    env = (os.environ.get("LM_OIDC_DIR") or "").strip()
    if env:
        return env
    # Otherwise use an "oidc" folder inside the hub's data directory, if known.
    try:
        dd = getattr(getattr(hub, "state", None), "data_dir", "") or ""
        if dd:
            return os.path.join(dd, "oidc")
    except Exception:  # noqa: BLE001
        pass
    # Last resort: the module default.
    return _OIDC_DIR


class OidcError(Exception):
    """Raised for any OIDC-flow failure the callback should surface as 401/400.

    The message is safe to return to the browser (no secret material); the
    hub log gets the full context via ``logger.exception`` at the call site."""


def _parse_redirect_uris(env_val, stored_val, primary: str) -> list:
    """Build the ordered, de-duplicated allowlist of registered redirect URIs.

    Accepts the default ``primary`` (always first/allowed), a stored value (list
    or comma/whitespace-delimited string), and an env override (delimited
    string). Used to validate the dynamically chosen per-proxy redirect_uri."""
    # Ordered result list with no duplicates.
    out: list = []

    def _add(v):
        """Append ``v`` (trimmed) unless it is empty or already present."""
        v = (v or "").strip()
        if v and v not in out:
            out.append(v)

    # Primary first, then stored values (list or delimited string), then env values.
    _add(primary)
    if isinstance(stored_val, (list, tuple)):
        for v in stored_val:
            _add(str(v))
    elif isinstance(stored_val, str):
        for v in re.split(r"[\s,]+", stored_val):
            _add(v)
    if env_val:
        for v in re.split(r"[\s,]+", env_val):
            _add(v)
    return out


class OidcConfig:
    """Resolved OIDC configuration (``global_config["oidc"]`` + env overrides).

    Env overrides (``LM_OIDC_*``) win over stored config so an operator can
    re-point the hub at a different tenant without the WebUI. ``enabled``
    requires ``tenant_id`` + ``client_id`` + ``key_path`` to be truthy."""

    def __init__(self, stored: dict | None = None, default_dir: str | None = None):
        """Resolve each setting from env first, then stored config, then defaults."""
        # Default cert/key file paths inside the OIDC directory.
        stored = stored or {}
        env = os.environ
        _dir = (default_dir or _OIDC_DIR)
        _def_key = os.path.join(_dir, "client-key.pem")
        _def_cert = os.path.join(_dir, "client-cert.pem")
        # Tenant, client and default redirect URI.
        self.tenant_id = (env.get("LM_OIDC_TENANT_ID") or stored.get("tenant_id") or "").strip()
        self.client_id = (env.get("LM_OIDC_CLIENT_ID") or stored.get("client_id") or "").strip()
        self.redirect_uri = (env.get("LM_OIDC_REDIRECT_URI") or stored.get("redirect_uri") or "").strip()
        # Additional registered redirect URIs — one per edge-proxy hostname — that
        # the login flow may dynamically select based on the ORIGINATING host, so a
        # user who starts at their local proxy is returned to THAT proxy after
        # Entra auth instead of the hub's default host (see _pick_redirect_uri in
        # routes/oidc.py). Every entry MUST also be registered in the Entra app
        # registration (Entra requires an exact redirect_uri match). Env is
        # comma/whitespace separated; stored may be a list or a delimited string.
        # The default redirect_uri is always included as an allowed value.
        self.redirect_uris = _parse_redirect_uris(
            env.get("LM_OIDC_REDIRECT_URIS"), stored.get("redirect_uris"), self.redirect_uri)
        # Paths default to the conventional /etc/lm/oidc location so an admin who
        # runs "Generate certificate" (or drops the files there) never has to type
        # a path — auto-detected. An explicit env/stored value still wins.
        self.cert_path = (env.get("LM_OIDC_CLIENT_CERT") or stored.get("cert_path")
                          or "").strip() or _def_cert
        self.key_path = (env.get("LM_OIDC_CLIENT_KEY") or stored.get("key_path")
                         or "").strip() or _def_key
        # Optional login-restricting group(s) and the master enabled switch.
        self.allowed_group = (env.get("LM_OIDC_ALLOWED_GROUP") or stored.get("allowed_group") or "").strip()
        self.enabled = _bool_env(env.get("LM_OIDC_ENABLED"), stored.get("enabled", False))

    @property
    def ready(self) -> bool:
        """True when enough is configured to attempt a login (Entra-side cert
        upload + redirect URI are also required, but we can't see those here)."""
        return bool(self.tenant_id and self.client_id and self.key_path)

    def issuer(self) -> str:
        """The expected id-token issuer for this tenant."""
        return f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"

    def discovery_url(self) -> str:
        """URL of this tenant's OIDC discovery document."""
        return f"https://login.microsoftonline.com/{self.tenant_id}/v2.0/.well-known/openid-configuration"


def _bool_env(val, default: bool) -> bool:
    """Interpret an env string as a boolean, or use ``default`` when unset."""
    if val is None:
        return bool(default)
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def get_oidc_config(hub) -> OidcConfig:
    """Read the stored OIDC config from ``global_config`` (admin-set via
    ``/setup/oidc-config``) and build an :class:`OidcConfig`."""
    # Read the oidc section of global_config, tolerating a hub without state.
    stored = {}
    try:
        stored = hub.state.system_state.get("global_config", {}).get("oidc", {}) or {}
    except Exception:  # noqa: BLE001 — hub without state (tests)
        stored = {}
    return OidcConfig(stored, default_dir=default_oidc_dir(hub))


# ── PKCE + state cookie ─────────────────────────────────────────────────────

def _fernet_key_secret() -> str:
    """The raw primary Fernet key, via the encryption singleton (env-drop safe).

    ``oidc.py`` uses this only as a last-resort HMAC secret for the state cookie.
    It must NOT read ``os.environ['LM_FERNET_KEY']`` directly — that var is
    dropped from the environment after load (root/LPE hardening), so we go
    through ``security.encryption.primary_fernet_key`` which stashes the key."""
    # Import the key accessor from wherever the security package is importable.
    try:
        from .encryption import primary_fernet_key  # security package (relative)
    except ImportError:  # pragma: no cover - import-path fallback
        # Return the stashed key; fall back to the environment if that fails.
        try:
            from security.encryption import primary_fernet_key  # core/src on path
        except ImportError:
            from encryption import primary_fernet_key  # standalone
    try:
        return primary_fernet_key()
    except Exception:  # noqa: BLE001
        return (os.environ.get("LM_FERNET_KEY", "") or "").strip()


def _state_secret(hub) -> bytes:
    """HMAC key for the OIDC state cookie. Prefers a dedicated env, then the
    hub's current root secret (rotates with it; the state cookie is consumed
    within _STATE_TTL_S so a mid-round-trip rotation is covered by verifying
    against the full hub_secrets list), then the Fernet key, then a constant
    (only when nothing else is configured — logged as a weakness)."""
    # 1. Dedicated env secret.
    sec = os.environ.get("LM_OIDC_STATE_SECRET", "").strip()
    if sec:
        return sec.encode()
    # 2. Newest hub root secret.
    try:
        secrets_list = hub.key_manager.hub_secrets
        if secrets_list:
            return secrets_list[0].encode()
    except Exception:  # noqa: BLE001
        pass
    # 3. The Fernet key.
    fk = _fernet_key_secret()
    if fk:
        return fk.encode()
    # 4. Weak constant fallback, with a warning.
    logger.warning("OIDC state cookie has no dedicated secret — using weak fallback")
    return b"lm-oidc-state-weak-fallback"


def sign_state_cookie(hub, state: str, nonce: str, code_verifier: str,
                      redirect_uri: str = "") -> str:
    """Build the ``lm_oidc_state`` cookie value:
    ``state:nonce:verifier:ruri_b64:ts`` + HMAC. Verified by
    :func:`verify_state_cookie`. ``redirect_uri`` (base64url, no padding — so it
    never contains ``:`` or ``.`` and can't collide with the delimiters) is
    carried so the callback reuses the SAME redirect_uri for the token
    exchange."""
    # Timestamp plus the redirect URI in delimiter-safe base64url.
    ts = int(time.time())
    ruri_b64 = base64.urlsafe_b64encode((redirect_uri or "").encode()).decode().rstrip("=")
    # Join the fields and append an HMAC signature.
    payload = f"{state}:{nonce}:{code_verifier}:{ruri_b64}:{ts}"
    sig = hmac.new(_state_secret(hub), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _b64url_decode(s: str) -> str:
    """Decode a padding-stripped urlsafe-base64 string back to text (best effort)."""
    if not s:
        return ""
    # Restore padding and decode; bad input yields "".
    try:
        pad = "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode(s + pad).decode()
    except Exception:  # noqa: BLE001
        return ""


def verify_state_cookie(hub, cookie: str) -> tuple | None:
    """Return ``(state, nonce, code_verifier, redirect_uri)`` if the cookie's
    HMAC is valid and fresh (within ``_STATE_TTL_S``); else ``None``. Accepts any
    key in the hub_secrets history so a rotation mid-round-trip doesn't drop the
    login. Tolerates the legacy 4-field payload (no redirect_uri)."""
    # Split off the signature; reject malformed cookies.
    if not cookie or "." not in cookie:
        return None
    payload, _, sig = cookie.rpartition(".")
    expected_off = payload.rfind(":")  # ts is the last colon-separated field
    if expected_off < 0:
        return None
    # Collect every key the cookie might have been signed with.
    keys = []
    try:
        keys = [s.encode() for s in hub.key_manager.hub_secrets]
    except Exception:  # noqa: BLE001
        pass
    env_sec = os.environ.get("LM_OIDC_STATE_SECRET", "").strip()
    if env_sec:
        keys.append(env_sec.encode())
    fk = _fernet_key_secret()
    if fk:
        keys.append(fk.encode())
    if not keys:
        keys.append(b"lm-oidc-state-weak-fallback")
    # Accept the cookie if any key produces a matching signature.
    for k in keys:
        if hmac.new(k, payload.encode(), hashlib.sha256).hexdigest() == sig:
            parts = payload.split(":")
            # Legacy (4): state:nonce:verifier:ts. Current (5) inserts the
            # base64url redirect_uri before ts.
            if len(parts) == 4:
                state, nonce, verifier, ts_s = parts
                redirect_uri = ""
            elif len(parts) == 5:
                state, nonce, verifier, ruri_b64, ts_s = parts
                redirect_uri = _b64url_decode(ruri_b64)
            else:
                return None
            # Parse the timestamp and reject stale cookies.
            try:
                ts = int(ts_s)
            except ValueError:
                return None
            if abs(time.time() - ts) > _STATE_TTL_S:
                return None
            return state, nonce, verifier, redirect_uri
    return None


# ── discovery + authorize URL ───────────────────────────────────────────────

# Per-tenant cache of discovery documents.
_discovery_cache: dict = {}  # tenant_id -> (fetched_at, doc)


async def discover(cfg: OidcConfig, http: httpx.AsyncClient | None = None) -> dict:
    """Fetch + cache the OIDC discovery doc for ``cfg.tenant_id`` (5 min TTL
    so JWKS rotation is picked up without a hub restart). Returns the doc with
    at least ``authorization_endpoint`` / ``token_endpoint`` / ``jwks_uri`` /
    ``issuer``."""
    # Serve from cache when younger than five minutes.
    now = time.time()
    cached = _discovery_cache.get(cfg.tenant_id)
    if cached and now - cached[0] < 300:
        return cached[1]
    # Fetch the document and cache it.
    async with shared_client(http, 15.0) as client:
        resp = await client.get(cfg.discovery_url())
        resp.raise_for_status()
        doc = resp.json()
    _discovery_cache[cfg.tenant_id] = (now, doc)
    return doc


def authorize_url(cfg: OidcConfig, discovery_doc: dict,
                  state: str, nonce: str, code_challenge: str,
                  redirect_uri: str | None = None) -> str:
    """Build the Entra authorize URL (Authorization Code + PKCE).

    ``redirect_uri`` overrides ``cfg.redirect_uri`` so the login flow can return
    the browser to the originating edge proxy; it MUST be a value the token
    exchange later reuses verbatim (Entra requires the two to match)."""
    # Use the discovered endpoint, or the standard Entra one.
    endpoint = discovery_doc.get("authorization_endpoint") or \
        f"https://login.microsoftonline.com/{cfg.tenant_id}/oauth2/v2.0/authorize"
    # Authorization Code + PKCE query parameters.
    params = {
        "response_type": "code",
        "client_id": cfg.client_id,
        "redirect_uri": redirect_uri or cfg.redirect_uri,
        "scope": _DEFAULT_SCOPE,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    # URL-encode each parameter and join onto the endpoint.
    return endpoint + "?" + "&".join(f"{k}={_url_quote(str(v), safe='')}"
                                     for k, v in params.items())


# ── client assertion (cert-based confidential client) ───────────────────────

def cert_thumbprint_x5t(cert_pem: bytes) -> str:
    """``x5t`` header value Entra requires: base64url( SHA-1( DER(cert) ) ).

    Entra maps a ``client_assertion`` to the uploaded certificate by this
    thumbprint; omit it and Entra rejects the assertion (AADSTS700027)."""
    # Load the cert, take its DER bytes, SHA-1 them and base64url-encode.
    from cryptography import x509
    cert = x509.load_pem_x509_certificate(cert_pem)
    der = cert.public_bytes(serialization.Encoding.DER)
    return base64.urlsafe_b64encode(hashlib.sha1(der).digest()).rstrip(b"=").decode()


def _write_file(path: str, data: bytes, mode: int) -> None:
    """Write ``data`` to ``path`` with ``mode`` perms, creating parent dirs."""
    # Ensure the parent directory exists.
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    # Open with the requested mode, write, always close, then enforce the mode.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, mode)


def generate_client_cert(key_path: str | None = None, cert_path: str | None = None,
                         subject: str = "lm-hub-oidc", days: int = 730,
                         force: bool = False) -> dict:
    """Auto-create the Entra client cert: a fresh RSA-2048 keypair + self-signed
    certificate written to ``key_path`` (unencrypted PEM, 0600) and ``cert_path``
    (public PEM, 0644). Returns ``{key_path, cert_path, cert_pem, thumbprint}`` —
    the caller uploads ``cert_pem`` to the Entra app registration (Certificates &
    secrets → Certificates). Refuses to clobber an existing key unless ``force``
    (so a live credential isn't silently replaced)."""
    # Lazily import the certificate-building pieces.
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    import datetime as _dt
    # Default paths; refuse to overwrite an existing key unless forced.
    key_path = key_path or os.path.join(_OIDC_DIR, "client-key.pem")
    cert_path = cert_path or os.path.join(_OIDC_DIR, "client-cert.pem")
    if os.path.exists(key_path) and not force:
        raise OidcError(f"a private key already exists at {key_path}; "
                        f"pass force=true to overwrite it")
    # New RSA key and a self-signed certificate valid for ``days``.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    now = _dt.datetime.now(_dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=5))
            .not_valid_after(now + _dt.timedelta(days=days))
            .sign(key, hashes.SHA256()))
    # Encode key and cert as PEM and write them with tight/loose permissions.
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    _write_file(key_path, key_pem, 0o600)
    _write_file(cert_path, cert_pem, 0o644)
    logger.info("generated OIDC client cert: key=%s cert=%s (valid %dd)",
                key_path, cert_path, days)
    return {"key_path": key_path, "cert_path": cert_path,
            "cert_pem": cert_pem.decode(), "thumbprint": cert_thumbprint_x5t(cert_pem)}


def _load_private_key(key_path: str):
    """Load the PEM-encoded RSA/EC private key used to sign the client
    assertion. Accepts an unencrypted PEM (the key file's perms / Key Vault
    ACL are the secret boundary, per the cert-auth model).

    ``key_path`` may be a filesystem path (historical behaviour) OR a
    ``kv:<secret-name>`` reference / bare secret name resolved through the
    credential store (so the private key can live in Azure Key Vault). See
    ``security.credential_store.resolve_private_key_material``."""
    # Resolve the key bytes (file or Key Vault) and parse the PEM.
    from .credential_store import resolve_private_key_material
    pem = resolve_private_key_material(key_path)
    if pem is None:
        raise OidcError("could not load OIDC client private key from %r" % key_path)
    return serialization.load_pem_private_key(pem, password=None)


def build_client_assertion(cfg: OidcConfig, token_endpoint: str) -> str:
    """Build a RS256 JWT ``client_assertion`` signed by the cert's private key.

    Entra accepts this in place of a client secret for a confidential client
    (``client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer``).
    The JWT's ``aud`` is the token endpoint URI; ``iss==sub==client_id``."""
    # Load the signing key and build the standard assertion claims (5-minute life).
    import secrets as _s
    key = _load_private_key(cfg.key_path)
    now = int(time.time())
    payload = {
        "iss": cfg.client_id,
        "sub": cfg.client_id,
        "aud": token_endpoint,
        "jti": _s.token_urlsafe(16),
        "iat": now,
        "exp": now + 300,
        "nbf": now,
    }
    # Entra REQUIRES the cert thumbprint in the JWT header (``x5t``) so it can map
    # this assertion to the uploaded certificate — without it the token request is
    # rejected (AADSTS700027). Load the public cert (path or Key Vault ref) to
    # compute it. Fail loudly if we can't: a silently-omitted x5t is a confusing
    # server-side reject.
    from .credential_store import resolve_private_key_material
    cert_pem = resolve_private_key_material(cfg.cert_path) if cfg.cert_path else None
    if not cert_pem:
        raise OidcError("could not load OIDC client certificate from %r "
                        "(needed for the Entra x5t header)" % cfg.cert_path)
    headers = {"x5t": cert_thumbprint_x5t(cert_pem)}
    # PyJWT picks RS256 from a cryptography RSA/EC private key automatically.
    return jwt.encode(payload, key, algorithm="RS256", headers=headers)


# ── code exchange ───────────────────────────────────────────────────────────

async def exchange_code(cfg: OidcConfig, discovery_doc: dict,
                        code: str, code_verifier: str,
                        http: httpx.AsyncClient | None = None,
                        redirect_uri: str | None = None) -> dict:
    """Exchange an authorization code for tokens. Authenticates the hub to Entra
    with the cert-signed ``client_assertion`` (no client secret). Returns the
    token response JSON (``id_token`` + ``access_token`` + ``expires_in``).

    ``redirect_uri`` MUST equal the value used in the authorize request (Entra
    rejects the exchange otherwise); defaults to ``cfg.redirect_uri``."""
    # Use the discovered token endpoint, or the standard Entra one.
    token_endpoint = discovery_doc.get("token_endpoint") or \
        f"https://login.microsoftonline.com/{cfg.tenant_id}/oauth2/v2.0/token"
    assertion = build_client_assertion(cfg, token_endpoint)
    # Form fields for the authorization-code exchange.
    data = {
        "grant_type": "authorization_code",
        "client_id": cfg.client_id,
        "code": code,
        "redirect_uri": redirect_uri or cfg.redirect_uri,
        "code_verifier": code_verifier,
        "scope": _DEFAULT_SCOPE,
        "client_assertion_type":
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": assertion,
    }
    # POST the exchange; non-200 responses become an OidcError with Entra's reason.
    async with shared_client(http, 15.0) as client:
        resp = await client.post(token_endpoint, data=data)
    if resp.status_code != 200:
        raise OidcError(f"token exchange failed: HTTP {resp.status_code}"
                        f"{_entra_error_detail(resp)}")
    return resp.json()


def _entra_error_detail(resp) -> str:
    """Extract Entra's ``error`` / ``error_description`` (the AADSTS code) from a
    failed token response so the callback surfaces WHY instead of a bare status.
    The AADSTS text is Entra's own diagnostic (no secret material) — safe to show.
    Returns ``" — <detail>"`` or ``""``."""
    # Pull the error text from JSON, or fall back to the raw response body.
    try:
        j = resp.json()
        detail = j.get("error_description") or j.get("error") or ""
        # AADSTS descriptions are multi-line (code, then a stack); keep line 1.
        detail = str(detail).replace("\r", "\n").split("\n")[0].strip()[:300]
        return f" — {detail}" if detail else ""
    except Exception:  # noqa: BLE001
        txt = (getattr(resp, "text", "") or "")[:200].strip()
        return f" — {txt}" if txt else ""


# ── id-token verification + MFA enforcement ─────────────────────────────────

async def fetch_jwks(jwks_uri: str, http: httpx.AsyncClient | None = None) -> list:
    """Fetch the JWKS keys (cached implicitly by the caller via discovery)."""
    # GET the JWKS and return its keys list.
    async with shared_client(http, 15.0) as client:
        resp = await client.get(jwks_uri)
        resp.raise_for_status()
        return resp.json().get("keys", [])


def _jwk_to_key(jwk: dict):
    """Convert a JWK (RSA) to a cryptography key object for PyJWT verify."""
    # Pick the right PyJWT converter for the key type.
    from cryptography.hazmat.primitives.asymmetric import ec
    kty = jwk.get("kty")
    if kty == "RSA":
        return jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))
    if kty == "EC":
        return jwt.algorithms.ECAlgorithm.from_jwk(json.dumps(jwk))
    raise OidcError(f"unsupported JWKS kty: {kty!r}")


def verify_id_token(cfg: OidcConfig, id_token: str, nonce: str,
                    jwks_keys: list) -> dict:
    """Verify an Entra id-token and enforce MFA. Returns the decoded claims.

    Validates the signature against the JWKS, the issuer (Entra v2.0 endpoint
    for the configured tenant), the audience (this app's ``client_id``), and
    the ``nonce`` (binds the token to this browser round-trip — replay to a
    different session fails). MFA is NOT checked here — it's enforced by a
    Conditional Access policy in Entra (see docs/entra-sso.md); Entra omits the
    ``amr`` claim when MFA is session-satisfied, so an in-token check would falsely
    reject valid logins."""
    # Read the header without verifying, to find the key id.
    try:
        unverified_header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError as e:
        raise OidcError(f"malformed id_token: {e}") from e
    # Prefer keys matching the kid; otherwise try them all.
    kid = unverified_header.get("kid")
    keys = [_jwk_to_key(k) for k in jwks_keys if k.get("kid") == kid] or \
           [_jwk_to_key(k) for k in jwks_keys]
    if not keys:
        raise OidcError("no matching JWKS key for id_token kid")
    # Try each candidate key until one verifies the token.
    last_err: Exception | None = None
    claims = None
    for key in keys:
        try:
            claims = jwt.decode(
                id_token, key=key, algorithms=["RS256"],
                audience=cfg.client_id, issuer=cfg.issuer(),
                options={"require": ["exp", "iat", "iss", "aud"]},
            )
            break
        except jwt.PyJWTError as e:
            last_err = e
    if claims is None:
        raise OidcError(f"id_token verification failed: {last_err}")
    # Nonce binds the token to this round-trip.
    if claims.get("nonce") != nonce:
        raise OidcError("nonce mismatch — id_token replay suspected")
    # NOTE: MFA is NOT verified here. Entra only stamps the ``amr`` claim when MFA
    # is FRESHLY performed — when it's satisfied from an existing session it issues
    # a valid token with amr=[], so any in-token check produces false rejections.
    # MFA is enforced where it belongs: a Conditional Access policy in Entra (see
    # docs/entra-sso.md). The hub trusts that a token it received means Entra let
    # the user through, MFA included.
    return claims


def extract_member_groups(claims: dict) -> list:
    """The Entra ``groups`` claim (group object IDs). Entra OMITS ``groups``
    when the user is in >200 groups (the overflow case) and emits a
    ``_claim_names``/``_claim_sources`` pointer to a Graph endpoint instead.
    The lab is small so ``groups`` is present; the Graph fallback is a
    real-but-edge path handled by :func:`fetch_member_groups_via_graph`."""
    # Return the groups claim as strings, or an empty list.
    g = claims.get("groups")
    if isinstance(g, list):
        return [str(x) for x in g]
    return []


async def fetch_member_groups_via_graph(access_token: str,
                                        http: httpx.AsyncClient | None = None) -> list:
    """Fall back to Microsoft Graph ``/me/transitiveMemberOf`` when the
    ``groups`` claim overflows (>200 groups). Returns group object IDs."""
    # Ask Graph for the signed-in user's groups.
    async with shared_client(http, 15.0) as client:
        resp = await client.get(
            "https://graph.microsoft.com/v1.0/me/transitiveMemberOf?$select=id",
            headers={"Authorization": f"Bearer {access_token}"})
        if resp.status_code != 200:
            raise OidcError(f"Graph groups fetch failed: HTTP {resp.status_code}")
        return [v["id"] for v in resp.json().get("value", []) if "id" in v]


# ── App-token cache ─────────────────────────────────────────────────────────
# Every Key Vault read, Graph call and ARM call needs an app token. Minting one
# per call sent ~2,000 token requests a day to Entra, in bursts of 30-60 when
# the console credential scan reads its vault secrets in parallel. Tokens live
# ~60-90 min, so cache each one until shortly before it expires.
#
# The cache key includes the cert file's mtime, so "Generate certificate"
# (which rewrites the file in place) never reuses a token minted with the old
# cert. Saving the OIDC config also clears the cache (clear_app_token_cache).
_APP_TOKEN_EXPIRY_MARGIN_S = 60
_app_tokens: dict = {}       # key -> (token, minted_at, expires_at)
_app_token_locks: dict = {}  # (key, event loop) -> asyncio.Lock


def clear_app_token_cache() -> None:
    """Forget every cached app token (call after the OIDC config or cert changes)."""
    _app_tokens.clear()


def forget_app_token(cfg: OidcConfig, scope: str) -> None:
    """Drop the cached token for ``scope`` (e.g. after a resource returned 401)."""
    _app_tokens.pop(_app_token_key(cfg, scope), None)


def _app_token_key(cfg: OidcConfig, scope: str) -> tuple:
    """Cache key for an app token; includes the cert mtime so a new cert busts the cache."""
    # Read the cert file's modification time, if the file exists.
    try:
        cert_mtime = os.path.getmtime(cfg.cert_path) if cfg.cert_path else None
    except OSError:
        cert_mtime = None
    return (cfg.tenant_id, cfg.client_id, cfg.key_path, cfg.cert_path, cert_mtime, scope)


def _app_token_lock(key: tuple):
    """Get (or create) the asyncio lock serialising mints for ``key`` on this loop."""
    # Lazily import asyncio and key the lock by the running loop.
    import asyncio
    # asyncio locks belong to one event loop; key by loop so tests (a new loop
    # per test) never share a lock across loops.
    lock_key = (key, asyncio.get_running_loop())
    # Create the lock the first time this key is used on this loop.
    if lock_key not in _app_token_locks:
        _app_token_locks[lock_key] = asyncio.Lock()
    return _app_token_locks[lock_key]


def _cached_app_token(key: tuple, max_age: float | None) -> str | None:
    """Return the cached token for ``key`` if present, unexpired and young enough."""
    # No cached entry means no token.
    entry = _app_tokens.get(key)
    if not entry:
        return None
    token, minted_at, expires_at = entry
    # Reject expired tokens and, if ``max_age`` is set, tokens older than that.
    now = time.time()
    if now >= expires_at:
        return None
    if max_age is not None and now - minted_at > max_age:
        return None
    return token


async def fetch_app_token(cfg: OidcConfig, scope: str,
                          http: httpx.AsyncClient | None = None,
                          max_age: float | None = None) -> str:
    """Return an app-only (client-credentials) token for the HUB'S OWN APP, signed
    with the cert ``client_assertion`` — for ANY resource the app has rights to.
    ``scope`` is the resource's ``.default`` scope, e.g.
    ``https://graph.microsoft.com/.default`` (directory reads) or
    ``https://management.azure.com/.default`` (Azure Resource Manager / NSG).
    The app registration must hold the matching permission/RBAC role.

    Tokens are cached until shortly before they expire, and concurrent callers
    for the same scope share one mint. ``max_age`` (seconds) forces a fresh mint
    when the cached token is older than that — the health check uses it so a
    broken cert or app registration still shows red within a few minutes."""
    # Fast path: a usable cached token needs no lock.
    key = _app_token_key(cfg, scope)
    token = _cached_app_token(key, max_age)
    if token:
        return token
    # Mint under the lock so concurrent callers share one request.
    async with _app_token_lock(key):
        # Another caller may have minted while we waited for the lock.
        token = _cached_app_token(key, max_age)
        # Another caller may have just cached one.
        if token:
            return token
        # Mint and cache, expiring a little before Entra's stated lifetime.
        token, expires_in = await _mint_app_token(cfg, scope, http)
        now = time.time()
        _app_tokens[key] = (token, now, now + max(0, expires_in - _APP_TOKEN_EXPIRY_MARGIN_S))
        return token


async def _mint_app_token(cfg: OidcConfig, scope: str,
                          http: httpx.AsyncClient | None) -> tuple:
    """Request a new app token from Entra. Returns ``(token, expires_in_seconds)``."""
    # Client-credentials request authenticated by the signed assertion.
    token_endpoint = f"https://login.microsoftonline.com/{cfg.tenant_id}/oauth2/v2.0/token"
    data = {
        "grant_type": "client_credentials",
        "client_id": cfg.client_id,
        "scope": scope,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": build_client_assertion(cfg, token_endpoint),
    }
    # POST the request and fail on any non-200 reply.
    async with shared_client(http, 15.0) as client:
        resp = await client.post(token_endpoint, data=data)
    if resp.status_code != 200:
        raise OidcError(f"app-token failed ({scope}): HTTP {resp.status_code} — "
                        f"{resp.text[:200]}")
    # The response must contain a token.
    tok = resp.json().get("access_token")
    if not tok:
        raise OidcError("app-token response had no access_token")
    # Parse the lifetime; unknown means zero (do not cache).
    try:
        expires_in = int(resp.json().get("expires_in") or 0)
    except (TypeError, ValueError):
        expires_in = 0  # unknown lifetime → don't cache
    return tok, expires_in


async def fetch_app_graph_token(cfg: OidcConfig,
                                http: httpx.AsyncClient | None = None,
                                max_age: float | None = None) -> str:
    """Microsoft Graph app-only token (see :func:`fetch_app_token`). Requires the
    app to hold a Graph **application** permission (e.g. ``Group.Read.All``)."""
    # Request a Graph-scoped app token.
    return await fetch_app_token(cfg, "https://graph.microsoft.com/.default",
                                 http=http, max_age=max_age)


async def fetch_directory_groups(cfg: OidcConfig,
                                 http: httpx.AsyncClient | None = None,
                                 limit: int = 2000) -> list:
    """List the tenant's Entra groups as ``[{id, displayName}]`` for the admin
    group→tenant mapping picker. Uses an app token (see
    :func:`fetch_app_graph_token`) and pages through ``@odata.nextLink`` up to
    ``limit``. Object IDs here are exactly what a permission group's
    ``ldap_group`` field matches at login."""
    # Get an app token and page through the groups list.
    token = await fetch_app_graph_token(cfg, http=http)
    out: list = []
    url = "https://graph.microsoft.com/v1.0/groups?$select=id,displayName&$top=999"
    # Request each page with the app token; any non-200 reply fails.
    async with shared_client(http, 20.0) as client:
        while url:
            resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
            if resp.status_code != 200:
                raise OidcError(f"Graph groups list failed: HTTP {resp.status_code} — "
                                f"{resp.text[:200]}")
            # Collect id/displayName pairs, stopping at ``limit``.
            body = resp.json()
            for v in body.get("value", []):
                gid = v.get("id")
                if gid:
                    out.append({"id": gid, "displayName": v.get("displayName") or gid})
                    if len(out) >= limit:
                        return out
            # Follow the next page, if any.
            url = body.get("@odata.nextLink")
    return out


async def fetch_user_groups_via_app(cfg: OidcConfig, oid: str,
                                    http: httpx.AsyncClient | None = None) -> list:
    """A user's transitive group object IDs via the hub's APP token
    (``Group.Read.All``/``GroupMember.Read.All`` application permission).

    This is the reliable membership source when the id_token carries NO ``groups``
    claim — which is Entra's DEFAULT until an admin adds the groups claim in the
    app's Token Configuration. Unlike ``/me/transitiveMemberOf`` it doesn't depend
    on the user's token holding a group scope. Pages ``@odata.nextLink``."""
    # Get an app token and page through the user's transitive groups.
    token = await fetch_app_graph_token(cfg, http=http)
    out: list = []
    url = (f"https://graph.microsoft.com/v1.0/users/{oid}"
           f"/transitiveMemberOf/microsoft.graph.group?$select=id&$top=999")
    # Request each page with the app token; any non-200 reply fails.
    async with shared_client(http, 15.0) as client:
        while url:
            resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
            if resp.status_code != 200:
                raise OidcError(f"Graph user-groups fetch failed: HTTP {resp.status_code} — "
                                f"{resp.text[:200]}")
            # Collect group ids and follow the next page.
            body = resp.json()
            out.extend(str(v["id"]) for v in body.get("value", []) if v.get("id"))
            url = body.get("@odata.nextLink")
    return out


# ── user provisioning + re-sync ─────────────────────────────────────────────

def _entra_membership(hub, member_of, allowed_group):
    """Validate the login gate and derive the current LM groups and tenants."""
    # allowed_group gate — refuse before provisioning. Distinguish the two real
    # failure modes so the operator can act: (a) the hub read 0 groups for the
    # user — the id_token carried no `groups` claim (Entra's default until Token
    # Configuration adds it) AND the Graph app-token fallback
    # (fetch_user_groups_via_app, Group.Read.All application) came back empty
    # (permission not granted/consented, or app auth misconfigured); the gate
    # can't evaluate without membership. (b) membership was read but the
    # configured allowed_group isn't among it — usually the admin entered the
    # group's display name instead of its object ID, or the wrong group.
    # allowed_group may be a comma/space-separated LIST of Entra group object IDs;
    # membership in ANY one of them grants login.
    # Split allowed_group into a list and refuse users in none of them.
    import re as _re_grp
    allowed = [g for g in _re_grp.split(r"[\s,]+", str(allowed_group or "")) if g.strip()]
    if allowed and not (set(member_of or []) & set(allowed)):
        # Distinguish "no groups read at all" from "groups read but none allowed".
        if not member_of:
            raise OidcError(
                "Entra user is not a member of the allowed group(s) — the hub read "
                "0 groups for you (the id_token had no groups claim and the Graph "
                "app-token lookup returned nothing). Ensure the app registration "
                "has Group.Read.All (application) granted + admin-consented, then "
                "retry; the allowed-group gate cannot evaluate without membership."
            )
        raise OidcError(
            f"Entra user is not a member of any of the {len(allowed)} allowed "
            f"group(s) (read {len(member_of)} group(s) for you). Each allowed-group "
            "entry must be the group's OBJECT ID (a UUID), not its display name."
        )

    return groups_and_tenants_for_membership(hub, member_of)


def entra_sync_targets(hub, oid, member_of, allowed_group):
    """Identify a changed identity under the same lock used by token issuance."""
    groups, tenants = _entra_membership(hub, member_of, allowed_group)
    existing = (hub.state.system_state.get("users") or {}).get(oid)
    changed = (existing is None or existing.get("auth_type") != "entra"
               or existing.get("groups", []) != groups
               or existing.get("tenants", []) != tenants)
    return ([oid] if changed else []), []


def provision_or_sync_entra_user(hub, oid: str, email: str, name: str,
                                 member_of: list, allowed_group: str = "",
                                 *, _token_guarded=False) -> dict:
    """Provision or re-sync an Entra user from its verified group membership.

    The stable Entra oid is the user ID. Directory groups determine the LM
    groups and tenant grants; a change invalidates sessions. When durable API
    tokens are enabled the caller must first revoke affected families under
    the identity lock, and retain that lock through session issuance.
    """
    import api_tokens
    if api_tokens._durable_enabled and not _token_guarded:
        raise RuntimeError("Entra provisioning requires the API token identity guard")
    group_ids, tenant_ids = _entra_membership(hub, member_of, allowed_group)
    # Look up the user's existing record.
    users = hub.state.system_state.setdefault("users", {})
    now = time.time()
    existing = users.get(oid)
    if existing is None:
        # Auto-provision: no password_hash (Entra users can't local-login),
        # no per-user perms (groups drive RBAC), not protected.
        record = {
            "auth_type": "entra",
            "groups": group_ids,
            "tenants": tenant_ids,
            "permissions": {},
            "protected": False,
            "email": email,
            "name": name,
            "updated_at": now,
        }
        # Store the new record, mark state for saving, log and return it.
        users[oid] = record
        hub.state._mark_dirty()
        logger.info("Entra auto-provisioned user %s (groups=%s tenants=%s)",
                    oid, group_ids, tenant_ids)
        return record
    # Re-sync: replace the directory-derived sets if they changed.
    changed = (existing.get("auth_type") != "entra"
               or existing.get("groups", []) != group_ids
               or existing.get("tenants", []) != tenant_ids)
    # Update the record with the latest directory data.
    existing["groups"] = group_ids
    existing["tenants"] = tenant_ids
    existing["email"] = email or existing.get("email", "")
    existing["name"] = name or existing.get("name", "")
    existing["auth_type"] = "entra"
    existing["updated_at"] = now
    # Persist and invalidate live sessions when access changed.
    if changed:
        hub.state._mark_dirty()
        # Reuse the hub's session-invalidation helper so a dropped group/tenant
        # takes effect immediately (matches every other perm/tenant change).
        from api import _invalidate_user_sessions
        _invalidate_user_sessions(hub, oid, _skip_api_tokens=_token_guarded)
        logger.info("Entra re-synced user %s (groups=%s tenants=%s)",
                    oid, group_ids, tenant_ids)
    return existing


def build_user_data(hub, user_record: dict, user_id: str) -> dict:
    """Build the 7-key ``user_data`` dict the session machinery expects (the
    same shape ``routes/auth.local_login`` builds for a local user). Entra
    users are never protected and never carry a tenant_id beyond their
    derived set."""
    # Compute effective permissions and gather the fields the session needs
    # (blank grants name no tenant and are dropped).
    perms = resolve_effective_permissions(hub, user_record)
    tenants = granted_tenants(user_record.get("tenants"))
    name = str(user_record.get("name") or "")
    email = str(user_record.get("email") or "")
    # Session data in the shape local logins use.
    return {
        "user_id": user_id,           # the Entra oid GUID (stable key)
        "auth_type": "entra",
        "name": name,
        "email": email,
        "display_name": name or email or user_id,   # what the UI shows
        "permissions": perms,
        "tenants": tenants,
        "tenant_id": tenants[0] if tenants else None,
        "protected": False,
    }