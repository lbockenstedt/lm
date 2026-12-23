"""Loopback-only first-login and Azure/Entra setup server.

This module uses only the Python standard library. Run it behind an
authenticated SSH tunnel until a separate deployment has validated HTTPS and
the production identity integration.
"""

from __future__ import annotations

import copy
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading
import time
from http.cookies import SimpleCookie
from urllib.parse import urlsplit


_GUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_STATE_LOCKS: dict[str, threading.RLock] = {}
_STATE_LOCKS_GUARD = threading.Lock()
_PASSWORD_ITERATIONS = 260_000
_SESSION_TTL_S = 60 * 60
_ENROLLMENT_TTL_S = 15 * 60
_BROWSER_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_BODY_BYTES = 16 * 1024
_DEFAULT_STATE = {
    "version": 1,
    "admin_password_hash": "",
    "enrollment": None,
    "sessions": {},
    "login_failures": 0,
    "locked_until": 0,
    "azure_config": None,
}
_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/portal.js": ("portal.js", "text/javascript; charset=utf-8"),
    "/portal.css": ("portal.css", "text/css; charset=utf-8"),
}
_AZURE_FIELDS = {
    "tenant_id",
    "client_id",
    "redirect_uri",
    "redirect_uris",
    "developer_group_id",
    "admin_group_id",
    "key_path",
    "cert_path",
}


class SetupError(Exception):
    """Raised for invalid setup state or configuration."""


def _lock_for(path: Path) -> threading.RLock:
    """Return a process-local lock for a state file path."""
    key = str(path)
    with _STATE_LOCKS_GUARD:
        return _STATE_LOCKS.setdefault(key, threading.RLock())


def _validate_state_path(state_path: str | os.PathLike[str]) -> Path:
    """Require an absolute state-file path with a non-symlink parent."""
    path = Path(state_path)
    if not path.is_absolute():
        raise SetupError("state file path must be absolute")
    parent = path.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        info = parent.lstat()
    except OSError as exc:
        raise SetupError("state directory is unavailable") from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) & 0o077
    ):
        raise SetupError("state directory must be service-owned with mode 0700")
    return path


def _read_state(path: Path) -> dict:
    """Read and validate the private JSON state file, or return empty state."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return copy.deepcopy(_DEFAULT_STATE)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise SetupError("state file must be a regular file owned by the service user")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise SetupError("state file permissions must be 0600 or stricter")
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            fd = -1
            data = json.load(stream)
    finally:
        if fd >= 0:
            os.close(fd)
    if not isinstance(data, dict) or data.get("version") != 1:
        raise SetupError("unsupported setup state format")
    state = copy.deepcopy(_DEFAULT_STATE)
    state.update(data)
    return state


def _write_state(path: Path, state: dict) -> None:
    """Atomically persist private JSON state with owner-only permissions."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".portal-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(state, stream, separators=(",", ":"), allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise


def _update_state(state_path: str | os.PathLike[str], operation):
    """Serialize a state read-modify-write operation within this process."""
    path = _validate_state_path(state_path)
    with _lock_for(path):
        lock_fd = os.open(
            str(path) + ".lock",
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            state = _read_state(path)
            try:
                result = operation(state)
            except Exception:
                _write_state(path, state)
                raise
            _write_state(path, state)
            return result
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)


def _token_hash(token: str) -> str:
    """Hash a bearer token before it is stored or compared."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _add_session(state: dict, session_token: str, csrf_token: str, now: float) -> None:
    """Keep at most five active opaque sessions for the local administrator."""
    sessions = state.setdefault("sessions", {})
    for key, record in list(sessions.items()):
        if float(record.get("expires_at", 0)) <= now:
            sessions.pop(key, None)
    if len(sessions) >= 5:
        oldest = sorted(
            sessions.items(),
            key=lambda item: float(item[1].get("expires_at", 0)),
        )
        for key, _record in oldest[: len(sessions) - 4]:
            sessions.pop(key, None)
    sessions[_token_hash(session_token)] = {
        "csrf_hash": _token_hash(csrf_token),
        "expires_at": now + _SESSION_TTL_S,
    }


def _password_hash(password: str) -> str:
    """Hash a password with LM's established PBKDF2-SHA256 storage format."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("ascii"), _PASSWORD_ITERATIONS
    )
    return f"{salt}${digest.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time check of the stored PBKDF2-SHA256 password hash."""
    try:
        salt, expected = stored_hash.split("$", 1)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt.encode("ascii"), _PASSWORD_ITERATIONS
        ).hex()
        return hmac.compare_digest(actual, expected)
    except (AttributeError, UnicodeError, ValueError):
        return False


def _valid_password(password: object) -> bool:
    """Enforce a usable first-admin password length and reject controls."""
    return (
        isinstance(password, str)
        and 14 <= len(password) <= 128
        and not any(ord(char) < 32 or ord(char) == 127 for char in password)
    )


def issue_enrollment_proof(
    state_path: str | os.PathLike[str],
    *,
    now: float | None = None,
) -> str:
    """Create one expiring proof and return its secret once to the SSH console."""
    current_time = time.time() if now is None else now
    proof = secrets.token_urlsafe(32)

    def store(state):
        """Store only the proof digest while setup remains incomplete."""
        if state.get("admin_password_hash"):
            raise SetupError("initial administrator is already configured")
        existing = state.get("enrollment") or {}
        if float(existing.get("expires_at", 0)) > current_time:
            raise SetupError("an unexpired enrollment proof already exists")
        state["enrollment"] = {
            "token_hash": _token_hash(proof),
            "expires_at": current_time + _ENROLLMENT_TTL_S,
        }

    _update_state(state_path, store)
    return proof


def approve_browser_enrollment(
    state_path: str | os.PathLike[str],
    fingerprint: str,
    *,
    now: float | None = None,
) -> None:
    """Approve a browser fingerprint; the caller must authenticate the operator."""
    if not isinstance(fingerprint, str) or not _BROWSER_FINGERPRINT_RE.fullmatch(fingerprint):
        raise SetupError("invalid browser enrollment fingerprint")

    def store(state):
        """Never replace a live approval or an already configured administrator."""
        current_time = time.time() if now is None else now
        if state.get("admin_password_hash"):
            raise SetupError("initial administrator is already configured")
        existing = state.get("enrollment") or {}
        if float(existing.get("expires_at", 0)) > current_time:
            raise SetupError("an unexpired enrollment proof already exists")
        state["enrollment"] = {
            "token_hash": fingerprint,
            "expires_at": current_time + _ENROLLMENT_TTL_S,
            "method": "browser-fingerprint",
        }

    _update_state(state_path, store)


def complete_enrollment(
    state_path: str | os.PathLike[str],
    proof: str,
    password: str,
    *,
    now: float | None = None,
    allow_browser_enrollment: bool = False,
) -> tuple[str, str]:
    """Atomically consume the proof, set the first password, and mint a session."""
    if not isinstance(proof, str) or not proof:
        raise SetupError("enrollment proof is invalid, expired, or already used")
    if not _valid_password(password):
        raise SetupError("password must be 14–128 characters without control characters")
    session_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)

    def consume(state):
        """Check and consume the one-time proof under the state lock."""
        current_time = time.time() if now is None else now
        enrollment = state.get("enrollment") or {}
        submitted_hash = _token_hash(proof)
        stored_hash = enrollment.get("token_hash", "")
        if (
            state.get("admin_password_hash")
            or not stored_hash
            or current_time >= float(enrollment.get("expires_at", 0))
            or (enrollment.get("method") == "browser-fingerprint" and not allow_browser_enrollment)
            or not hmac.compare_digest(submitted_hash, stored_hash)
        ):
            raise SetupError("enrollment proof is invalid, expired, or already used")
        state["admin_password_hash"] = _password_hash(password)
        state["enrollment"] = None
        state["login_failures"] = 0
        state["locked_until"] = 0
        _add_session(state, session_token, csrf_token, current_time)

    _update_state(state_path, consume)
    return session_token, csrf_token


def create_login_session(
    state_path: str | os.PathLike[str],
    password: str,
    *,
    now: float | None = None,
) -> tuple[str, str]:
    """Verify the admin password with lockout and create an opaque session."""
    current_time = time.time() if now is None else now
    session_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)

    def authenticate(state):
        """Apply lockout and verify the configured administrator password."""
        if not state.get("admin_password_hash"):
            raise SetupError("initial administrator setup is required")
        if float(state.get("locked_until", 0)) > current_time:
            raise SetupError("login temporarily locked; try again later")
        if not _verify_password(password, state["admin_password_hash"]):
            failures = int(state.get("login_failures", 0)) + 1
            state["login_failures"] = failures
            if failures >= 5:
                state["login_failures"] = 0
                state["locked_until"] = current_time + 300
            raise SetupError("invalid credentials")
        state["login_failures"] = 0
        state["locked_until"] = 0
        _add_session(state, session_token, csrf_token, current_time)

    _update_state(state_path, authenticate)
    return session_token, csrf_token


def validate_session(
    state_path: str | os.PathLike[str],
    session_token: str,
    csrf_token: str = "",
    *,
    require_csrf: bool = False,
    now: float | None = None,
) -> bool:
    """Validate an opaque session and, for mutations, its CSRF proof."""
    current_time = time.time() if now is None else now

    def check(state):
        """Check the hashed session and optional CSRF token."""
        sessions = state.setdefault("sessions", {})
        key = _token_hash(session_token)
        record = sessions.get(key)
        if not record or float(record.get("expires_at", 0)) <= current_time:
            sessions.pop(key, None)
            return False
        if require_csrf:
            return bool(csrf_token) and hmac.compare_digest(
                _token_hash(csrf_token), record.get("csrf_hash", "")
            )
        return True

    return _update_state(state_path, check)


def revoke_session(state_path: str | os.PathLike[str], session_token: str) -> None:
    """Invalidate an administrator session immediately on logout."""
    def remove(state):
        """Remove the hashed bearer token from the session registry."""
        state.setdefault("sessions", {}).pop(_token_hash(session_token), None)

    _update_state(state_path, remove)


def _safe_file(path_value: object, *, private_key: bool) -> str:
    """Check an operator-provisioned PEM path without returning file contents."""
    if not isinstance(path_value, str) or not path_value or not os.path.isabs(path_value):
        raise SetupError("certificate and key paths must be absolute")
    path = Path(path_value)
    try:
        info = path.lstat()
    except OSError as exc:
        raise SetupError("certificate or key file is not available") from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (0, os.geteuid())
        or stat.S_IMODE(info.st_mode) & 0o022
        or (private_key and stat.S_IMODE(info.st_mode) & 0o004)
        or not os.access(path, os.R_OK, effective_ids=True)
    ):
        raise SetupError("certificate or key permissions are unsafe or unreadable by the service")
    try:
        with open(path, "rb") as stream:
            prefix = stream.read(4096)
    except OSError as exc:
        raise SetupError("certificate or key file is not readable by the service") from exc
    marker = b"PRIVATE KEY-----" if private_key else b"BEGIN CERTIFICATE-----"
    if marker not in prefix:
        raise SetupError("certificate or key file is not valid PEM")
    return str(path)


def validate_azure_config(data: object) -> dict:
    """Validate nonsecret Entra settings and protected operator key paths."""
    if not isinstance(data, dict) or set(data) != _AZURE_FIELDS:
        raise SetupError("invalid Azure configuration fields")
    for field in ("tenant_id", "client_id", "developer_group_id"):
        value = data.get(field)
        if not isinstance(value, str) or not _GUID_RE.fullmatch(value):
            raise SetupError(f"{field} must be an Entra object-ID GUID")
    admin_group_id = data.get("admin_group_id") or ""
    if admin_group_id and (
        not isinstance(admin_group_id, str) or not _GUID_RE.fullmatch(admin_group_id)
    ):
        raise SetupError("admin_group_id must be an Entra object-ID GUID or empty")
    primary = _valid_redirect_uri(data.get("redirect_uri"))
    redirect_uris = data.get("redirect_uris")
    if not isinstance(redirect_uris, list) or not redirect_uris or len(redirect_uris) > 16:
        raise SetupError("redirect_uris must contain the HTTPS callback allowlist")
    redirects = [_valid_redirect_uri(uri) for uri in redirect_uris]
    if primary not in redirects:
        raise SetupError("redirect_uri must appear in redirect_uris")
    key_path = _safe_file(data.get("key_path"), private_key=True)
    cert_path = _safe_file(data.get("cert_path"), private_key=False)
    return {
        "tenant_id": data["tenant_id"].lower(),
        "client_id": data["client_id"].lower(),
        "redirect_uri": primary,
        "redirect_uris": list(dict.fromkeys(redirects)),
        "developer_group_id": data["developer_group_id"].lower(),
        "admin_group_id": admin_group_id.lower(),
        "key_path": key_path,
        "cert_path": cert_path,
        "state": "saved",
        "auth_available": False,
    }


def _valid_redirect_uri(value: object) -> str:
    """Require an exact HTTPS callback URI with no embedded credentials/query."""
    if (
        not isinstance(value, str)
        or len(value) > 2048
        or "\\" in value
        or any(char.isspace() for char in value)
    ):
        raise SetupError("redirect URI must be an HTTPS URL")
    parsed = urlsplit(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise SetupError("redirect URI must contain a valid HTTPS authority") from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or (port is not None and not 1 <= port <= 65535)
        or parsed.query
        or parsed.fragment
    ):
        raise SetupError("redirect URI must be an exact HTTPS URL without query or fragment")
    return value


def save_azure_config(state_path: str | os.PathLike[str], config: dict) -> None:
    """Persist only validated, nonsecret Azure configuration values."""
    validated = validate_azure_config(config)

    def store(state):
        """Replace the saved config without enabling authentication."""
        if not state.get("admin_password_hash"):
            raise SetupError("administrator login is required")
        state["azure_config"] = validated

    _update_state(state_path, store)


def get_setup_status(
    state_path: str | os.PathLike[str], *, browser_enrollment_enabled: bool = False,
) -> dict:
    """Return nonsecret setup progress without activating Entra authentication."""
    path = _validate_state_path(state_path)
    return _read_only_state(path, lambda state: {
        "setup_required": not bool(state.get("admin_password_hash")),
        "azure_config_saved": bool(state.get("azure_config")),
        "entra_auth_available": False,
        "access_mode": "loopback-ssh-tunnel",
        "browser_enrollment_available": browser_enrollment_enabled,
    })


def get_azure_config(state_path: str | os.PathLike[str]) -> dict | None:
    """Return saved nonsecret Azure settings after the caller authenticates."""
    return _read_only_state(
        _validate_state_path(state_path),
        lambda state: dict(state.get("azure_config") or {}) or None,
    )


def _read_only_state(path: Path, operation):
    """Read state under the same cross-process lock used for atomic updates."""
    with _lock_for(path):
        lock_fd = os.open(
            str(path) + ".lock",
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_SH)
            return operation(_read_state(path))
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)


def _loopback_peer(handler: BaseHTTPRequestHandler) -> bool:
    """Require both the TCP peer and requested host to be loopback."""
    try:
        peer = ipaddress.ip_address(handler.client_address[0])
        host = urlsplit("//" + handler.headers.get("Host", "")).hostname or ""
        host_ip = ipaddress.ip_address(host)
        return peer.is_loopback and host_ip.is_loopback
    except ValueError:
        host = (handler.headers.get("Host", "").split(":", 1)[0]).lower()
        return ipaddress.ip_address(handler.client_address[0]).is_loopback and host == "localhost"


class _SetupHandler(BaseHTTPRequestHandler):
    """Handle static portal assets and loopback-only setup APIs."""

    server_version = "DeveloperPortal"
    sys_version = ""

    def log_message(self, format_string: str, *args) -> None:
        """Log only method and path, never headers, bodies, query, or credentials."""
        path = urlsplit(self.path).path
        print(f"DeveloperPortal {self.command} {path} {args[1] if len(args) > 1 else ''}")

    def _send_json(self, status: int, payload: dict, *, session: str = "", csrf: str = "") -> None:
        """Write a no-store JSON response and optional HttpOnly session cookie."""
        body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        if session:
            self.send_header(
                "Set-Cookie",
                f"dev_portal_session={session}; Path=/; Max-Age={_SESSION_TTL_S}; HttpOnly; SameSite=Strict",
            )
            self.send_header(
                "Set-Cookie",
                f"dev_portal_csrf={csrf}; Path=/; Max-Age={_SESSION_TTL_S}; HttpOnly; SameSite=Strict",
            )
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, status: int, message: str) -> None:
        """Send a generic JSON error without echoing submitted credentials."""
        self._send_json(status, {"detail": message})

    def _request_path(self) -> str | None:
        """Reject query strings so credentials cannot be placed in URLs."""
        parsed = urlsplit(self.path)
        if parsed.query or parsed.fragment or parsed.path != self.path:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Query strings are not accepted")
            return None
        return parsed.path

    def _read_json(self) -> dict | None:
        """Read a small JSON object without logging the body."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid request length")
            return None
        if length <= 0 or length > _MAX_BODY_BYTES:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid request size")
            return None
        try:
            value = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Valid JSON is required")
            return None
        if not isinstance(value, dict):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "A JSON object is required")
            return None
        return value

    def _origin_is_same(self) -> bool:
        """Require an exact Origin match to the loopback Host and request scheme."""
        origin = self.headers.get("Origin", "")
        expected = f"http://{self.headers.get('Host', '')}"
        return bool(origin) and hmac.compare_digest(origin, expected)

    def _cookies(self) -> tuple[str, str]:
        """Read the opaque session and readable CSRF cookies."""
        parsed = SimpleCookie()
        parsed.load(self.headers.get("Cookie", ""))
        session = parsed.get("dev_portal_session")
        csrf = parsed.get("dev_portal_csrf")
        return (session.value if session else "", csrf.value if csrf else "")

    def _require_session(self, *, csrf: bool = False) -> tuple[str, str] | None:
        """Require an active admin session and optionally matching CSRF proof."""
        session, cookie_csrf = self._cookies()
        header_csrf = self.headers.get("X-CSRF-Token", "")
        if not validate_session(
            self.server.state_path,
            session,
            header_csrf,
            require_csrf=csrf,
        ):
            self._send_error_json(HTTPStatus.UNAUTHORIZED, "Administrator sign-in required")
            return None
        if csrf and (
            not self._origin_is_same()
            or not cookie_csrf
            or not hmac.compare_digest(cookie_csrf, header_csrf)
        ):
            self._send_error_json(HTTPStatus.FORBIDDEN, "Same-origin CSRF validation failed")
            return None
        return session, cookie_csrf

    def _secure_request(self) -> bool:
        """Gate every route to a direct loopback SSH tunnel and reject URL secrets."""
        if not _loopback_peer(self):
            self._send_error_json(HTTPStatus.FORBIDDEN, "Use the authenticated loopback tunnel")
            return False
        return self._request_path() is not None

    def do_GET(self) -> None:
        """Serve the static UI or nonsecret setup status/session data."""
        if not self._secure_request():
            return
        path = urlsplit(self.path).path
        if path in _ASSETS:
            filename, content_type = _ASSETS[path]
            asset = Path(__file__).with_name(filename).read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(asset)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            )
            self.end_headers()
            self.wfile.write(asset)
            return
        if path == "/api/setup/status":
            self._send_json(HTTPStatus.OK, get_setup_status(
                self.server.state_path,
                browser_enrollment_enabled=self.server.browser_enrollment_enabled,
            ))
            return
        if path == "/api/setup/session":
            cookies = self._require_session()
            if not cookies:
                return
            config = get_azure_config(self.server.state_path)
            self._send_json(
                HTTPStatus.OK,
                {
                    "authenticated": True,
                    "csrf_token": cookies[1],
                    "azure_config": config,
                },
            )
            return
        self._send_error_json(HTTPStatus.NOT_FOUND, "Not found")

    def do_POST(self) -> None:
        """Handle enrollment, login, and logout without logging credentials."""
        if not self._secure_request():
            return
        path = urlsplit(self.path).path
        if path in ("/api/setup/enroll", "/api/setup/login") and not self._origin_is_same():
            self._send_error_json(HTTPStatus.FORBIDDEN, "Same-origin validation failed")
            return
        data = self._read_json()
        if data is None:
            return
        if path == "/api/setup/enroll":
            if set(data) != {"proof", "password", "password_confirm"}:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid enrollment fields")
                return
            if data["password"] != data["password_confirm"]:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Passwords do not match")
                return
            try:
                session, csrf = complete_enrollment(
                    self.server.state_path, data["proof"], data["password"],
                    allow_browser_enrollment=self.server.browser_enrollment_enabled,
                )
            except SetupError as exc:
                status = HTTPStatus.CONFLICT if "already configured" in str(exc) else HTTPStatus.FORBIDDEN
                self._send_error_json(status, str(exc))
                return
            self._send_json(
                HTTPStatus.CREATED,
                {"authenticated": True, "csrf_token": csrf, "azure_config": None},
                session=session,
                csrf=csrf,
            )
            return
        if path == "/api/setup/login":
            if set(data) != {"password"}:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid login fields")
                return
            try:
                session, csrf = create_login_session(self.server.state_path, data["password"])
            except SetupError as exc:
                self._send_error_json(HTTPStatus.UNAUTHORIZED, str(exc))
                return
            self._send_json(
                HTTPStatus.OK,
                {"authenticated": True, "csrf_token": csrf},
                session=session,
                csrf=csrf,
            )
            return
        if path == "/api/setup/logout":
            cookies = self._require_session(csrf=True)
            if not cookies:
                return
            revoke_session(self.server.state_path, cookies[0])
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header(
                "Set-Cookie",
                "dev_portal_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict",
            )
            self.send_header(
                "Set-Cookie",
                "dev_portal_csrf=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict",
            )
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        self._send_error_json(HTTPStatus.NOT_FOUND, "Not found")

    def do_PUT(self) -> None:
        """Save nonsecret Azure OIDC settings without enabling authentication."""
        if not self._secure_request():
            return
        if urlsplit(self.path).path != "/api/setup/azure-config":
            self._send_error_json(HTTPStatus.NOT_FOUND, "Not found")
            return
        if not self._require_session(csrf=True):
            return
        data = self._read_json()
        if data is None:
            return
        try:
            save_azure_config(self.server.state_path, data)
        except SetupError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return
        self._send_json(
            HTTPStatus.OK,
            {
                "saved": True,
                "auth_available": False,
                "message": "Configuration saved; Entra sign-in is not active until integration is verified.",
            },
        )


class LoopbackSetupServer(ThreadingHTTPServer):
    """HTTP server with an explicit state path and loopback-only binding."""

    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self, address: tuple[str, int], state_path: str, *,
        browser_enrollment_enabled: bool = False,
    ):
        """Bind only to a loopback address and validate the private state path."""
        if not ipaddress.ip_address(address[0]).is_loopback:
            raise SetupError("setup server must bind to a loopback address")
        if type(browser_enrollment_enabled) is not bool:
            raise SetupError("browser enrollment switch must be boolean")
        self.browser_enrollment_enabled = browser_enrollment_enabled
        self.state_path = str(_validate_state_path(state_path))
        super().__init__(address, _SetupHandler)


def serve(state_path: str, host: str = "127.0.0.1", port: int = 8765) -> None:
    """Run the standard-library setup UI until the operator stops the process."""
    with LoopbackSetupServer((host, port), state_path) as server:
        server.serve_forever(poll_interval=0.25)


def main(argv: list[str] | None = None) -> int:
    """Start the setup server with an explicit state path and loopback bind."""
    import argparse

    parser = argparse.ArgumentParser(description="Run the loopback-only Developer portal setup UI")
    parser.add_argument("--state-file", default=os.environ.get("LM_DEV_PORTAL_STATE_FILE"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    if not args.state_file:
        parser.error("--state-file or LM_DEV_PORTAL_STATE_FILE is required")
    serve(args.state_file, args.host, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
