"""LM Hub HTTP/WebSocket surface (FastAPI).

This module builds the FastAPI app that serves the Hub WebUI and integration
endpoints, and runs the uvicorn server that hosts it. It owns:

- Sessions & auth — cookie-based login/logout/setup, the in-memory ``_sessions``
  token→session map (persisted to ``sessions.json`` so a logged-in user survives
  a triggered update/restart; see ``_save_sessions``/``_load_sessions``), the
  per-request ``_session_user`` validator, and admin session listing/revocation.
- Hub data cache hooks — every module page is served from the hub data cache
  (``warm_cache.py``); this module tells it which tenants have active users
  (``_cache_active_scopes``), refreshes a user's data at login
  (``cache_kick_login``) and maps legacy module keys onto it
  (``_refresh_module_all_tenants``).
- Simulations (cs) relay — mounts the ported Client-Sim operator UI routes
  (``register_simulations_routes``) and relays cs telemetry/events through to
  the LM cs spoke; the spoke is relay-only, so no auto-provisioning logic runs
  here (that brain lives in the pxmx agent, ``pxmx/agent/src/usb_provision.py``).
- Update trigger — ``perform_update`` orchestrates a hub self-update and, on
  success, schedules ``lm-self-restart`` (after flushing sessions to disk).

The app factory is ``create_app(hub)``; the server entrypoint is
``run_api_server``. Audience: Hub developers. For the user-facing manual see
``docs/user_manual.md``; for the REST reference see ``docs/api.md``.

Route map & auth contract
-------------------------

Routes are grouped by feature but NOT in one contiguous block — a top-down
reader encounters them in roughly this order:

  * Setup / spoke approvals / product config (``/setup/*``) — admin-only.
  * NetBox→CPPM IPAM sync (``/api/cppm/sync-endpoints`` etc.) — admin-only.
  * Firewall data + CRUD (``/api/firewall/*``).
  * Multi-instance product CRUD factory (``_instance_crud`` — NAC/IPAM/Directory).
  * CPPM / NAC devices, sessions, logs, roles (``/api/cppm/*``).
  * Device detail + aggregate + pxmx VMs (``/api/device/*``, ``/api/pxmx/*``).
  * Dashboard + global search (``/api/search`` → ``cross_system_search``).
  * Diagnostics + recovery + bug-report (``/api/diagnostics``, ``/api/bug-report``).
  * LDAP relay (``/api/ldap/*``).
  * NetBox data + CRUD (``/api/netbox/*``).
  * Tenants + users (``/setup/tenants``, ``/setup/users``).
  * Auth routes (``/auth/login``, ``/auth/me``, ``/auth/logout``, ``/auth/setup``,
    ``/auth/prefixes``) — defined LATE, near the end of ``create_app``.
  * Admin subnet-filter toggle (``/admin/subnet-filter-config``).
  * Admin common-VRF setting (``/admin/common-vrfs``).
  * Generic Agent API (``/api/agent/*``, ``/api/generic/provision``).
  * DNS relay (``/api/dns/*``).
  * DHCP relay (``/api/dhcp/*``).
  * Cache management (``/admin/cache/*``, ``/auth/cache/*``).
  * Simulations (``/sim/api/*``) — mounted via ``register_simulations_routes``.

Auth (enforced by ``access_control_middleware``): every ``/api/``, ``/setup/``,
``/admin/``, ``/auth/``, ``/sim/api/`` path requires a valid ``lm_session`` cookie
(``_session_user``) except a small public set (``/auth/login``, ``/auth/me``,
``/auth/setup``, ``/status``, ``/sim/api/init``, ``/sim/api/health``).
``/setup/*`` and ``/admin/*`` additionally require an admin session;
``/sim/api/*`` requires the ``cs`` right OR admin. ``?tenant=`` is scoped — a
non-admin user can only request tenants they're authorised for
(``_check_tenant_access``).

The auth/tenant helper closures (``_session_user``, ``_is_admin``,
``_has_cs_access``, ``_check_tenant_access``, ``_resolve_tenant``,
``_effective_tenant*``, ``_filter_session*``) are defined LATE in ``create_app``
(search for ``def _session_user``) but used by routes ~3,500 lines earlier.
Python resolves them at call time, so this works — but a top-down reader hits the
first use long before the definition. Jump to ``def _session_user`` to find them.

Error-response conventions:
  * Spoke down / not connected → ``raise HTTPException(503, "…not connected")``.
    This is the uniform convention for relay GETs (CPPM, firewall, pxmx, NetBox,
    DNS, DHCP, LDAP) — HTTP-level monitors see the 503 directly.
  * Spoke connected but reported an error → ``raise HTTPException(502, "…")``
    (e.g. ``_cppm_unwrap`` raises 502 on a ``status: ERROR`` payload).
  * Success token: ``"ok"`` (``{"status": "ok", "message": "…", "pushed": bool}``
    for config pushes). Use ``"ok"`` for the top-level status of a simple success.
  * ``"partial_success"`` is retained for multi-target / config-push responses where
    the hub saved locally but could not reach a spoke — those also carry a
    ``"pushed": bool`` (and a count where applicable) so a monitor can distinguish
    fully-pushed from partially-pushed. Do NOT rename these to ``"ok"``.
  * Exception: the update-trigger (``/setup/update``) keeps ``"status": "success"``
    because ``webui/update_handler.js`` keys its restart-poll off that literal.
Match these conventions when adding a route; add ``logger.exception(...)`` before
a bare ``raise HTTPException(500, detail=str(e))`` so hub logs capture the trace
(a handful of older sites still lack it — add it when you touch them).
"""

# Standard-library modules used across the hub API: files, regexes, TLS, async, encoding,
# JSON, time, ids, logging, hashing, secure tokens and IP parsing.
import copy
import os
import re
import ssl
import asyncio
import base64
import functools
import json
import time
import uuid
import logging
import hashlib
import secrets
import ipaddress
# FastAPI app, errors, request and WebSocket types.
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect

# Shared logging runtime toggle (lm/core/src/logging_setup.py). Used by the
# "Enable Debug" button so the hub process itself flips to DEBUG — not just
# the broadcasted spokes/agents. Two-tier import + fallback for deploy safety.
try:
    from logging_setup import set_log_level
except ImportError:
    try:
        from core.src.logging_setup import set_log_level
    except ImportError:
        def set_log_level(enabled):  # minimal fallback (hub always has core/src)
            """Fallback: set the root and every known logger to DEBUG or INFO; return the level."""
            import logging as _logging
            lvl = _logging.DEBUG if enabled else _logging.INFO
            _logging.getLogger().setLevel(lvl)
            for _n in list(_logging.root.manager.loggerDict):
                _logging.getLogger(_n).setLevel(lvl)
            return lvl
# Response types, CORS middleware, and Starlette's WebSocket state enum.
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.websockets import WebSocketState
# Type hints.
from typing import Any, Dict
# NOTE: any typing name used in an annotation on a nested `def` inside
# create_app() (e.g. ``Dict[str, Any]``) MUST be imported here at module scope.
# Nested-def annotations are evaluated when create_app() runs (at app build),
# NOT at module import, so a missing name raises NameError at startup — the
# .117→.121 regression. ``str | None`` (PEP 604) in nested-def return annotations
# also evaluates at def-time and needs Python 3.10+ (prod is 3.11; the dev box
# is 3.9, so prefer ``Optional[X]`` over ``X | None`` in nested defs).
# uvicorn serves the app; websockets is the WS library the hub's spoke code was written for.
import uvicorn
import websockets

# Hub logger.
logger = logging.getLogger("Hub")


class StarletteWSAdapter:
    """Expose the ``websockets``-lib server-socket API on top of a Starlette
    ``WebSocket`` so ``LabManagerHub.handle_connection`` (and ``send_to_spoke``,
    which calls ``ws.send(...)`` on stored connections) can run UNCHANGED on a
    FastAPI/uvicorn WebSocket route — the unified-443 merge.

    The spoke protocol is JSON text only (no binary, no subprotocols), so
    ``recv``/``send`` map to ``receive_text``/``send_text``. ``async for msg in
    ws:`` maps to a receive loop that stops on ``WebSocketDisconnect``.
    ``remote_address`` maps to ``websocket.client``. Sends are serialized with an
    ``asyncio.Lock`` so the many hub background loops that push to a given spoke
    can't interleave ASGI send frames on the same socket.
    """

    def __init__(self, websocket: WebSocket):
        """Wrap the Starlette WebSocket with a send lock and empty probe/peer-cert state."""
        # Underlying Starlette socket and a lock so sends never interleave.
        self._ws = websocket
        self._send_lock = asyncio.Lock()
        # App-layer liveness probe wiring (see _install_active_connection's
        # half-open zombie check). uvicorn owns WS-layer keepalive pings and does
        # NOT surface pong waiters to the application, so the hub probes liveness
        # with a signed HUB_PING/HUB_PONG round-trip at the application layer.
        # ``_probe_sender`` is armed by the hub when this connection is installed
        # (it knows the spoke_id + signing key); ``ping()`` sends a probe and
        # returns a future that resolves when the matching HUB_PONG arrives (or
        # is cancelled on close). Mirrors the ``websockets``-lib ``ping()``
        # contract the test fakes already model: ``pong_waiter = await ws.ping()``.
        self._probe_sender = None  # async (nonce) -> None, set by hub._arm_liveness_probe
        self._probe_complete = None
        self._pending_pongs: Dict[str, asyncio.Future] = {}
        self.verified_current_key_id = None
        # H1: the verified peer (client) cert identity for this connection, as a
        # tuple of SAN DNS names (subject-CN fallback) — populated by the
        # ``/ws/spoke`` route from the peer-cert injected into scope by
        # ``PeerCertWebSocketProtocol`` (see security/peer_cert_ws.py). ``None``
        # means mTLS off / no cert presented / extraction failed; the H1 gate
        # treats ``None`` as "no cert → deny HUB_REQUEST" (fail-closed). Defaults
        # to ``None`` so adapters created outside the route (test fakes) are safe.
        self.peer_cert_identity = None
        # Parsed getpeercert() dict for the mTLS-clients debug view (set by the
        # /ws/spoke route); None when no verified client cert was presented.
        self.peer_cert_raw = None

    @property
    def remote_address(self):
        """Peer (host, port) as a tuple, or None before accept."""
        client = self._ws.client  # (host, port) tuple or None pre-accept
        return tuple(client) if client else None

    @property
    def state(self):
        """websockets-lib ``WebSocketServerProtocol.state`` compatibility.

        The Diagnostics endpoint (``get_diagnostics``) reads ``ws.state`` off
        each stored spoke connection to surface ``connection_state``. The old
        ``websockets`` server socket exposed a ``State`` enum
        (OPEN/CLOSING/CLOSED/CONNECTING); this adapter maps Starlette's
        ``application_state`` to those name strings so the value serializes the
        same way in the diagnostics JSON (and any ``str(ws.state)`` consumer).
        """
        try:
            st = self._ws.application_state
        except Exception:
            return "CLOSED"
        if st == WebSocketState.CONNECTED:
            return "OPEN"
        if st == WebSocketState.CONNECTING:
            return "CONNECTING"
        return "CLOSED"

    async def recv(self) -> str:
        """Receive one text frame."""
        return await self._ws.receive_text()

    async def send(self, data: str) -> None:
        """Send one text frame, serialised with the send lock."""
        async with self._send_lock:
            await self._ws.send_text(data)

    async def close(self, code: int = 1000, reason: str = "") -> None:
        # A close mid-probe cancels outstanding ping waiters so a liveness check
        # blocked on this socket resolves to "dead" (CancelledError → the probe's
        # except → alive=False) instead of hanging until its 2s timeout.
        """Cancel pending pings, then close the socket; errors are ignored."""
        for fut in list(self._pending_pongs.values()):
            if not fut.done():
                fut.cancel()
        self._pending_pongs.clear()
        # Close under the send lock; ignore errors on an already-closed socket.
        try:
            async with self._send_lock:
                await self._ws.close(code=code, reason=reason)
        except Exception:
            pass

    def set_probe_sender(self, sender, on_complete=None) -> None:
        """Arm the app-layer liveness probe. ``sender`` is an awaitable
        ``(nonce) -> None`` that signs + sends a HUB_PING to this spoke; set by
        ``LabManagerHub._arm_liveness_probe`` once the connection is installed
        and the spoke's signing key is known. Without it ``ping()`` raises
        (treated as dead) — e.g. a pending/unauthenticated connection."""
        self._probe_sender = sender
        self._probe_complete = on_complete

    async def ping(self):
        """Send a signed HUB_PING and return a pong-waiter future (the
        ``websockets``-lib ``ping()`` contract): the caller awaits the future
        (typically with ``asyncio.wait_for``) and it resolves when the matching
        HUB_PONG arrives, is cancelled on close, or raises if the probe could
        not be sent. Used by ``_install_active_connection`` to distinguish a
        half-open zombie (no pong) from a live-but-paused spoke (pongs)."""
        if self._probe_sender is None:
            # No signing context (pending/unauthenticated) → not probeable;
            # treat as dead so the caller falls through to evict/zombie handling.
            raise ConnectionError("liveness probe unavailable (no probe sender)")
        # Fresh nonce and a future for the matching pong.
        nonce = uuid.uuid4().hex
        fut = asyncio.get_running_loop().create_future()
        self._pending_pongs[nonce] = fut
        def finish(_):
            """Release the adapter and hub nonce on reply, timeout, or close."""
            self._pending_pongs.pop(nonce, None)
            if self._probe_complete is not None:
                self._probe_complete(nonce)
        fut.add_done_callback(finish)
        # A pong can arrive while the send yields, so register before sending.
        try:
            await self._probe_sender(nonce)
        except BaseException:
            self._pending_pongs.pop(nonce, None)
            fut.cancel()
            raise
        return fut

    def resolve_pong(self, nonce: str) -> None:
        """Resolve the ping waiter for ``nonce`` (the hub's inbound dispatch
        calls this when a HUB_PONG / COMMAND_RESULT carrying the ping's
        message_id arrives). No-op if unknown/already resolved (late/dup pong)."""
        # Resolve the waiter if it is still pending.
        fut = self._pending_pongs.pop(nonce, None)
        if fut is not None and not fut.done():
            fut.set_result(None)

    def __aiter__(self):
        """Async-iterator protocol: the adapter is its own iterator."""
        return self

    async def __anext__(self) -> str:
        # Starlette raises WebSocketDisconnect on close; let it propagate
        # (async-for only catches StopAsyncIteration) so handle_connection's
        # ``except`` clean-close branch runs — sets telemetry DISCONNECTED and
        # records the connection_closed event, matching the websockets-lib path.
        """Return the next text message; a disconnect propagates to end the loop."""
        return await self._ws.receive_text()


# Spoke message types and the Simulations UI routes and tenant filter.
from messaging.protocol import Message, MessageHeader, MessagePayload
from simulations.routes import register_simulations_routes
from simulations.tenant_filter import filter_items_by_prefixes

# Access control, API tokens and VM id allocation.
import access
import api_tokens
import vmid_alloc
# Access-control / tenant-scoping / subnet-filter logic lives in the leaf
# module ``access`` (importable + testable, free of the create_app() nested-def
# annotation trap). api.py depends on access one-way; access never imports api.
# Re-exports keep the ~26 routes calling ``_unwrap_spoke(result)`` and the
# subnet-filter-config routes working with zero call-site churn. The closures
# ``_session_user``/``_is_admin``/``_filter_session*``/``get_netbox_spoke``/
# ``get_tenant_scoping`` are thin shims defined inside create_app() that delegate
# to access.* (search for ``def _session_user``).
_unwrap_spoke = access.unwrap_spoke
_same_bind_subnet = access.same_bind_subnet
_filter_config = access.filter_config
_FILTER_MODULES = access._FILTER_MODULES
_FILTER_DEFAULTS = access._FILTER_DEFAULTS

_SESSION_TTL = 8 * 3600  # 8 hours (absolute cap)
# Session-hijack (surface H) concurrency window: if the SAME lm_session cookie
# is seen from two DIFFERENT client IPs within this many seconds, that is a
# stolen/synced cookie replayed from a second host while the owner is still
# active — NOT roaming (roaming is sequential: the old IP goes quiet before the
# new one takes over). Env-overridable for tuning.
_HIJACK_WINDOW_S = float(os.environ.get("LM_SESSION_HIJACK_WINDOW_S", "120"))
# Per-user live-session cap (evicts oldest on login). The idle timeout is owned
# by access.session_user (reads LM_SESSION_IDLE_TIMEOUT_S there).
_MAX_SESSIONS_PER_USER = int(os.environ.get("LM_MAX_SESSIONS_PER_USER", "5"))
_sessions: dict = {}  # token → {user_id, expires, created, last_seen, sid, user}

# ── Login throttling (failed-attempt lockout + per-IP spray limiter) ─────────
# The throttle (consts, per-username/per-IP state, and the _login_check/_fail/
# _success/_lockout_key/_prune_ip_buckets + persistence helpers) lives in
# api_login_ratelimit.py; imported back here so ``from api import _login_check``
# (routes/auth.py) keeps resolving and behavior is unchanged. The caller passes
# the client IP (computed via _client_ip below) and the hub.
from api_login_ratelimit import (  # noqa: F401
    _lockout_key, _login_check, _login_fail, _login_success,
    _load_login_attempts,
    # Re-exported so ``api._login_attempts`` still resolves (routes + tests poke
    # them). Safe: these dicts are only ever MUTATED in place (update/pop/clear/
    # [k]=), never reassigned — this binding stays the same object the rate-limit
    # functions mutate.
    _login_attempts, _login_ip_attempts,
)


async def persist_on_shutdown(hub):
    """Graceful-shutdown flush: cache writes are debounced and state
    mutations are dirty-flagged (60s persistence loop) — persist them all
    now so a clean stop loses no coalesced writes."""
    # Flush each cache and the state; log any failure and continue.
    for name, flush in (("nw-cache", hub.nw_cache_flush_now),
                        ("le-cache", hub.le_cache_flush_now),
                        ("truenas-cache", hub.truenas_cache_flush_now),
                        ("syslog-cache", hub.syslog_cache_flush_now),
                        ("storage-perf", hub.storage_perf.flush_now),
                        ("data-cache", hub.warm_cache_flush_now),
                        ("state", hub.state._flush_if_dirty)):
        try:
            await flush()
        except Exception as e:  # noqa: BLE001 — best-effort on the way out
            logger.warning("shutdown %s flush failed: %s", name, e)


def _load_trusted_proxies() -> tuple:
    """Parse ``LM_TRUSTED_PROXIES`` (comma/space-separated IPs/CIDRs) into a
    tuple of ``(networks, raw)``. Empty when unset.

    Behind a TLS-terminating front end (Azure App Gateway / Front Door / nginx)
    the TCP peer Starlette sees is the PROXY, not the client — so the per-IP
    login-spray limiter is useless (every login shares one proxy-IP bucket →
    20 attempts = a global self-DoS) unless the real client IP is recovered
    from ``X-Forwarded-For``. But XFF is client-settable, so trusting it
    blindly is spoofable (an attacker rotates a spoofed XFF to bypass the
    per-IP cap). ``_client_ip`` trusts XFF ONLY when the immediate TCP peer
    is in this trusted set, then walks the XFF chain right-to-left skipping
    trusted hops to the first non-trusted address = the real client. Fail-
    safe: with no trusted proxies configured, XFF is ignored and the peer IP
    is used (so a misconfigured deploy self-DoSes rather than becoming
    spoofable)."""
    # Read the env var.
    raw = os.environ.get("LM_TRUSTED_PROXIES", "").strip()
    nets = []
    if raw:
        # Parse each token as an IP network; skip bad ones with a warning.
        for tok in re.split(r"[,\s]+", raw):
            tok = tok.strip()
            if not tok:
                continue
            try:
                nets.append(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                logger.warning("LM_TRUSTED_PROXIES: skipping unparseable entry %r", tok)
    return tuple(nets), raw


# Parse the trusted proxies once at import.
_TRUSTED_PROXY_NETS, _TRUSTED_PROXIES_RAW = _load_trusted_proxies()


def _ip_in_trusted(ip: str) -> bool:
    """Whether an IP address falls inside a trusted proxy network."""
    # Bad input is never trusted.
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return any(addr in net for net in _TRUSTED_PROXY_NETS)


def _install_secret_token() -> str:
    """Local install token for loopback-only setup mutations."""
    # Prefer the environment.
    tok = (os.environ.get("LM_INSTALL_SECRET") or os.environ.get("LM_SETUP_TOKEN") or "").strip()
    if tok:
        return tok
    # Else read it from the .env file.
    env_path = os.environ.get("LM_ENV_FILE", "/opt/lm/.env")
    try:
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                if k in ("LM_INSTALL_SECRET", "LM_SETUP_TOKEN") and v.strip():
                    return v.strip().strip('"').strip("'")
    except Exception:
        pass
    return ""


def _is_loopback_peer(request: Request) -> bool:
    """Whether the request's TCP peer is a loopback address."""
    # Peer host; fall back to name matching if it isn't an IP.
    peer = (request.client.host if request.client else "") or ""
    try:
        return ipaddress.ip_address(peer).is_loopback
    except ValueError:
        return peer in ("localhost", "::1")


def _is_loopback_install_request(request: Request) -> bool:
    """Allow only hub-local install scripts carrying the install/setup token."""
    # Must come from loopback.
    if not _is_loopback_peer(request):
        return False
    # Compare the supplied header token with the install secret in constant time.
    expected = _install_secret_token()
    supplied = (request.headers.get("x-install-token")
                or request.headers.get("x-setup-token")
                or request.headers.get("x-lm-install-token")
                or "")
    return bool(expected and supplied and secrets.compare_digest(supplied, expected))


def _client_ip(request: Request) -> str:
    """Best-effort real client IP for security decisions (login throttling).

    When the immediate TCP peer (``request.client.host``) is a configured
    trusted proxy (``LM_TRUSTED_PROXIES``), parse ``X-Forwarded-For`` and
    return the rightmost address that is NOT itself a trusted proxy — the
    real client. When the peer is NOT a trusted proxy, return the peer IP
    directly and IGNORE XFF (an untrusted peer's XFF is spoofable). When
    there's no trusted-proxy config at all, return the peer (fail-safe: a
    misconfigured Azure deploy self-DoSes the per-IP limiter rather than
    trusting spoofable XFF)."""
    # TCP peer.
    peer = (request.client.host if request.client else "") or "unknown"
    # No trusted proxies, or the peer isn't one: use the peer and ignore XFF.
    if not _TRUSTED_PROXY_NETS:
        return peer
    if not _ip_in_trusted(peer):
        return peer
    # Parse the X-Forwarded-For chain.
    xff = request.headers.get("x-forwarded-for", "")
    if not xff:
        return peer
    chain = [h.strip() for h in xff.split(",") if h.strip()]
    # Walk right-to-left, skipping trusted-proxy hops; the first non-trusted
    # address is the real client. If every hop is trusted (odd config), fall
    # back to the leftmost (the origin the first proxy saw).
    for hop in reversed(chain):
        if not _ip_in_trusted(hop):
            return hop
    return chain[0] if chain else peer


# Give the access layer the trusted-proxy-aware resolver so its session-IP bind
# (access.session_user) uses the same "real client IP" logic as the hub, incl.
# for WebSocket callers that bypass the HTTP middleware.
access.set_client_ip_resolver(_client_ip)


def _trusted_bind_networks():
    # The operator's shared trusted list (e.g. their Zscaler range) doubles as
    # "one client" for the session bind, so egress hops across /24s don't read
    # as a cookie hijack.
    """Trusted networks from the threat monitor's allowlist, so hops within them count as one
    client.
    """
    tm = getattr(_MODULE_HUB, "threat_monitor", None)
    return tm._allowlist_ips() if tm else []


# Hand that provider to the access layer.
access.set_bind_networks_provider(_trusted_bind_networks)


# ── HTTPS-port probe / scanner detection ────────────────────────────────────
# The hub serves a Python/FastAPI API + a static JS SPA over :443 — it never
# serves PHP/ASP/JSP/CGI, dotfiles, DB admin panels, or app-server consoles. A
# request for any of those is an automated vulnerability scanner fingerprinting
# the port, not a real client (the SPA catch-all would otherwise answer 200
# index.html and hide the probe). Matches are recorded as ``http_probe`` auth
# failures so the threat monitor tallies them and auto-blocks the source once it
# crosses the failure threshold (trusted/allow-listed IPs stay exempt).
#
# The signature lists + classifier live in ONE shared module so the edge
# components (proxy/AppBuilder/spoke UIs) that report probes back to the hub use
# the exact same signatures — no per-edge copy to drift. ``_looks_like_probe``
# is kept as a local alias for the many in-module call sites.
try:
    from security.probe_signatures import looks_like_probe as _looks_like_probe
except ImportError:  # pragma: no cover - packaging layout fallback
    from core.src.security.probe_signatures import looks_like_probe as _looks_like_probe


def _sessions_file(hub) -> str:
    """Path to the persisted session store under the hub data dir."""
    return os.path.join(hub.state.data_dir, "sessions.json")


def _cookie_secure() -> bool:
    """Whether the ``lm_session`` cookie should carry the ``Secure`` flag.

    Explicit ``LM_COOKIE_SECURE`` env wins (1/true → on, 0/false → off — the
    off switch for loopback-http dev). Without it, auto: Secure when a hub TLS
    cert is configured (``LM_TLS_CERT``), off when serving plaintext. Behind a
    TLS-terminating Azure front end that doesn't forward ``X-Forwarded-Proto``,
    set ``LM_COOKIE_SECURE=1`` explicitly so the cookie isn't replayed over any
    http hop."""
    # Explicit setting wins.
    v = os.environ.get("LM_COOKIE_SECURE", "").strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    # Otherwise on when a TLS cert is configured.
    return bool(os.environ.get("LM_TLS_CERT", "").strip())


def _record_session(hub, user_data: dict, bind_ip: str = "") -> str:
    """Mint a session token, enforce the per-user cap (evict oldest), persist.

    Centralizes session creation so every login path gets the same token entropy,
    ``sid`` (non-secret admin-revocation id), idle/created timestamps, and
    per-user cap enforcement. ``bind_ip`` is the trusted-proxy-aware client IP
    the login came from — it is stored as ``client_ip`` so the session is bound
    to that source (a cookie later presented from a different IP is rejected as
    a stolen/synced cookie; see ``access.session_user``). Binding at LOGIN
    (rather than first-use) closes the ``client_ip=None`` window where the first
    replayer would otherwise become the baseline. Returns the new opaque token."""
    # New random token and admin id, plus the time and user.
    import math as _math
    token = secrets.token_urlsafe(32)
    sid = secrets.token_hex(8)
    now = time.time()
    user_id = user_data.get("user_id")
    # Per-user cap: evict the oldest live sessions for this user beyond the cap
    # so one account can't accumulate unbounded tokens (session-fixation-style
    # amplification). ``created`` (falling back to ``expires`` for old entries)
    # is the eviction order.
    if user_id and _MAX_SESSIONS_PER_USER > 0:
        owned = [(t, s) for t, s in _sessions.items()
                 if s.get("user_id") == user_id and s.get("expires", 0) > now]
        owned.sort(key=lambda ts: ts[1].get("created", ts[1].get("expires", now)))
        while len(owned) >= _MAX_SESSIONS_PER_USER:
            old_t, _ = owned.pop(0)
            _sessions.pop(old_t, None)
    # Store the new session, bound to the login IP.
    _sessions[token] = {
        "user_id":  user_id,
        "expires":  now + _SESSION_TTL,
        "created":  now,
        "last_seen": now,
        "sid":      sid,
        "user":     user_data,
        "client_ip": (bind_ip or None),
        "ip_seen":  ({bind_ip: now} if bind_ip else {}),
    }
    # Persist and return the token.
    _save_sessions(hub)
    return token


def _end_impersonation(sess: dict) -> None:
    """Restore an impersonating session to the admin who started it."""
    # Swap back to the impersonator's identity (blank grants dropped, as when
    # any session's user is built) and clear cached prefixes.
    imp = sess.pop("impersonator", None) or {}
    sess["user_id"] = imp.get("user_id")
    sess["user"] = access.drop_blank_grants(imp.get("user") or {})
    sess.pop("prefixes", None)
    sess.pop("prefixes_at", None)


def _invalidate_user_sessions(hub, user_id, *, _skip_api_tokens=False) -> int:
    """Drop every live session for ``user_id`` and persist the revocation.

    Called on privilege/password/tenant/group change and on user deletion so a
    demoted admin's existing cookie stops granting admin (the stale-session
    window the access-control middleware would otherwise keep honoring until
    ``/auth/me`` or the 8h TTL). Returns the count dropped."""
    # No user id: nothing to drop.
    if not user_id:
        return 0
    # Sessions owned by the user (not impersonated), or ones the user started as impersonator.
    drop = [t for t, s in _sessions.items()
            if (s.get("user_id") == user_id and not s.get("impersonator"))
            or (s.get("impersonator") or {}).get("user_id") == user_id]
    for t in drop:
        _sessions.pop(t, None)
    # An admin impersonating this user falls back to their own identity rather
    # than being logged out.
    ended = [s for s in _sessions.values()
             if s.get("user_id") == user_id and s.get("impersonator")]
    for s in ended:
        _end_impersonation(s)
    # Persist and log if anything changed.
    if drop or ended:
        _save_sessions(hub)
        logger.info("Invalidated %d session(s) for user %s", len(drop), user_id)
    # Also drop the user's API tokens (bearer + refresh) so a demoted/deleted
    # user's tokens stop working too — mirrors the session invalidation.
    if not _skip_api_tokens:
        try:
            api_tokens.invalidate_user(hub, user_id)
        except Exception:  # noqa: BLE001
            pass
    return len(drop)


async def _ensure_admin_lockout(hub):
    """Revoke affected bearer families before normalizing stored identities."""
    if not api_tokens._durable_enabled:
        if hub.state.ensure_admin_lockout():
            await hub.state.save_state_now()
        return

    def targets():
        """Preview normalization without modifying the live identity state."""
        # A detached user copy identifies the families without persisting the preview.
        state = copy.copy(hub.state)
        state.system_state = dict(hub.state.system_state)
        state._preview_admin_lockout = True
        original = state.system_state.get("users", {}) or {}
        state.system_state["users"] = copy.deepcopy(original)
        state.ensure_admin_lockout()
        normalized = state.system_state["users"]
        return ([uid for uid in original if original[uid] != normalized[uid]], [])

    if not targets()[0]:
        return
    # Recompute under the identity lock, then revoke before changing the users.
    async with api_tokens.principal_change(hub, targets=targets):
        if hub.state.ensure_admin_lockout():
            await hub.state.save_state_now()


def _active_user_count(window_s: int = 300) -> int:
    """Distinct users with a live (non-expired), recently-seen session — i.e.
    someone actively using the WebUI right now (the WebUI polls /status every
    ~10s, refreshing last_seen). Used to defer a disruptive restart/update to a
    quiet window (see the watchdog idle-guard). Recency-based so a walked-away
    session ages out of the count on its own."""
    # Count users whose session is live and seen within the window.
    now = time.time()
    users = set()
    for s in _sessions.values():
        try:
            if float(s.get("expires", 0)) > now and (now - float(s.get("last_seen", 0))) <= window_s:
                users.add(s.get("user_id"))
        except (TypeError, ValueError):
            continue
    return len(users)


def write_active_users_file(hub) -> None:
    """Write the current active-user count to a file the ROOT lm-watchdog reads
    before a (non-force) restart, so it can hold off while users are logged in.
    Best-effort; never raises. Path mirrors update_pipeline's sentinel dir."""
    try:
        # Target path (overridable), created if needed.
        path = os.environ.get("LM_ACTIVE_USERS_FILE",
                              "/var/lib/lm/state/active-users")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        # Write the count.
        with open(path, "w") as f:
            f.write(f"{_active_user_count()}\n")
    except Exception as e:  # noqa: BLE001 — best-effort signalling
        logger.debug("active-users file write failed: %s", e)


def _save_sessions(hub) -> None:
    """Atomically persist the live session store to disk (best-effort, never raises).

    Writes the core fields {user_id, expires, created, last_seen, sid, user} per
    token, dropping the runtime caches (prefixes/prefixes_at) that
    ``_resolve_prefixes`` adds — they re-populate on demand with their own TTL.
    Expired tokens are pruned from the written copy so the file doesn't grow
    with stale entries. Surviving a hub restart is what keeps a triggered update
    from logging everyone out: the ``lm_session`` cookie is already persistent
    for 8h, and rehydrating the same token→session mapping on startup lets
    ``/auth/me`` recognise it. A write failure logs a warning and degrades to
    today's in-memory-only behavior."""
    try:
        # Copy only live sessions with their core fields.
        now = time.time()
        pruned: dict = {}
        for token, sess in _sessions.items():
            if not isinstance(sess, dict) or sess.get("expires", 0) < now:
                continue
            pruned[token] = {
                "user_id":  sess.get("user_id"),
                "expires":  sess.get("expires"),
                "created":  sess.get("created", sess.get("expires", now) - _SESSION_TTL),
                "last_seen": sess.get("last_seen", sess.get("created", now)),
                "sid":      sess.get("sid") or secrets.token_hex(8),
                "user":     sess.get("user", {}),
            }
            if sess.get("impersonator"):
                pruned[token]["impersonator"] = sess["impersonator"]
        # Write to a temp file, lock permissions, then rename into place.
        path = _sessions_file(hub)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(pruned, f)
        os.chmod(tmp, 0o600)  # holds user identities + expiry, not passwords
        os.replace(tmp, path)
    except Exception as exc:  # noqa: BLE001
        logger.warning("session persist failed: %s", exc)


def _load_sessions(hub) -> None:
    """Rehydrate the in-memory session store from disk on startup (best-effort).

    Drops any entry whose expiry has already passed. Missing/corrupt file →
    leaves ``_sessions`` empty (today's cold-start behavior). Old entries
    persisted before ``sid``/``last_seen``/``created`` existed get them generated
    (sid) / defaulted (last_seen=created=now) so the idle timeout and admin
    revocation work for rehydrated sessions too."""
    try:
        # Nothing to load if the file is missing or empty.
        path = _sessions_file(hub)
        if not os.path.exists(path) or os.path.getsize(path) == 0:
            return
        # Read and check the JSON.
        with open(path) as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return
        # Restore each unexpired session.
        now = time.time()
        for token, sess in data.items():
            if not isinstance(token, str) or not isinstance(sess, dict):
                continue
            if sess.get("expires", 0) < now:
                continue
            _sessions[token] = {
                "user_id":  sess.get("user_id"),
                "expires":  sess.get("expires"),
                "created":  sess.get("created", now),
                "last_seen": now,  # idle window resets on restart (absolute 8h still caps)
                "sid":      sess.get("sid") or secrets.token_hex(8),
                # Saved before the routes refused blank grants? Drop them.
                "user":     access.drop_blank_grants(sess.get("user", {})),
            }
            if isinstance(sess.get("impersonator"), dict):
                _sessions[token]["impersonator"] = sess["impersonator"]
        # Log how many came back.
        if _sessions:
            logger.info("Restored %d active session(s) from disk", len(_sessions))
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        logger.warning("session load failed (%s): %s — starting empty",
                       getattr(hub.state, "data_dir", "?"), exc)

# ---------------------------------------------------------------------------
# Hub data cache hooks
# ---------------------------------------------------------------------------
# Every module page is served from ONE hub data cache (warm_cache.py: memory +
# encrypted per-namespace files, refreshed in the background — 60s while a
# scope's users are active, 5min otherwise). The helpers below connect it to
# login sessions; the routes call hub.cache_read / hub.cache_refresh directly.

_MODULE_HUB = None   # hub ref for module-level helpers (set by create_app)
_CACHE_ACTIVE_WINDOW_S = 600   # a session seen within 10min counts as "active"


def _session_cache_scopes(sess: dict) -> set:
    """Cache scopes a session can see: its tenant ids; a Global Admin or a
    tenant-less (protected) account also sees admin-wide data ("*") and the
    default tenant."""
    # Tenant ids from the user record.
    user = (sess or {}).get("user", {}) or {}
    scopes = {t for t in (user.get("tenants") or []) if t}
    if user.get("tenant_id"):
        scopes.add(user["tenant_id"])
    # Admins and tenant-less accounts also see admin-wide data and the default tenant.
    if not scopes or access.is_admin(sess):
        scopes |= {"*", "default"}
    return scopes


def _cache_active_scopes() -> set:
    """Scopes with a live session seen in the last 10 minutes — the refresher
    keeps their data on the fast (60s) cycle. Injected as
    ``hub.cache_active_scopes_fn``."""
    # Union of scopes for sessions seen recently.
    now = time.time()
    out: set = set()
    for s in list(_sessions.values()):
        try:
            if float(s.get("expires", 0)) > now and \
                    (now - float(s.get("last_seen", 0))) <= _CACHE_ACTIVE_WINDOW_S:
                out |= _session_cache_scopes(s)
        except (TypeError, ValueError):
            continue
    return out


def cache_kick_login(hub, user_data: dict) -> None:
    """Login hook: refresh everything the new session can see RIGHT NOW so the
    first pages show current data; afterwards pages serve from cache. An admin
    login refreshes admin-wide data + the default tenant (not every tenant)."""
    # Hub without the cache: nothing to do.
    if not hasattr(hub, "cache_kick_tenant"):
        return
    try:
        # Refresh each scope ("*" means admin-wide, i.e. tenant None).
        for scope in _session_cache_scopes({"user": user_data}):
            hub.cache_kick_tenant(None if scope == "*" else scope)
    except Exception as e:  # noqa: BLE001 — never fail a login over the cache
        logger.debug("cache login kick failed: %s", e)


# Legacy module keys (WebUI "refresh" buttons, older write handlers) → the
# hub-cache namespace(s) they map to.
_LEGACY_CACHE_NS = {
    "cppm_devices": ("list_endpoints",),
    "cppm_sessions": ("cppm_get_access_tracker",),
    "pxmx_vms": ("pxmx_vms",),
}


def _legacy_cache_namespaces(key: str) -> tuple:
    """Legacy module key → hub-cache namespace(s)."""
    # Strip any ":suffix", then map NetBox, firewall and other legacy keys.
    key = (key or "").split(":")[0]
    if key.startswith("netbox_"):
        return (f"nb_{key[len('netbox_'):]}",)
    if key in _FW_MODULES:
        return (f"fw_{key}",)
    return _LEGACY_CACHE_NS.get(key, (key,))


def _refresh_module_all_tenants(hub, key: str) -> int:
    """After a write: refresh module ``key`` (legacy key name, e.g.
    ``netbox_devices``, ``cppm_devices``, ``pxmx_vms``, ``rules``) for EVERY
    tenant now. Maps onto ``hub.cache_refresh``; returns refreshes started."""
    # Prefix changes also clear the tenant prefix cache.
    if key == "netbox_prefixes":
        access.clear_prefix_cache(hub)
    # Hub without the cache: nothing to do.
    if not hasattr(hub, "cache_refresh"):
        return 0
    # Refresh each mapped namespace and count them.
    namespaces = _legacy_cache_namespaces(key)
    n = 0
    for ns in namespaces:
        n += hub.cache_refresh(ns)
    return n


_FW_MODULES = {"rules", "nat", "dhcp", "dns", "interfaces"}
# Per-endpoint hub→spoke timeout (seconds) for live firewall fetches. Generous
# because spokes are distributed and may be reached over WAN (~300ms latency):
# the opnsense spoke answers each API call via a curl subprocess with
# --max-time 15, and NAT policies probe 3 endpoints sequentially (up to ~45s
# cold). The 5s request_response default timed out cold-cache NAT and returned
# an empty error dict — "NAT Policies showing nothing" (admin too, since
# filter_fw is a no-op for admins). NAT gets 60s; single-endpoint modules get
# 30s (15s curl + network slack).
_FW_FETCH_TIMEOUTS = {
    "nat": 60.0,
}
_FW_FETCH_TIMEOUT_DEFAULT = 30.0
# Firewall CRUD (add/edit/delete rule/alias/nat/dns) does an action call + an
# apply/reconfigure call sequentially (2× curl --max-time 15 → up to ~30s) →
# 45s covers it with WAN slack. The 5s default was timing out writes too.
_FW_WRITE_TIMEOUT = 45.0

# ── Tenant subnet filtering ────────────────────────────────────────────────
# Constants (_FILTER_MODULES / _DEFAULTS), _FW_FILTER_SPEC, and
# _filter_config live in access.py now; re-exported above for the routes
# that read/toggle them (Setup → Simulations). See access.py for the logic.


def _normalize_cached(result):
    """Unwrap a cached spoke envelope to its data payload.

    Like ``access.unwrap_spoke`` but additionally unwraps a bare ``data`` key
    (cache entries are stored in either shape). An explicit ``null`` under
    either key means NO payload and falls back to the envelope, so a cache hit
    can never hand a None back to a route that will serialize it as a literal
    JSON ``null`` body (see ``_spoke_payload_or_raise``)."""
    # Non-dicts pass through.
    if not isinstance(result, dict):
        return result
    if "payload" in result and isinstance(result["payload"], dict):
        data = result["payload"].get("data")
        # `is not None`: an empty-but-real payload ({}, [], 0, False) is data.
        return data if data is not None else result
    # Bare data key.
    if result.get("data") is not None:
        return result["data"]
    return result

# _unwrap_spoke now lives in access.py (re-exported above). The previous
# in-tree body was infinite recursion (``return _unwrap_spoke(result)``) — the
# 7bc70c6 doc-pass regression — so all ~26 spoke-data unwrap call sites now
# resolve to the correct access.unwrap_spoke via the module-level alias.

def _hub_msg(spoke_id: str, msg_type: str, data) -> Message:
    """Build a hub-originated Message to a spoke.

    The standard hub→spoke construction: a fresh uuid message_id, current
    timestamp, sender_id ``"hub"``, destination_id ``spoke_id``, and a
    ``MessagePayload(type=msg_type, data=data)``. Replaces the ~11 inline
    ``Message(header=MessageHeader(...), payload=MessagePayload(...))`` blocks
    in the config-push / approval / hostname handlers. No extra header fields
    (correlation_id/priority/ttl) are set by any current call site; extend this
    factory with optional kwargs if a future one needs them."""
    return Message(
        header=MessageHeader(
            message_id=str(uuid.uuid4()),
            timestamp=time.time(),
            sender_id="hub",
            destination_id=spoke_id,
        ),
        payload=MessagePayload(type=msg_type, data=data),
    )

# User-facing sentinel raised when a relay target is mid self-update. The WebUI
# (_spokeErrorBanner) recognises this exact string and renders a neutral
# "updating" notice instead of a red failure banner, so a routine update no
# longer reads as a spoke failure. Keep the two copies in lockstep.
SPOKE_UPDATING_DETAIL = "Update in progress — please wait"


def _spoke_payload_or_raise(data):
    """Translate a spoke relay result into the API error contract.

    Spokes return ``{status: "SUCCESS", ...}`` or ``{status: "ERROR",
    message|error}``. The hub relay passes the SUCCESS body through unchanged
    (so existing field access on the caller side is untouched) but a spoke-side
    ERROR is translated to HTTP 502 (Bad Gateway) carrying the spoke's message
    as ``detail`` — the contract every other relay group already follows. A
    non-dict result (raw list / scalar) is returned as-is. Pure → unit-testable;
    the in-``create_app`` ``_relay_spoke`` closure calls this after unwrapping.

    A target that is mid self-update (``request_response`` short-circuits with
    ``updating: True`` rather than burning the full timeout — see
    ``LabManagerHub.request_response``) is NOT a failure: the spoke is
    restarting on new code and will answer again in seconds. Translate it to
    503 (Service Unavailable — "retry shortly") carrying the friendly
    ``SPOKE_UPDATING_DETAIL`` so the browser shows "update in progress", not a
    false "Timed out waiting for spoke response" error.

    A ``None`` result is a 502 rather than a 200 whose body is the literal JSON
    ``null``. FastAPI happily serializes None, and on the browser side
    ``r.json()`` PARSES that to null without raising — so a null slipped past
    every ``.catch()`` guard and blew up on the consumer's first field access
    ("null is not an object (evaluating 'd.status')") instead of rendering the
    spoke-error banner. Nothing downstream can render a null envelope, so fail
    it here at the single choke point every relay group already funnels through.
    """
    # None is never valid.
    if data is None:
        raise HTTPException(status_code=502, detail="Spoke returned no data")
    # Spoke error: 503 while updating, else 502.
    if isinstance(data, dict) and data.get("status") == "ERROR":
        if data.get("updating") or data.get("draining"):
            raise HTTPException(status_code=503, detail=SPOKE_UPDATING_DETAIL)
        msg = data.get("message") or data.get("error") or "Spoke returned an error"
        # Overloaded spoke: a retryable 503, not a failure.
        if "queue full" in msg or "spoke busy" in msg:
            raise HTTPException(status_code=503, detail=f"{msg} — try again shortly")
        raise HTTPException(status_code=502, detail=msg)
    return data


def _unwrap_netbox(result):
    """NetBox relay unwrap that ALSO surfaces a spoke-side status:"ERROR" as
    HTTP 502 instead of returning the error body as HTTP 200. Combines
    _unwrap_spoke + _spoke_payload_or_raise so NetBox routes follow the same
    error contract as every other relay group; each route's added
    `except HTTPException: raise` lets the 502 propagate (not become 500)."""
    return _spoke_payload_or_raise(_unwrap_spoke(result))


# Simple attribute bundle passed to route modules.
from types import SimpleNamespace  # ctx bundle for route modules


def _hash_password(password: str) -> str:
    """Hash a password with PBKDF2-SHA256 and a random salt, as "salt$hex"."""
    # Random salt and 260k iterations.
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 260000)
    return f"{salt}${dk.hex()}"

def _verify_password(password: str, stored: str) -> bool:
    """Check a password against a "salt$hex" hash in constant time; False on bad input."""
    # Re-derive with the stored salt and compare.
    try:
        salt, dk_hex = stored.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 260000)
        return secrets.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


def get_netbox_spoke(hub):
    """Shim: delegate to access.get_netbox_spoke."""
    return access.get_netbox_spoke(hub)

def get_tenant_scoping(hub, tenant_id: str = None) -> dict:
    """Shim: delegate to access.get_tenant_scoping."""
    return access.get_tenant_scoping(hub, tenant_id)

def netbox_tenant_scope(hub, tenant_id: str = None) -> dict:
    """Shim: delegate to access.netbox_tenant_scope."""
    return access.netbox_tenant_scope(hub, tenant_id)

def tenant_netbox_slugs(hub, tenant_id: str = None) -> list:
    """Shim: delegate to access.tenant_netbox_slugs."""
    return access.tenant_netbox_slugs(hub, tenant_id)


def spoke_or_503(spoke_id, label: str) -> str:
    """Guard an already-resolved spoke id: raise the standard 503 when empty.

    The shared tail of every "spoke not connected → 503" route preamble.
    Use this form when the resolver isn't a plain by-type lookup (e.g.
    ``hub.get_hypervisor_spoke()``); use ``get_spoke_or_503`` for the common
    by-type case. ``label`` is retained for call-site readability + logging
    context but is intentionally NOT surfaced in the 503 detail: the WebUI shows
    one GENERIC "No spoke connected" for every module (a missing spoke is the
    same condition regardless of type), so the message never leaks a module
    brand (was e.g. "No CPPM spoke connected")."""
    if not spoke_id:
        raise HTTPException(status_code=503, detail="No spoke connected")
    return spoke_id


def get_spoke_or_503(hub, module_type: str, label: str) -> str:
    """The connected spoke id of ``module_type``, or the standard 503."""
    return spoke_or_503(hub.get_spoke_by_type(module_type), label)


def require_spoke(module_type: str, label: str):
    """FastAPI dependency factory for the by-type spoke preamble:
    ``spoke_id: str = Depends(require_spoke("nw", "Network Devices"))``
    resolves the connected spoke id or 503s with the standard message."""
    def _dep(request: Request) -> str:
        """Dependency body: the connected spoke id for module_type, or a 503."""
        return get_spoke_or_503(request.app.state.hub, module_type, label)
    return _dep


# mtime-cached WebUI VERSION — drives the index.html ?v= cache-bust so a
# version-bump (version-bump.yml bumps WebUI/VERSION on every push to main)
# invalidates cached JS without anyone touching index.html by hand. The
# placeholder ``__WEBUI_VERSION__`` in index.html is swapped for this value
# at serve time (see ``serve_ui``).
_WEBUI_VER_CACHE: Dict[str, Any] = {}


def _webui_asset_fingerprint(ui_path: str):
    """``(name, size, mtime_ns)`` for every WebUI ``.js`` at the top level and
    in ``js/``, sorted. A few dozen stat() calls; no file is read."""
    # Check the top-level dir and js/.
    out = []
    for sub in ("", "js"):
        try:
            # List the directory; skip it if missing.
            names = sorted(os.listdir(os.path.join(ui_path, sub)))
        except OSError:
            continue
        # Record each .js file's size and mtime.
        for name in names:
            if not name.endswith(".js"):
                continue
            rel = os.path.join(sub, name) if sub else name
            try:
                st = os.stat(os.path.join(ui_path, rel))
            except OSError:
                continue
            out.append((rel, st.st_size, st.st_mtime_ns))
    return tuple(out)


def _webui_version(ui_path: str) -> str:
    """Cache-bust token for index.html's ``?v=``: ``<VERSION>.<asset-hash>``.

    VERSION ALONE IS NOT SAFE as a cache key, because it is not monotonic. It
    has been reset backwards deliberately (the fleet cutover to 0.01, and again
    to stay under 1.00), and version-bump.yml then walks the same minors upward
    a second time -- so ``?v=0.42`` can name two completely different bundles
    months apart, and a browser holding the older one never refetches. Observed
    exactly that: the reset to 0.01 made browsers serve JS cached back in July,
    and separately a version FROZEN by the bump parity bug froze this token so
    no browser picked up new JS at all (docs/version-scheme-migration.md).

    Hashing the JS files' (name, size, mtime) makes the token track the BYTES
    actually served: any deploy changes it, and a version rollback can never
    collide with a previously-cached bundle. Cached on that same fingerprint, so
    steady state is a few stat() calls per index.html request.
    """
    # VERSION path and current JS fingerprint.
    ver_path = os.path.join(ui_path, "VERSION")
    fp = _webui_asset_fingerprint(ui_path)
    # VERSION mtime (None if missing).
    try:
        mtime = os.path.getmtime(ver_path)
    except OSError:
        mtime = None
    # Cache hit when both are unchanged.
    key = (mtime, fp)
    cached = _WEBUI_VER_CACHE.get(ver_path)
    if cached and cached[0] == key:
        return cached[1]
    # Read the version text.
    ver = "0"
    if mtime is not None:
        try:
            with open(ver_path, "r", encoding="utf-8") as f:
                ver = f.read().strip() or "0"
        except OSError:
            ver = "0"
    # No JS found (unexpected layout) -> fall back to the bare version rather
    # than emitting a constant, which would pin caches forever.
    token = f"{ver}.{hashlib.sha256(repr(fp).encode()).hexdigest()[:8]}" if fp else ver
    # Cache and return.
    _WEBUI_VER_CACHE[ver_path] = (key, token)
    return token


def create_app(hub):
    """Build the FastAPI app for the Hub.

    Mounts CORS, attaches the ``hub`` instance to ``app.state``, rehydrates the
    persisted login sessions from disk (``_load_sessions``), runs the
    anti-lockout admin migration, registers the access-control middleware, the
    Simulations (cs) routes, and all Hub WebUI/integration endpoints. Returns
    the configured app; host it with ``run_api_server``.
    """
    # The app.
    app = FastAPI(title="Lab Manager Hub API")

    # Gzip text responses (WebUI JS/HTML/JSON). main.js is ~1.3 MB uncompressed
    # and dominated page load (~9s on the wire); gzip cuts JS/HTML ~4-5x. Only
    # applies to http responses with Accept-Encoding: gzip and bodies over the
    # threshold — WebSocket upgrades (scope "websocket") pass through untouched.
    # Gzip middleware for large text responses.
    from starlette.middleware.gzip import GZipMiddleware
    app.add_middleware(GZipMiddleware, minimum_size=1024)

    # CORS. The WebUI is served from the SAME origin (unified :443 uvicorn), so a
    # credentialed cross-origin policy is NOT needed by default. Default (env
    # unset) = no credentialed cross-origin: empty origin list + credentials OFF.
    # ``LM_CORS_ORIGINS`` (comma-separated) opts IN to specific trusted origins with
    # credentials. ``["*"]`` + ``allow_credentials=True`` is spec-invalid (browsers
    # reject it) and would reflect arbitrary Origin headers — never set both.
    # CORS setting from the environment.
    _cors_env = os.environ.get("LM_CORS_ORIGINS", "").strip()
    if _cors_env and _cors_env != "*":
        _cors_origins = [o.strip() for o in _cors_env.split(",") if o.strip()]
        # A wildcard origin with credentials is spec-invalid (browsers reject it)
        # and, if a framework fell back to reflecting Origin, would let any site
        # make credentialed requests. Reject "*" explicitly: log + fall back to the
        # no-credentialed default rather than honour it.
        if "*" in _cors_origins:
            logger.warning(
                "LM_CORS_ORIGINS contains '*' — wildcard with credentials is "
                "spec-invalid and unsafe; ignoring and falling back to the "
                "no-credentialed default. List explicit origins instead.")
            _cors_origins = []
        if _cors_origins:
            app.add_middleware(
                CORSMiddleware,
                allow_origins=_cors_origins,
                allow_credentials=True,
                allow_methods=["*"],
                allow_headers=["*"],
            )
        else:
            app.add_middleware(
                CORSMiddleware,
                allow_origins=[],
                allow_credentials=False,
                allow_methods=["*"],
                allow_headers=["*"],
            )
    else:
        # No cross-origin opt-in: still allow same-origin (no-op) and non-credentialed
        # simple requests, but credentials are OFF and no Origin is reflected.
        app.add_middleware(
            CORSMiddleware,
            allow_origins=[],
            allow_credentials=False,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    # Attach hub instance to app state for access in routes
    app.state.hub = hub
    # Module-level helpers (e.g. _trusted_bind_networks) reach the hub here.
    global _MODULE_HUB
    _MODULE_HUB = hub
    # Tell the hub data cache which tenants have active users (fast refresh).
    hub.cache_active_scopes_fn = _cache_active_scopes

    # Rehydrate login sessions from disk so a user who was logged in before a
    # triggered update/restart stays logged in (the lm_session cookie already
    # persists for 8h; this restores the server-side token→session mapping).
    _load_sessions(hub)
    api_tokens.load(hub)
    _load_login_attempts(hub)

    async def _start_token_storage():
        """Start the token stores without blocking interactive login on failure."""
        try:
            await api_tokens.start_durable(hub)
            await _ensure_admin_lockout(hub)
        except Exception:
            logger.exception("API token startup or identity normalization failed")

    app.router.on_startup.append(_start_token_storage)

    # Register on the router's shutdown list directly: modern Starlette dropped
    # the app.add_event_handler("shutdown", ...) convenience method, but
    # router.on_shutdown (what that method appended to internally) is stable and
    # is still run by the default lifespan.
    app.router.on_shutdown.append(functools.partial(persist_on_shutdown, hub))

    def _cleanup_legacy_tenant_cache_shards():
        """One-time cleanup: the old per-tenant cache shards
        (``<data_dir>/tenants/<tid>/api_cache/tenant_cache.json``) are
        replaced by the hub data cache files and are never read again."""
        # Tenants dir under the data dir; remove each old shard file.
        root = os.path.join(getattr(hub.state, "data_dir", "") or "", "tenants")
        try:
            for tid in os.listdir(root):
                path = os.path.join(root, tid, "api_cache", "tenant_cache.json")
                if os.path.isfile(path):
                    os.remove(path)
                    logger.info("[Cache] removed legacy tenant cache shard %s", path)
        except OSError:
            pass

    # Run it at startup.
    app.router.on_startup.append(_cleanup_legacy_tenant_cache_shards)

    @app.middleware("http")
    async def access_control_middleware(request, call_next):
        """Per-request access control.

        Static UI files are always public. Every ``/api/*`` (and ``/sim/api/*``)
        namespace requires a valid ``lm_session`` cookie via ``_session_user``;
        admin-scoped namespaces additionally require an admin session. Short-
        circuits to a 401/403 JSON response when the gate fails, otherwise calls
        the next handler.
        """
        # Request path.
        path = request.url.path

        # HTTPS-port scanner detection: a request for a path we never serve
        # (PHP/ASP/CGI, dotfiles, DB-admin/app-server consoles) is an automated
        # vulnerability scan of the port. Flag it as an ``http_probe`` failure so
        # the threat monitor tallies + auto-blocks the source past threshold
        # (trusted IPs exempt), and answer a bare 404 instead of the SPA's 200
        # index.html so we don't look like a juicy target. Runs FIRST, before the
        # public/static passthrough, so probes to non-gated paths are caught too.
        if _looks_like_probe(path):
            try:
                _tm = getattr(hub, "threat_monitor", None)
                if _tm is not None:
                    _tm.record_failure(_client_ip(request), "http_probe",
                                       detail=f"{request.method} {path}"[:200],
                                       meta={
                                           "method": request.method,
                                           "path": path,
                                           "query": str(request.url.query or ""),
                                           "user_agent": request.headers.get("user-agent") or "",
                                           "referer": request.headers.get("referer") or "",
                                           "x_forwarded_for": request.headers.get("x-forwarded-for") or "",
                                       })
            except Exception:  # noqa: BLE001 — detection must never break serving
                pass
            return JSONResponse(status_code=404, content={"detail": "Not found"})

        # Only API namespaces require authentication — static UI files are always public.
        # /vm/ and /cppm/ were previously OUTSIDE this list → reachable with no
        # session (e.g. GET /vm/{id}/details leaked a VM's firewall/DHCP/NAC data
        # cross-tenant to anyone). They now require an authenticated session.
        _GATED_PREFIXES = ("/api/", "/setup/", "/admin/", "/auth/", "/sim/api/", "/vm/", "/cppm/", "/tenant/")
        if not any(path.startswith(p) for p in _GATED_PREFIXES) or path == "/status":
            # The WebUI heartbeat polls ONLY /status (~every 10s) and it's public
            # (no auth required), so it short-circuits here BEFORE the last_seen
            # touch below. But that means an admin merely WATCHING dashboards
            # never refreshes last_seen → _active_user_count() ages them out after
            # 300s → the auto-update idle-guard thinks the hub is idle and restarts
            # them mid-session. Refresh last_seen on the /status heartbeat when a
            # valid session is present so "viewing" counts as active. (The 2am
            # maintenance window still force-restarts regardless, so a walked-away
            # open tab can't defer updates forever.) Best-effort; never blocks.
            if path == "/status":
                try:
                    _hb_sess = _session_user(request)
                    if isinstance(_hb_sess, dict):
                        _hb_sess["last_seen"] = time.time()
                except Exception:  # noqa: BLE001 — heartbeat touch is best-effort
                    pass
            return await call_next(request)

        # Unauthenticated endpoints within gated namespaces
        # /auth/token (issue: does its own session-OR-password check) and
        # /auth/token/refresh (uses the refresh token itself) authenticate
        # internally, so the middleware lets them through. /auth/tokens (list)
        # and /auth/token/revoke stay session-gated (not listed here).
        _PUBLIC = {"/auth/login", "/auth/login/key", "/auth/me", "/auth/setup", "/status",
                   "/auth/token", "/auth/token/refresh",
                   "/auth/oidc/login", "/auth/oidc/callback", "/auth/oidc/enabled",
                   "/sim/api/init", "/sim/api/health"}
        _PUBLIC_GET = {"/setup/appearance", "/setup/toast-config"}
        # Public endpoints pass straight through.
        if path in _PUBLIC or (request.method == "GET" and path in _PUBLIC_GET):
            return await call_next(request)

        # Agent-facing template-repo endpoints — the owning node's agent has no
        # browser session, so these are gated by a per-op token INSIDE the route
        # (routes/templates.py), not by a session: the backup upload/progress
        # (upload token) and the refresh download/refresh-progress (refresh token).
        # Exact shape only: /api/templates/{id}/{upload,progress,download,refresh-progress}.
        # NOTE: "/refresh-progress" must be listed explicitly — it does NOT match
        # endswith("/progress") (it ends with "-progress"), so without this the
        # agent's refresh status/success reports get 401'd by this middleware and
        # the hub never learns the pull finished → the WebUI shows a generic fail
        # even when the restore actually succeeded.
        if path.startswith("/api/templates/") and (
                path.endswith("/upload") or path.endswith("/progress")
                or path.endswith("/download") or path.endswith("/refresh-progress")):
            return await call_next(request)

        # Spoke-facing Excel rack-import download — the netbox spoke has no
        # browser session, so the GET is gated by a per-upload bearer token
        # INSIDE the route (routes/netbox.py), not by a session. Only the GET
        # (the {upload_id} download) is exempt; the POST upload + commit are
        # session-gated admin routes.
        if path.startswith("/api/netbox/racks/import-xlsx/") and request.method == "GET":
            return await call_next(request)

        # Loopback-only admin ops (/admin/ops/*) — gated INSIDE the route by a
        # loopback-peer check AND a root-minted bearer token
        # (routes/admin_ops.py), NOT by a browser session. A hub-shell curl
        # carries no lm_session cookie, so without this exemption the session
        # middleware 401s it before the in-route double gate ever runs. The
        # loopback + token check is the real access control here.
        if path.startswith("/admin/ops/"):
            return await call_next(request)

        # Hub install scripts run before a browser admin session exists. Permit
        # only the two install-time setup mutations, only from a loopback TCP
        # peer, and only when they carry the local install/setup token. Remote
        # callers and all other /setup/* routes still fall through to the normal
        # session + admin gates below.
        _LOCAL_INSTALL_SETUP_POSTS = {"/setup/approve_spoke", "/setup/generate-secret"}
        if request.method == "POST" and path in _LOCAL_INSTALL_SETUP_POSTS:
            if _is_loopback_install_request(request):
                return await call_next(request)

        # ── Source-IP bind + admin session-hijack response (surface H) ──────
        # A stolen/synced lm_session cookie replayed from a client IP other than
        # the one it was minted for is rejected here, BEFORE session_user, so the
        # attacker's request never reaches a route. Deterministic close of the
        # cookie-hijack vuln (a valid admin token no longer works from a second
        # host). For an ADMIN cookie, when the bound owner is CONCURRENTLY active
        # (owner IP seen within _HIJACK_WINDOW_S = live theft, not a benign
        # sequential roam), we also NSG-block the offending non-trusted source
        # (a trusted/allow-listed admin IP is spared). access.session_user
        # enforces the same bind for non-HTTP (WebSocket) callers. Wrapped so a
        # resolver/monitor hiccup can never wrongly reject a valid request.
        # The raw session for the cookie, if any and still valid.
        _btok = request.cookies.get("lm_session")
        _raw = _sessions.get(_btok) if _btok else None
        if isinstance(_raw, dict) and _raw.get("expires", 0) > time.time():
            try:
                # Client IP, bound IP, and other IPs seen recently for this cookie.
                _ip = _client_ip(request)
                _bound = _raw.get("client_ip")
                _nowt = time.time()
                _seen = _raw.setdefault("ip_seen", {})
                _concurrent = sorted(
                    o for o, ts in _seen.items()
                    if o and o != _ip and (_nowt - float(ts)) <= _HIJACK_WINDOW_S)
                if _bound is None:
                    # No bound IP (session rehydrated across a hub restart, which
                    # drops client_ip, or a legacy entry) → bind on first use.
                    _raw["client_ip"] = _ip
                    if _ip:
                        _seen[_ip] = _nowt
                elif _ip and _ip != _bound and _same_bind_subnet(_ip, _bound):
                    # Same client subnet → a benign egress change (corporate
                    # proxy / CGNAT pool fan-out, or a DHCP roll), not cookie
                    # theft. Re-bind and carry on, so a proxied operator is
                    # never logged out — or NSG-blocked out of their own hub.
                    logger.info(
                        "SESSION-IP-REBIND user=%s sid=%s %s → %s (same client "
                        "subnet) — benign egress change, session kept.",
                        _raw.get("user_id"), _raw.get("sid"), _bound, _ip)
                    _raw["client_ip"] = _ip
                    _seen[_ip] = _nowt
                    for _stale in [o for o, ts in _seen.items()
                                   if _nowt - float(ts) > 3600]:
                        _seen.pop(_stale, None)
                # Different IP outside the bound subnet: treat as a stolen cookie.
                elif _ip and _ip != _bound:
                    _admin = _is_admin(_raw)
                    # Never sweep the owner's OWN pool addresses into the block
                    # set: a proxied client legitimately has several
                    # concurrently-live IPs in the bound subnet, and blocking
                    # those locks the real admin out along with the attacker.
                    _involved = sorted(
                        o for o in (set(_concurrent) | {_ip})
                        if not _same_bind_subnet(o, _bound))
                    logger.warning(
                        "SESSION-IP-BIND-REJECT user=%s sid=%s bound=%s got=%s "
                        "admin=%s concurrent=%s path=%s ua=%r — invalidating "
                        "session (cookie used from a non-bound IP).",
                        _raw.get("user_id"), _raw.get("sid"), _bound, _ip,
                        _admin, _concurrent, path,
                        (request.headers.get("user-agent") or "")[:80])
                    # Drop the session and persist the drop.
                    _sessions.pop(_btok, None)
                    try:
                        _save_sessions(hub)
                    except Exception:  # noqa: BLE001
                        pass
                    # Report to the threat monitor.
                    _tm = getattr(hub, "threat_monitor", None)
                    if _tm:
                        try:
                            _tm.record_failure(
                                _ip, "session_hijack" if _admin else "session",
                                username=_raw.get("user_id") or "",
                                detail=f"cookie bound to {_bound}, presented from {_ip}",
                                meta={
                                    "user": _raw.get("user_id") or "",
                                    "sid": _raw.get("sid") or "",
                                    "bound_ip": _bound,
                                    "presented_from": _ip,
                                    "concurrent_ips": ", ".join(_involved),
                                    "admin_session": _admin,
                                    "method": request.method,
                                    "path": path,
                                    "user_agent": request.headers.get("user-agent") or "",
                                    "referer": request.headers.get("referer") or "",
                                    "x_forwarded_for": request.headers.get("x-forwarded-for") or "",
                                })
                        except Exception:  # noqa: BLE001
                            pass
                        # Admin cookie used while the owner is active: block the non-trusted
                        # sources.
                        if _admin and _concurrent and _involved:
                            logger.critical(
                                "SESSION-HIJACK user=%s sid=%s — admin cookie "
                                "used from %s while bound owner %s active within "
                                "%ss; NSG-blocking non-trusted source(s) %s.",
                                _raw.get("user_id"), _raw.get("sid"), _ip, _bound,
                                int(_HIJACK_WINDOW_S), _involved)
                            for _bip in _involved:
                                try:
                                    _tm.block_ip_unless_trusted(
                                        _bip,
                                        reason=("admin session-cookie hijack — "
                                                f"cookie bound to {_bound} "
                                                f"replayed from {_ip}"))
                                except Exception:  # noqa: BLE001
                                    pass
                    # Reject the request.
                    return JSONResponse(
                        status_code=401,
                        content={"detail": "Session invalidated — cookie used "
                                           "from a different IP"})
                else:
                    # Matched (or freshly bound) — record activity for the
                    # concurrency window and prune stale seen-IPs.
                    if _ip:
                        _seen[_ip] = _nowt
                    for _stale in [o for o, ts in _seen.items()
                                   if _nowt - float(ts) > 3600]:
                        _seen.pop(_stale, None)
            except Exception:  # noqa: BLE001 — never wrongly break a valid request
                pass

        # Validate the session.
        sess = _session_user(request)
        if not sess:
            # A present-but-invalid lm_session cookie is a forged/tampered
            # credential ("faked key") → feed the threat monitor. A MISSING
            # cookie is just an unauthenticated request and is NOT counted (so
            # ordinary logged-out page loads don't accrue toward a block).
            if request.cookies.get("lm_session"):
                try:
                    hub.threat_monitor.record_failure(
                        _client_ip(request), "session", detail=path,
                        meta={
                            "method": request.method,
                            "path": path,
                            "user_agent": request.headers.get("user-agent") or "",
                            "referer": request.headers.get("referer") or "",
                            "x_forwarded_for": request.headers.get("x-forwarded-for") or "",
                            "reason": "present-but-invalid lm_session cookie",
                        })
                except Exception:  # noqa: BLE001
                    pass
            return JSONResponse(status_code=401, content={"detail": "Authentication required"})

        # Touch the session's last_seen so the idle-timeout window (access.py)
        # resets on real activity. ``session_user`` already enforces the idle
        # cap (and the source-IP bind) on read, so a stale/mismatched session is
        # rejected before this runs; for a live one we bump last_seen lazily (no
        # per-request disk write — the next _save_sessions, e.g. login/logout,
        # persists it). The cross-IP rejection + admin hijack response is handled
        # by the bind block above, before session_user.
        if isinstance(sess, dict):
            sess["last_seen"] = time.time()

        # Read-only (probe) accounts — e.g. the AB UI walker — see everything
        # their role allows but may change nothing. Console/shell WebSockets
        # need a ticket minted by a POST, so blocking writes here covers them.
        if (access.is_read_only(sess)
                and request.method not in ("GET", "HEAD", "OPTIONS")
                and path not in ("/auth/logout", "/auth/impersonate/stop")):
            logger.warning("[read-only] BLOCKED user=%s %s %s",
                           (sess or {}).get("user_id"), request.method, path)
            return JSONResponse(status_code=403,
                                content={"detail": "Read-only account — changes are not allowed"})

        # /setup/* and /admin/* are admin-only
        if path.startswith("/setup/") or path.startswith("/admin/"):
            if not _is_admin(sess):
                return JSONResponse(status_code=403, content={"detail": "Admin access required"})

        # /tenant/* is the tenant-admin device-management surface — a
        # session-scoped mirror of the admin-only /setup/* device CRUD. Reachable
        # by tenant-admins (and Global Admins); every other authenticated user is
        # rejected here. Per-record tenant ownership is enforced inside the
        # handlers (routes/tenant_devices.py), so there is no cross-tenant IDOR.
        if path.startswith("/tenant/"):
            if not (_is_admin(sess) or access.is_tenant_admin(sess)):
                return JSONResponse(status_code=403, content={"detail": "Tenant-admin access required"})

        # Privileged /api/* management namespaces are admin-only. Their per-route
        # siblings were already admin-gated; these were missed, so any authenticated
        # (incl. single-tenant, non-admin) user could reach them:
        #   /api/agent/*   — send-arbitrary-command, load-role (remote code on agents)
        #   /api/generic/* — provision (mints a spoke secret + hands over hub_secret)
        #   /api/ldap/*    — directory user/group/OU CRUD + reset ANY user's password
        #   /api/pxmx/agents/*/…  — revoke/rename/config/cs-command (agent mutations;
        #                            the bare GET /api/pxmx/agents list stays authed-read)
        #   /api/cppm/probe        — arbitrary path+method relay to the ClearPass API
        #                            (an authed SSRF-style relay); test-auth/refresh/health
        #                            are diagnostic spoke relays unused by the WebUI. The
        #                            real cppm *data* routes (devices/sessions/nac-status/…)
        #                            stay authed-read for tenant users.
        #   /api/help/ask     — the LLM help assistant. Its live tools are now
        #                        tenant-scoped to the CALLER (search_devices
        #                        delegates to the scoped /api/search; get_spokes
        #                        _status filters to the caller's spokes), so it
        #                        is authed-read like /api/help/available — any
        #                        signed-in user may use Ask AI.
        _ADMIN_API_PREFIXES = ("/api/agent/", "/api/generic/", "/api/pxmx/agents/",
                               "/api/cppm/probe", "/api/cppm/test-auth", "/cppm/refresh", "/cppm/health",
                               "/api/exec", "/api/test-feed")
        if any(path.startswith(p) for p in _ADMIN_API_PREFIXES):
            if not _is_admin(sess):
                return JSONResponse(status_code=403, content={"detail": "Admin access required"})
        # OS Updates: Global Admins see the whole fleet; Tenant Admins see (and
        # patch) only their tenants' spokes/agents — scoped inside the routes.
        if path.startswith("/api/os-updates"):
            if not (_is_admin(sess) or _is_tenant_admin(sess)):
                return JSONResponse(status_code=403, content={"detail": "Admin access required"})

        # /sim/api/* (the Simulations module) requires the ``cs`` right OR admin.
        # The frontend hides the Simulations nav on the same right (canSeeModule);
        # this gates the API so a non-authorized user can't reach it directly.
        if path.startswith("/sim/api/"):
            if not (_is_admin(sess) or _has_cs_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Simulations module access required"})

        # /api/cs/* (Simulations module REST surface — currently the per-client
        # remote Debug Mode control + log read, routes/client_debug.py) requires
        # the ``cs`` right OR admin, mirroring the /sim/api/ gate. Per-tenant
        # ownership + the read/write tier are re-enforced inside the route via
        # access.read_scope/write_scope (same defense-in-depth as firewall/nw).
        if path.startswith("/api/cs/"):
            if not (_is_admin(sess) or _has_cs_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Simulations module access required"})

        # /api/sim-assistant/* (the chat-style simulation build assistant,
        # embedded in the Simulations module) — same gate as /api/cs/*.
        if path.startswith("/api/sim-assistant/"):
            if not (_is_admin(sess) or _has_cs_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Simulations module access required"})

        # /api/nw/* (Network Devices module) requires the ``nw`` right OR admin.
        # Mirrors the cs gate: frontend hides the Network nav on the same right.
        if path.startswith("/api/nw/"):
            if not (_is_admin(sess) or _has_nw_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Network Devices module access required"})

        # /api/netbox/* (IPAM module) requires the ``ipam`` right OR admin.
        # Mirrors the cs gate: frontend hides the IPAM nav on the same right.
        if path.startswith("/api/netbox/"):
            if not (_is_admin(sess) or _has_ipam_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "IPAM module access required"})

        # /api/le/* (Certificate Management module) requires the ``le`` right OR
        # admin. Mirrors the cs/nw/netbox gate; frontend hides the Certificates
        # nav on the same right.
        if path.startswith("/api/le/"):
            if not (_is_admin(sess) or _has_le_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Certificate module access required"})

        # /api/reports/* (Reports module) requires the ``reports`` right OR admin.
        # A global admin can run any tenant's report (?tenant=); a non-admin is
        # scoped to their own tenant by check_tenant_access on the ?tenant= gate.
        if path.startswith("/api/reports/"):
            if not (_is_admin(sess) or _has_reports_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Reports module access required"})

        # /api/console/config/* (device config read/push) requires the higher
        # ``console_write`` right OR admin — checked BEFORE the general console gate.
        if path.startswith("/api/console/config"):
            if not (_is_admin(sess) or _has_console_write_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Console write access required"})
        # /api/console/* (Console module) requires the ``console`` right OR admin.
        # Mirrors the cs/nw/netbox/le gate; frontend hides the Console nav on the
        # same right. The /ws/console-serial relay is gated separately by ws_token.
        elif path.startswith("/api/console/"):
            if not (_is_admin(sess) or _has_console_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Console module access required"})

        # /api/firewall/* (Firewall module) requires the ``firewall`` right OR
        # admin. Mirrors the cs/nw/netbox gate; frontend hides the Firewall nav on
        # the same right. Per-firewall tenant ownership + the dedicated(full) vs
        # shared(filtered) read scope are enforced in routes/firewall.py.
        if path.startswith("/api/firewall/"):
            if not (_is_admin(sess) or _has_firewall_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Firewall module access required"})

        # /api/cppm/* + /cppm/* (NAC module) require the ``nac`` right OR
        # admin. NAC is read-only (no mutation endpoints); its admin-only
        # diagnostic relays (probe/test-auth/refresh/health) are already returned
        # above by _ADMIN_API_PREFIXES, so this only gates the tenant data reads
        # (which stay subnet/tag-filtered per access.filter_session).
        if path.startswith("/api/cppm/") or path.startswith("/cppm/"):
            if not (_is_admin(sess) or _has_nac_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "NAC module access required"})

        # /api/dns/* (DNS module) requires the ``dns`` right OR admin. Writes stay
        # Global-Admin-only via _ADMIN_INFRA_WRITE_PREFIXES below (shared Unbound,
        # no per-record constrained-write model yet); GET reads are subnet-filtered.
        if path.startswith("/api/dns/"):
            if not (_is_admin(sess) or _has_dns_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "DNS module access required"})

        # /api/henet/* (HE.NET / Hurricane Electric public DNS) lives UNDER the
        # DNS module ("all things DNS"). Each record now carries an explicit
        # per-object tenant_id (global "" for admin-managed records, or the
        # owning tenant's id) — same shape as LE certs — so reads follow the
        # ``dns`` right (DNS module access, same as /api/dns/) OR the distinct
        # ``henet`` right (grantable on its own — see access.has_henet_access);
        # the LIST handler itself filters a non-admin's response down to their
        # own tenant's records (never global or another tenant's). Writes are
        # tiered further below (_HENET_TENANT_WRITE_PREFIXES vs
        # _ADMIN_INFRA_WRITE_PREFIXES).
        if path.startswith("/api/henet/"):
            if not (_is_admin(sess) or _has_dns_access(sess) or _has_henet_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "DNS module access required"})

        # /api/dhcp/* (DHCP module) requires the ``dhcp`` right OR admin. Writes
        # stay Global-Admin-only (shared Kea); GET reads are subnet-filtered.
        if path.startswith("/api/dhcp/"):
            if not (_is_admin(sess) or _has_dhcp_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "DHCP module access required"})

        # /api/pxmx/* + /vm/* (Hypervisor module) require the ``pxmx`` right OR
        # admin. VIEWING (VM lists + /vm/{id}/details) is tenant-filtered (tag +
        # subnet via access.filter_tenant), fail-closed on an unattributable VM.
        # VM CONTROL (vm-action lifecycle, create, clone, VNC console mint) is
        # gated IN-HANDLER by the write-user tier (access.has_edit_access) AND
        # per-VM ownership (access.vm_in_tenant_scope — toggle-independent,
        # fail-closed): admin any, else a write-user/tenant-admin may act only on a
        # VM in their tenant. node/pool/iso/storage enumeration is pxmx-right (feeds
        # the create UI). /api/pxmx/nodes (whole-cluster stats) + /api/pxmx/agents/*
        # stay Global-Admin-only.
        if path.startswith("/api/pxmx/") or path.startswith("/vm/"):
            if not (_is_admin(sess) or _has_pxmx_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Hypervisor module access required"})
            # SERVER + per-agent CONFIG management stay Global-Admin-only (a
            # server/agent is a cross-tenant object; its per-agent config even
            # sets the agent's OWNING tenant, so managing it is inherently an
            # admin operation — a tenant-scoped pxmx user must never revoke /
            # rename / reconfigure / delete / send fast-commands to an agent, or
            # reveal the install command for adding a new server). This is the
            # single chokepoint enforcing the "/api/pxmx/agents/* stay Global-
            # Admin-only" rule; the individual handlers also self-gate (defense
            # in depth). The BARE roster GET /api/pxmx/agents is deliberately NOT
            # caught (note the trailing slash) — it is tenant-filtered in-handler
            # so a tenant user still sees only their own scoped agents.
            _pxmx_admin_only = (
                path.startswith("/api/pxmx/agents/")      # revoke/rename/config/cs-command/delete/decommission/restore/ack-change
                or path == "/api/pxmx/agent-install-cmd"  # reveals the add-a-server install command
                or path == "/api/pxmx/server"             # delete a hypervisor host
                or path == "/api/pxmx/server/maintenance" # HA maintenance on a hypervisor node
                or path == "/api/pxmx/server/reboot"      # reboot a hypervisor node in maintenance
            )
            if _pxmx_admin_only and not _is_admin(sess):
                return JSONResponse(status_code=403,
                                    content={"detail": "Global Admin required to manage hypervisor servers/agents"})

        # /api/budget/* (Budget module) requires the ``budget`` or ``budget_admin`` right OR admin.
        if path.startswith("/api/budget/"):
            if not (_is_admin(sess) or sess.get("user", {}).get("permissions", {}).get("budget") or sess.get("user", {}).get("permissions", {}).get("budget_admin")):
                return JSONResponse(status_code=403,
                                    content={"detail": "Budget module access required"})

        # /api/environments (Developer Portal) requires the ``developer`` right OR
        # admin. Mirrors the reports/budget gates: frontend hides the Developer
        # nav on the same right. CREATE/DELETE are stricter still (Developer
        # Only — access.has_developer_write) and re-check in routes/environments.py.
        if path == "/api/environments" or path.startswith("/api/environments/"):
            if not (_is_admin(sess) or _has_developer_access(sess)):
                return JSONResponse(status_code=403,
                                    content={"detail": "Developer Portal module access required"})

        # /api/ldap/* (Directory module). The directory is ONE OpenLDAP mirror
        # partitioned per tenant: TENANT == OU (1:1), ``ou=<slug>,<base_dn>``.
        # READS require the ``ldap`` right OR admin so a directory viewer can
        # browse; WRITES (user/group/OU CRUD + password reset) need the
        # tenant-admin tier (``_can_edit_shared``). The tenant is resolved + the
        # cross-tenant guard is enforced IN-HANDLER (routes/ldap.py
        # ``_directory_resolve`` → ``access.resolve_directory_tenant``), which 403s
        # a tenant-admin reaching for a foreign OU and then re-checks the tier via
        # ``read_scope``/``write_scope`` (defense-in-depth, mirroring firewall/nw).
        # Global Admin is unconfined — may pick + manage ANY tenant's OU.
        if path.startswith("/api/ldap/"):
            if request.method == "GET":
                if not (_is_admin(sess) or _has_ldap_access(sess)):
                    return JSONResponse(status_code=403,
                                        content={"detail": "Directory module access required"})
            elif not _can_edit_shared(sess):
                return JSONResponse(status_code=403,
                                    content={"detail": "Tenant-admin (or admin) required for directory changes"})

        # Shared-infrastructure WRITE paths (OPNsense firewall rules/aliases/NAT/
        # DNS, and the shared DNS/DHCP server records/reservations/syncs) mutate
        # security policy or shared infra. No module-right exists for
        # firewall/dns/dhcp (ENFORCED_RIGHTS has no fw/dns/dhcp key), so the
        # tier is the gate. Method-gated so a non-admin tenant user can still
        # VIEW their filtered firewall rules / DNS records (the GET paths apply
        # _filter_fw / subnet filtering and stay authed-read). Closes the "any
        # authenticated user can rewrite shared firewall/DNS/DHCP config" gap.
        #
        # Tier rules (Phase 3):
        #   * Global Admin  — may write for any tenant (the ?tenant= scoping
        #     below still confines a cross-tenant write to a real tenant).
        #   * tenant Admin  — may write ONLY for an explicit ?tenant= it owns.
        #     The write must target a concrete tenant (no ?tenant= is ambiguous
        #     and rejected); _check_tenant_access confirms ownership. The
        #     spoke-side push is already tenant-keyed.
        #   * anyone else   — blocked (shared infra is admin-tier work).
        # ── Write-tier gate (view / write-user / tenant-admin) ────────────────
        # Coarse method-gate; the per-object dedicated(full) vs shared(constrained)
        # vs deny decision lives in each handler via access.write_scope. GET reads
        # stay module-right-gated above.
        #
        # WRITE-TIER modules: the handler enforces per-object write_scope, so the
        # middleware only needs the write-user floor — has_edit_access (the global
        # ``edit`` right, or tenant-admin, or admin). A view user (module right but
        # no edit) is blocked here; a write user is let through and write_scope
        # then permits their OWN-tenant dedicated writes but denies shared; a
        # tenant-admin is let through and write_scope permits shared (constrained).
        # /api/netbox/* writes already enforce per-object tenant ownership in the
        # handlers (_verify_owns clamps to the caller's tenant slug + _enforce_
        # body_tenant), so the middleware only adds the write-user floor here: a
        # view user (ipam right, no edit) can read IPAM but not mutate it.
        _WRITE_TIER_PREFIXES = ("/api/firewall/", "/api/netbox/")
        # SHARED single-server CONSTRAINED writes: a tenant-admin may add/edit/
        # delete a DNS record / DHCP reservation, but the handler
        # (routes/net_services.py _constrain_shared_write) restricts it to a
        # record whose IP is in the caller's tenant subnets. Checked BEFORE the
        # admin-only prefix so record/reservation aren't swept up by /api/dns/ .
        _SHARED_CONSTRAINED_WRITE_PREFIXES = ("/api/dns/record", "/api/dns/override-assignment", "/api/dhcp/reservation", "/api/dhcp/lease")
        # HE.NET record/credential writes now carry per-object tenant ownership
        # (see the /api/henet/ read-gate comment above and net_services.py's
        # _henet_assert_can_write / _henet_tenant_scope) — same per-object-owner
        # shape as LE certs below, so the floor is the tenant-admin tier with
        # ownership enforced IN-HANDLER (a tenant-admin manages only their own
        # records; a foreign-owned record 404s, never a bare 403 that would leak
        # its existence). Bulk/no-per-object ops (sync, import) stay in
        # _ADMIN_INFRA_WRITE_PREFIXES below, unchanged.
        _HENET_TENANT_WRITE_PREFIXES = ("/api/henet/record", "/api/henet/credential")
        # ADMIN-ONLY writes: these back a SINGLE shared server (one Unbound / one
        # Kea / one certbot) with no per-object constrained-write model yet, so the
        # `?tenant=` gate can prove the caller owns the query param but NOT that the
        # record/reservation/cert belongs to that tenant. Locked to Global Admin
        # until per-object subnet ownership is enforced on the bodies (dns/dhcp/le
        # phases). GET reads stay right-gated (method-gated here).
        # dns/dhcp SYNC (fleet-wide rebuild) have no per-object tenant model → admin-only.
        # henet SYNC/IMPORT (bulk replace-the-managed-set / scrape-the-whole-
        # account) have no per-object tenant model either → admin-only, same as
        # dns/dhcp sync. /api/henet/record and /api/henet/credential are excluded
        # here (see _HENET_TENANT_WRITE_PREFIXES above, checked first) since they
        # now have real per-object tenant ownership.
        _ADMIN_INFRA_WRITE_PREFIXES = ("/api/dns/", "/api/dhcp/", "/api/henet/sync", "/api/henet/import")
        # LE (Certificate Management) writes: unlike the shared single-server infra
        # above, a managed cert carries an explicit per-tenant OWNER list
        # (global_config['le_cert_tenants'], see le_cert_access), so ownership is a
        # per-object fact the handlers enforce. Every mutating LE handler gates on
        # ownership in-handler — _le_guard_change (issue-of-an-owned-domain, renew,
        # revoke, clientauth, targets add/remove, per-cert distribute, tenant-edit)
        # or can_deploy (device deploy); issuing a NEW domain auto-assigns the
        # caller's tenant as owner. FLEET-WIDE LE ops with no per-object tenant
        # (renew-all, distribute-all, the AppBuilder identity) self-gate to Global
        # Admin in their handlers. So the middleware floor for LE is the
        # tenant-admin tier (can_edit_shared) — a tenant-admin manages their OWN
        # certs; the per-object guards keep them out of other tenants' certs.
        _LE_TENANT_WRITE_PREFIXES = ("/api/le/",)
        # Apply the write tiers to mutating methods only (most specific prefixes first).
        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            if any(path.startswith(p) for p in _SHARED_CONSTRAINED_WRITE_PREFIXES):
                if not _can_edit_shared(sess):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Tenant-admin (or admin) required for shared DNS/DHCP writes"})
            elif any(path.startswith(p) for p in _LE_TENANT_WRITE_PREFIXES):
                if not _can_edit_shared(sess):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Tenant-admin (or admin) required for certificate changes"})
            elif any(path.startswith(p) for p in _HENET_TENANT_WRITE_PREFIXES):
                if not _can_edit_shared(sess):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Tenant-admin (or admin) required for External DNS changes"})
            elif any(path.startswith(p) for p in _ADMIN_INFRA_WRITE_PREFIXES):
                if not _is_admin(sess):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Admin access required for shared-infrastructure writes"})
            elif any(path.startswith(p) for p in _WRITE_TIER_PREFIXES):
                if not _has_edit_access(sess):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Edit access required (write-user, tenant-admin, or admin)"})

        # Tenant scoping: block requests for a ?tenant= the user isn't authorised for
        tenant = request.query_params.get("tenant")
        if tenant and not _check_tenant_access(sess, tenant):
            return JSONResponse(
                status_code=403,
                content={"detail": f"Not authorized for tenant '{tenant}'"},
            )

        # All checks passed.
        return await call_next(request)

    # ── Error logging (outermost middleware) ────────────────────────────────
    # Overload admission control: while the hub is in PROTECT MODE (memory
    # watermark, see run_mps_loop), shed the heavy read/polling endpoints with
    # 503 + Retry-After so the WebUI backs off instead of piling onto a saturated
    # loop. Auth/control/health paths pass through untouched. This is the "shed,
    # don't hang" guard — the ceiling stays survivable.
    # /status is deliberately NOT shed — it must stay readable in protect mode so
    # the operator + WebUI can SEE the state (it returns a lightweight body while
    # protecting; see get_system_metrics). Only the heavy fleet-shaping views shed.
    # "/sim/" (trailing slash) so the /sim-views.js asset is never shed.
    _SHED_PREFIXES = ("/setup/pending_spokes", "/setup/diagnostics",
                      "/sim/", "/aggregate")

    @app.middleware("http")
    async def overload_admission_middleware(request, call_next):
        """In protect mode, answer heavy GET views with 503 + Retry-After so clients back off."""
        # Shed only when protecting, for GETs to the heavy prefixes.
        hub = getattr(app.state, "hub", None)
        if (hub is not None and getattr(hub, "_protect_mode", False)
                and request.method == "GET"
                and any(request.url.path.startswith(p) for p in _SHED_PREFIXES)):
            return JSONResponse(
                status_code=503,
                content={"detail": f"hub busy ({getattr(hub, '_protect_reason', 'overload')}) — backing off",
                         "protect": True},
                headers={"Retry-After": "30"})
        return await call_next(request)

    # Wraps every request so that *any* unhandled exception — including ones
    # raised inside access_control_middleware (e.g. session lookup) or during
    # response serialisation, which bypass the per-route try/except — is
    # logged with a full traceback to the hub log and returned as structured
    # JSON. This makes 500s diagnosable from the WebUI / browser console
    # instead of a bare "Internal Server Error" that requires CLI log-tailing.
    @app.middleware("http")
    async def error_logging_middleware(request, call_next):
        """Catch any unhandled exception, log it with a reference id, and return a generic 500."""
        # Run the rest of the stack.
        try:
            return await call_next(request)
        except Exception as exc:
            # Server-side: full traceback to the hub log (operator diagnostics).
            # Client-side: a GENERIC detail + a short reference id (also logged
            # with the trace) so the operator can correlate via the log without
            # an internet-exposed hub leaking internal paths / exception
            # fingerprints (str(exc), exc type, request path) to a caller.
            ref = secrets.token_hex(6)
            logger.exception(
                "Unhandled exception on %s %s [ref=%s]", request.method,
                request.url.path, ref
            )
            return JSONResponse(
                status_code=500,
                content={
                    "detail": "Internal server error",
                    "ref": ref,
                },
            )

    @app.middleware("http")
    async def perf_timing_middleware(request, call_next):
        """Record per-route latency (route template, never the raw path) for the health report."""
        t0 = time.time()
        resp = await call_next(request)
        try:
            route = getattr(request.scope.get("route"), "path", None)
            if route and not route.startswith(("/assets", "/static")):
                import perf_telemetry
                perf_telemetry.TELEMETRY.record_route(
                    request.method, route, time.time() - t0, resp.status_code)
        except Exception:  # noqa: BLE001 - telemetry must never break a request
            pass
        return resp

    # ── Security response headers (outermost: decorates last → wraps everything) ─
    # HSTS is emitted ONLY when cookies are served Secure (``_cookie_secure()``),
    # i.e. when the hub is reachable over TLS — emitting HSTS over plaintext
    # would pin an http-only client to a broken upgrade. Also stamps a couple of
    # baseline hardening headers that are harmless on both http and https.
    @app.middleware("http")
    async def security_headers_middleware(request, call_next):
        """Add HSTS (when served over TLS) and baseline security headers to every response."""
        # Get the response, then add headers it doesn't already set.
        resp = await call_next(request)
        if _cookie_secure():
            resp.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        # A few more zero-risk hardening headers that scanners routinely flag as
        # "missing". None affect app behaviour: the WebUI needs none of the
        # gated browser features, isn't a Flash/PDF cross-domain host, and the
        # legacy XSS auditor is best disabled (value 0) per modern guidance.
        resp.headers.setdefault("X-XSS-Protection", "0")
        resp.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        resp.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), camera=(), microphone=(), payment=(), usb=(), "
            "magnetometer=(), gyroscope=(), accelerometer=()")
        # Content-Security-Policy. The WebUI is a single-origin admin app that
        # (a) uses ~500 inline event handlers and inline <script> bootstrap
        # blocks, and (b) dynamic-imports xterm/noVNC ES modules from jsdelivr
        # — so a strict nonce/hash policy is not achievable without a full
        # front-end refactor. Tailwind used to be loaded from its Play CDN
        # (which JITs CSS via Function()/eval) but is now precompiled and
        # vendored locally (WebUI/assets/tailwind.css, see
        # scripts/build-tailwind.sh) — 'unsafe-eval' is kept only for the
        # jsdelivr-hosted xterm/noVNC bundles, not for Tailwind anymore. This
        # policy is therefore intentionally permissive on script/style
        # ('unsafe-inline'/'unsafe-eval') but still hardens the cheap,
        # high-value directives (object-src/base-uri/frame-ancestors/
        # form-action) and pins script/style/connect to a known allowlist
        # (self + the one CDN the UI still actually pulls from). All WebSockets are
        # same-origin, covered by connect-src 'self'. font-src also allows
        # www.hpe.com for the HPE Graphik web font (falls back to Arial).
        resp.headers.setdefault(
            "Content-Security-Policy",
            "; ".join((
                "default-src 'self'",
                "base-uri 'self'",
                "object-src 'none'",
                "frame-ancestors 'none'",
                "form-action 'self'",
                "img-src 'self' data: blob:",
                "font-src 'self' data: https://cdn.jsdelivr.net https://www.hpe.com",
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
                "script-src 'self' 'unsafe-inline' 'unsafe-eval' "
                "https://cdn.jsdelivr.net",
                "connect-src 'self' https://cdn.jsdelivr.net",
                "worker-src 'self' blob:",
            )))
        # Cross-user identity bleed guard: dynamic responses (``/auth/*``,
        # ``/api/*`` — every per-cookie identity/tenant payload, including the
        # recurring ``/auth/me`` poll) MUST NOT be stored by any shared or
        # intermediary cache (a corporate forward proxy, an edge-proxy front
        # door, a CDN). Without this, one user's cached ``/auth/me`` is replayed
        # to the next user behind the same cache — they'd see each other's WebUI
        # and log each other out. Static assets in ``serve_ui`` set their own
        # ``Cache-Control`` (long-lived immutable for versioned assets), so they
        # already carry the header and are left untouched here — only responses
        # that arrive with NO cache directive (i.e. the dynamic API/auth ones)
        # get ``no-store`` + ``Vary: Cookie``.
        # No cache directive yet: forbid storing and vary on Cookie.
        if "cache-control" not in (k.lower() for k in resp.headers.keys()):
            resp.headers["Cache-Control"] = "no-store"
            _existing_vary = resp.headers.get("Vary")
            _parts = [p.strip() for p in (_existing_vary or "").split(",") if p.strip()]
            if not any(p.lower() == "cookie" for p in _parts):
                _parts.append("Cookie")
            resp.headers["Vary"] = ", ".join(_parts)
        return resp


    # ── Auth / tenant helper closures ────────────────────────────────────────
    # Thin shims over access.* — the real logic (session/auth, tenant scoping,
    # prefix resolution, subnet filtering) lives in the leaf module ``access``
    # (importable, testable, free of the nested-def annotation trap that caused
    # the .117→.121 startup regression). Kept as closures so the ~185 routes
    # keep calling the same bare names — _session_user(req), _is_admin(sess),
    # _filter_session(req, data, "nac", ["ip"]), … — with zero call-site churn.
    # They capture the live _sessions module global and the hub arg; everything
    # else flows from access. Shim signatures intentionally carry NO annotations
    # (trivial delegators) so no typing name can ever be evaluated at def-time;
    # the real type hints live in access.py under ``from __future__ import
    # annotations``. Defined late, as before, so routes above resolve them at
    # call time; register_simulations_routes below receives them as callables.
    def _session_user(request):
        # A Bearer API token (programmatic clients) takes precedence; otherwise
        # the WebUI cookie session. Both return the same session-shaped dict so
        # every access.* gate downstream is identical.
        """Session for the request: a bearer API token first, else the WebUI cookie session."""
        bt = api_tokens.bearer_session(request)
        if bt is not None:
            return bt
        return access.session_user(_sessions, request)

    def _is_admin(sess):
        """Shim: delegate to access.is_admin."""
        return access.is_admin(sess)

    def _is_tenant_admin(sess):
        """Shim: delegate to access.is_tenant_admin."""
        return access.is_tenant_admin(sess)

    def _has_cs_access(sess):
        """Shim: delegate to access.has_cs_access."""
        return access.has_cs_access(sess)

    def _has_nw_access(sess):
        """Shim: delegate to access.has_nw_access."""
        return access.has_nw_access(sess)

    def _has_ipam_access(sess):
        """Shim: delegate to access.has_ipam_access."""
        return access.has_ipam_access(sess)

    def _has_le_access(sess):
        """Shim: delegate to access.has_le_access."""
        return access.has_le_access(sess)

    def _has_reports_access(sess):
        """Shim: delegate to access.has_reports_access."""
        return access.has_reports_access(sess)

    def _has_console_access(sess):
        """Shim: delegate to access.has_console_access."""
        return access.has_console_access(sess)

    def _has_console_write_access(sess):
        """Shim: delegate to access.has_console_write_access."""
        return access.has_console_write_access(sess)

    def _has_firewall_access(sess):
        """Shim: delegate to access.has_firewall_access."""
        return access.has_firewall_access(sess)

    def _has_dns_access(sess):
        """Shim: delegate to access.has_dns_access."""
        return access.has_dns_access(sess)

    def _has_henet_access(sess):
        """Shim: delegate to access.has_henet_access."""
        return access.has_henet_access(sess)

    def _has_dhcp_access(sess):
        """Shim: delegate to access.has_dhcp_access."""
        return access.has_dhcp_access(sess)

    def _has_nac_access(sess):
        """Shim: delegate to access.has_nac_access."""
        return access.has_nac_access(sess)

    def _has_ldap_access(sess):
        """Shim: delegate to access.has_ldap_access."""
        return access.has_ldap_access(sess)

    def _has_pxmx_access(sess):
        """Shim: delegate to access.has_pxmx_access."""
        return access.has_pxmx_access(sess)

    def _has_developer_access(sess):
        """Shim: delegate to access.has_developer_access."""
        return access.has_developer_access(sess)

    def _has_edit_access(sess):
        """Shim: delegate to access.has_edit_access."""
        return access.has_edit_access(sess)

    def _can_edit_shared(sess):
        """Shim: delegate to access.can_edit_shared."""
        return access.can_edit_shared(sess)

    def _check_tenant_access(sess, tenant_id):
        """Shim: delegate to access.check_tenant_access."""
        return access.check_tenant_access(sess, tenant_id)

    def _resolve_tenant(request, explicit=None):
        """Shim: delegate to access.resolve_tenant."""
        return access.resolve_tenant(_sessions, request, explicit)

    async def _fetch_tenant_prefixes(hub, tenant_id):
        """Shim: delegate to access.fetch_tenant_prefixes."""
        return await access.fetch_tenant_prefixes(hub, tenant_id)

    async def _resolve_prefixes(hub, sess):
        """Shim: delegate to access.resolve_prefixes."""
        return await access.resolve_prefixes(hub, sess)

    def _effective_tenant(request, explicit=None):
        """Shim: delegate to access.effective_tenant."""
        return access.effective_tenant(_sessions, request, explicit)

    def _acting_tenant(request):
        """Shim: delegate to access.acting_tenant."""
        return access.acting_tenant(_sessions, request)

    def _effective_tenant_slug(request, explicit=None):
        """Shim: delegate to access.effective_tenant_slug."""
        return access.effective_tenant_slug(hub, _sessions, request, explicit)

    async def _resolve_prefixes_for_tenant(hub, tenant_id):
        """Shim: delegate to access.resolve_prefixes_for_tenant."""
        return await access.resolve_prefixes_for_tenant(hub, tenant_id)

    def _filter_enabled(hub, module):
        """Shim: delegate to access.filter_enabled."""
        return access.filter_enabled(hub, module)

    async def _filter_session(request, data, module, ip_fields, spoke_id=None, spoke_of=None):
        """Shim: delegate to access.filter_session."""
        return await access.filter_session(hub, _sessions, request, data, module, ip_fields,
                                           spoke_id=spoke_id, spoke_of=spoke_of)

    async def _filter_fw(request, data, endpoint, firewall_id=None, explicit_tenant=None, spoke_id=None):
        """Shim: delegate to access.filter_fw."""
        return await access.filter_fw(hub, _sessions, request, data, endpoint, firewall_id, explicit_tenant,
                                      spoke_id=spoke_id)

    async def _filter_nw(request, data, endpoint, explicit_tenant=None, spoke_id=None):
        """Shim: delegate to access.filter_nw."""
        return await access.filter_nw(hub, _sessions, request, data, endpoint, explicit_tenant,
                                      spoke_id=spoke_id)

    async def _gate_record(request, record, module, ip_fields, spoke_id=None):
        """Shim: delegate to access.gate_record."""
        return await access.gate_record(hub, _sessions, request, record, module, ip_fields,
                                        spoke_id=spoke_id)

    async def _filter_tenant(request, data, module, ip_fields, explicit_tenant=None,
                             shared_source=False, spoke_id=None, spoke_of=None):
        """Shim: delegate to access.filter_tenant."""
        return await access.filter_tenant(hub, _sessions, request, data, module, ip_fields,
                                          explicit_tenant, shared_source, spoke_id=spoke_id,
                                          spoke_of=spoke_of)

    async def _gate_record_tenant(request, record, module, ip_fields, explicit_tenant=None, spoke_id=None):
        """Shim: delegate to access.gate_record_tenant."""
        return await access.gate_record_tenant(hub, _sessions, request, record, module, ip_fields,
                                               explicit_tenant, spoke_id=spoke_id)

    def _trigger_endpoint_sync_after_ipam_edit(hub, request: Request,
                                               data: Dict[str, Any] = None):
        """Best-effort: fire a tenant endpoint sync after an IPAM write.

        Resolves the target tenant from the request body's ``tenant`` (the
        per-tenant IPAM scope value → LM tenant id via
        hub.tenant_id_for_ipam_scope, which uses the configured source's scope
        field), falling back to the acting user's tenant. Never raises — a
        sync trigger must not break the IPAM mutation it follows.
        """
        try:
            # Tenant from the body's IPAM scope, else the acting user's tenant.
            tid = None
            scope = (data or {}).get("tenant") if isinstance(data, dict) else None
            if scope:
                tid = hub.tenant_id_for_ipam_scope(scope)
            if not tid:
                tid = _acting_tenant(request)
            hub.trigger_endpoint_sync(tid)
        except Exception as e:
            logger.debug("endpoint-sync trigger after IPAM edit skipped: %s", e)

    def _trigger_vm_sync_after_pxmx_edit(hub, request: Request,
                                         data: Dict[str, Any] = None):
        """Best-effort: fire a tenant VM sync after a pxmx/hypervisor write.

        Resolves the target tenant from the acting user's session (a VM
        lifecycle action does not carry a per-tenant scope in its body, unlike
        an IPAM edit which carries ``tenant``). Never raises — a sync trigger
        must not break the VM mutation it follows. A superadmin with no tenant
        is a no-op (the scheduled loop covers unbound tenants).
        """
        # Sync the acting user's tenant.
        try:
            tid = _acting_tenant(request)
            hub.trigger_vm_sync(tid)
        except Exception as e:
            logger.debug("vm-sync trigger after pxmx edit skipped: %s", e)

    # ── Shared route context: bundle the create_app-scoped closures the
    # relocated route modules (routes/*.py) close over. Each module's
    # register(app, hub, ctx) unpacks the names it uses from ctx.
    ctx = SimpleNamespace(
        _session_user=_session_user,
        _is_admin=_is_admin,
        _is_tenant_admin=_is_tenant_admin,
        _has_cs_access=_has_cs_access,
        _has_nw_access=_has_nw_access,
        _has_ipam_access=_has_ipam_access,
        _has_le_access=_has_le_access,
        _has_console_access=_has_console_access,
        _has_console_write_access=_has_console_write_access,
        _check_tenant_access=_check_tenant_access,
        _resolve_tenant=_resolve_tenant,
        _fetch_tenant_prefixes=_fetch_tenant_prefixes,
        _resolve_prefixes=_resolve_prefixes,
        _effective_tenant=_effective_tenant,
        _acting_tenant=_acting_tenant,
        _effective_tenant_slug=_effective_tenant_slug,
        _resolve_prefixes_for_tenant=_resolve_prefixes_for_tenant,
        _filter_enabled=_filter_enabled,
        _filter_session=_filter_session,
        _filter_fw=_filter_fw,
        _filter_nw=_filter_nw,
        _gate_record=_gate_record,
        _filter_tenant=_filter_tenant,
        _gate_record_tenant=_gate_record_tenant,
        _trigger_endpoint_sync_after_ipam_edit=_trigger_endpoint_sync_after_ipam_edit,
        _trigger_vm_sync_after_pxmx_edit=_trigger_vm_sync_after_pxmx_edit,
    )

    # ── Simulations module (ported Client-Sim UI) ───────────────────────────
    # Registered after the auth helpers above so the /sim routes can reuse them.
    register_simulations_routes(app, app.state.hub, _session_user, _resolve_tenant,
                                _is_admin, _check_tenant_access, _sessions,
                                _has_cs_access, _is_tenant_admin)

    # ── Register relocated route groups (one module per coherent area) ──
    from routes import (
        setup, firewall, nw, cppm, pxmx, ws_transport, console, pxmx_vm, dashboard, setup_admin, ldap, netbox, tenants_users, auth, setup_misc, agents, net_services, admin_cache, help_assistant, sim_assistant, request_assistant, exec as exec_routes, os_updates as os_updates_routes, self_backup, tenant_devices, oidc, templates, azure_nsg, oci_nsg as oci_nsg_routes, cloud_nac as cloud_nac_routes, nac_users as nac_users_routes, directory_entra as directory_entra_routes, directory_ad as directory_ad_routes, key_vault as key_vault_routes, oci_vault as oci_vault_routes, cred_vault as cred_vault_routes, notifications as notifications_routes, collab, truenas, onboarding, test_feed as test_feed_routes,
    hub_watchdog as hub_watchdog_routes, hub_tls_verify as hub_tls_verify_routes, netbox_sso as netbox_sso_routes, security as security_routes, client_debug as client_debug_routes, admin_ops as admin_ops_routes, royal as royal_routes,
    cert_monitor as cert_monitor_routes, syslog as syslog_routes, monitoring as monitoring_routes, vm_snapshots as vm_snapshots_routes, llm, budget as budget_routes, environments as environments_routes,
    )
    # Each route module registers its routes using the shared context.
    security_routes.register(app, hub, ctx)
    setup.register(app, hub, ctx)
    firewall.register(app, hub, ctx)
    nw.register(app, hub, ctx)
    royal_routes.register(app, hub, ctx)
    truenas.register(app, hub, ctx)
    monitoring_routes.register(app, hub, ctx)
    tenant_devices.register(app, hub, ctx)
    onboarding.register(app, hub, ctx)
    cppm.register(app, hub, ctx)
    pxmx.register(app, hub, ctx)
    templates.register(app, hub, ctx)
    ws_transport.register(app, hub, ctx)
    console.register(app, hub, ctx)
    pxmx_vm.register(app, hub, ctx)
    dashboard.register(app, hub, ctx)
    setup_admin.register(app, hub, ctx)
    ldap.register(app, hub, ctx)
    directory_entra_routes.register(app, hub, ctx)
    directory_ad_routes.register(app, hub, ctx)
    netbox.register(app, hub, ctx)
    tenants_users.register(app, hub, ctx)
    auth.register(app, hub, ctx)
    oidc.register(app, hub, ctx)
    azure_nsg.register(app, hub, ctx)
    oci_nsg_routes.register(app, hub, ctx)
    cloud_nac_routes.register(app, hub, ctx)
    nac_users_routes.register(app, hub, ctx)
    key_vault_routes.register(app, hub, ctx)
    from routes import hsm as hsm_routes
    hsm_routes.register(app, hub, ctx)
    oci_vault_routes.register(app, hub, ctx)
    cred_vault_routes.register(app, hub, ctx)
    from routes import compliance as compliance_routes
    compliance_routes.register(app, hub, ctx)
    notifications_routes.register(app, hub, ctx)
    hub_watchdog_routes.register(app, hub, ctx)
    hub_tls_verify_routes.register(app, hub, ctx)
    netbox_sso_routes.register(app, hub, ctx)
    setup_misc.register(app, hub, ctx)
    agents.register(app, hub, ctx)
    llm.register(app, hub, ctx)
    net_services.register(app, hub, ctx)
    admin_cache.register(app, hub, ctx)
    help_assistant.register(app, hub, ctx)
    sim_assistant.register(app, hub, ctx)
    request_assistant.register(app, hub, ctx)
    exec_routes.register(app, hub, ctx)
    os_updates_routes.register(app, hub, ctx)
    vm_snapshots_routes.register(app, hub, ctx)
    self_backup.register(app, hub, ctx)
    collab.register(app, hub, ctx)
    client_debug_routes.register(app, hub, ctx)
    admin_ops_routes.register(app, hub, ctx)
    test_feed_routes.register(app, hub, ctx)
    cert_monitor_routes.register(app, hub, ctx)
    syslog_routes.register(app, hub, ctx)
    budget_routes.register(app, hub, ctx)
    environments_routes.register(app, hub, ctx)

    # ── Operator site extensions (optional; absent on a stock checkout) ──────
    # Import any locally-provisioned register(app, hub, ctx) modules from the
    # hub's ext dir (provisioned out-of-band in main.start() via
    # site_ext.provision). Best-effort — never blocks app build.
    try:
        import site_ext
        site_ext.load(app, hub, ctx)
    except Exception:
        logger.debug("site extensions: load skipped", exc_info=True)

    # ── H1: scrub internal-exception detail from 5xx for non-Global callers ──
    # Routes raise ``HTTPException(500, detail=str(e))`` in their
    # except-Exception blocks (118+ sites). Without this handler a tenant_admin
    # or plain user sees the raw internal exception text — file paths, SQL /
    # NetBox / spoke error strings, stack fingerprints — an information-
    # disclosure vector (H1). A Global Admin (``is_admin``) retains the real
    # detail for ops debugging; everyone else gets a generic "Internal server
    # error" + a short ref id that is logged WITH the real detail so the
    # operator can correlate via the hub log. Unhandled (non-HTTPException)
    # exceptions are already generic via ``error_logging_middleware``; this
    # covers the RAISED-HTTPException path. Authored 4xx messages ("Missing
    # tenant_id", "Tenant admin cannot grant Global Admin", "Not authorized for
    # tenant '…'", …) pass through unchanged — only 5xx is scrubbed, so the
    # tenant-admin UX/validation feedback is preserved.
    from starlette.exceptions import HTTPException as _StarletteHTTPException

    @app.exception_handler(_StarletteHTTPException)
    async def scrub_internal_detail_handler(request: Request, exc):
        """Hide 5xx details from non-admins (log them with a ref id); pass others through
        unchanged.
        """
        # 5xx: find out who is asking.
        if exc.status_code >= 500:
            sess = None
            try:
                sess = _session_user(request)
            except Exception:
                sess = None
            if not _is_admin(sess):
                ref = secrets.token_hex(6)
                # Server-side: log the real detail + ref for operator correlation.
                # The ref is also returned to the (non-Global) caller so they can
                # quote it to the operator without seeing the detail itself.
                logger.warning(
                    "5xx detail scrubbed [ref=%s] %s %s -> %r",
                    ref, request.method, request.url.path, exc.detail,
                )
                return JSONResponse(
                    status_code=exc.status_code,
                    content={"detail": "Internal server error", "ref": ref},
                )
        # 4xx (authored validation messages) or a Global-admin 5xx: preserve
        # the detail + headers exactly as FastAPI's default handler would.
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=getattr(exc, "headers", None) or None,
        )

    # --- Static File Serving ---
    # WebUI folder, relative to this file.
    ui_path = os.path.join(os.path.dirname(__file__), "../../WebUI")

    # Serve the UI if the folder exists.
    if os.path.exists(ui_path):
        ui_real = os.path.realpath(ui_path)

        @app.get("/{full_path:path}")
        async def serve_ui(full_path: str, request: Request):
            # SECURITY: the /{full_path:path} catch-all is PUBLIC (no session
            # gate), so a containment guard is mandatory. Without it a path
            # like 'static/../../../../etc/passwd' would let an UNAUTHENTICATED
            # caller read arbitrary files as the hub user (.env with the
            # Fernet key + secrets, sessions.json, state files). Reject '..'
            # segments outright and verify the realpath stays under ui_path
            # before serving. (Starlette decodes %2e%2e → '..' before the
            # :path converter, so encoded traversal is caught too.)
            """Public catch-all: serve a WebUI file, or index.html with the version token filled
            in.
            """
            if ".." in (full_path or "").split("/"):
                raise HTTPException(status_code=404, detail="Not found")
            # Resolve the real path and make sure it stays inside the UI folder.
            file_path = os.path.join(ui_path, full_path)
            try:
                real = os.path.realpath(file_path)
            except OSError:
                raise HTTPException(status_code=404, detail="Not found")
            if real != ui_real and not real.startswith(ui_real + os.sep):
                raise HTTPException(status_code=404, detail="Not found")
            # An existing file: serve it.
            if os.path.isfile(real):
                response = FileResponse(real)
                # Cacheability: index.html is served no-store (below) so it always
                # re-fetches and picks up the current ?v=<version> on the asset
                # URLs. An asset requested WITH a version query (?v=) is therefore
                # immutable — a new version is a new URL — so cache it hard and
                # stop re-downloading ~2 MB of JS on every page load (the actual
                # cause of the slow load: main.js was 1.3 MB, no-store, ~9s wire).
                # An unversioned request is revalidated every time: ES modules
                # (js/views/*) import js/core/* without ?v=, and a cached old
                # core file would break a freshly deployed view.
                if request.query_params.get("v"):
                    response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
                else:
                    response.headers["Cache-Control"] = "no-cache"
                return response

            # Otherwise serve index.html (SPA routing).
            index_html_path = os.path.join(ui_path, "index.html")
            if os.path.exists(index_html_path):
                # Serve index.html with the ?v= cache-bust placeholder
                # (__WEBUI_VERSION__) resolved to the current WebUI/VERSION so
                # every version-bump invalidates cached JS. no-store keeps the
                # version itself from being cached.
                try:
                    with open(index_html_path, "r", encoding="utf-8") as f:
                        html = f.read()
                except OSError:
                    raise HTTPException(status_code=404, detail="UI index.html not found in WebUI folder")
                html = html.replace("__WEBUI_VERSION__", _webui_version(ui_path))
                response = HTMLResponse(html)
                response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
                response.headers["Pragma"] = "no-cache"
                response.headers["Expires"] = "0"
                return response

            raise HTTPException(status_code=404, detail="UI index.html not found in WebUI folder")
    else:
        @app.get("/")
        async def root():
            """Fallback root when the WebUI folder is missing."""
            return {"message": "Hub API is running. UI folder not found. Please check repository structure."}

    # Return the configured app.
    return app

def _uvicorn_log_config():
    """A uvicorn ``log_config`` dict that emits the canonical LM format
    ``%(asctime)s - %(name)s - %(levelname)s - %(message)s`` (dashes) — the same
    shape every spoke/agent uses via ``logging_setup.configure_logging``.

    Passing ``log_config=None`` makes uvicorn apply its DEFAULT_LOGGING
    dictConfig, which mounts uvicorn's own ``DefaultFormatter`` /
    ``AccessFormatter`` (``%(levelprefix)s %(message)s`` — no ``-`` separators,
    no consistent asctime/name/level columns) on the ``uvicorn`` /
    ``uvicorn.error`` / ``uvicorn.access`` loggers with ``propagate: False``.
    The hub's own lines then render as ``<ts> <name> <level> <msg>`` (spaces),
    visibly divergent from the spokes' canonical dashed lines. Building the
    config here lets all three uvicorn loggers share the canonical formatter so
    the hub's process logs align with the rest of the fleet.

    ``disable_existing_loggers: False`` preserves the
    ``_QuietSuccessAccessFilter`` / ``_QuietUvicornLifecycleFilter`` that
    ``configure_logging`` attached to the ``uvicorn.access`` / ``uvicorn.error``
    loggers (dictConfig only replaces a logger's ``handlers``/``propagate``/
    ``filters`` when those keys are present; here we omit ``filters``, so the
    noise-suppression filters survive). A single canonical ``StreamHandler``
    on stderr matches uvicorn's default destination (systemd captures it into
    ``/var/log/lm/hub.log``). ``uvicorn.access`` records carry their
    ``client_addr`` / ``request_line`` / ``status_code`` in ``record.args``, so
    ``record.getMessage()`` (the canonical ``%(message)s``) renders the full
    access line — no need for uvicorn's ``AccessFormatter``.

    The uvicorn logger levels track the root level (i.e. ``LOG_LEVEL``) rather
    than a hardcoded INFO. Successful access lines are DEBUG-only (see
    ``_QuietSuccessAccessFilter``), and that filter's escape hatch is putting
    ``uvicorn.access`` at DEBUG — hardcoding INFO here would pin the filter on
    and make booting with ``LOG_LEVEL=DEBUG`` unable to restore the access log.
    The live WebUI debug toggle already levels every logger, so this only
    closes the boot-time path.
    """
    # Canonical format, date format, and the root logger's level.
    fmt = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    datefmt = '%Y-%m-%d %H:%M:%S'
    level = logging.getLevelName(logging.getLogger().getEffectiveLevel())
    if not isinstance(level, str) or not level.isalpha():
        level = "INFO"
    # Config with one stderr handler shared by the uvicorn loggers.
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {"default": {"format": fmt, "datefmt": datefmt}},
        "handlers": {
            "default": {"class": "logging.StreamHandler",
                         "formatter": "default", "stream": "ext://sys.stderr"},
        },
        "loggers": {
            "uvicorn": {"handlers": ["default"], "level": level, "propagate": False},
            "uvicorn.error": {"handlers": ["default"], "level": level, "propagate": False},
            "uvicorn.access": {"handlers": ["default"], "level": level, "propagate": False},
        },
    }


def _ws_keepalive_env(name: str, default: float) -> float:
    """Env-overridable WebSocket keepalive knob (seconds), shared by the hub's
    uvicorn server and the spoke ``websockets.connect`` call so both ends of a
    link use the same ping interval / pong timeout. Clamped to >=5s."""
    # Parse the env value; fall back to the default if it's not a number.
    try:
        return max(5.0, float(os.environ.get(name, str(default))))
    except Exception:
        return default


def build_server(hub, host="0.0.0.0", port=443, tls_cert="", tls_key=""):
    """Build the awaitable uvicorn ``Server`` for the unified hub surface on a
    single port (443). ``Server.serve()`` is awaitable (vs blocking
    ``uvicorn.run``) so the hub ``await``s it as a task in its main asyncio loop
    — letting the ``/ws/spoke`` route, HTTP routes, and all hub background loops
    share one event loop (no cross-loop hazard). Pass ``ssl_certfile`` /
    ``ssl_keyfile`` when a cert is configured so uvicorn serves wss; without a
    cert it serves plaintext on the same port (legacy no-TLS fallback).
    """
    # Build the app and the base uvicorn config.
    app = create_app(hub)
    cfg_kwargs = {"host": host, "port": port, "log_config": _uvicorn_log_config()}
    # Serve TLS when a cert and key are configured.
    if tls_cert and tls_key:
        cfg_kwargs["ssl_certfile"] = tls_cert
        cfg_kwargs["ssl_keyfile"] = tls_key
    # mTLS — hub↔spoke SERVER leg: when mTLS is enabled AND a CA bundle is
    # configured (the LE chain written by _install_cert_on_hub), REQUEST + verify
    # a client cert so the hub authenticates each spoke. Spokes present the LE
    # wildcard; the hub verifies it against the CA. This is PERMISSIVE
    # (CERT_OPTIONAL, see mtls.server_verify_mode): a peer that presents a cert is
    # verified, a peer that presents none still connects. That is REQUIRED here —
    # this same :443 socket serves the browser WebUI, and browsers have no client
    # cert; strict CERT_REQUIRED would lock the WebUI out (it did — the mTLS
    # auto-enable incident). mTLS is an extra layer on this shared port, not a
    # gate; LM_MTLS_STRICT opts into hard enforcement only for a dedicated,
    # non-WebUI listener. Read at startup; a runtime toggle arms on next restart.
    try:
        from security import mtls as _mtls
        if _mtls.mtls_enabled():
            # Combined CA = private mTLS CA + system store, so an LE-issued,
            # SAN-pinned AppBuilder cert verifies too (see server_client_ca_file).
            _ca = _mtls.server_client_ca_file()
            if _ca and os.path.exists(_ca):
                cfg_kwargs["ssl_ca_certs"] = _ca
                cfg_kwargs["ssl_cert_reqs"] = _mtls.server_verify_mode()
                if tls_cert and tls_key:
                    _mtls.mark_listener_client_auth_armed()
    except Exception:  # noqa: BLE001 - never brick the hub boot on an mtls hiccup
        pass
    # WebSocket keepalive: uvicorn's defaults (ping every 20s, pong timeout 5s)
    # are too tight for spokes that do any sync I/O on their shared event loop
    # (cs telemetry relay's dhcp subprocess + config load + persist; dns
    # unbound-control; netbox pynetbox calls). A >5s stall makes the hub close
    # the spoke's WS with 1011 "keepalive ping timeout", kicking the spoke into
    # the 5→300s exponential reconnect backoff — during which every 5s
    # CS_POLL_AGENT_INBOX times out, producing the "Request Timeout from
    # cs-svr-XX-spoke after 5.0s" flood. Widen to 30s/90s (env-overridable via
    # LM_WS_PING_INTERVAL_S / LM_WS_PING_TIMEOUT_S) so a transient stall
    # recovers instead of cascading. The spoke's 30s app-level heartbeat still
    # detects a truly-dead peer via send failure, so dead-peer detection is not
    # materially delayed. Mirrored on the spoke side in control_plane.run().
    cfg_kwargs["ws_ping_interval"] = _ws_keepalive_env("LM_WS_PING_INTERVAL_S", 30.0)
    cfg_kwargs["ws_ping_timeout"] = _ws_keepalive_env("LM_WS_PING_TIMEOUT_S", 90.0)
    # HTTP keep-alive: uvicorn's default reaps an idle HTTP connection after just
    # 5s. The WebUI holds a connection idle while the operator fills in a modal
    # (e.g. picking a cert's owner tenants) for well over 5s, then submits — the
    # browser tries to REUSE the connection the hub already closed, and the write
    # fails at the transport layer. Browsers silently retry idempotent GETs on a
    # dead reused connection, but NEVER retry a POST/PUT/DELETE, so it surfaces
    # as an opaque ``TypeError: Load failed`` on save while reads keep working.
    # Widen the idle window (env-overridable) so a normal think-time edit reuses a
    # still-open connection. The client also retries the save once (main.js).
    cfg_kwargs["timeout_keep_alive"] = int(_ws_keepalive_env("LM_HTTP_KEEPALIVE_S", 75.0))
    # H1: use the peer-cert-capturing WS protocol so the /ws/spoke route can read
    # which client cert a connection presented (gates HUB_REQUEST to a pinned
    # AppBuilder cert). Best-effort: if the uvicorn internal API moved on upgrade,
    # _PeerCertProtocol is None → fall back to the default protocol (ws="auto"),
    # and the H1 gate simply sees no peer cert → denies HUB_REQUEST. Orthogonal
    # to ssl_ca_certs/ssl_cert_reqs (protocol class vs SSLContext).
    try:
        from security import peer_cert_ws as _peer_cert_ws
        if _peer_cert_ws._PeerCertProtocol is not None:
            cfg_kwargs["ws"] = _peer_cert_ws._PeerCertProtocol
    except Exception:  # noqa: BLE001 - never brick the boot on a peer-cert-ws hiccup
        pass
    # Don't emit uvicorn's default ``Server: uvicorn`` header — it's a free
    # technology/version disclosure that scanners flag. (Applies to the hub's
    # in-loop server path.)
    cfg_kwargs["server_header"] = False
    # Create the server.
    server = uvicorn.Server(uvicorn.Config(app, **cfg_kwargs))
    # Explicitly pin the TLS floor + cipher suite on the public listener rather
    # than inheriting the platform/uvicorn defaults, so the "strongest
    # encryption" posture is auditable and host-independent. Force uvicorn to
    # build its SSLContext now, then require TLS 1.2 as the minimum (TLS 1.3 is
    # negotiated automatically when both peers support it) and restrict the
    # TLS<=1.2 cipher list to modern forward-secret AEAD suites. TLS 1.3 suites
    # are fixed by OpenSSL and always strong, so set_ciphers only shapes the 1.2
    # handshake. Best-effort: on any hiccup uvicorn's defaults stay in place
    # (still TLS 1.2+ on modern OpenSSL).
    if tls_cert and tls_key:
        try:
            if not server.config.loaded:
                server.config.load()
            _lctx = getattr(server.config, "ssl", None)
            if _lctx is not None:
                _lctx.minimum_version = ssl.TLSVersion.TLSv1_2
                _lctx.set_ciphers(
                    "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:"
                    "!aNULL:!eNULL:!MD5:!RC4:!3DES:!DES")
        except Exception:  # noqa: BLE001 — never brick the boot on a TLS-hardening hiccup
            pass
    # Register the listener's client-verify SSLContext so mTLS trust can be
    # hot-reloaded in place when certs/chains change — no hub restart needed for a
    # renewal or a newly-deployed device cert (see mtls.reload_client_ca). Force the
    # config to build its SSLContext now (serve() would otherwise defer it), then
    # hand the context to mtls. Best-effort; a hiccup just means trust changes wait
    # for the next restart (today's behavior).
    try:
        from security import mtls as _mtls
        if _mtls.mtls_enabled():
            if not server.config.loaded:
                server.config.load()
            if getattr(server.config, "ssl", None) is not None:
                _mtls.register_server_ctx(server.config.ssl)
    except Exception:  # noqa: BLE001 - never brick the boot on a context-register hiccup
        pass
    # Return the server for the hub to await.
    return server


def run_api_server(hub, port=443):
    """Standalone BLOCKING launcher (``uvicorn.run``). The hub itself uses
    ``build_server()`` + in-loop ``Server.serve()`` so WebSocket routes share the
    hub's asyncio loop; this blocking form is kept for direct/standalone
    launches. Honors ``LM_TLS_CERT``/``LM_TLS_KEY`` for wss; otherwise plaintext.
    """
    # Build the app and read the TLS cert/key from the env.
    app = create_app(hub)
    cert = os.environ.get("LM_TLS_CERT", "").strip()
    key = os.environ.get("LM_TLS_KEY", "").strip()
    # Same widened WS keepalive as build_server() (see comment there).
    _ws_kw = {
        "ws_ping_interval": _ws_keepalive_env("LM_WS_PING_INTERVAL_S", 30.0),
        "ws_ping_timeout": _ws_keepalive_env("LM_WS_PING_TIMEOUT_S", 90.0),
        # Widen HTTP keep-alive too (default 5s) so a think-time WebUI edit reuses
        # a still-open connection instead of failing the save on a dead one.
        "timeout_keep_alive": int(_ws_keepalive_env("LM_HTTP_KEEPALIVE_S", 75.0)),
    }
    # H1: peer-cert-capturing WS protocol (see build_server()). Best-effort;
    # falls back to the default protocol if the uvicorn internal API moved.
    try:
        from security import peer_cert_ws as _peer_cert_ws
        if _peer_cert_ws._PeerCertProtocol is not None:
            _ws_kw["ws"] = _peer_cert_ws._PeerCertProtocol
    except Exception:  # noqa: BLE001
        pass
    # TLS: serve with the cert, plus optional mTLS client verification.
    if cert and key:
        _mtls_kw = {}
        # mTLS hub↔spoke server leg — PERMISSIVE (see build_server()): request +
        # verify a client cert when presented, fall back otherwise so the browser
        # WebUI on the shared socket is never locked out. LM_MTLS_STRICT opts in.
        try:
            from security import mtls as _mtls
            if _mtls.mtls_enabled():
                # Combined CA (private mTLS CA + system store) — see build_server().
                _ca = _mtls.server_client_ca_file()
                if _ca and os.path.exists(_ca):
                    _mtls_kw = {"ssl_ca_certs": _ca,
                                "ssl_cert_reqs": _mtls.server_verify_mode()}
                    _mtls.mark_listener_client_auth_armed()
        except Exception:  # noqa: BLE001
            _mtls_kw = {}
        uvicorn.run(app, host="0.0.0.0", port=port, ssl_certfile=cert,
                    ssl_keyfile=key, log_config=_uvicorn_log_config(),
                    server_header=False,
                    **_ws_kw, **_mtls_kw)
    # No cert: serve plaintext.
    else:
        uvicorn.run(app, host="0.0.0.0", port=port, log_config=_uvicorn_log_config(),
                    server_header=False, **_ws_kw)