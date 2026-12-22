"""User API tokens — Bearer access tokens + refresh tokens.

Separate from the WebUI cookie sessions (``api.py`` ``_sessions``): these are for
PROGRAMMATIC API access. Design:

- **Access token** (``Authorization: Bearer <token>``) — short-lived (4h). It
  resolves via ``bearer_session()`` to a session-shaped dict so every existing
  ``access.*`` gate (is_admin / has_*_access / tenant) works unchanged.
- **Refresh token** — longer-lived (30d). ``refresh()`` consumes it and issues a
  brand-new access+refresh pair in the same "family" (SEAMLESS rotation — the
  client swaps in the new access token, no re-login).
- **Reuse detection** — a refresh token can be used ONCE; presenting an
  already-rotated one revokes the whole family (a theft signal).

Tokens are stored HASHED (sha256), so the persisted file (0600) never holds a
usable credential. Persisted like sessions so tokens survive a hub restart.
User permissions travel as a snapshot (secret fields stripped); a
password/permission/role change calls ``invalidate_user`` to drop the user's
tokens, mirroring ``_invalidate_user_sessions``.
"""
# hashlib hashes tokens so only their sha256 digests are stored.
import hashlib
import asyncio
import copy
from contextlib import asynccontextmanager
# json reads/writes the persisted token file.
import json
# Standard-library logging for persistence and reuse-detection messages.
import logging
# os builds file paths and sets owner-only permissions on the token file.
import os
import re
# secrets generates cryptographically strong random tokens and family ids.
import secrets
# time.time() supplies creation/expiry timestamps.
import time
import threading
# Type hints only.
from typing import Optional, Tuple

# Drops blank tenant grants from a stored user snapshot and resolves LLM gateway tenants.
from access import drop_blank_grants, resolve_openai_tenant

# One named logger so API-token messages can be filtered together.
logger = logging.getLogger("APITokens")

# Lifetime of an access token in seconds.
ACCESS_TTL_S = 4 * 3600            # 4 hours (per requirement)
# Lifetime of a refresh token in seconds.
REFRESH_TTL_S = 30 * 24 * 3600    # 30 days
# Max simultaneous token families per user; the oldest is revoked when exceeded.
MAX_TOKENS_PER_USER = 20          # live families per user
# How long a used refresh token is remembered so a replay of it can be detected.
_ROTATED_KEEP_S = 24 * 3600       # keep a rotated refresh this long for reuse detection

# sha256(token) -> record. Access rec: {user_id, user, expires, created, family,
# name}. Refresh rec: same + {rotated: bool}.
# Live access tokens keyed by hash.
_access: dict = {}
# Live (and recently rotated) refresh tokens keyed by hash.
_refresh: dict = {}
_durable_store = None
_normal_store = None
_durable_lock = None
_durable_enabled = False
_identity_lock = None
_identity_loop = None
_identity_registry_lock = threading.Lock()

# Field names that look like secrets and must never be copied into a token record.
_SECRET_KEYS = ("password", "password_hash", "hash", "pw", "secret")


def _hash(tok: str) -> str:
    """Return the sha256 hex digest of a token; this is the lookup key, not the token itself."""
    # Hash the UTF-8 bytes; storing only the digest means a leaked file grants no access.
    return hashlib.sha256(tok.encode()).hexdigest()


def _tokens_file(hub) -> str:
    """Return the path of the JSON file holding persisted token records."""
    # Lives in the hub's data directory so tokens survive a restart.
    return os.path.join(hub.state.data_dir, "api_tokens.json")


def _snapshot(user: dict) -> dict:
    """Copy the user record for the token, stripping any secret-ish field so the
    0600 token file never holds a password hash."""
    # Keep every field except those whose (lower-cased) name looks secret.
    return {k: v for k, v in (user or {}).items() if k.lower() not in _SECRET_KEYS}


def _require_legacy(persist):
    """Prevent any old synchronous path from writing plaintext after migration."""
    if persist and _durable_enabled:
        if _durable_store is not None:
            _durable_store.ready = False
        if _normal_store is not None:
            _normal_store.ready = False
        raise RuntimeError("legacy API token persistence is disabled")


def _issue(hub, user_id, user_snapshot, family, name) -> Tuple[str, str, int]:
    """Create one access+refresh token pair in ``family`` and record both; returns (access,
    refresh, ttl).
    """
    # Single timestamp so both tokens share the same creation time.
    now = time.time()
    # 32 random bytes, URL-safe base64, for each token.
    access = secrets.token_urlsafe(32)
    refresh_tok = secrets.token_urlsafe(32)
    # Record the access token (by hash) with its owner, expiry and family.
    _access[_hash(access)] = {"user_id": user_id, "user": user_snapshot,
                              "expires": now + ACCESS_TTL_S, "created": now,
                              "family": family, "name": name}
    # Record the refresh token (by hash); "rotated" flips to True once it is used.
    _refresh[_hash(refresh_tok)] = {"user_id": user_id, "user": user_snapshot,
                                    "expires": now + REFRESH_TTL_S, "created": now,
                                    "family": family, "name": name, "rotated": False}
    # Return the raw tokens to the caller; they are never stored in raw form.
    return access, refresh_tok, ACCESS_TTL_S


def issue_pair(hub, user_id: str, user: dict, name: str = "", *, _persist=True) -> Tuple[str, str, int]:
    """Mint a new access+refresh pair for ``user_id``. Returns
    (access_token, refresh_token, access_expires_in_seconds)."""
    _require_legacy(_persist)
    # Make room first if the user already has the maximum number of token families.
    _enforce_cap(user_id)
    # Issue the pair under a brand-new random family id with a default display name.
    access, refresh_tok, ttl = _issue(hub, user_id, _snapshot(user),
                                      secrets.token_hex(8), name or "api token")
    # Persist so the new tokens survive a hub restart.
    if _persist:
        _save(hub)
    return access, refresh_tok, ttl


def refresh(hub, refresh_token: str, *, _persist=True) -> Optional[Tuple[str, str, int]]:
    """Rotate a refresh token into a NEW access+refresh pair (same family).
    Returns the new pair, or None (invalid / expired / reuse-detected)."""
    _require_legacy(_persist)
    # Look the presented token up by its hash.
    h = _hash(refresh_token)
    rec = _refresh.get(h)
    # Current time for expiry checks.
    now = time.time()
    # Unknown or expired token: reject (and drop an expired record from the store).
    if not rec or rec.get("expires", 0) < now:
        if rec:
            _refresh.pop(h, None)
            if _persist:
                _save(hub)
        return None
    # Already-used refresh token presented again.
    if rec.get("rotated"):
        # A rotated refresh presented again → likely stolen → revoke the family.
        logger.warning("API refresh-token REUSE (user %s) — revoking token family",
                       rec.get("user_id"))
        _revoke_families({rec.get("family")})
        if _persist:
            _save(hub)
        return None
    # Mark this refresh token as used, remembering when, so a replay can be caught later.
    rec["rotated"] = True                    # keep briefly for reuse detection
    rec["rotated_at"] = now
    # The new pair stays in the same family as the old one.
    fam = rec.get("family")
    # Remove the family's previous access token so only the newest one works.
    for ah in [k for k, r in _access.items() if r.get("family") == fam]:
        _access.pop(ah, None)                # invalidate the old access token
    # Issue the replacement pair using the stored user snapshot and token name.
    access, new_refresh, ttl = _issue(hub, rec["user_id"], rec.get("user", {}), fam,
                                      rec.get("name", "api token"))
    # Persist the rotation.
    if _persist:
        _save(hub)
    return access, new_refresh, ttl


def bearer_session(request):
    """Resolve an ``Authorization: Bearer <access>`` header to a session-shaped
    dict (same keys as api.py ``_sessions``) or None. Marked ``api_token``."""
    # Read the Authorization header (checking both capitalisations).
    auth = (request.headers.get("Authorization")
            or request.headers.get("authorization") or "")
    # Only "Bearer <token>" headers are API tokens; anything else is not ours.
    if not auth.startswith("Bearer "):
        return None
    # Strip the "Bearer " prefix (7 characters) and whitespace to get the raw token.
    tok = auth[7:].strip()
    # Empty token after the prefix: reject.
    if not tok:
        return None
    # Look the token up by hash; reject unknown or expired tokens.
    rec = _access.get(_hash(tok))
    if not rec:
        return None
    if rec.get("scope") != "llm" and _durable_enabled:
        if _normal_store is None or not _normal_store.ready:
            return None
    if rec.get("scope") == "llm":
        if not _durable_enabled or _durable_store is None or not _durable_store.ready:
            return None
        from api_token_store import backend
        try:
            if backend(_durable_store.hub) != _durable_store.binding:
                _durable_store.ready = False
                logger.error("LLM key storage configuration changed; LLM access disabled")
                return None
        except RuntimeError as exc:
            _durable_store.ready = False
            logger.error("LLM key storage configuration invalid; LLM access disabled: %s", exc)
            return None
    expiry = rec.get("expires", 0)
    if rec.get("scope") == "llm":
        # Prefer ASGI scope["path"] so decoded '#' or '?' in a tenant name are not truncated by URL splitting.
        scope = getattr(request, "scope", None)
        path = (scope.get("path") if isinstance(scope, dict) and isinstance(scope.get("path"), str)
                else getattr(getattr(request, "url", None), "path", ""))
        match = re.fullmatch(
            r"/api/llm/openai/([^/]+)/v1/(?:models|chat/completions|requests/[0-9]{10}-[a-f0-9]{32})",
            path,
        )
        tenant = rec.get("llm_tenant")
        if not match or not isinstance(tenant, str) or not tenant.strip():
            return None
        if _durable_store is None:
            return None
        try:
            bound = _durable_store.hub.state.tenant_key(tenant)
        except ValueError:
            return None
        requested = resolve_openai_tenant(_durable_store.hub.state, match.group(1))
        if bound is None or requested is None or requested != bound:
            return None
        if expiry is not None and (type(expiry) not in (int, float) or expiry < time.time()):
            return None
    elif rec.get("scope") or type(expiry) not in (int, float) or expiry < time.time():
        return None
    # Build a dict shaped like a WebUI session so existing permission checks
    # work unchanged. A snapshot minted before the routes refused blank grants
    # has them dropped.
    session = {"user_id": rec.get("user_id"), "user": drop_blank_grants(rec.get("user", {})),
               "expires": rec.get("expires"), "created": rec.get("created"),
               "last_seen": time.time(), "sid": rec.get("family"), "api_token": True}
    if rec.get("scope") == "llm":
        session["llm_tenant"] = rec["llm_tenant"]
    return session


def list_tokens(user_id: str) -> list:
    """Metadata for a user's live token families (no secrets)."""
    # Current time for expiry checks.
    now = time.time()
    # One entry per family, keyed by family id.
    fam: dict = {}
    # Only live (unused, unexpired) refresh tokens represent active families.
    for r in _refresh.values():
        if (r.get("user_id") == user_id and not r.get("rotated")
                and r.get("expires", 0) > now):
            fam[r.get("family")] = {"id": r.get("family"), "name": r.get("name", ""),
                                    "created": r.get("created"), "expires": r.get("expires")}
    for r in _access.values():
        if (r.get("user_id") == user_id and r.get("scope") == "llm"
                and (r.get("expires") is None or r["expires"] > now)):
            fam[r.get("family")] = {"id": r.get("family"), "name": r.get("name", ""),
                                    "created": r.get("created"), "expires": r.get("expires"),
                                    "scope": "llm", "tenant": r.get("llm_tenant")}
    # Oldest first.
    return sorted(fam.values(), key=lambda x: x.get("created") or 0)


def revoke(hub, user_id: str, family_id: str, *, _persist=True) -> bool:
    """Revoke one token family owned by ``user_id``."""
    _require_legacy(_persist)
    # Families matching this id that belong to this user (refresh side)...
    owned = {r.get("family") for r in _refresh.values()
             if r.get("user_id") == user_id and r.get("family") == family_id}
    # ...plus the access side, so a family is found even if only one half remains.
    owned |= {r.get("family") for r in _access.values()
              if r.get("user_id") == user_id and r.get("family") == family_id}
    # Not this user's family (or does not exist): refuse.
    if not owned:
        return False
    # Revoke and persist.
    _revoke_families(owned)
    if _persist:
        _save(hub)
    return True


def _revoke_families(families: set) -> None:
    """Remove every access and refresh token belonging to any of the given families."""
    # Ignore empty/None family ids.
    families = {f for f in families if f}
    # Nothing to revoke.
    if not families:
        return
    # Drop the families' access tokens.
    for h in [k for k, r in _access.items() if r.get("family") in families]:
        _access.pop(h, None)
    # Drop the families' refresh tokens.
    for h in [k for k, r in _refresh.items() if r.get("family") in families]:
        _refresh.pop(h, None)


def invalidate_user(hub, user_id: str, *, _persist=True) -> int:
    """Drop ALL of a user's tokens — called on password / permission / role
    change (mirrors _invalidate_user_sessions). Returns families dropped."""
    _require_legacy(_persist)
    # Every family this user owns, from both stores.
    fams = {r.get("family") for r in _refresh.values() if r.get("user_id") == user_id}
    fams |= {r.get("family") for r in _access.values() if r.get("user_id") == user_id}
    # Ignore empty/None family ids.
    fams = {f for f in fams if f}
    # Revoke them all and persist, if there were any.
    if fams:
        _revoke_families(fams)
        if _persist:
            _save(hub)
    return len(fams)


def _enforce_cap(user_id, *, llm=False) -> None:
    """Revoke the user's oldest token families so a new one fits under MAX_TOKENS_PER_USER."""
    # Current time for expiry checks.
    now = time.time()
    # Map of live family id -> creation time for this user.
    live = {}
    # A family is live while its current refresh token is unused and unexpired.
    for r in _refresh.values() if not llm else ():
        if (r.get("user_id") == user_id and not r.get("rotated")
                and r.get("expires", 0) > now):
            live[r.get("family")] = r.get("created", 0)
    for r in _access.values() if llm else ():
        if (r.get("user_id") == user_id and r.get("scope") == "llm"
                and (r.get("expires") is None or r["expires"] > now)):
            live[r.get("family")] = r.get("created", 0)
    # At (or over) the cap: revoke enough of the oldest families to leave room for one more.
    if len(live) >= MAX_TOKENS_PER_USER:
        oldest = sorted(live.items(), key=lambda kv: kv[1])
        _revoke_families({f for f, _ in oldest[:len(live) - MAX_TOKENS_PER_USER + 1]})


def _save(hub) -> None:
    """Atomically persist (hashes + metadata only), pruning expired + stale
    rotated. Best-effort; never raises."""
    _require_legacy(True)
    # Persistence is best-effort; a disk problem is logged, never raised.
    try:
        # Only keep unexpired access tokens.
        now = time.time()
        acc = {h: r for h, r in _access.items()
               if r.get("scope") != "llm" and r.get("expires", 0) > now}
        # Keep unexpired refresh tokens, but drop rotated ones older than the reuse-detection
        # window.
        ref = {h: r for h, r in _refresh.items()
               if r.get("expires", 0) > now
               and not (r.get("rotated") and now - r.get("rotated_at", 0) > _ROTATED_KEEP_S)}
        # Make sure the data directory exists.
        path = _tokens_file(hub)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        # Write to a temp file first so a crash cannot leave a half-written file.
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"access": acc, "refresh": ref}, f)
        # Owner-only permissions, then atomically replace the old file.
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    # Disk full / permission problems: warn and keep running with in-memory tokens.
    except Exception as exc:  # noqa: BLE001
        logger.warning("api-token persist failed: %s", exc)


def load(hub) -> None:
    """Rehydrate the token stores on startup (best-effort; drops expired)."""
    # Loading is best-effort; a bad file just means starting with no tokens.
    try:
        # Nothing to load if the file is absent or empty.
        path = _tokens_file(hub)
        if not os.path.exists(path) or os.path.getsize(path) == 0:
            return
        # Read the saved stores.
        with open(path) as f:
            data = json.load(f)
        # Ignore a file with an unexpected shape.
        if not isinstance(data, dict):
            return
        # Current time for expiry checks.
        now = time.time()
        # Restore only unexpired, well-formed access records.
        for h, r in (data.get("access") or {}).items():
            if isinstance(r, dict) and r.get("expires", 0) > now:
                _access[h] = r
        # Restore only unexpired, well-formed refresh records.
        for h, r in (data.get("refresh") or {}).items():
            if isinstance(r, dict) and r.get("expires", 0) > now:
                _refresh[h] = r
        # Log how many tokens were restored.
        if _access or _refresh:
            logger.info("Restored %d API access + %d refresh token(s) from disk",
                        len(_access), len(_refresh))
    # Corrupt/unreadable file: warn and continue.
    except Exception as exc:  # noqa: BLE001
        logger.warning("api-token load failed: %s", exc)


def _identity_lock_for_loop():
    """Keep one identity lock per active event loop, including before startup."""
    global _identity_lock, _identity_loop
    loop = asyncio.get_running_loop()
    with _identity_registry_lock:
        if _identity_lock is None or (_identity_loop is not None and _identity_loop is not loop):
            if (_identity_lock is not None and
                    (_identity_lock.locked() or (_identity_loop is not None and not _identity_loop.is_closed()))):
                raise RuntimeError("Identity changes are active on another event loop")
            _identity_lock = asyncio.Lock()
        _identity_loop = loop
        return _identity_lock


async def start_durable(hub):
    """Load encrypted token state before accepting any bearer authentication."""
    global _durable_enabled, _durable_store, _normal_store, _durable_lock, _identity_lock
    from api_token_store import DurableTokenStore

    if not _durable_enabled or _durable_lock is None:
        _durable_lock = asyncio.Lock()
    identity_lock = _identity_lock_for_loop()
    _durable_enabled = True
    async with identity_lock:
        async with _durable_lock:
            # Normal tokens remain independently available if the LLM vault fails.
            _durable_store = None
            _normal_store = None
            normal = DurableTokenStore(hub, fixed_local=True)
            _normal_store = normal
            normal_state = await normal.start()
            _access.clear()
            _access.update(normal_state["access"])
            _refresh.clear()
            _refresh.update(normal_state["refresh"])
            store = DurableTokenStore(hub, llm_only=True)
            _durable_store = store
            state = await store.start()
            _access.update(state["access"])


async def _durable_mutate(hub, mutate, *, require_store=True):
    """Serialize a token mutation and commit all affected families before returning."""
    if not _durable_enabled or _durable_lock is None:
        raise RuntimeError("API token storage has not started")
    async with _durable_lock:
        store = _durable_store
        normal = _normal_store
        if normal is None or normal.hub is not hub or not normal.ready:
            raise RuntimeError("API token storage is unavailable")
        if require_store and (store is None or store.hub is not hub or not store.ready):
            raise RuntimeError("API token storage is unavailable")
        before = {"access": copy.deepcopy(_access), "refresh": copy.deepcopy(_refresh)}
        generation = store.generation if store is not None else None
        # Prepare a mutation without publishing a partially changed in-memory state.
        try:
            result = mutate()
        except Exception:
            _access.clear()
            _access.update(before["access"])
            _refresh.clear()
            _refresh.update(before["refresh"])
            raise
        now = time.time()
        for token_hash, record in list(_access.items()):
            if record.get("expires", 0) is not None and record.get("expires", 0) <= now:
                del _access[token_hash]
        for token_hash, record in list(_refresh.items()):
            if (record.get("expires", 0) <= now
                    or (record.get("rotated") and now - record.get("rotated_at", 0) > _ROTATED_KEEP_S)):
                del _refresh[token_hash]
        state = {"access": copy.deepcopy(_access), "refresh": copy.deepcopy(_refresh)}
        # Separate changed families so ordinary rotations never write to the vault.
        llm_families = set()
        normal_changed = False
        for kind in ("access", "refresh"):
            for token_hash in before[kind].keys() | state[kind].keys():
                old, new = before[kind].get(token_hash), state[kind].get(token_hash)
                if old != new:
                    for record in (old, new):
                        if record and record.get("family"):
                            if record.get("scope") == "llm":
                                llm_families.add(record["family"])
                            else:
                                normal_changed = True
        if normal_changed:
            # Commit normal revocations before attempting the independent LLM store.
            normal_state = {"access": {h: r for h, r in state["access"].items()
                                       if r.get("scope") != "llm"},
                            "refresh": state["refresh"]}
            try:
                await normal.commit(normal_state, [
                    record["family"] for kind in ("access", "refresh")
                    for token_hash in before[kind].keys() | state[kind].keys()
                    for record in (before[kind].get(token_hash), state[kind].get(token_hash))
                    if record and record.get("scope") != "llm"
                    and before[kind].get(token_hash) != state[kind].get(token_hash)
                ], normal.generation)
            except (Exception, asyncio.CancelledError):
                for token_hash, record in list(_access.items()):
                    if record.get("scope") == "llm" or normal.ready:
                        del _access[token_hash]
                _access.update({h: r for h, r in before["access"].items()
                                if r.get("scope") == "llm" or normal.ready})
                if normal.ready:
                    _refresh.clear()
                    _refresh.update(before["refresh"])
                raise
        if llm_families:
            # Failure after journaling leaves the affected store closed for recovery.
            if store is None or store.hub is not hub or not store.ready:
                for token_hash, record in list(_access.items()):
                    if record.get("scope") == "llm":
                        del _access[token_hash]
                _access.update({h: r for h, r in before["access"].items()
                                if r.get("scope") == "llm"})
                raise RuntimeError("LLM key storage is unavailable")
            llm_state = {"access": {h: r for h, r in state["access"].items()
                                    if r.get("scope") == "llm"}, "refresh": {}}
            try:
                await store.commit(llm_state, llm_families, generation)
            except (Exception, asyncio.CancelledError):
                if store.ready:
                    for token_hash, record in list(_access.items()):
                        if record.get("scope") == "llm":
                            del _access[token_hash]
                    _access.update({h: r for h, r in before["access"].items()
                                    if r.get("scope") == "llm"})
                raise
        return result


async def issue_pair_durable(hub, authorize, name=""):
    """Reauthorize under the identity lock, then durably issue a token pair."""
    if _identity_lock is None:
        raise RuntimeError("API token storage has not started")
    async with _identity_lock_for_loop():
        user_id, user = authorize()
        return await _durable_mutate(
            hub, lambda: issue_pair(hub, user_id, user, name, _persist=False),
            require_store=False)


class InvalidLLMTenant(ValueError):
    """The requested LLM tenant is missing or ambiguous."""


async def issue_llm_key_durable(hub, authorize, tenant, name=""):
    """Issue a non-expiring bearer restricted to one tenant's LLM gateway."""
    if not isinstance(tenant, str) or not tenant.strip():
        raise InvalidLLMTenant("a tenant is required for an LLM key")

    def mint():
        """Create the key and its hash-only, tenant-scoped record."""
        _enforce_cap(user_id, llm=True)
        token = secrets.token_urlsafe(32)
        _access[_hash(token)] = {
            "user_id": user_id, "user": _snapshot(user), "created": time.time(),
            "expires": None, "family": secrets.token_hex(8), "name": name or "LLM key",
            "scope": "llm", "llm_tenant": tenant,
        }
        return token

    if _identity_lock is None:
        raise RuntimeError("API token storage has not started")
    async with _identity_lock_for_loop():
        # Resolve and authorize under the lock so tenant changes cannot race issuance.
        try:
            resolved = hub.state.tenant_key(tenant)
        except ValueError as exc:
            raise InvalidLLMTenant("LLM key tenant is ambiguous") from exc
        if resolved is None:
            resolved = resolve_openai_tenant(hub.state, tenant)
        if resolved is None:
            raise InvalidLLMTenant("LLM key tenant does not exist")
        tenant = resolved
        user_id, user = authorize(tenant)
        return await _durable_mutate(hub, mint)


async def refresh_durable(hub, refresh_token):
    """Rotate a refresh family durably, including replay-triggered revocation."""
    if _identity_lock is None:
        raise RuntimeError("API token storage has not started")
    async with _identity_lock_for_loop():
        return await _durable_mutate(
            hub, lambda: refresh(hub, refresh_token, _persist=False),
            require_store=False)


async def revoke_durable(hub, user_id, family_id, authorize=None):
    """Durably revoke the caller's family before confirming success."""
    if _identity_lock is None:
        raise RuntimeError("API token storage has not started")
    async with _identity_lock_for_loop():
        if authorize:
            authorize()

        def revoke_family():
            """Do not report a missing key while its store is unavailable."""
            found = revoke(hub, user_id, family_id, _persist=False)
            if not found:
                from api_token_store import backend
                if (_durable_store is None or _durable_store.hub is not hub or not _durable_store.ready
                        or backend(hub) != _durable_store.binding):
                    raise RuntimeError("LLM key storage is unavailable")
            return found

        return await _durable_mutate(hub, revoke_family, require_store=False)


async def reset_llm_keys(hub, authorize):
    """Revoke all LLM keys after explicit reauthorization, leaving other tokens alone."""
    global _durable_store
    from api_token_store import DurableTokenStore

    if not _durable_enabled or _identity_lock is None or _durable_lock is None:
        raise RuntimeError("API token storage has not started")
    async with _identity_lock_for_loop():
        authorize()
        async with _durable_lock:
            store = DurableTokenStore(hub, llm_only=True)
            if _durable_store is not None:
                _durable_store.ready = False
            _durable_store = store
            for token_hash, record in list(_access.items()):
                if record.get("scope") == "llm":
                    del _access[token_hash]
            await store.reset_llm()


async def invalidate_user_durable(hub, user_id):
    """Durably revoke every family owned by a changed user."""
    if _identity_lock is None:
        raise RuntimeError("API token storage has not started")
    async with _identity_lock_for_loop():
        return await _durable_mutate(
            hub, lambda: invalidate_user(hub, user_id, _persist=False))


async def invalidate_users_durable(hub, user_ids):
    """Revoke multiple users together before a group or tenant change."""
    ids = set(user_ids)

    def invalidate():
        """Gather all affected families from both token stores."""
        families = {record.get("family") for records in (_access, _refresh)
                    for record in records.values() if record.get("user_id") in ids}
        families.discard(None)
        _revoke_families(families)
        return len(families)

    if _identity_lock is None:
        raise RuntimeError("API token storage has not started")
    async with _identity_lock_for_loop():
        return await _durable_mutate(hub, invalidate)


async def invalidate_llm_tenant_durable(hub, tenant):
    """Revoke keys bound to a deleted tenant before its identifier can be reused."""
    def invalidate():
        """Remove exact canonical tenant bindings, including keys owned by admins."""
        families = {record.get("family") for record in _access.values()
                    if record.get("scope") == "llm" and record.get("llm_tenant") == tenant}
        _revoke_families(families)
        return len(families)

    if _identity_lock is None:
        raise RuntimeError("API token storage has not started")
    async with _identity_lock_for_loop():
        return await _durable_mutate(hub, invalidate)


@asynccontextmanager
async def principal_change(hub, user_ids=(), tenant_ids=(), *, authorize=None, targets=None):
    """Revoke affected families before an identity change, blocking new issuance."""
    if _identity_lock is None and _durable_enabled:
        raise RuntimeError("API token storage has not started")
    async with _identity_lock_for_loop():
        # Recheck the actor and affected identities after acquiring the lock.
        if authorize:
            authorize()
        if not _durable_enabled:
            yield
            return
        ids, tenants = targets() if targets else (user_ids, tenant_ids)
        ids, tenants = set(ids), set(tenants)

        def invalidate():
            """Revoke affected users and tenant-bound keys in one durable mutation."""
            families = {record.get("family") for records in (_access, _refresh)
                        for record in records.values()
                        if record.get("user_id") in ids
                        or (record.get("scope") == "llm"
                            and record.get("llm_tenant") in tenants)}
            families.discard(None)
            _revoke_families(families)

        await _durable_mutate(hub, invalidate)
        yield
