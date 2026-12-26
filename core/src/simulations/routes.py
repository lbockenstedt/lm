"""Simulations (cs) HTTP/WebSocket routes — the ported Client-Sim operator UI.

Mounted under ``/sim`` and ``/sim/api`` by ``register_simulations_routes``
(called from ``api.create_app``). Provides the cs health/auth endpoints, the
tenant-subnet-filtered dashboard/clients/sims/proxmox/central views (shaped by
``SimulationsService``), the global + per-tenant USB device/ignore lists, the
admin tenant/user lists, the telemetry WebSocket (fed by
``SimulationsBroadcaster``), and the config-push path back to the cs spoke.
Audience: Hub developers; endpoint reference in ``docs/api.md`` (Simulations
section). This is the LM-side port of the legacy solutions-hpe Client-Sim UI.
"""

# FastAPI building blocks for the HTTP and WebSocket routes.
from fastapi import WebSocket, Depends, HTTPException, Request
# Explicit JSON responses for non-200 status codes.
from fastapi.responses import JSONResponse
# Type hints only.
from typing import Any, Dict, List, Optional
# asyncio for background loops, timeouts and parallel spoke requests.
import asyncio
# Friendly display names for nodes/spokes.
from display_names import node_name
# Parses simulation.conf INI text.
import configparser
# Timestamps for reports and status payloads.
from datetime import datetime, timezone
# Constant-time comparisons for secrets.
import hmac
# Detects whether a helper returned an awaitable.
import inspect
# JSON encoding for config hashes and payloads.
import json
# Standard-library logging.
import logging
# Regular expressions for input validation.
import re
# Wall-clock time for caches and status stamps.
import time
# Builds the tenant-filtered UI views; pass/fail markers for checks.
from .service import SimulationsService, _PASS, _FAIL
# Per-tenant persisted Client-Sim configuration.
from .store import SimulationsStore
# Hub-side Aruba Central probes and inventory.
from .aruba import test_central_from_config, get_central_available_from_config, browse_all_from_config
# Hub-side Juniper Mist probes, inventory and host validation.
from .mist import (
    test_mist_from_config, get_mist_available_from_config, browse_mist_from_config,
    validate_mist_host, _KNOWN_MIST_HOSTS, _DEFAULT_MIST_HOST,
)
# Sim-Quota validation, catalog building and alert-id prefix helpers.
from .sim_quota import validate_sim_quotas, guard_sim_quota_wipe, sim_quota_catalog_from_ini, available_sims_from_ini, prefixed_alert_id, parse_alert_source
# Sim-Quota helpers referenced through the module.
from . import sim_quota
# Scheduled email health reports.
from . import email_report
# GitHub-backed simulation config sync.
from . import github_config_client
# Decrypts/resolves stored Central credentials.
from . import central_secrets
# SSRF guards and edit-permission checks.
from access import safe_external_url, host_resolves_external, has_edit_access, same_tenant, tenant_among, write_scope
# Spoke-envelope unwrap + shared-tenant check for the L1/VSB relay routes.
from access import unwrap_spoke, tenant_is_shared
# URL parsing for host validation.
from urllib.parse import urlsplit

# Logger for these routes.
logger = logging.getLogger("SimRoutes")

# Fleet-wide actions safe to queue for delivery on spoke reconnect (idempotent,
# self-repairing). Anything else — notably the destructive clear_usb_history —
# must be live or fail.
_QUEUEABLE_FLEET_ACTIONS = frozenset({"clear_usb_quarantine", "clear_usb_exclusions"})

# CS_CONFIG_UPDATE envelope keys that are not config (excluded from the hash).
_CS_CONFIG_META_KEYS = ("config_hash", "full_config")


def _cs_config_hash(payload: dict) -> str:
    """Stable sha256 of a per-spoke cs config payload (meta keys excluded). The
    spoke echoes the hash of the last full push it applied in CS_TELEMETRY
    (``cs_config_hash``); a mismatch with this value means it drifted."""
    # Local import: only needed here.
    import hashlib
    # Hash the config with the meta keys removed, in a stable key order.
    body = {k: v for k, v in (payload or {}).items() if k not in _CS_CONFIG_META_KEYS}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()

async def _check_token_url(cfg: Dict[str, Any]) -> None:
    """Validate an optional SSO ``token_url`` override (public HTTPS, external DNS)."""
    # Blank clears the override; anything else must be safe to POST secrets to.
    url = str(cfg.get("token_url") or "").strip()
    cfg["token_url"] = url
    if not url:
        return
    if not safe_external_url(url, require_https=True):
        raise HTTPException(
            status_code=400,
            detail="token_url must be a public https:// URL "
                   "(internal hosts, IP literals, and plain http are blocked).",
        )
    host = urlsplit(url).hostname
    if host and not await asyncio.to_thread(host_resolves_external, host):
        raise HTTPException(
            status_code=400,
            detail="token_url resolves to an internal address — "
                   "DNS rebinding to a private/loopback host is blocked.",
        )


# Pure helpers + the short-TTL caches live in helpers.py; imported back so
# behavior is unchanged (the route handlers mutate the cache dicts in place
# via these references). main.py also imports _normalize_usb_vidpids/
# _normalize_usb_ignored from simulations.routes, so they must stay resolvable
# here.
from .helpers import (  # noqa: F401
    _SIM_QUOTA_CATALOG_TTL_S, _sim_quota_catalog_cache,
    _invalidate_sim_quota_catalog,
    _PXMX_SITE_MAP_TTL_S, _pxmx_site_map_cache, _invalidate_pxmx_site_map,
    _parse_ini_sections, _now_iso,
    _USB_VIDPID_RE, _USB_TYPES,
    _normalize_usb_vidpids, _normalize_usb_ignored, _coerce_vidpid_items,
    effective_usb_vidpids,
    _HUB_CONFIG_LIST_KEYS, _HUB_CONFIG_VIDPID_OBJ_KEY,
    _split_delim, _coerce_to_list, _hub_config_list_value,
    normalize_hub_config_lists,
    _usb_dev_vidpid, _reclassify_host_usb, _usb_keys_summary,
    _usb_structure_dump, _usb_provisioning_status_payload,
    _cached_command_queue,
    _merge_command_queues,
    bridge_undeliverable_message,
)


def _compute_stale_push(eff_quotas: list, spoke_counts: dict) -> list:
    """Flag effective quotas whose spoke-side count lags the hub's applied count.

    ``spoke_counts`` maps ``quota_dedup_key`` → the count the spoke's engine is
    actually running with (from the spoke's own effective set). A quota that
    **matches** (sc == hc) is current. A quota the spoke has at a **different**
    count is a stale push. A quota **missing** from the spoke (sc is None — the
    push never landed) is the starkest case: the engine never tries to fill it,
    so it reads 0/target with no eligibility explanation — flag it as
    spoke_count 0 + ``missing=True`` instead of silently skipping it (the old
    ``sc is not None`` guard hid exactly this case). A quota with hub count 0
    that's also absent/0 on the spoke is not flagged (nothing to push)."""
    # Compare each effective quota's hub count with the spoke's count.
    out: list = []
    for q in eff_quotas or []:
        # Look up the spoke's count for this quota (None when missing).
        k = sim_quota.quota_dedup_key(q)
        sc = spoke_counts.get(k)
        hc = int(q.get("count") or 0)
        # Flag mismatches, unless both sides are zero.
        sc_num = 0 if sc is None else sc
        if sc_num != hc and (sc_num > 0 or hc > 0):
            out.append({"key": k, "spoke_count": sc_num,
                        "hub_count": hc, "missing": sc is None})
    # Return the stale quotas.
    return out


def _reduce_spoke_effective_counts(results) -> dict:
    """Tenant-total per-quota effective count, SUMMED across the cs spokes that
    replied — ``{dedup_key: count}``.

    ``_push_config`` APPORTIONS the tenant-total target N across a tenant's cs
    spokes (alert-tied even, presence/untethered pool-proportional), so each
    spoke's pushed ``effective_sim_quotas`` carries its SHARE of N, not N. A
    single spoke's count is therefore a SHARE; only the SUM across spokes
    reconstructs the tenant total that compares to the hub's applied count.

    The old reduction used ``setdefault`` (first-wins) on the premise that
    "every spoke reports the same count for a key" — a premise that predates
    apportionment and is now false. First-wins picked ONE spoke's share and
    handed it to ``_compute_stale_push``, which compared share-vs-total — a
    share can never equal the total, so EVERY quota in a multi-spoke tenant read
    as a perpetual "lags hub target" false positive (e.g. 3 vs 10 forever),
    and the 45s reconcile-push self-heal re-pushed a no-op every tick. Summing
    fixes it: when all spokes adopt their shares, sum == hub total → not stale;
    a spoke that didn't reply (None data) contributes 0, so its missing share
    drops the sum and a genuine missed push still flags. Pure so the unit test
    can drive it without a hub/spoke."""
    # Sum each quota's count across the spokes that replied.
    counts: dict = {}
    for _sid, data in results or []:
        # Skip spokes that returned nothing usable.
        if not isinstance(data, dict):
            continue
        for q in (data.get("effective") or []):
            if isinstance(q, dict):
                k = sim_quota.quota_dedup_key(q)
                counts[k] = counts.get(k, 0) + int(q.get("count") or 0)
    # Return the totals.
    return counts


def _reduce_spoke_producing_counts(results) -> dict:
    """Tenant-total per-quota ACTUAL producing count, SUMMED across the cs
    spokes that replied — ``{dedup_key: producing}``. Same shape/summing
    rationale as ``_reduce_spoke_effective_counts`` (each spoke apportions a
    SHARE of the tenant total, so only the sum reconstructs it), but reduces
    ``diagnostics[].producing`` — the count of ledger clients each spoke's
    reconcile kept as functionally working (see
    sim_quota_engine._is_harvestable / gateway-confirmed-down) — instead of
    the requested ``effective[].count``. ``diagnostics[].key`` is the spoke's
    ``_quota_key``, which mirrors ``quota_dedup_key`` (see its docstring), so
    it directly keys against a quota's ``quota_dedup_key(q)``. Pure so the
    unit test can drive it without a hub/spoke."""
    # Sum each quota's producing count across the spokes that replied.
    counts: dict = {}
    for _sid, data in results or []:
        # Skip spokes that returned nothing usable.
        if not isinstance(data, dict):
            continue
        for d in (data.get("diagnostics") or []):
            if isinstance(d, dict) and d.get("key"):
                counts[d["key"]] = counts.get(d["key"], 0) + int(d.get("producing") or 0)
    # Return the totals.
    return counts


def register_simulations_routes(app, hub, session_user_fn, resolve_tenant_fn,
                                  is_admin_fn, check_tenant_access_fn=None, sessions=None,
                                  has_cs_access_fn=None, is_tenant_admin_fn=None):
    """
    Registers the simulation API and WebSocket routes.

    The full auth-helper set (session_user, resolve_tenant, is_admin,
    check_tenant_access, sessions, has_cs_access) is accepted so the
    tenant-scoped access checks can be wired in as the stubbed handlers are
    filled out. resolve_tenant_fn, is_admin_fn and has_cs_access_fn are used
    today (the latter gates /sim/ws on the ``cs`` right); the rest are accepted
    (and default to None) so the call site in api.py create_app() — which
    passes all of them — does not raise a TypeError at app-build time, which
    would prevent the FastAPI app (and thus the WebUI/API) from starting.
    """

    async def get_tenant_id(request: Request):
        # Honor the frontend's ?tenant_id= (sim-views.js csTenant() — the LM
        # tenant selector) and the LM-wide ?tenant=, falling back to the
        # session's tenant_id. Without this, admin sessions (no tenant_id on
        # the session) resolve to None and every /sim/api/aggregate/* route
        # returns an empty result set even when CS spokes are connected.
        # resolve_tenant_fn is a sync helper (_resolve_tenant); await only if a
        # caller ever passes an async resolver (awaiting a plain str raises
        # TypeError -> 500 on every aggregate route).
        """Return the tenant id for this request (explicit query parameter or the session's tenant).
        """
        explicit = (request.query_params.get("tenant_id")
                    or request.query_params.get("tenant"))
        if explicit:
            # The http middleware only enforces ?tenant=, not ?tenant_id=, so
            # gate the explicit tenant here to prevent cross-tenant reads.
            sess = session_user_fn(request)
            if check_tenant_access_fn and not check_tenant_access_fn(sess, explicit):
                raise HTTPException(status_code=403,
                                    detail=f"Not authorized for tenant '{explicit}'")
            tid = explicit
        else:
            # No explicit tenant: use the session's tenant.
            tid = resolve_tenant_fn(request)
        # Support resolvers that return an awaitable.
        if inspect.isawaitable(tid):
            tid = await tid
        return tid

    def _require_central_config_write(request, tenant_id):
        """Require full write scope before replacing a tenant's Central credentials."""
        if not tenant_id or write_scope(session_user_fn(request), tenant_id) != "full":
            raise HTTPException(
                status_code=403,
                detail="Full write access to this tenant's Central configuration is required",
            )

    # ── Auth adapters ───────────────────────────────────────────────────
    # LM owns authentication via the lm_session cookie. These endpoints map the
    # LM session into the shapes the ported cs webui-hub frontend expects at
    # boot (see cs/webui-hub/app/main.py and routers/auth.py). The cs login
    # screen is never the entry path — the frontend's hub_token gate is cleared
    # by the sim_shim.js seeding a vestigial token, after which loadUserContext()
    # hits /sim/api/auth/me below.

    @app.get("/sim/api/init")
    async def sim_api_init():
        """cs /api/init contract: mode + versions. Public (in api.py _PUBLIC)."""
        # Static mode and version info.
        return {"mode": "hub", "app_version": "1.00", "installer_version": "1.00"}

    @app.get("/sim/api/health")
    async def sim_api_health():
        """cs /api/health contract. Public (in api.py _PUBLIC)."""
        # Local import: only needed here.
        import os
        # Version and branch from the environment.
        sha = os.getenv("APP_VERSION", "dev")
        branch = os.getenv("APP_BRANCH", "local")
        return {"status": "ok", "version": sha, "branch": branch, "sha": sha}

    @app.get("/sim/api/auth/providers")
    async def sim_auth_providers():
        """Cosmetic auth-provider list (LM controls auth; cs login form is unreachable)."""
        # LM controls auth; the cs login form is unreachable. Contents are
        # cosmetic — mirror cs routers/auth.py:9-10,46-52.
        return {"providers": ["password", "oidc", "ldap", "radius", "tacacs"],
                "active": ["password"]}

    def _tenant_name(tid: str) -> str:
        """Return a tenant's display name, falling back to its id."""
        # Look up the tenant; fall back to the id when it has no name.
        tenant = hub.state.get_tenant(tid) if tid else None
        return (tenant or {}).get("name") or tid

    def _user_tenants(sess) -> list:
        """Tenant ids this session user acts on. Admins see all tenants."""
        # No session: no tenants.
        if not sess:
            return []
        # Admins act on every tenant.
        if is_admin_fn(sess):
            all_tenants = (hub.state.tenant_state or {}).get("tenants", {})
            return list(all_tenants.keys())
        # Others act on the tenants listed on their user record.
        return list(sess.get("user", {}).get("tenants", []) or [])

    @app.get("/sim/api/auth/me")
    async def sim_auth_me(request: Request):
        """Map the LM session into the cs UserResponse shape
        {id, username, is_superadmin, tenant_roles:[{tenant_id, role, tenant_name}]}.
        Cookie-gated by access_control_middleware (not in _PUBLIC)."""
        # Not logged in: 401.
        sess = session_user_fn(request)
        if not sess:
            return JSONResponse(status_code=401, content={"authenticated": False})
        # User id and whether they are a Global Admin.
        user = sess.get("user", {})
        user_id = user.get("user_id") or sess.get("user_id") or "unknown"
        is_superadmin = bool(is_admin_fn(sess))
        # A tenant Admin admins the tenants in its user.tenants list; a Global
        # Admin admins every tenant. is_superadmin (top-level) stays Global-only
        # so the cs superadmin dashboard remains a Global-Admin surface.
        is_tadm = bool(is_tenant_admin_fn(sess)) if is_tenant_admin_fn else False
        # Role shown in the cs UI.
        role = "admin" if (is_superadmin or is_tadm) else "member"
        # One admin/member role entry per tenant the user acts on.
        tenant_roles = [
            {"tenant_id": tid, "role": role, "tenant_name": _tenant_name(tid)}
            for tid in _user_tenants(sess)
        ]
        # Return the cs UserResponse shape.
        return {
            "id": user_id,
            "username": user_id,
            "is_superadmin": is_superadmin,
            "tenant_roles": tenant_roles,
        }

    def _require_admin(request: Request):
        """Raise 403 unless the request's session is an admin; return the admin session."""
        # Reject non-admin sessions.
        sess = session_user_fn(request)
        if not sess or not is_admin_fn(sess):
            raise HTTPException(status_code=403, detail="Admin access required")
        # Return the admin session.
        return sess

    def _require_tenant_admin_or_admin(request: Request):
        """Onboarding-PSK / tenant-admin operation gate.

        A Global Admin (``is_admin_fn``) may manage any tenant's PSKs; a tenant
        Admin (``is_tenant_admin_fn``) may manage PSKs only for a tenant in their
        ``user.tenants`` (the ``Depends(get_tenant_id)`` + ``check_tenant_access``
        tenant-scoping enforces that downstream). A plain ``cs``-righted user is
        blocked — retrieving/generating onboarding PSKs is an admin operation
        (it lets the holder enroll a rogue spoke into the tenant). Returns the
        session.
        """
        # Allow Global Admins and tenant Admins; block everyone else.
        sess = session_user_fn(request)
        if not sess or not (is_admin_fn(sess) or (is_tenant_admin_fn and is_tenant_admin_fn(sess))):
            raise HTTPException(status_code=403, detail="Admin access required")
        # Return the session.
        return sess

    @app.get("/sim/api/superadmin/tenants")
    async def sim_superadmin_tenants(request: Request):
        """cs /superadmin/tenants contract: list of {id, name, ...}. Admin-only.
        Feeds the superadmin dashboard tenant rows (app.js loadUserContext)."""
        # Admin-only.
        _require_admin(request)
        # One row per tenant, with its name defaulting to the id.
        tenants = (hub.state.tenant_state or {}).get("tenants", {})
        rows = []
        for tid, t in tenants.items():
            t = t or {}
            rows.append({"id": tid, "name": t.get("name") or tid, **t})
        # Return the rows.
        return rows

    @app.get("/sim/api/superadmin/users")
    async def sim_superadmin_users(request: Request):
        """cs /superadmin/users contract (subset): list of users with
        tenant_roles, so buildTenantUserCounts (app.js:8743) works. Admin-only."""
        # Admin-only.
        _require_admin(request)
        # One row per user with a member role for each of their tenants.
        users = hub.state.system_state.get("users", {})
        rows = []
        for uid, u in users.items():
            u = u or {}
            rows.append({
                "id": uid,
                "tenant_roles": [
                    {"tenant_id": tid, "role": "member", "tenant_name": _tenant_name(tid)}
                    for tid in (u.get("tenants", []) or [])
                ],
            })
        # Return the rows.
        return rows

    # ── superadmin global USB dongle-type approval (applies to all tenants) ──
    # Mirrors cs source superadmin.py:589-658. A platform-wide certified/ignored
    # list is merged with each tenant's list (see _effective_usb_*) and pushed
    # to every tenant's spoke, so approving a dongle type once applies globally.
    @app.get("/sim/api/superadmin/global-usb-vidpids")
    async def sim_get_global_usb_vidpids(request: Request):
        """Admin-only: return the platform-wide certified USB device list."""
        # Admin-only; return the stored list.
        _require_admin(request)
        return {"usb_vidpids": await store.get_global_usb_vidpids()}

    @app.put("/sim/api/superadmin/global-usb-vidpids")
    async def sim_put_global_usb_vidpids(request: Request):
        """Replace the platform-wide certified list, then push the effective
        (global+tenant) list to every tenant's spoke."""
        # Admin-only.
        _require_admin(request)
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Normalise and save the new list.
        devices = _normalize_usb_vidpids((body or {}).get("usb_vidpids"))
        await store.set_global_usb_vidpids(devices)
        # Push the merged lists to every tenant's spokes and report the result.
        pushed = await _push_usb_to_all_tenants()
        return {
            "status": "saved",
            "pushed_to_spokes": pushed,
            "queued": bool(getattr(pushed, "queued", False)),
            "remote_usb_delivery": getattr(pushed, "remote_usb", []),
        }

    @app.get("/sim/api/superadmin/global-usb-ignored-vidpids")
    async def sim_get_global_usb_ignored(request: Request):
        """Admin-only: return the platform-wide ignored USB VID:PID list."""
        # Admin-only; return the stored list.
        _require_admin(request)
        return {"usb_vidpids": await store.get_global_usb_ignored_vidpids()}

    @app.put("/sim/api/superadmin/global-usb-ignored-vidpids")
    async def sim_put_global_usb_ignored(request: Request):
        """Replace the platform-wide ignored list, then push the effective
        (global+tenant) ignored list to every tenant's spoke."""
        # Admin-only.
        _require_admin(request)
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Normalise and save the new list.
        vidpids = _normalize_usb_ignored((body or {}).get("usb_vidpids"))
        await store.set_global_usb_ignored_vidpids(vidpids)
        # Push the merged lists to every tenant's spokes and report the result.
        pushed = await _push_usb_to_all_tenants()
        return {"status": "saved", "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    @app.get("/sim/api/superadmin/global-t1-pci-vidpids")
    async def sim_get_global_t1_pci(request: Request):
        """Admin-only: platform-wide T1 PCI-passthrough VID:PID list."""
        # Admin-only; return the stored list.
        _require_admin(request)
        return {"vidpids": await store.get_global_t1_pci_vidpids()}

    @app.put("/sim/api/superadmin/global-t1-pci-vidpids")
    async def sim_put_global_t1_pci(request: Request):
        """Replace the platform-wide T1 PCI list, then push the effective
        (global+tenant) list to every tenant's spoke."""
        # Admin-only.
        _require_admin(request)
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Normalise and save the new list.
        vidpids = _normalize_usb_ignored((body or {}).get("vidpids"))
        await store.set_global_t1_pci_vidpids(vidpids)
        # Push to every tenant's spokes and report the count.
        pushed = await _push_usb_to_all_tenants()
        return {"status": "saved", "pushed_to_spokes": pushed}

    @app.get("/sim/api/superadmin/global-t3-pci-vidpids")
    async def sim_get_global_t3_pci(request: Request):
        """Admin-only: platform-wide T3 PCI-passthrough VID:PID list."""
        # Admin-only; return the stored list.
        _require_admin(request)
        return {"vidpids": await store.get_global_t3_pci_vidpids()}

    @app.put("/sim/api/superadmin/global-t3-pci-vidpids")
    async def sim_put_global_t3_pci(request: Request):
        """Replace the platform-wide T3 PCI list, then push the effective
        (global+tenant) list to every tenant's spoke."""
        # Admin-only.
        _require_admin(request)
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Normalise and save the new list.
        vidpids = _normalize_usb_ignored((body or {}).get("vidpids"))
        await store.set_global_t3_pci_vidpids(vidpids)
        # Push to every tenant's spokes and report the count.
        pushed = await _push_usb_to_all_tenants()
        return {"status": "saved", "pushed_to_spokes": pushed}

    @app.get("/sim/api/superadmin/discovered-usb-vidpids")
    async def sim_get_discovered_usb(request: Request):
        """Approval queue: every unique VID:PID seen in spoke telemetry across
        all tenants, annotated with where it was seen and whether it is already
        globally certified. Superadmin certifies/ignores from here."""
        # Admin-only; build the approval queue from telemetry.
        _require_admin(request)
        return {"devices": await _discovered_usb()}

    @app.get("/sim/api/superadmin/tenants/usb")
    async def sim_superadmin_tenants_usb(request: Request):
        """Admin USB overview: the platform-wide (global) certified/ignored
        lists PLUS each tenant's own certified/ignored lists, side by side.
        Feeds the Setup → Simulations admin page. Global approve/ignore acts via
        the existing /sim/api/superadmin/global-usb-* PUT routes; per-tenant
        certify/ignore acts via POST /sim/api/{tenant}/usb-vidpids?tenant_id=<id>.
        """
        # Admin-only.
        _require_admin(request)
        # Each tenant's own certified and ignored lists.
        tenants = (hub.state.tenant_state or {}).get("tenants", {}) or {}
        rows = []
        for tid in _all_tenant_ids():
            t = tenants.get(tid) or {}
            hc = await store.get_hub_config(tid)
            cfg = hc.get("hub_config") or {}
            rows.append({
                "id": tid,
                "name": "ADMIN" if tid == "default" else (t.get("name") or tid),
                "certified": _normalize_usb_vidpids(cfg.get("usb_vidpids")),
                "ignored": _normalize_usb_ignored(cfg.get("usb_ignored_vidpids")),
            })
        # Return the global lists alongside the per-tenant rows.
        return {
            "global": {
                "certified": await store.get_global_usb_vidpids(),
                "ignored": await store.get_global_usb_ignored_vidpids(),
            },
            "tenants": rows,
        }

    @app.get("/sim/api/superadmin/dhcp-status")
    async def sim_superadmin_dhcp_status(request: Request):
        """Admin DHCP overview: each tenant's cs-spoke Kea DHCP status block,
        projected from the cached CS_TELEMETRY payload (no spoke round-trip).
        Each spoke's ``dhcp`` block (built by ``cs/lm-spoke/src/dhcp_status.py``
        and carried on the 10 s telemetry frame) is ``{installed, running, iface,
        subnet, pool_start, pool_end, pool_size, leases_used, leases_free,
        utilization_pct, leases[], ...}`` (``leases_used`` None = the spoke
        couldn't read its lease file; the card shows "unknown"). A spoke that isn't running the cs
        Kea instance reports ``installed: false``; an offline cs spoke simply has
        no ``dhcp`` key → empty. Feeds the Setup → Simulations "DHCP Server" card.
        """
        # Admin-only.
        _require_admin(request)
        # Per tenant, list each cs spoke's cached DHCP block.
        rows = []
        for tid in _all_tenant_ids():
            # Display name ("ADMIN" for the default tenant).
            tname = "ADMIN" if tid == "default" else (((hub.state.tenant_state or {}).get("tenants", {}) or {}) \
                .get(tid, {}).get("name") or tid)
            # Gather DHCP blocks from the cached telemetry.
            spokes = []
            for sid, data in _tenant_cache(tid).items():
                spokes.append({
                    "spoke_id": sid,
                    "spoke_name": data.get("spoke_name") or sid,
                    "dhcp": data.get("dhcp") or {},
                })
            # Add the tenant row.
            rows.append({"tenant_id": tid, "tenant_name": tname, "spokes": spokes})
        # Return all tenants.
        return {"tenants": rows}

    # --- API Routes ---
    # Ordering: literal-first-segment routes (aggregate/*, spokes/*, checks,
    # tenant/*, hub/*) are registered BEFORE any {tenant}/... param route so the
    # param route can't shadow them. The {tenant} path segment is cosmetic —
    # every handler scopes to the session-resolved tenant_id.

    # Builds UI views from hub state.
    service = SimulationsService(hub)
    # Shared persisted config store.
    store = hub.simulations_store

    class _PushResult(int):
        """An ``int`` (spoke-pushed count) that also remembers whether the push
        was delivered live or queued for later. Behaves exactly like the plain
        ``0``/``1`` every call site already used — JSON-encodes as a bare
        number, works in ``if pushed`` / arithmetic — so none of the ~16
        call sites need to change how they use the count itself. They only
        need to opt in to reading ``.queued``/``.message`` where they want to
        tell the caller the change is delayed rather than already live."""
        def __new__(cls, count: int, queued: bool = False, message: str = ""):
            """Create the count, recording whether it was queued and any user message."""
            # Build the int, then attach the delivery metadata.
            obj = int.__new__(cls, count)
            obj.queued = queued
            obj.message = message
            obj.remote_usb = []
            return obj

    async def _push_config(tenant_id: str, payload: dict,
                           force_live: bool = False,
                           spoke_filter: Optional[set] = None,
                           full: bool = False,
                           hash_only: bool = False):
        """Best-effort CS_CONFIG_UPDATE push to ALL of the tenant's Client-Sim
        spokes. Returns a _PushResult whose int value is the NUMBER of spokes
        the config reached (0 if none connected/assigned; N if pushed to N
        spokes — a tenant with 3 bound cs spokes gets 3, not 1) and ``.queued``
        is True when ANY delivery was queued rather than live. The spoke-side
        CSBridge routes CS_CONFIG_UPDATE through server._apply_hub_config,
        which handles central_api/central_config/notifications/
        sim_conf_override/user_conf_override/relay_onboarding_psk + the
        HUB_CONFIG_OWNED_KEYS.

        Uses push_or_queue_to_spoke (not a bare request_response) so a spoke
        that's approved+bound but momentarily unreachable — mid self-update
        restart, brief reconnect blip — gets this queued for delivery the
        moment it reconnects instead of silently reporting "0 spokes pushed"
        for what looked like a fine, connected spoke a few seconds earlier.
        A queued push still counts toward the total: it WILL apply, just not
        this instant.

        Fans out to every spoke from hub.get_client_sim_spokes (the plural
        helper that respects tenant binding — a tenant with several bound cs
        spokes gets the config on ALL of them, not just ``bound[0]``); falls
        back to the singular get_client_sim_spoke on an older hub build without
        it. Pushes CONCURRENTLY so a slow/queued spoke doesn't serialise the
        fan-out (3 spokes = one ~5s round-trip, not three).

        cs config sync extensions: ``spoke_filter`` (a set of spoke ids, matched
        by primary key) restricts DELIVERY to those spokes while quota/placement
        apportionment still spans every bound spoke; ``full`` stamps each
        per-spoke payload with ``full_config: True`` + its ``config_hash`` (the
        spoke diffs full pushes per key and echoes the hash in telemetry);
        ``hash_only`` sends nothing and returns ``{spoke_id: config_hash}``."""
        # Never let a hub-config push carry a TENANT-ONLY vid:pid list. The
        # global USB/PCI approvals live in a SEPARATE store (not in the tenant's
        # hub_config), so a raw hub-config Save/reset/patch would push the
        # tenant-only usb_vidpids and OVERWRITE the effective (global+tenant) list
        # the spoke already stored — silently evicting a globally-certified dongle
        # from the spoke → agent, so it never provisions ("global dongle not
        # grabbed" bug). Whenever any of these lists is present in the payload,
        # replace it with the EFFECTIVE merged list (same union the global-approval
        # and reconnect pushes already use). Idempotent for _push_usb_to_tenant
        # (which already sent effective). Payloads without these keys are untouched.
        if isinstance(payload, dict) and any(
                k in payload for k in ("usb_vidpids", "usb_ignored_vidpids",
                                       "t1_pci_vidpids", "t3_pci_vidpids")):
            # Copy the payload, then swap each list for its merged global+tenant version.
            payload = dict(payload)
            if "usb_vidpids" in payload:
                payload["usb_vidpids"] = json.dumps(await _effective_usb_vidpids(tenant_id))
            if "usb_ignored_vidpids" in payload:
                payload["usb_ignored_vidpids"] = json.dumps(await _effective_usb_ignored(tenant_id))
            if "t1_pci_vidpids" in payload:
                payload["t1_pci_vidpids"] = json.dumps(await _effective_t1_pci(tenant_id))
            if "t3_pci_vidpids" in payload:
                payload["t3_pci_vidpids"] = json.dumps(await _effective_t3_pci(tenant_id))
        # Prefer the plural helper (reaches every bound cs spoke); fall back to
        # the singular one on an older hub build without it.
        spoke_ids: list = []
        # Try the plural lookup first.
        get_spokes = getattr(hub, "get_client_sim_spokes", None)
        if callable(get_spokes):
            try:
                spoke_ids = list(get_spokes(tenant_id) or [])
            except Exception:
                spoke_ids = []
        # Fall back to the singular lookup.
        if not spoke_ids:
            get_spoke = getattr(hub, "get_client_sim_spoke", None)
            if callable(get_spoke):
                try:
                    sid = get_spoke(tenant_id)
                except Exception:
                    sid = None
                if sid:
                    spoke_ids = [sid]
        # No spokes: nothing to push.
        if not spoke_ids:
            return {} if hash_only else _PushResult(0)
        # Always refresh the spoke's in-memory github_config (the Source-of-Truth
        # push token) so a spoke that restarted AFTER the key was installed — and
        # before the operator re-saved the GitHub creds — still has the token when
        # it commits+pushes THIS edit. github_config is in-memory-only on the
        # spoke (never persisted), so without this re-delivery a post-restart conf
        # edit silently writes a local hub-override and never pushes — the "old
        # GitHub version on sync" symptom. Don't override an explicit caller value
        # (the clear route sends github_config=None to wipe the spoke's copy).
        if "github_config" not in payload:
            # Add the tenant's resolved GitHub config; failures are only logged.
            try:
                payload = {**payload,
                           "github_config": await store.get_github_config(tenant_id, resolve=True)}
            except Exception as exc:  # noqa: BLE001 — best-effort, never block the push
                logger.debug("CS_CONFIG_UPDATE: github_config merge for %s failed: %s",
                             tenant_id, exc)
        # ── Hub is the config authority; an ATTACHED spoke is a FOLLOWER ──────
        # For a CONFIG-DELIVERY push (sim/user override text, or an explicit
        # config_source), tell the spoke to run as a follower so it serves the
        # hub-delivered files as its WHOLE config — the hub is the sole GitHub
        # client (simulations/github_config_client.py). The mode comes from
        # _spoke_config_source: 'hub' once the hub actually HAS the tenant's
        # config (hub-owned, or github pulled into the store), else a short-lived
        # 'github' bootstrap so the spoke isn't handed an EMPTY whole-config
        # before the hub's first pull lands (it keeps self-pulling until then).
        # When 'hub', strip the PAT — a follower must never push/pull GitHub
        # (belt-and-suspenders atop config_source='hub'). Non-config pushes
        # (USB/quotas) are left untouched; standalone (no-hub) spokes are never
        # reached here and self-manage via their own repo_sync + creds.
        if any(k in payload for k in
               ("sim_conf_override", "user_conf_override", "config_source")):
            # Work out the spoke's config mode; default to hub.
            try:
                _src = await _spoke_config_source(tenant_id)
            except Exception:  # noqa: BLE001 — never block the push on the mode calc
                _src = "hub"
            # Stamp the mode on a copy of the payload.
            payload = dict(payload)
            payload["config_source"] = _src
            # In hub mode, remove the GitHub token from the payload.
            if _src == "hub":
                _gc = payload.get("github_config")
                if isinstance(_gc, dict) and _gc.get("github_token"):
                    payload["github_config"] = {k: v for k, v in _gc.items()
                                                if k != "github_token"}
        # Drain-aware push preferred: when a bound cs spoke is mid self-update
        # (draining — about to os._exit + relaunch, or already restarting), a
        # live request_response hangs to its 5s timeout when the spoke drops its
        # WS mid-reply (the "Request Timeout: [CS_CONFIG_UPDATE] ... after 5.0s"
        # burst during an Update fan-out — _push_spoke_update already marks the
        # spoke draining the instant it sends SPOKE_UPDATE, but a CONCURRENT
        # config write that fans out here used to ignore that and live-attempt
        # anyway). _drain_aware_config_push short-circuits on drain state and
        # queues straight to the durable mailbox (no 5s hang, no ERROR log); it
        # falls through to a normal live-attempt + queue-on-unreachable push
        # otherwise. Same path push_cs_hub_config + cs_bridge SET_AGENT_CONFIG
        # already use. Falls back to push_or_queue_to_spoke on an older hub
        # build without the drain-aware helper, then to a bare request_response.
        drain_aware = getattr(hub, "_drain_aware_config_push", None)
        # Older push helper, used as a fallback.
        push = getattr(hub, "push_or_queue_to_spoke", None)

        # Tenant-wide split: when a tenant has SEVERAL cs spokes, a quota/placement
        # target N is apportioned across them so the tenant TOTAL is N (not N on
        # each spoke). The split is PROPORTIONAL to each spoke's pool size (from
        # telemetry) via largest-remainder, so a bigger spoke takes a bigger share
        # and small spokes aren't over-asked; falls back to even when telemetry is
        # absent. Each spoke fills its share from its own clients; Quota State sums
        # the ledgers back to N.
        #
        # ANTI-AFFINITY (design §0): a quota TIED TO AN ALERT is split EVENLY
        # (round-robin), NOT by pool size — 10 clients across 3 servers → 4/3/3.
        # That way losing one server still leaves the alert firing from the others,
        # instead of a big spoke holding all of an alert's traffic. The +1
        # remainder rotates per-quota (by a stable checksum of its key) so it's not
        # always the same spoke carrying the extra across many alerts.
        # Per-site apportionment: a site-scoped quota is split ONLY across the
        # spokes that actually hold clients for that site (each spoke's
        # CS_TELEMETRY ``pool_by_site``), not every bound cs spoke. A bound
        # spoke whose clients are all elsewhere no longer reserves a share it
        # can never fill — the old even/total-pool split under-filled the
        # tenant total whenever the tenant had a bound spoke that didn't serve
        # the site (the MIA target divided across a DAL-only spoke too). Alert-
        # tied quotas stay EVEN among the site-eligible spokes (fault tolerance:
        # lose one, the others still carry the alert); presence/untethered
        # quotas stay PROPORTIONAL to the per-site pool. Falls back to the
        # legacy even/total-pool split when no telemetry places the site on any
        # spoke (cold cache / just-connected spoke) — never worse than today.
        try:
            _csc = await store.get_central_sites_config(tenant_id) or {}
            _alias_groups = _alias_groups_from_csc(_csc)
        except Exception:  # noqa: BLE001
            _alias_groups = []

        def _site_aliases(site) -> Optional[set]:
            """The quota's site resolved to its co-referring alias set (cell →
            wsite → central_site, transitively) so a "MIA" quota matches a
            spoke reporting "MIA-PSK" clients. None for an empty/global site →
            the quota is eligible on every spoke."""
            # Normalise the site; an empty site means a global quota.
            site = str(site or "").strip()
            if not site:
                return None
            # Start with the site itself.
            aliases = {site.lower()}
            # Keep merging alias groups that overlap until nothing changes.
            try:
                changed = True
                while changed:
                    changed = False
                    for g in _alias_groups:
                        if (aliases & g) and not (g <= aliases):
                            aliases |= g
                            changed = True
            except Exception:  # noqa: BLE001
                pass
            # Return the alias set.
            return aliases

        def _spoke_pool_by_site(sid: str) -> dict:
            """Return a spoke's cached client count per site from telemetry ({} if unknown)."""
            # Read pool_by_site from the spoke's cached telemetry.
            try:
                return (getattr(hub, "simulations_cache", {}).get(sid) or {}).get("pool_by_site") or {}
            except Exception:  # noqa: BLE001
                return {}

        # Spoke count, and each spoke's position in the list.
        _k = len(spoke_ids)
        _idx_of = {sid: i for i, sid in enumerate(spoke_ids)}

        def _spoke_weight(sid: str) -> int:
            """Return a spoke's online pool size (its cached client count) for proportional splits.
            """
            # Count the cached clients; 0 if unknown.
            try:
                return len((getattr(hub, "simulations_cache", {}).get(sid) or {}).get("clients") or [])
            except Exception:  # noqa: BLE001
                return 0
        # Per-spoke pool weights; split evenly when no telemetry exists.
        _weights = [_spoke_weight(s) for s in spoke_ids]
        if sum(_weights) <= 0:
            _weights = [1] * _k

        def _site_weights(aliases) -> list:
            """Per-spoke weight for a site-scoped quota: the count of that
            spoke's pool clients whose physical site is in the alias set. None
            aliases (global quota) → the spoke's whole online pool (_weights)."""
            # Global quota: use whole-pool weights.
            if aliases is None:
                return list(_weights)
            # Otherwise count each spoke's clients at the aliased sites.
            ws = []
            for sid in spoke_ids:
                bs = _spoke_pool_by_site(sid)
                n = sum(int(v) for s, v in bs.items()
                        if str(s).strip().lower() in aliases)
                ws.append(n)
            # Return the per-spoke weights.
            return ws

        def _apportion_w(total, idx: int, weights, rotate: int = 0) -> int:
            """Return spoke idx's share of total, split by weights using largest remainder."""
            # Floor the proportional shares and find what's left over.
            total = int(total or 0)
            tw = sum(weights) or 1
            raw = [total * w / tw for w in weights]
            shares = [int(x) for x in raw]
            rem = total - sum(shares)
            # Primary: largest fractional remainder. Secondary tie-break: spokes
            # starting at `rotate` (round-robin), so an even split's extra client
            # lands on a different server for each alert.
            order = sorted(range(_k),
                           key=lambda j: (raw[j] - shares[j], -((j - rotate) % _k)),
                           reverse=True)
            # Give the leftover units out in that order.
            for i in order[:max(0, rem)]:
                shares[i] += 1
            # Return this spoke's share.
            return shares[idx]

        def _quota_rotate(q: dict) -> int:
            """Return a stable per-quota offset that rotates which spoke gets the extra unit."""
            # Byte checksum of the quota's identity, modulo the spoke count.
            key = f"{q.get('alert_type', 'alert')}:{q.get('alert_id', '')}:{q.get('site', '')}"
            return sum(key.encode()) % _k if _k else 0

        def _payload_for(sid: str) -> dict:
            """Return this spoke's copy of the payload with quota/placement targets apportioned."""
            # A single spoke gets the payload unchanged.
            if _k <= 1:
                return payload
            # This spoke's index, and a copy to modify.
            idx = _idx_of.get(sid, 0)
            p = dict(payload)
            # Apportion each effective quota's count.
            if isinstance(payload.get("effective_sim_quotas"), list):
                out = []
                for q in payload["effective_sim_quotas"]:
                    # Weights from the spokes that hold this quota's site.
                    site_w = _site_weights(_site_aliases(q.get("site")))
                    if q.get("alert_id"):
                        # Alert-tied: EVEN among site-eligible spokes (1 each),
                        # so losing one doesn't drop the alert. Fall back to
                        # even-across-all when no telemetry places the site.
                        w = [1 if x > 0 else 0 for x in site_w]
                        if sum(w) == 0:
                            w = [1] * _k
                    else:
                        # Presence / untethered: proportional to the per-site
                        # pool. Fall back to total-pool when no site telemetry.
                        w = site_w
                        if sum(w) <= 0:
                            w = _weights
                    # Replace the count with this spoke's share.
                    out.append({**q, "count": _apportion_w(q.get("count") or 0, idx,
                                                           w, _quota_rotate(q))})
                # Store the apportioned quotas.
                p["effective_sim_quotas"] = out
            # Apportion SSID placement targets the same way.
            if isinstance(payload.get("ssid_placement"), dict):
                out_place = {}
                for site, pc in payload["ssid_placement"].items():
                    # Pass through malformed entries unchanged.
                    if not isinstance(pc, dict):
                        out_place[site] = pc
                        continue
                    # Per-site weights, or the total pool when the site is unplaced.
                    site_w = _site_weights(_site_aliases(site))
                    w = site_w if sum(site_w) > 0 else _weights
                    out_place[site] = {**pc, "targets": {
                        c: _apportion_w(n or 0, idx, w) for c, n in (pc.get("targets") or {}).items()}}
                # Store the apportioned placement.
                p["ssid_placement"] = out_place
            # Return this spoke's payload.
            return p

        def _final_payload(sid: str) -> dict:
            """Return the spoke's payload, stamped with full_config and its hash when full."""
            # Apportion first.
            p = _payload_for(sid)
            # Partial pushes are sent as they are.
            if not full:
                return p
            # Full pushes carry the hash the spoke echoes back.
            return {**p, "full_config": True, "config_hash": _cs_config_hash(p)}

        async def _one(sid: str):
            """Push to one spoke. Returns (1, queued, msg) on delivery (live OR
            queued — a queued push still counts, it WILL apply on reconnect),
            (0, False, '') on transport failure."""
            # This spoke's apportioned (and possibly hashed) payload.
            payload = _final_payload(sid)
            # force_live (reconcile unsticking a queued-only spoke) bypasses the
            # drain-aware shortcut: skip is_draining → queue, and attempt a real
            # live request_response so a stale drain window doesn't keep
            # suppressing the delivery. Falls through to push_or_queue_to_spoke
            # (live + queue-on-unreachable) below.
            if force_live:
                # request_response itself short-circuits while is_draining, so a
                # force-live attempt must drop the (stale) drain mark first.
                _clear = getattr(hub, "clear_draining", None)
                if callable(_clear):
                    _clear(sid)
            # Preferred path: the drain-aware helper (queues while the spoke is draining).
            if callable(drain_aware) and not force_live:
                try:
                    outcome = await drain_aware(sid, "CS_CONFIG_UPDATE", payload, timeout=30.0)
                    # Note whether it was queued and why.
                    queued = bool(outcome.get("queued"))
                    msg = str(outcome.get("message", "") or "")
                    if queued:
                        logger.info("CS_CONFIG_UPDATE for %s queued (%s): %s", sid,
                                    "draining" if outcome.get("draining")
                                    else "spoke unreachable",
                                    outcome.get("message") or "")
                    # Delivered or queued both count as reached.
                    return 1, queued, msg
                except Exception as exc:
                    # Transport failure: not reached.
                    logger.warning("CS_CONFIG_UPDATE push to %s failed: %s", sid, exc)
                    return 0, False, ""
            if not callable(push):
                # Fallback for an older hub build without either helper.
                try:
                    await hub.request_response(sid, "CS_CONFIG_UPDATE", payload, timeout=30.0)
                    return 1, False, ""
                except Exception as exc:
                    logger.warning("CS_CONFIG_UPDATE push to %s failed: %s", sid, exc)
                    return 0, False, ""
            # Normal path: live push, queued if the spoke is unreachable.
            try:
                outcome = await push(sid, "CS_CONFIG_UPDATE", payload, timeout=30.0)
                # Note whether it was queued and why.
                queued = bool(outcome.get("queued"))
                msg = str(outcome.get("message", "") or "")
                if queued:
                    logger.info("CS_CONFIG_UPDATE for %s queued (spoke unreachable): %s",
                               sid, outcome.get("message"))
                # Delivered or queued both count as reached.
                return 1, queued, msg
            except Exception as exc:
                # Transport failure: not reached.
                logger.warning("CS_CONFIG_UPDATE push to %s failed: %s", sid, exc)
                return 0, False, ""

        # Push to every spoke unless a filter narrows the list.
        targets = spoke_ids
        if spoke_filter is not None:
            # Optional helper that maps a spoke id to its primary key.
            _pk = getattr(hub, "_primary_key", None)

            def _key(s):
                """Return the spoke's primary key, or the id itself if that can't be resolved."""
                # Fall back to the raw id on any error.
                try:
                    return _pk(s) if callable(_pk) else s
                except Exception:  # noqa: BLE001
                    return s
            # Match on either the raw id or the primary key.
            want = {_key(s) for s in spoke_filter} | set(spoke_filter)
            targets = [s for s in spoke_ids if s in want or _key(s) in want]
        # hash_only: return the hashes without sending anything.
        if hash_only:
            return {sid: _cs_config_hash(_payload_for(sid)) for sid in targets}
        # Nothing to deliver to.
        if not targets:
            return _PushResult(0)
        # Push to all targets at the same time.
        results = await asyncio.gather(*[_one(sid) for sid in targets])
        # Count deliveries, note any queueing, and collect the queue messages.
        pushed = sum(r[0] for r in results)
        any_queued = any(r[1] for r in results)
        queued_msgs = [f"{sid}: {r[2]}" for sid, r in zip(targets, results)
                       if r[1] and r[2]]
        # Return the count along with its queued flag and message.
        return _PushResult(pushed, queued=any_queued,
                          message="; ".join(queued_msgs) if any_queued else "")


    async def _cs_forward(tenant_id: str, cmd_type: str, payload: dict,
                          timeout: float = 15.0) -> dict:
        """Forward a CS_* command to the tenant's Client-Sim spoke and unwrap the
        reply the way the command-queue routes do. Raises HTTPException on
        refusal (spoke returns status=ERROR) or transport failure. Returns the
        spoke's data dict on success."""
        # Find the tenant's spoke; 503 if none.
        sid = hub.get_client_sim_spoke(tenant_id) if hasattr(hub, "get_client_sim_spoke") else None
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        # Send the command; transport errors become 502.
        try:
            result = await hub.request_response(sid, cmd_type, payload, timeout=timeout)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"{cmd_type} failed: {exc}")
        # Unwrap the reply's data.
        data = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
        # The spoke refused or timed out.
        if isinstance(data, dict) and data.get("status") == "ERROR":
            msg = str(data.get("message") or "refused")
            # A request/agent TIMEOUT ("Timed out waiting for spoke response" /
            # "Agent response timeout") is a stalled/busy spoke, NOT a safeguard
            # refusal — surface 504 so the UI reads "spoke busy/timeout" instead
            # of a misleading 403 "forbidden". Real refusals (protected vmid /
            # below the sim floor) stay 403.
            # Timeouts give 504, refusals 403.
            ml = msg.lower()
            code = 504 if ("timed out" in ml or "timeout" in ml) else 403
            raise HTTPException(status_code=code, detail=msg)
        # Return the data, wrapping non-dict results.
        return data if isinstance(data, dict) else {"status": "SUCCESS", "result": data}

    def _cs_spokes_all_disabled() -> set:
        """cs spokes whose every pxmx agent has Client-Sim switched off (the CS
        bridge reports them all ``SKIP not-enabled``). A spoke the bridge hasn't
        seen an agent on is NOT included — unknown is never treated as off."""
        bridge = getattr(hub, "cs_bridge", None)
        if bridge is None or not hasattr(bridge, "status_snapshot"):
            return set()
        try:
            rows = (bridge.status_snapshot() or {}).get("agents") or []
        except Exception:  # noqa: BLE001 — a diag read never blocks an action
            return set()
        off: dict = {}
        for row in rows:
            sid = row.get("host_spoke") if isinstance(row, dict) else None
            if sid:
                disabled = str(row.get("decision") or "").startswith("SKIP not-enabled")
                off[sid] = off.get(sid, True) and disabled
        return {sid for sid, all_off in off.items() if all_off}

    async def _cs_forward_queue_edit(tenant_id: str, cmd_type: str, payload: dict) -> dict:
        """Send a command-queue edit (delete / clear) to EVERY Client-Sim spoke of
        the tenant: each spoke holds only the commands for its own agents, so the
        elected spoke alone cannot reach the rest. A spoke that does not hold the
        command answers ERROR, so the edit succeeds when at least one spoke
        applied it; otherwise the first refusal is raised like ``_cs_forward``."""
        # A tenant is required: no tenant would fan out to every tenant's spokes.
        if not tenant_id:
            raise HTTPException(status_code=400, detail="select a tenant first")
        results = await _cs_forward_all(tenant_id, cmd_type, payload)
        if not results:
            raise HTTPException(status_code=503, detail="No spoke connected")
        # Split the replies into applied, "not mine" (a spoke that does not hold
        # the command answers ERROR) and failed (no reply, or a timeout).
        ok, refused, failed = [], [], []
        for sid, d in results:
            if not isinstance(d, dict):
                failed.append(sid)
            elif d.get("status") != "ERROR":
                ok.append(d)
            elif not (cmd_type == "CS_DELETE_COMMAND"
                      and str(d.get("message") or "").strip().lower() == "command not found"):
                # A timeout, an older spoke's "Unknown command" or any refusal
                # leaves commands in place. Only a delete may be answered
                # "command not found" (the cs spoke's reply) by a spoke that
                # does not hold the command.
                failed.append(sid)
            else:
                refused.append(d)
        if not ok:
            if failed:
                raise HTTPException(status_code=504 if refused == [] else 502,
                                    detail=f"{cmd_type} failed on {len(failed)} spoke(s)")
            raise HTTPException(status_code=404, detail=str(refused[0].get("message") or "refused"))
        merged = dict(ok[0])
        for key in ("cleared", "removed"):
            if any(key in d for d in ok):
                merged[key] = sum(int(d.get(key) or 0) for d in ok)
        # An edit is only complete when every spoke answered: a command may
        # still sit on the spoke that did not, so report it as an error (the
        # WebUI shows the message) rather than a success.
        if failed:
            names = ", ".join(hub._spoke_label(sid) if hasattr(hub, "_spoke_label") else sid
                              for sid in failed)
            raise HTTPException(
                status_code=502,
                detail=f"{cmd_type}: applied on {len(ok)} spoke(s) but {names} did not answer; "
                       "retry once it is back")
        return merged

    def _cs_spoke_ids(tenant_id: str) -> list:
        """Every Client-Sim spoke bound to the tenant (plural lookup, falling
        back to the elected spoke). Empty list = no spokes."""
        # Prefer the plural spoke lookup.
        sids: list = []
        get_spokes = getattr(hub, "get_client_sim_spokes", None)
        if callable(get_spokes):
            try:
                sids = list(get_spokes(tenant_id) or [])
            except Exception:  # noqa: BLE001
                sids = []
        # Fall back to the singular lookup.
        if not sids:
            sid = hub.get_client_sim_spoke(tenant_id) if hasattr(hub, "get_client_sim_spoke") else None
            sids = [sid] if sid else []
        return sids

    async def _cs_forward_all(tenant_id: str, cmd_type: str, payload: dict,
                              timeout: float = 15.0, skip_disabled: bool = False) -> list:
        """Forward a CS_* command to EVERY Client-Sim spoke bound to the tenant,
        concurrently. Returns ``[(spoke_id, data|None)]`` — a failed/absent spoke
        yields None so callers merge what they got (tenant-wide aggregation for a
        multi-spoke tenant, e.g. cs-svr-02/03/04). Empty list = no spokes.
        ``skip_disabled`` leaves out spokes whose servers all have Client-Sim
        off, so fleet commands aren't queued for servers that will never run them."""
        sids = _cs_spoke_ids(tenant_id)
        if skip_disabled:
            off = _cs_spokes_all_disabled()
            sids = [s for s in sids if s not in off]

        async def _one(sid: str):
            """Send the command to one spoke; return (sid, data) or (sid, None) on failure."""
            # Send and unwrap; log and return None on failure.
            try:
                result = await hub.request_response(sid, cmd_type, payload, timeout=timeout)
                data = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
                return (sid, data if isinstance(data, dict) else None)
            except Exception as exc:  # noqa: BLE001
                logger.info("_cs_forward_all(%s): %s failed on %s: %s", tenant_id, cmd_type, sid, exc)
                return (sid, None)
        # No spokes: empty result.
        if not sids:
            return []
        # Send to every spoke at the same time.
        return list(await asyncio.gather(*[_one(s) for s in sids]))

    def _bridge_undeliverable(targets) -> str:
        """Read the CS bridge's per-agent decisions and delegate to
        ``bridge_undeliverable_message`` — see it for WHY this gate exists.
        A missing/unreadable bridge never blocks an action."""
        # No bridge or no snapshot support: never block.
        bridge = getattr(hub, "cs_bridge", None)
        if bridge is None or not hasattr(bridge, "status_snapshot"):
            return ""
        # Read the per-agent bridge rows; errors never block.
        try:
            rows = (bridge.status_snapshot() or {}).get("agents") or []
        except Exception:  # noqa: BLE001 — never block an action on a diag read
            return ""
        # Let the shared helper decide the message.
        return bridge_undeliverable_message(rows, targets)

    def _tenant_cache(tenant_id: str) -> dict:
        """The merged CS_TELEMETRY cache for the tenant's spokes (read-only)."""
        # Keep only the cache entries for spokes bound to this tenant.
        out = {}
        for sid, data in (getattr(hub, "simulations_cache", {}) or {}).items():
            try:
                if not same_tenant(hub.state.get_spoke_tenant(sid), tenant_id):
                    continue
            except Exception:
                continue
            out[sid] = data or {}
        # Return the filtered cache.
        return out

    def _patch_cached_client_overrides(tenant_id: str, hostname: str, overrides: dict) -> None:
        """Patch the tenant's cached client's ``overrides`` in simulations_cache
        immediately after an override write. The Clients view is served from this
        cache (CS_TELEMETRY), which only refreshes every ~10s — so without this
        patch a just-pruned/updated override reads STALE until the next frame,
        making a removed override reappear when the user navigates back in. The
        spoke returns its POST-PRUNE overrides; we mirror them so the next read is
        correct. Best-effort; the authoritative telemetry frame overwrites it."""
        # Normalise the inputs.
        hostname = str(hostname or "")
        ov = dict(overrides or {})
        # Patch matching clients in this tenant's cached telemetry.
        for sid, data in (getattr(hub, "simulations_cache", {}) or {}).items():
            try:
                if not same_tenant(hub.state.get_spoke_tenant(sid), tenant_id):
                    continue
            except Exception:
                continue
            # Match by hostname or client id.
            for c in (data.get("clients") or []):
                if isinstance(c, dict) and (c.get("hostname") == hostname or c.get("id") == hostname):
                    c["overrides"] = dict(ov)

    # ── Per-user sim overrides → user-overrides.conf [username] (model A) ──────
    # A dashboard per-client sim toggle now writes a per-USER override (username =
    # hostname minus the trailing "-N") into user-overrides.conf and goes through
    # the SAME source-of-truth push as the Config Editor: hub-owned in Hub mode,
    # committed+pushed to GitHub when a token is configured, 403 in GitHub
    # read-only. Replaces the hidden per-client registry layer; the legacy
    # registry override is cleared on write so nothing double-applies.
    # The sim flag keys a per-user override can set.
    _CS_SIM_FLAGS = set(sim_quota.SIM_META) | {'kill_switch'}

    def _username_for(hostname: str) -> str:
        """Mirror sim_config.username_for: hostname minus the trailing '-N'."""
        # Strip the input; keep only the part before the first dash.
        h = str(hostname or "").strip()
        return h.split("-", 1)[0] if "-" in h else h

    async def _current_user_overrides_text(tenant_id: str) -> str:
        """Effective user-overrides.conf text (repo base + hub override), read
        live from the spoke; falls back to the hub-owned override content when
        the spoke is offline so an edit never starts from a blank file."""
        # Prefer the live text from the spoke.
        try:
            data = await _cs_forward(tenant_id, "CS_GET_CONFIG", {}, timeout=6.0)
            if isinstance(data, dict) and data.get("user_overrides") is not None:
                return data.get("user_overrides") or ""
        except HTTPException:
            pass
        # Spoke offline: use the hub-owned override.
        try:
            return await store.get_user_overrides_content(tenant_id)
        except Exception:  # noqa: BLE001
            return ""

    def _edit_user_override_flags(text, username, flags, clear):
        """Return user-overrides.conf text with the [username] section's SIM
        flags updated. clear=True with empty flags removes ALL sim flags from the
        section; clear=True with flags removes just those; otherwise each flag is
        set on/off. Non-sim keys (wsite/ssid/sim_phy/…) are preserved."""
        # Local import: only needed here.
        import io
        # Case-preserving parser.
        p = configparser.ConfigParser()
        p.optionxform = str
        # Parse the existing text; start clean if it is malformed.
        try:
            p.read_string(text or "")
        except Exception:  # noqa: BLE001 — start clean on a malformed file
            p = configparser.ConfigParser(); p.optionxform = str
        # Clear all sim flags in the user's section.
        if clear and not flags:
            if p.has_section(username):
                for k in list(p.options(username)):
                    if k in _CS_SIM_FLAGS:
                        p.remove_option(username, k)
        # Otherwise set or clear the listed flags.
        else:
            # Make sure the section exists.
            if not p.has_section(username):
                p.add_section(username)
            # Apply each flag.
            for k, v in (flags or {}).items():
                if clear:
                    if p.has_option(username, k):
                        p.remove_option(username, k)
                else:
                    # Normalise truthy values to on/off.
                    on = str(v).strip().lower() in ("on", "true", "1", "yes")
                    p.set(username, k, "on" if on else "off")
        # Remove a section that is now empty.
        if p.has_section(username) and not p.options(username):
            p.remove_section(username)
        # Write the file back out to text.
        buf = io.StringIO()
        p.write(buf)
        return buf.getvalue()

    def _patch_cached_client_config(tenant_id: str, username: str, flags: dict) -> None:
        """Patch effective_config[flag] for every cached client of `username` so a
        just-set per-user override shows immediately (before the ~10s telemetry
        frame). Best-effort; the authoritative frame overwrites it."""
        # Walk this tenant's cached spokes.
        for sid, data in (getattr(hub, "simulations_cache", {}) or {}).items():
            try:
                if not same_tenant(hub.state.get_spoke_tenant(sid), tenant_id):
                    continue
            except Exception:  # noqa: BLE001
                continue
            # Update every cached client belonging to this user.
            for c in (data.get("clients") or []):
                if not isinstance(c, dict):
                    continue
                if _username_for(c.get("hostname") or c.get("id") or "") != username:
                    continue
                # Make sure the client has a config dict.
                cfg = c.get("config")
                if not isinstance(cfg, dict):
                    cfg = {}
                    c["config"] = cfg
                # Store each flag as on/off.
                for k, v in (flags or {}).items():
                    cfg[k] = "on" if str(v).strip().lower() in ("on", "true", "1", "yes") else "off"

    async def _write_user_override(tenant_id, hostname, flags, clear):
        """Set/clear a per-user sim override in user-overrides.conf and push it via
        the source-of-truth flow. Also clears the legacy per-client registry
        override so the old hidden layer never double-applies."""
        source = await _require_config_writable(tenant_id)   # 403 if github + no key
        # Map the hostname to a username and keep only sim flags.
        username = _username_for(hostname)
        flags = {k: v for k, v in (flags or {}).items() if k in _CS_SIM_FLAGS}
        # Edit the current text and save it as the hub-owned override.
        cur = await _current_user_overrides_text(tenant_id)
        new_text = _edit_user_override_flags(cur, username, flags, clear)
        await store.set_user_overrides_content(tenant_id, new_text)
        # Human edit (per-user override toggle) → the HUB commits it to GitHub,
        # since the follower spoke no longer does. Best-effort; still fans out.
        if source == "github":
            await _commit_config_to_github(
                tenant_id, github_config_client.USER_OVERRIDES_PATH, new_text,
                "Update user-overrides.conf (per-user override) via Lab Manager")
        # Push the new text to the tenant's spokes.
        pushed = await _push_config(tenant_id,
                                    {"user_conf_override": new_text, "config_source": source})
        # Update the cache so the UI reflects the change right away.
        if not clear and flags:
            _patch_cached_client_config(tenant_id, username, flags)   # instant feedback
        # Clear the legacy per-client override (ignored if the spoke is offline).
        try:
            await _cs_forward(tenant_id, "CS_CLEAR_CLIENT_OVERRIDES", {"hostname": hostname})
        except HTTPException:
            pass
        # Clear it from the cache too.
        _patch_cached_client_overrides(tenant_id, hostname, {})
        # Report the result.
        return {"saved": True, "username": username, "source": source,
                "pushed_to_spokes": pushed}

    # ── platform-wide USB approval helpers (superadmin global + effective merge) ──
    # Mirrors the cs source: global (superadmin) USB certified/ignored lists are
    # merged with each tenant's lists into an "effective" set that is pushed to
    # spokes, so a globally-approved dongle type applies to every tenant.
    def _all_tenant_ids() -> list:
        """Return every tenant id known to the hub."""
        # Keys of the tenant map.
        tenants = (hub.state.tenant_state or {}).get("tenants", {}) or {}
        return list(tenants.keys())

    async def _effective_usb_vidpids(tenant_id: str) -> list:
        """Merged certified list = global + tenant (dedup by vidpid, global
        first). Returns {vidpid,type,label} dicts — the cs-spoke push shape."""
        return await effective_usb_vidpids(store, tenant_id)

    async def _effective_usb_ignored(tenant_id: str) -> list:
        """Merged ignored list = global + tenant (sorted bare vidpid strings)."""
        # Global ignored list.
        s: set = set(await store.get_global_usb_ignored_vidpids())
        # Add the tenant's own list.
        if tenant_id:
            hc = await store.get_hub_config(tenant_id)
            s.update(_normalize_usb_ignored((hc.get("hub_config") or {}).get("usb_ignored_vidpids")))
        # Sorted union.
        return sorted(s)

    async def _effective_t1_pci(tenant_id: str) -> list:
        """Merged T1 PCI VID:PID list = global ∪ tenant (sorted bare strings)."""
        # Global T1 list.
        s: set = set(await store.get_global_t1_pci_vidpids())
        # Add the tenant's own list.
        if tenant_id:
            hc = await store.get_hub_config(tenant_id)
            s.update(_normalize_usb_ignored((hc.get("hub_config") or {}).get("t1_pci_vidpids")))
        # Sorted union.
        return sorted(s)

    async def _effective_t3_pci(tenant_id: str) -> list:
        """Merged T3 PCI VID:PID list = global ∪ tenant (sorted bare strings)."""
        # Global T3 list.
        s: set = set(await store.get_global_t3_pci_vidpids())
        # Add the tenant's own list.
        if tenant_id:
            hc = await store.get_hub_config(tenant_id)
            s.update(_normalize_usb_ignored((hc.get("hub_config") or {}).get("t3_pci_vidpids")))
        # Sorted union.
        return sorted(s)

    async def _push_usb_to_tenant(tenant_id: str) -> int:
        """Push the effective (global+tenant) USB certified/ignored + T1/T3 PCI
        tier lists to the tenant's cs speak. Returns spokes pushed (0 or 1)."""
        # Build each merged list.
        cert = await _effective_usb_vidpids(tenant_id)
        ign = await _effective_usb_ignored(tenant_id)
        t1 = await _effective_t1_pci(tenant_id)
        t3 = await _effective_t3_pci(tenant_id)
        # Push them all in one config update.
        pushed = await _push_config(tenant_id, {
            "usb_vidpids": json.dumps(cert),
            "usb_ignored_vidpids": json.dumps(ign),
            "t1_pci_vidpids": json.dumps(t1),
            "t3_pci_vidpids": json.dumps(t3),
        })
        # Keep already-configured USB/IP hosts in sync with certification changes.
        from routes.pxmx import refresh_remote_usb_allowlist
        pushed.remote_usb = await refresh_remote_usb_allowlist(hub, tenant_id)
        return pushed

    async def _discovered_usb() -> list:
        """Aggregate every unique VID:PID seen across all tenants' cached
        telemetry plus tenant-certified/ignored lists. Mirrors cs source
        store.get_discovered_usb_vidpids. Each entry: {vidpid, name,
        seen_on:[{tenant_name,spoke_name}], is_global, is_global_ignored,
        locally_ignored}. Sorted by vidpid — feeds the superadmin approval
        queue (Setup → Simulations → Global USB Approvals)."""
        # Globally certified VID:PIDs.
        g_cert: set = set()
        for d in await store.get_global_usb_vidpids():
            vp = str(d.get("vidpid", "")).strip().lower()
            if vp:
                g_cert.add(vp)
        # Globally ignored VID:PIDs, and the result map.
        g_ign: set = set(await store.get_global_usb_ignored_vidpids())
        discovered: dict = {}

        def _ensure(vp: str, name: str = "", locally_ignored: bool = False) -> None:
            """Create or update the discovered entry for vp (fill a missing name, mark it ignored).
            """
            # Look up the existing entry.
            e = discovered.get(vp)
            # New entry: record its global flags.
            if e is None:
                discovered[vp] = {"vidpid": vp, "name": name or "",
                                  "seen_on": [], "is_global": vp in g_cert,
                                  "is_global_ignored": vp in g_ign,
                                  "locally_certified": [],
                                  "locally_ignored": locally_ignored}
            # Existing entry: fill in a missing name and the ignored flag.
            else:
                if not e["name"] and name:
                    e["name"] = name
                if locally_ignored:
                    e["locally_ignored"] = True

        # Add each tenant's own certified and ignored lists.
        for tid in _all_tenant_ids():
            # Tenant name and its hub config.
            tname = _tenant_name(tid)
            hc = await store.get_hub_config(tid)
            cfg = hc.get("hub_config") or {}
            # Tenant-certified devices that are not globally certified.
            for d in _normalize_usb_vidpids(cfg.get("usb_vidpids")):
                vp = d["vidpid"]
                if vp in g_cert:
                    continue
                _ensure(vp, d.get("label") or "")
                # Record where it was seen, once.
                entry = {"tenant_name": tname, "spoke_name": "(tenant certified)"}
                if entry not in discovered[vp]["seen_on"]:
                    discovered[vp]["seen_on"].append(entry)
                # Record the tenant (with id) that locally certified this device so
                # the superadmin can un-approve it per-tenant from the discovered row.
                if not any(c.get("tenant_id") == tid for c in discovered[vp]["locally_certified"]):
                    discovered[vp]["locally_certified"].append({"tenant_id": tid, "tenant_name": tname})
            # Tenant-ignored devices that are not globally ignored.
            for vp in _normalize_usb_ignored(cfg.get("usb_ignored_vidpids")):
                if vp in g_ign:
                    continue
                _ensure(vp, "", locally_ignored=True)
                # Record where it was seen, once.
                entry = {"tenant_name": tname, "spoke_name": "(tenant ignored)"}
                if entry not in discovered[vp]["seen_on"]:
                    discovered[vp]["seen_on"].append(entry)

        # Add devices seen in each spoke's telemetry.
        cache = getattr(hub, "simulations_cache", {}) or {}
        for sid, data in cache.items():
            # Skip spokes that are not bound to a tenant.
            try:
                tid = hub.state.get_spoke_tenant(sid)
            except Exception:
                tid = None
            if not tid:
                continue
            # Spoke and tenant display names.
            data = data or {}
            sname = data.get("spoke_name") or sid
            tname = _tenant_name(tid)
            # Gather USB lists from the Proxmox block and the top level.
            px = data.get("proxmox") or {}
            raw: list = []
            for k in ("present_usb", "unknown_usb", "usb_state"):
                v = px.get(k) if isinstance(px, dict) else None
                if isinstance(v, list):
                    raw.extend(v)
            v = data.get("usb_devices")
            if isinstance(v, list):
                raw.extend(v)
            # Add each device that has a VID:PID.
            for dev in raw:
                if not isinstance(dev, dict):
                    continue
                vp = str(dev.get("vidpid", "")).strip().lower()
                if not vp:
                    continue
                _ensure(vp, dev.get("name") or dev.get("product") or "")
                # Record where it was seen, once.
                entry = {"tenant_name": tname, "spoke_name": sname}
                if entry not in discovered[vp]["seen_on"]:
                    discovered[vp]["seen_on"].append(entry)

        # Return the entries sorted by VID:PID.
        return sorted(discovered.values(), key=lambda d: d["vidpid"])

    async def _push_usb_to_all_tenants() -> int:
        """Push the effective USB list to every tenant's cs speak. Used after a
        global certified/ignored change so all tenants pick up the new devices.
        Fanned out concurrently across tenants (the per-spoke push inside is
        already concurrent); returns the total pushed. Any error propagates as
        before (gather re-raises the first exception)."""
        # Push to every tenant at the same time.
        counts = await asyncio.gather(
            *[_push_usb_to_tenant(tid) for tid in _all_tenant_ids()]
        )
        # Aggregate spoke counts and the separately reported Remote USB results.
        total = _PushResult(sum(counts), queued=any(
            bool(getattr(result, "queued", False)) for result in counts))
        total.remote_usb = [
            item for result in counts
            for item in (getattr(result, "remote_usb", []) or [])
        ]
        return total

    # ── Sim-Quota effective merge + push ─────────────────────────────────────
    async def _effective_sim_quotas(tenant_id: str) -> list:
        """Merge platform-wide default sim quotas with the tenant's overrides,
        enabled-only (per-alert: tenant wins if it declares any enabled row for
        that alert, else the global default applies). The cs spoke's
        SimQuotaEngine consumes this list. Pure merge in sim_quota.merge_effective_quotas.

        Source-aware (Phase 4): the tenant's rows live in THREE configs —
        ``central_sites_config.sim_quotas`` (``Central:`` rows),
        ``mist_sites_config.sim_quotas`` (``Mist:`` rows), and
        ``central_on_prem_sites_config.sim_quotas`` (``Central On-Prem:`` rows).
        They're UNIONED here; the ``Central:``/``Mist:``/``Central On-Prem:``
        prefix on each row's ``alert_id`` makes them distinct dedup/adaptive
        keys (independent learning + separate clients), so the merge treats
        them as separate alerts. Global defaults are Central (bare ids) and
        never collide with ``Mist:``/``Central On-Prem:`` rows."""
        # Local import: merge helpers and sim metadata.
        from .sim_quota import merge_effective_quotas, resolve_effective_quotas, SIM_META
        # Tenant's Central site config (empty on error).
        try:
            t_csc = await store.get_central_sites_config(tenant_id) or {}
        except Exception:  # noqa: BLE001
            t_csc = {}
        # Tenant's Mist site config (empty on error).
        try:
            t_msc = await store.get_mist_sites_config(tenant_id) or {}
        except Exception:  # noqa: BLE001
            t_msc = {}
        # Tenant's Central On-Prem site config (empty on error).
        try:
            t_opc = await store.get_central_on_prem_sites_config(tenant_id) or {}
        except Exception:  # noqa: BLE001
            t_opc = {}
        # Union the tenant's Central + Mist + Central On-Prem quota rows
        # (prefixed alert_ids keep them distinct dedup keys, so all survive
        # validate/merge as separate alerts).
        tenant_rows = (list(t_csc.get("sim_quotas") or [])
                       + list(t_msc.get("sim_quotas") or [])
                       + list(t_opc.get("sim_quotas") or []))
        # A tenant may opt OUT of the platform-wide quota defaults (Config → Sim
        # Quotas → "Ignore global quotas"): then only its own enabled rows apply.
        if t_csc.get("ignore_global_quotas"):
            # Tenant rows only.
            base = resolve_effective_quotas(tenant_rows, list(SIM_META.keys()))
        else:
            # Global defaults merged with the tenant's rows.
            try:
                g_defaults = await store.get_sim_quota_defaults()
            except Exception:  # noqa: BLE001
                g_defaults = []
            base = merge_effective_quotas(g_defaults, tenant_rows)
        # Adaptive targets MUST be applied in BOTH branches — the controller ramps
        # state.target from csc.sim_quotas regardless of ignore_global_quotas, so
        # skipping apply here (the old early-return) left count pinned at the min
        # floor while the controller maxed its target and reported "at max, still
        # not firing" — a false alarm: the engine only ever ran the floor.
        return await _apply_adaptive_targets(tenant_id, base)

    def _adaptive_is_on(q: dict) -> bool:
        """Return whether the quota is in adaptive mode (thin wrapper over sim_quota)."""
        # Delegate to the pure helper.
        return sim_quota.adaptive_is_on(q)

    def _adaptive_key(q: dict) -> str:
        """Return the quota's adaptive-state key (thin wrapper over sim_quota)."""
        # Delegate to the pure helper.
        return sim_quota.adaptive_key(q)

    async def _apply_adaptive_targets(tenant_id: str, quotas: list) -> list:
        """Replace an adaptive quota's ``count`` with the controller's current
        target (stored state; the controller loop advances it), lifted by the
        effective learned operating point for the alert (max of this tenant's
        learning-ON stable learned_op and the global published value). A quota
        with no controller state yet seeds from that op (or ``min``)."""
        # Controller state for the tenant (empty on error).
        try:
            state = await store.get_adaptive_state(tenant_id)
        except Exception:  # noqa: BLE001
            state = {}
        # Global learned values (empty on error).
        try:
            global_lv = await store.get_global_learned_values()
        except Exception:  # noqa: BLE001
            global_lv = {}
        # Apply the targets with the pure helper.
        return sim_quota.apply_adaptive_targets(quotas, state, global_lv)

    async def _spoke_effective_counts(tenant_id: str) -> dict:
        """Per-quota effective count the cs spokes are ACTUALLY running, SUMMED
        to a tenant total — ``{dedup_key: count}`` — vs the hub's pushed target.
        Gathered by forwarding ``CS_GET_SIM_QUOTA_STATE`` to every cs spoke and
        reducing each reply's ``effective`` list via
        ``_reduce_spoke_effective_counts`` (which sums, not first-wins — each
        spoke holds its APPORTIONED SHARE of the tenant-total target, so the
        sum, not one spoke's share, is what compares to the hub's applied
        count). Empty when no spokes reply (spoke down or no cs spoke bound)."""
        # Ask every spoke for its quota state.
        try:
            results = await _cs_forward_all(tenant_id, "CS_GET_SIM_QUOTA_STATE",
                                            {}, timeout=10.0)
        except Exception:  # noqa: BLE001
            return {}
        # Sum the counts across spokes.
        return _reduce_spoke_effective_counts(results)

    async def _spoke_producing_counts(tenant_id: str) -> dict:
        """Per-quota ACTUAL producing count the cs spokes report this tick —
        see ``_reduce_spoke_producing_counts`` for the reduction. This is what
        the adaptive controller judges a firing observation against: a quota
        with 10 slots where 2 are gateway-down (e.g. a detached dongle) only
        ever really produced 8, and recording 10 as a learned floor would
        overstate what's actually needed. Empty when no spokes reply —
        adaptive_step then falls back to trusting the requested target,
        unchanged prior behavior."""
        # Ask every spoke for its quota state.
        try:
            results = await _cs_forward_all(tenant_id, "CS_GET_SIM_QUOTA_STATE",
                                            {}, timeout=10.0)
        except Exception:  # noqa: BLE001
            return {}
        # Sum the producing counts across spokes.
        return _reduce_spoke_producing_counts(results)

    def _adaptive_step(st: dict, q: dict, firing, now: float,
                       applied_op: Optional[int] = None,
                       applied_floor: Optional[int] = None,
                       producing: Optional[int] = None) -> dict:
        """Advance one adaptive quota's controller state (thin wrapper over sim_quota)."""
        # Delegate to the pure helper.
        return sim_quota.adaptive_step(st, q, firing, now, applied_op,
                                       applied_floor, producing)

    def _alias_groups_from_csc(csc: dict) -> list:
        """Build the "groups" of co-referring site identifiers from a tenant's
        central_sites_config: each ssid_matrix cell, each site_link, and each
        site_mappings pair contributes the SET of its site-ish field values.
        Pure (no I/O) so a sweep can compute it ONCE per tenant and pass it to
        every _alert_firing call instead of re-reading csc + rebuilding per
        quota. The transitive fixpoint over these groups still runs per-quota in
        _alert_firing (it depends on the quota's own site)."""
        # Site-like fields that can refer to the same place.
        _FIELDS = ("name", "cell", "site", "wsite", "central_site")
        groups: list = []
        # One group per SSID-matrix cell.
        for cd in (csc.get("ssid_matrix") or []):
            g = {str(cd.get(f) or "").strip().lower() for f in _FIELDS}
            g.discard("")
            if g:
                groups.append(g)
        # One group per site link.
        for lk in (csc.get("site_links") or []):
            g = {str(lk.get(f) or "").strip().lower() for f in _FIELDS}
            g.discard("")
            if g:
                groups.append(g)
        # One group per site mapping.
        for wk, cv in (csc.get("site_mappings") or {}).items():
            g = {str(wk).strip().lower(), str(cv or "").strip().lower()}
            g.discard("")
            if g:
                groups.append(g)
        # Return all groups.
        return groups

    async def _alert_firing(tenant_id: str, q: dict, alias_groups: Optional[list] = None):
        """Is this quota's alert firing at its site?

        Reads the SAME per-site check status the dashboard already computed — the
        hub's 5-min Central poller for centralized tenants (``central_hub_status``)
        plus relayed spoke telemetry for distributed ones — so the Engine and the
        dashboard Checks view can NEVER disagree, and NO extra Central API call is
        made. This is a cheap in-memory read, so the controller may call it as
        often as it runs; the Central poll itself stays on its own 5-min cadence.

        INVERTED semantics (see central_hub_poller): a check status of "ok" means
        the expected error IS present, i.e. the alert IS firing. Returns True when
        firing at a matching site, False when the check is present but definitively
        not firing, and None when the signal is unavailable (check not found, or
        only an unknown/pending status) so the controller HOLDS instead of ramping.

        Historically this made its own browse_all_from_config call and scanned only
        ``browse["alerts"]`` (never insights) with a separate site matcher — so an
        alert the dashboard showed firing was invisible to the Engine, which then
        ramped to max forever. Reading the dashboard value removes that whole
        second code path.

        Source-aware (Phase 4): the row's ``alert_id`` carries a ``Central:`` /
        ``Mist:`` prefix. Status blocks are read ONLY from the matching source's
        dashboard status (``central_status`` vs ``mist_status``) and the BARE id
        (prefix stripped) is compared to the check id — so a Mist quota never
        fires on a Central check or vice versa. The prefix is the only seam
        between the two products.
        """
        # Compare BARE ids. The dashboard/poller keys check_status by the BARE
        # check name (the Central:/Mist: prefix is picker-only), so strip any
        # prefix a stored quota alert_id kept — otherwise a prefixed alert_id
        # never matches the bare check id and a FIRING alert reads as "not
        # firing", making the controller ramp to max on an already-green check.
        # Source-aware (Phase 4): capture the parsed ``source`` too — downstream
        # reads ONLY the row's own source's status block (central vs mist).
        # Split the stored id into its source and bare id; no id means no signal.
        raw_aid = str(q.get("alert_id") or "").strip()
        source, bare_id = sim_quota.parse_alert_source(raw_aid)
        alert_id = bare_id.strip().lower()
        if not alert_id:
            return None
        # Every (status_map, site_mappings) the dashboard has for this tenant FROM
        # THE ROW'S SOURCE ONLY. Central: → central_status (hub poller + relayed
        # spoke telemetry); Mist: → mist_status (MistHubPoller + relayed mist);
        # Central On-Prem: → central_on_prem_status (the on-prem poller instance +
        # relayed on-prem spoke telemetry). data_key IS the canonical lowercase
        # source ("central"/"mist"/"central_on_prem") — the spoke relays its
        # per-source telemetry under that same key (CS_TELEMETRY), so a single
        # generic lookup replaces the old mist-vs-central binary branch. A
        # Central On-Prem quota thus reads ONLY on-prem telemetry and can never
        # fire on cloud Central's status (and vice versa) — the engine-layer
        # "no stepping on each other" guarantee.
        spokes = list(service._spokes_for_tenant(tenant_id))        # distributed
        # Collect (status, site_mappings) blocks for this source.
        blocks = []
        data_key = source
        # Status from the hub's own poller, if present.
        hub_block = service._hub_block_for_source(source, tenant_id)
        hub_present = isinstance(hub_block, dict)
        if hub_present:
            blocks.append((hub_block.get("status") or {},
                           hub_block.get("site_mappings") or {}))
        # Status relayed by each spoke for this source.
        for _sid, data in spokes:
            src = (data or {}).get(data_key) or {}
            blocks.append((src.get("status") or {},
                           src.get("site_mappings") or {}))
        # No early-return on empty blocks: always fall through to the diag so
        # "engine sees NO dashboard status for this tenant" is visible in the log
        # (hub_status=False spokes=0) rather than silently producing no diag line.
        # Resolve the quota's site to the wsite / central_site aliases the status
        # map is keyed by: a cell-scoped quota (MIA-ACD) must match its physical
        # wsite (MIA) and linked central_site (Miami); an empty site = global →
        # match every wsite.
        # A quota's site can be a cell name, a wsite code, a link name, or a
        # central_site — and the chain is multi-hop (cell "MIA-ACD" → wsite "MIA"
        # → central_site "Miami", the form the poller keys status by). Fold the
        # co-referring "groups" into the alias set TRANSITIVELY (fixpoint) so any
        # hop is reachable. ``alias_groups`` is computed ONCE per sweep by the
        # controller/learner loops (from the csc they already read) and passed in
        # to avoid re-reading csc + rebuilding groups per quota; when absent (any
        # other caller), read + build here so behavior is identical.
        # Start the alias set from the quota's site.
        site = str(q.get("site") or "").strip()
        aliases = set()
        if site:
            aliases.add(site.lower())
            try:
                # alias_groups may be a per-source dict {"central": [...], "mist":
                # [...], "central_on_prem": [...]} (controller/learner sweeps), a
                # plain list (legacy — Central groups), or None (compute from this
                # row's source's sites config). Each source has its OWN sites
                # config (central/mist/central_on_prem), so a Central On-Prem
                # quota's alias chain is built from the on-prem sites config —
                # never cloud Central's — matching the per-source telemetry routing.
                # Use the groups passed in, or build them from this source's site config.
                groups = alias_groups
                if groups is None:
                    if source == "mist":
                        # Mist sites config.
                        msc = await store.get_mist_sites_config(tenant_id) or {}
                        groups = _alias_groups_from_csc(msc)
                    elif source == "central_on_prem":
                        # Central On-Prem sites config.
                        opc = await store.get_central_on_prem_sites_config(tenant_id) or {}
                        groups = _alias_groups_from_csc(opc)
                    else:
                        # Central sites config.
                        csc = await store.get_central_sites_config(tenant_id) or {}
                        groups = _alias_groups_from_csc(csc)
                # Per-source dict: pick this source's groups.
                elif isinstance(groups, dict):
                    groups = groups.get(source) or []
                # Fixpoint: union any group that shares a member with the alias set,
                # repeating until nothing new is added (bounded by len(groups)).
                changed = True
                while changed:
                    changed = False
                    for g in groups:
                        if (aliases & g) and not (g <= aliases):
                            aliases |= g
                            changed = True
            except Exception:  # noqa: BLE001
                pass
        # Look the alert up in the dashboard status. "ok" (in _PASS) = firing.
        firing = None
        saw_fail = False
        matched_status = None
        seen_cids: set = set()   # every check id available at the matched site(s)
        # Scan every status block for this alert at the matching sites.
        for status_map, site_mappings in blocks:
            for wsite, checks_map in (status_map or {}).items():
                # Skip malformed per-site entries.
                if not isinstance(checks_map, dict):
                    continue
                # With a site filter, skip sites outside the alias set.
                if aliases:
                    wkey = str(wsite).strip().lower()
                    csite = str(site_mappings.get(wsite) or "").strip().lower()
                    if wkey not in aliases and csite not in aliases:
                        continue
                # Check each id at this site.
                for cid, info in checks_map.items():
                    seen_cids.add(str(cid))
                    # Bare-compare both sides (check ids are already bare, but a
                    # prefixed one must never hide a match).
                    if parse_alert_source(cid)[1].strip().lower() != alert_id:
                        continue
                    # Normalise the status string and remember it.
                    s = (info.get("status") if isinstance(info, dict) else info) or ""
                    sl = str(s).strip().lower()
                    matched_status = sl
                    if sl in _PASS:
                        firing = True         # error present at a matching site → firing
                    elif sl in _FAIL and firing is None:
                        saw_fail = True       # present, definitively not firing
        # Only report "not firing" when the dashboard definitively says so;
        # otherwise hold (None) rather than ramp on an unclear/absent signal.
        if firing is None and saw_fail:
            firing = False
        # DIAG: what the Engine looked for vs what the dashboard status held.
        #  - status_wsites = every site key the dashboard status is keyed by (with
        #    its central_site). If none of these appear in `aliases`, the quota's
        #    site didn't resolve to the status's key form (add the missing hop /
        #    the site-link's Central Site).
        #  - alert_id NOT in cids_at_site → name/format mismatch with the check id.
        #  - present but firing False → the dashboard has it not-ok at that site.
        # Every status site key with its Central site, for the diagnostic log.
        status_wsites = sorted({
            f"{w}→{(smap or {}).get(w)}"
            for stat, smap in blocks for w in (stat or {})
        })
        # DEBUG: fires once PER ALERT PER POLL — a per-cycle diagnostic, not an
        # operational event. At INFO it floods the Hub log (and read like debug);
        # keep it at DEBUG so it only surfaces with debug logging enabled.
        logger.debug("engine-firing diag [%s]: alert_id=%r site=%r hub_status=%s spokes=%d "
                     "aliases=%s matched_status=%r → firing=%s; status_wsites=%s cids_at_site=%s",
                     tenant_id, alert_id, site or "(global)", hub_present, len(spokes),
                     sorted(aliases), matched_status, firing, status_wsites, sorted(seen_cids))
        # True, False, or None (hold).
        return firing

    # Per-tenant consecutive stalled re-push counter. Incremented each reconcile
    # tick where the re-push only QUEUED (drain shortcut / unreachable) or
    # reached 0 spokes — i.e. the spoke's effective set did NOT adopt the hub
    # target this tick. Reset the moment a push lands live OR the spoke is no
    # longer stale. A perpetually-stale spoke used to be invisible: the re-push
    # "succeeded" (a queued push counts as pushed), so the warning repeated
    # forever with no signal that the delivery itself was the problem. This
    # turns that into a visible, escalating signal (warn at ≥3 stalled ticks)
    # and gates the force-live actuator (after 2 stalled ticks).
    _reconcile_stall: dict = {}

    async def _reconcile_push_tenant(tenant_id: str) -> bool:
        """Re-push the tenant's effective sim quotas when the cs spoke's
        effective set is missing or count-mismatched vs the hub's. Returns True
        when a re-push was sent.

        This is the self-heal for a spoke that missed a push while continuously
        online: the adaptive controller only re-pushes on state change, so a
        spoke whose adaptive state is stable AND that missed an earlier push
        (briefly disconnected with a mailbox delivery that didn't land, or the
        push fired before it connected) stays stale forever — the engine keeps
        topping up to the stale set and the row reads 0/target with no
        eligibility explanation. Also covers non-adaptive fixed-count quotas
        (WPA/Max-Assoc) that the adaptive controller skips entirely. The
        diagnostic behind the decision is ``_compute_stale_push`` (shipped with
        the Quota State view); this is the actuator that actually re-feeds the
        spoke. Called every 45s from the adaptive controller loop (A) AND every
        15m from a dedicated backstop loop (B)."""
        # Hub's effective quotas; give up on read errors.
        try:
            eff = await _effective_sim_quotas(tenant_id)
        except Exception as exc:  # noqa: BLE001
            logger.debug("reconcile-push [%s] effective read failed: %s",
                         tenant_id, exc)
            return False
        if not eff:
            return False  # tenant has no quotas — no forward, no push
        # What the spokes are actually running; give up on read errors.
        try:
            spoke_counts = await _spoke_effective_counts(tenant_id)
        except Exception as exc:  # noqa: BLE001
            logger.debug("reconcile-push [%s] spoke counts read failed: %s",
                         tenant_id, exc)
            return False
        # Compare the two.
        stale = _compute_stale_push(eff, spoke_counts)
        if not stale:
            # Spoke is current — clear any prior stall counter.
            _reconcile_stall.pop(tenant_id, None)
            return False
        # Consecutive stalled ticks so far.
        prev_stall = _reconcile_stall.get(tenant_id, 0)
        # Log the stale set once when a stall starts; while it persists the
        # throttled STILL-stale warning below carries the signal.
        logger.log(
            logging.INFO if prev_stall == 0 else logging.DEBUG,
            "reconcile-push [%s]: %d stale quota(s) — re-pushing: %s",
            tenant_id, len(stale),
            ", ".join(
                f"{s['key']} spoke={s['spoke_count']} hub={s['hub_count']}"
                f"{'(missing)' if s['missing'] else ''}" for s in stale))
        # After 2 consecutive stalled ticks, force a LIVE attempt (bypass the
        # drain-aware shortcut) so a spoke that's been queued-only — a stale
        # drain window or a mailbox delivery that never settled — gets a real
        # live request_response instead of re-queueing forever. The cs spoke
        # never reports draining:true itself, so an is_draining(cs spoke) on the
        # hub can only be a leftover 90s window from a prior live-push timeout;
        # force-live blows past it. (A genuinely-restarting spoke just times out
        # and re-queues — no worse than today.)
        force_live = prev_stall >= 2
        # Re-push the quotas.
        try:
            result = await _push_sim_quotas(tenant_id, force_live=force_live)
        except Exception as exc:  # noqa: BLE001
            logger.warning("reconcile-push [%s] re-push failed: %s",
                           tenant_id, exc)
            return False
        # Count reached, and whether it was only queued.
        pushed = int(result or 0)
        queued = bool(getattr(result, "queued", False))
        if pushed and not queued:
            # Landed live — the spoke adopted the new set this tick.
            _reconcile_stall.pop(tenant_id, None)
            logger.info("reconcile-push [%s]: re-push landed live on %d spoke(s)%s",
                        tenant_id, pushed, " (force_live)" if force_live else "")
            return True
        # Pushed 0 (no cs spoke connected/bound) OR only queued (drain shortcut /
        # unreachable — applies on reconnect, but if the spoke never reconnects-
        # stable the queued push never lands and the effective set stays stale).
        # Surface it: a perpetually-stale spoke used to be silent because the
        # re-push "succeeded" (queued counts as pushed). Count consecutive
        # stalled ticks and escalate so this can't hide "for a long time" again.
        # Count this stalled tick.
        n = prev_stall + 1
        _reconcile_stall[tenant_id] = n
        # Explain why it didn't land.
        if not pushed:
            reason = "no cs spoke connected/bound — push reached 0 spokes"
        else:
            reason = (f"push only queued (didn't land live): "
                      f"{getattr(result, 'message', '') or 'draining/unreachable'}")
        # Warn on the 3rd stalled tick, then about hourly (80 × 45s) — a tenant
        # with quotas but no cs spoke bound otherwise warned every tick forever.
        if n == 3 or (n > 3 and n % 80 == 0):
            logger.warning(
                "reconcile-push [%s]: STILL stale after %d re-push(es) — %s; "
                "the spoke's effective set isn't adopting the hub target. "
                "Check the spoke is connected and not stuck draining; the "
                "effective_sim_quotas push may be timing out the live ack.",
                tenant_id, n, reason)
        else:
            # No spoke bound can't change until one is bound — keep it out of
            # the INFO log (it was ~1,900 lines/day for an unbound tenant).
            logger.log(logging.INFO if pushed else logging.DEBUG,
                       "reconcile-push [%s]: %s (stall tick %d%s)",
                       tenant_id, reason, n, ", force_live" if force_live else "")
        return True

    async def _propose_unchecked_known_goods(tid, known_good, now, changed=False):
        """Queue a global learned-value proposal for each of ``tid``'s known-good
        snapshots not yet checked for one, then save ``known_good`` when any
        was marked or ``changed`` says the caller changed it.

        A new snapshot has no proposal_checked mark, and nor does one saved
        while the queue write was broken (Aug 6 until this fix), whose proposal
        was lost. Each is proposed once, whatever its quota does now (learning
        off, not stable, disabled or deleted), as it would have been when it
        was saved; propose_global_learned drops one that approving would add
        nothing to. The proposal's floor is the one saved with the snapshot,
        so count and floor come from the same stable state. A snapshot saved
        before snapshots kept their floor has none: its floor is unknown, and
        the stable path gives it one when its quota is next stable. The mark
        goes on a copy, never on the stored record, and is saved after the
        proposal is queued: if the queue write fails, the next pass proposes
        again."""
        # Mark each unchecked snapshot with a usable count, and build its proposal.
        proposals = {}
        for ak, kg in list(known_good.items()):
            if not isinstance(kg, dict) or kg.get("proposal_checked"):
                continue
            try:
                count = int(kg["count"])
            except (KeyError, TypeError, ValueError):
                continue
            # The floor saved with the count; none, or one that doesn't parse,
            # is unknown.
            try:
                floor = int(kg["floor"])
            except (KeyError, TypeError, ValueError):
                floor = None
            known_good[ak] = dict(kg, proposal_checked=True)
            proposals[ak] = {"count": count, "floor": floor,
                             "knobs": kg.get("knobs") or {},
                             "time_to_stable_s": kg.get("time_to_stable_s"),
                             "source_tenant": tid, "proposed_at": now}
        # Queue the proposals, then save the known-goods that mark them.
        if proposals:
            await store.propose_global_learned(proposals)
        if proposals or changed:
            await store.set_known_good(tid, known_good)

    async def _run_adaptive_controller() -> None:
        """One controller pass over every tenant's adaptive quotas — advance the
        target and re-push when it moves. Small (per-quota state).

        For each alert, ``applied_op`` = max(this tenant's learning-ON stable
        rows' learned_op, the global published value). Learning-ON rows run the
        full thermostat (the lab); learning-OFF rows are up-only consumers that
        seed/lift from ``applied_op``. Only learning-ON rows down-ratchet — a
        consumer never risks stopping its alert."""
        # Local imports: only needed here.
        import time as _t
        from .sim_quota import normalize_quota, _alert_key
        # Current time and global learned values (empty on error).
        now = _t.time()
        try:
            global_lv = await store.get_global_learned_values()
        except Exception:  # noqa: BLE001
            global_lv = {}
        # Process each tenant; one tenant's failure doesn't stop the others.
        for tid in _all_tenant_ids():
            try:
                # The tenant's three site configs.
                csc = await store.get_central_sites_config(tid) or {}
                msc = await store.get_mist_sites_config(tid) or {}
                opc = await store.get_central_on_prem_sites_config(tid) or {}
                # (A) Reconcile-pass each 45s tick: re-push effective quotas when
                # the spoke's effective set is missing/mismatched vs the hub's,
                # regardless of adaptive state. The adaptive push below only fires
                # on state change, so a stable-but-stale spoke (missed a push while
                # online) would never self-heal. Runs for EVERY tenant — including
                # non-adaptive fixed-count quotas (WPA/Max-Assoc) the `if not
                # adaptive: continue` below would otherwise skip. When this tick
                # ALSO moves adaptive state, both pushes fire: this one carries
                # the pre-step effective set, the `if changed:` push carries the
                # post-step target — the second wins, which is correct.
                await _reconcile_push_tenant(tid)
                # Resolve the tenant's site-alias groups ONCE for the whole sweep,
                # per source (Central + Mist site configs each contribute their own
                # mappings). _alert_firing picks the matching source's groups.
                alias_groups = {"central": _alias_groups_from_csc(csc),
                                "mist": _alias_groups_from_csc(msc),
                                "central_on_prem": _alias_groups_from_csc(opc)}
                # Union Central (Central: rows) + Mist (Mist: rows) + Central On-Prem
                # (Central On-Prem: rows) quota rows; prefixed alert_ids keep them
                # distinct adaptive/dedup keys per source.
                all_q = ([normalize_quota(r) for r in (csc.get("sim_quotas") or [])]
                         + [normalize_quota(r) for r in (msc.get("sim_quotas") or [])]
                         + [normalize_quota(r) for r in (opc.get("sim_quotas") or [])])
                # Enabled quotas in adaptive mode.
                adaptive = [q for q in all_q if q.get("enabled") and _adaptive_is_on(q)]
                # DIAG: does the controller even reach _alert_firing for this tenant?
                # total_quotas>0 but adaptive=0 = quotas aren't adaptive (min==max /
                # disabled) → no firing eval → an "underfilled" row is a fixed-count
                # pool-fill issue, not a firing issue.
                logger.debug("adaptive-controller diag [%s]: total_quotas=%d adaptive=%d %s",
                            tid, len(all_q), len(adaptive),
                            [f"{q.get('alert_id')}@{q.get('site')} min={q.get('min')} "
                             f"max={q.get('max')} learn={q.get('learning')}" for q in adaptive])
                # Nothing adaptive for this tenant; the known-goods it saved
                # earlier are still checked for a proposal.
                if not adaptive:
                    await _propose_unchecked_known_goods(
                        tid, await store.get_known_good(tid), now)
                    continue
                # Only fetched when there's adaptive work this tenant this tick
                # — an extra CS_GET_SIM_QUOTA_STATE round-trip skipped for every
                # tenant with no adaptive/learning quotas at all.
                producing_counts = await _spoke_producing_counts(tid)
                state = await store.get_adaptive_state(tid)
                # applied_op / applied_floor per alert = max(own learning-ON
                # stable value, global published value).
                # Collect the best learned op and floor per alert from stable learning rows.
                applied_op: dict = {}
                applied_floor: dict = {}
                for q in adaptive:
                    if not q.get("learning"):
                        continue
                    # This quota's controller state.
                    st = state.get(_adaptive_key(q)) or {}
                    if st.get("phase") == "stable" and st.get("learned_op") is not None:
                        # Keep the highest learned op per alert.
                        ak = _alert_key(q)
                        val = int(st["learned_op"])
                        if ak not in applied_op or val > applied_op[ak]:
                            applied_op[ak] = val
                        # Keep the highest learned floor per alert.
                        if st.get("floor") is not None:
                            valf = int(st["floor"])
                            if ak not in applied_floor or valf > applied_floor[ak]:
                                applied_floor[ak] = valf
                # Raise each alert's op and floor to the global published values if those are
                # higher.
                for ak, gv in (global_lv or {}).items():
                    if not isinstance(gv, dict):
                        continue
                    # Global op, if it parses as an int.
                    gop = gv.get("op")
                    if gop is not None:
                        try:
                            gval = int(gop)
                        except (TypeError, ValueError):
                            gval = None
                        if gval is not None and (ak not in applied_op or gval > applied_op[ak]):
                            applied_op[ak] = gval
                    # Global floor, if it parses as an int.
                    gfloor = gv.get("floor")
                    if gfloor is not None:
                        try:
                            gfval = int(gfloor)
                        except (TypeError, ValueError):
                            gfval = None
                        if gfval is not None and (ak not in applied_floor or gfval > applied_floor[ak]):
                            applied_floor[ak] = gfval
                # Change flags and the set of keys still in use.
                changed = False
                live = set()
                # Known-good capture: the learned simulation.conf knobs live in
                # the knob-learner state (same _adaptive_key). The per-alert
                # known-good snapshot is read once per sweep and written back if
                # it changes; proposals for the global pending-approval queue
                # are merged in at the end, so an approve or reject made during
                # the sweep is kept.
                knob_state = await store.get_knob_learn_state(tid)
                known_good = await store.get_known_good(tid)
                # Track whether the known-good snapshot changed, and the best
                # candidate snapshot per alert this pass.
                kg_changed = False
                best_kg: dict = {}
                # Step each adaptive quota's controller.
                for q in adaptive:
                    # Mark the key live and read the alert's firing state.
                    k = _adaptive_key(q); live.add(k)
                    firing = await _alert_firing(tid, q, alias_groups)
                    # Advance the state from a copy of the old state.
                    before = dict(state.get(k) or {})
                    after = _adaptive_step(before, q, firing, now,
                                            applied_op.get(_alert_key(q)),
                                            applied_floor.get(_alert_key(q)),
                                            producing_counts.get(sim_quota.quota_dedup_key(q)))
                    # Record any change.
                    if after != before:
                        state[k] = after; changed = True
                    # A learning-ON quota that is stable is a known-good candidate
                    # — count + the knobs it took + how long. The snapshot is
                    # per ALERT (shared across sites), so only the best
                    # candidate per alert is compared and saved, after the loop.
                    if (q.get("learning") and after.get("phase") == "stable"
                            and after.get("learned_op") is not None):
                        # Knob values the learner found for this quota.
                        _knobs = (knob_state.get(k) or {}).get("values") or {}
                        kg = sim_quota.known_good_from_state(q, after, _knobs)
                        if kg:
                            # The snapshot keeps the floor learned with its count,
                            # so its proposal has it even when the quota is no
                            # longer stable (the shared builder records none).
                            kg["floor"] = after.get("floor")
                            # A Reset-to-known-good seeds the floor from the
                            # count and leaves stable_since unset until the
                            # controller next learns one, so only a floor with
                            # stable_since set counts as learned.
                            learned = kg["floor"] is not None and bool(after.get("stable_since"))
                            # Rank: the higher count, then a learned floor, then
                            # the higher floor; the site name breaks a tie, so
                            # the pick doesn't depend on the order of the rows.
                            rank = (kg["count"], learned,
                                    -1 if kg["floor"] is None else int(kg["floor"]),
                                    str(kg.get("site") or ""))
                            ak = _alert_key(q)
                            if ak not in best_kg or rank > best_kg[ak][0]:
                                best_kg[ak] = (rank, kg, learned)
                # Save each alert's best snapshot when it differs from the saved
                # one; each saved snapshot is proposed to the global pending
                # queue once, at the end of the pass (admin still has to
                # approve before it seeds every tenant). Compared one row at a
                # time, sites that share an alert would replace each other's
                # snapshot on every pass, and each replacement is proposed again.
                for ak, (_rank, kg, learned) in best_kg.items():
                    # A saved snapshot that is not a dict or has a count that
                    # doesn't parse counts as different, so the new snapshot
                    # replaces it instead of the error ending this tenant's pass
                    # (and its proposals) every time.
                    prev = known_good.get(ak)
                    prev = prev if isinstance(prev, dict) else {}
                    try:
                        same_count = int(kg["count"]) == int(prev.get("count", 0))
                    except (TypeError, ValueError):
                        same_count = False
                    # One saved with no floor (as every snapshot was before they
                    # kept one) is replaced by this one when the controller
                    # learned its floor, and so proposed again with it. A
                    # candidate with no learned floor never replaces for its
                    # floor, so it can't re-propose each pass.
                    gains_floor = learned and prev.get("floor") is None
                    if (not same_count or gains_floor
                            or (kg.get("knobs") or {}) != (prev.get("knobs") or {})):
                        # Save the new snapshot (unchecked, so it is proposed).
                        known_good[ak] = kg
                        kg_changed = True
                # (C) Max-ceiling alert: a quota that ramped its target to `max`
                # and STILL isn't firing — AND actually filled to that max from the
                # online pool — means the alert should have fired before we hit the
                # ceiling; that's a separate problem worth telling the operator
                # about ("hit max, alert should have fired"). Edge-triggered via
                # alert_engine: one email on entry, one on recovery, silent while
                # in-range. Only fetch the spoke ledger to confirm "actually filled"
                # (matching the WebUI's honest at-max test, assigned >= max) when
                # some quota is parked at max — the common case costs nothing.
                try:
                    # Keys parked at max, and the clients filled per quota.
                    _atmax = {kk for kk in live if (state.get(kk) or {}).get("phase") == "at_max"}
                    _filled: dict = {}
                    # Default so `_confirmable` below has something to read when
                    # nothing is at_max (the common case — most sweeps skip the
                    # fetch entirely). Previously only assigned inside `if
                    # _atmax:`, so an empty _atmax raised "cannot access local
                    # variable '_res'" on EVERY such sweep — caught by the outer
                    # except, which silently skipped the whole evaluate() loop
                    # below, including the recovery edge-trigger for an alert
                    # that had previously fired and was no longer maxed.
                    _res = []
                    if _atmax:
                        try:
                            # Fetch the spoke ledgers (only when something is at max).
                            _res = await _cs_forward_all(tid, "CS_GET_SIM_QUOTA_STATE", {}, timeout=10.0)
                        except Exception:  # noqa: BLE001
                            _res = []
                        # Union each ledger key's clients across spokes.
                        for _sid, _d in (_res or []):
                            if not isinstance(_d, dict):
                                continue
                            for _lk, _e in (_d.get("ledger") or {}).items():
                                _filled.setdefault(_lk, set()).update(_e.get("clients") or [])
                    # If a quota is at max but the spoke ledger was unreachable, we
                    # can't confirm "actually filled" — skip this sweep rather than
                    # emit a false recovery (the alert re-evaluates next tick).
                    _confirmable = bool(_res) or not _atmax
                    # Evaluate the max-ceiling alert per quota (only when the result is
                    # confirmable).
                    for q in (adaptive if _confirmable else []):
                        # Phase, ceiling and filled count.
                        _ph = (state.get(_adaptive_key(q)) or {}).get("phase")
                        _mx = int(q.get("max") or 0)
                        _have = len(_filled.get(sim_quota.quota_dedup_key(q), ()))
                        _maxed = (_ph == "at_max" and _mx > 0 and _have >= _mx)
                        # Alert item label and detail text.
                        _item = f"{q.get('alert_id') or q.get('sim_id') or 'quota'} @ {q.get('site') or 'all sites'}"
                        _detail = (f"Filled to max ({_mx}) clients but the monitored alert still "
                                   f"isn't firing — it should have fired below max. Check the "
                                   f"alert/threshold or investigate the underlying issue.") if _maxed else ""
                        # Edge-triggered alert: fires on entry, recovers on exit.
                        await hub.alert_engine.evaluate(
                            tid, "adaptive_quota_maxed", _item, is_bad=_maxed,
                            detail=_detail, severity="error" if _maxed else "")
                except Exception as exc:  # noqa: BLE001
                    logger.warning("adaptive max-alert (%s): %s", tid, exc)
                # Drop state for quotas that no longer exist.
                for k in list(state.keys()):
                    if k not in live:
                        state.pop(k, None); changed = True
                # Persist and re-push when the state moved.
                if changed:
                    await store.set_adaptive_state(tid, state)
                    await _push_sim_quotas(tid)
                # Queue a proposal for each known-good not checked yet, then
                # save the known-goods.
                await _propose_unchecked_known_goods(tid, known_good, now, kg_changed)
            except Exception as exc:  # noqa: BLE001
                logger.warning("adaptive controller (%s): %s", tid, exc)

    async def _adaptive_controller_loop() -> None:
        """Periodic adaptive-quota controller sweep. Started from main.py."""
        # Run a pass every 45s; a failure never kills the loop.
        while True:
            try:
                await _run_adaptive_controller()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — a sweep must not kill the loop
                logger.warning("adaptive controller loop: %s", exc)
            await asyncio.sleep(45)

    # Expose the loop so the Hub's startup can schedule it (a running event loop
    # isn't guaranteed at route-registration time), and one pass as a test seam.
    try:
        hub._adaptive_controller_loop = _adaptive_controller_loop
        hub._run_adaptive_controller = _run_adaptive_controller
    except Exception:  # noqa: BLE001
        pass

    async def _reconcile_push_loop() -> None:
        """Periodic backstop (B): re-push effective sim quotas for any tenant
        whose spoke-side effective set has drifted from the hub's. Decoupled
        from the adaptive controller so it still self-heals a stable-but-stale
        spoke even when the 45s controller's per-tenant try/except skips a
        tenant or the controller loop itself is stalled. 15-min cadence — the
        45s controller also runs a reconcile pass each tick (A); this is the
        safety net, not the primary path. Started from main.py."""
        # Reconcile every tenant every 15 minutes; a failure never kills the loop.
        while True:
            try:
                for tid in _all_tenant_ids():
                    await _reconcile_push_tenant(tid)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — a sweep must not kill the loop
                logger.warning("reconcile-push loop: %s", exc)
            await asyncio.sleep(900)

    # Expose the backstop loop for startup scheduling.
    try:
        hub._reconcile_push_loop = _reconcile_push_loop
    except Exception:  # noqa: BLE001
        pass

    # Expose the per-tenant actuator alongside the loop — gives the Hub a
    # callable seam (and a unit-test hook) without reaching into the closure.
    try:
        hub._reconcile_push_tenant = _reconcile_push_tenant
        # Source-aware (Phase 4) seams for unit tests: the effective-quota union
        # (Central + Mist rows) and the source-aware firing check.
        hub._effective_sim_quotas = _effective_sim_quotas
        hub._alert_firing = _alert_firing
    except Exception:  # noqa: BLE001
        pass

    # ── config-value learner (knob-floor search over simulation.conf knobs) ──
    # A SECOND control axis, orthogonal to the count controller above. Where the
    # adaptive controller tunes how MANY clients run a sim, this tunes how HARD
    # each one hits — the sim's [simulation] intensity knobs (SIM_KNOBS) — by a
    # coordinate-descent search that ratchets one knob at a time DOWN to the
    # floor that still fires the alert. State lives in a separate store key
    # (knob_learn_state) so the two never clobber each other, and is keyed by the
    # same alert_type:alert_id:site (`_adaptive_key`). Reuses `_alert_firing`.
    # The pure floor-search step lives in sim_quota.knob_step (shared with the cs
    # twin + unit-tested); the sweep below drives it with the live firing signal.

    async def _knob_overrides_for_tenant(tenant_id: str) -> dict:
        """The tenant-wide ``[simulation]`` knob values to deliver to this
        tenant's clients. Two sources, merged:

        * LAB rows (``learning`` ON, a sim with declared knobs): the per-knob MIN
          across this tenant's own live ``knob_learn_state`` (most conservative
          floor when several lab quotas tune the same global knob) — the lab's
          in-flight tuned values.
        * CONSUMER rows (``learning`` OFF, Adaptive, a sim with declared knobs):
          the APPROVED ``global_learned_values[alert].knobs`` published by a lab
          (the production consumer runs the lab's tuned config, not the base
          simulation.conf defaults). A pure-consumer tenant (no own lab) still
          gets the approved knobs this way.

        Empty when nothing applies. NOTE: the override is spoke-WIDE (one value
        per knob key), not per-site — the spoke overlays it onto every client's
        ``[simulation]`` section."""
        # Local import: quota and knob helpers.
        from .sim_quota import normalize_quota, knobs_for_sim, adaptive_is_on, _alert_key, _learned_knob_floor
        # Load the tenant's quotas and split them into lab and consumer rows.
        try:
            csc = await store.get_central_sites_config(tenant_id) or {}
            quotas = [normalize_quota(r) for r in (csc.get("sim_quotas") or [])]
            labs = [q for q in quotas
                    if q.get("enabled") and q.get("learning") and knobs_for_sim(q.get("sim_id"))]
            consumers = [q for q in quotas
                         if q.get("enabled") and not q.get("learning")
                         and adaptive_is_on(q) and knobs_for_sim(q.get("sim_id"))]
            # Nothing to deliver.
            if not labs and not consumers:
                return {}
            # Knob learner state and global learned values.
            state = await store.get_knob_learn_state(tenant_id)
            global_lv = await store.get_global_learned_values()
        except Exception:  # noqa: BLE001
            return {}
        # Knob key -> value to deliver.
        out: dict = {}

        def _ints(vals: dict) -> dict:
            """Return only the entries whose values parse as ints, converted to int."""
            # Keep the values that parse as ints.
            o = {}
            for kk, vv in vals.items():
                try:
                    o[kk] = int(vv)
                except (TypeError, ValueError):
                    continue
            # Return the ints.
            return o

        # (1) CONSUMER rows: the approved lab's tuned knobs (production runs the
        # lab's config, not the base simulation.conf defaults). A pure-consumer
        # tenant gets its knobs entirely from here.
        #
        # BEHAVIOR CHANGE: a consumer no longer runs the BARE learned value — it
        # gets learned + 20% (capped at double), via _learned_knob_floor, unless
        # the row's inherit_learned_knobs is explicitly OFF, in which case the
        # operator's own knob_overrides value wins for the keys they set (shown
        # in red in the WebUI editor as the override signal), and any other
        # declared knob for the sim still falls back to the computed floor —
        # turning inherit off is a per-knob opt-out, not an all-or-nothing one.
        for q in consumers:
            # The approved learned knobs for this alert, and any operator overrides.
            gv = global_lv.get(_alert_key(q)) or {}
            learned_knobs = _ints(gv.get("knobs") or {})
            inherit = q.get("inherit_learned_knobs", True)
            overrides = _ints(q.get("knob_overrides") or {}) if not inherit else {}
            # Overrides win; otherwise deliver the computed floor.
            for kk, vv in learned_knobs.items():
                if kk in overrides:
                    out[kk] = overrides[kk]
                    continue
                floored = _learned_knob_floor(vv)
                out[kk] = floored if floored is not None else vv
            # An override for a knob key the lab hasn't published a learned
            # value for yet still applies as-is — the operator's explicit
            # number wins even with nothing to compute a floor against.
            for kk, vv in overrides.items():
                if kk not in learned_knobs:
                    out[kk] = vv
        # (2) LAB rows: the lab's OWN live tuned values WIN for the keys it's
        # actively testing (more current than the approved snapshot), MIN across
        # this tenant's lab quotas for the same key. Approved knobs fill the rest
        # (keys no lab is currently tuning).
        # Lab rows: take the minimum live tuned value per knob key.
        lab_vals: dict = {}
        for q in labs:
            vals = _ints((state.get(_adaptive_key(q)) or {}).get("values") or {})
            for kk, iv in vals.items():
                lab_vals[kk] = iv if kk not in lab_vals else min(lab_vals[kk], iv)
        # Lab values win over consumer values; return the merged map.
        out.update(lab_vals)
        return out

    async def _run_knob_learner() -> None:
        """One learner pass over every tenant's ``learning`` (lab) quotas that have
        declared knobs — advance the floor search and re-push the delivered knob
        values when they move. Learning folds knob-tuning: a lab tunes both client
        count (the adaptive controller) and the sim's [simulation] knobs (here)."""
        # Local imports: only needed here.
        import time as _t
        from .sim_quota import normalize_quota, knobs_for_sim, knob_step
        # Current time.
        now = _t.time()
        # Process each tenant; one tenant's failure doesn't stop the others.
        for tid in _all_tenant_ids():
            try:
                # The tenant's three site configs.
                csc = await store.get_central_sites_config(tid) or {}
                msc = await store.get_mist_sites_config(tid) or {}
                opc = await store.get_central_on_prem_sites_config(tid) or {}
                # Union Central + Mist + Central On-Prem learning (lab) rows with
                # declared knobs (prefixed alert_ids → distinct knob-learner state
                # keys, independent floor search per source).
                learn = ([q for q in (normalize_quota(r) for r in (csc.get("sim_quotas") or []))
                          if q.get("enabled") and q.get("learning") and knobs_for_sim(q.get("sim_id"))]
                         + [q for q in (normalize_quota(r) for r in (msc.get("sim_quotas") or []))
                            if q.get("enabled") and q.get("learning") and knobs_for_sim(q.get("sim_id"))]
                         + [q for q in (normalize_quota(r) for r in (opc.get("sim_quotas") or []))
                            if q.get("enabled") and q.get("learning") and knobs_for_sim(q.get("sim_id"))])
                # No lab rows to tune.
                if not learn:
                    continue
                # Site-alias groups resolved ONCE for the sweep, per source.
                alias_groups = {"central": _alias_groups_from_csc(csc),
                                "mist": _alias_groups_from_csc(msc),
                                "central_on_prem": _alias_groups_from_csc(opc)}
                # Learner state and change tracking.
                state = await store.get_knob_learn_state(tid)
                changed = False
                live = set()
                # Step each lab quota's knob search.
                for q in learn:
                    # Mark the key live and read the alert's firing state.
                    k = _adaptive_key(q); live.add(k)
                    firing = await _alert_firing(tid, q, alias_groups)
                    # Advance the floor search.
                    before = dict(state.get(k) or {})
                    after = knob_step(before, knobs_for_sim(q.get("sim_id")), firing, now)
                    # Record any change.
                    if after != before:
                        state[k] = after; changed = True
                # Drop state for quotas that no longer exist.
                for k in list(state.keys()):
                    if k not in live:
                        state.pop(k, None); changed = True
                # Persist and re-push when values moved.
                if changed:
                    await store.set_knob_learn_state(tid, state)
                    await _push_sim_quotas(tid)
            except Exception as exc:  # noqa: BLE001
                logger.warning("knob learner (%s): %s", tid, exc)

    async def _knob_learner_loop() -> None:
        """Periodic knob-floor learner sweep. Started from main.py."""
        # Run a pass every 45s; a failure never kills the loop.
        while True:
            try:
                await _run_knob_learner()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — a sweep must not kill the loop
                logger.warning("knob learner loop: %s", exc)
            await asyncio.sleep(45)

    # Expose the loop for startup scheduling.
    try:
        hub._knob_learner_loop = _knob_learner_loop
        # Knob-push seam (Phase 2): the sim_knob_overrides a tenant's clients get —
        # consumer (Adaptive) rows fold in the approved global learned knobs; lab
        # (Learning) rows overlay their own live tuned values. Unit-test hook.
        hub._knob_overrides_for_tenant = _knob_overrides_for_tenant
    except Exception:  # noqa: BLE001
        pass

    async def _sim_shareable(tenant_id: str = "") -> dict:
        """The GLOBAL (all-tenant) per-simulation shareable/stackable overrides
        (authoritative — a sim set non-shareable can NEVER be stacked by any
        tenant's quota engine). Edited on Setup → Simulations → Sim Quotas and
        stored under the store's ``__global__`` key. The ``tenant_id`` arg is
        accepted (call sites pass it) but ignored — sharing is platform-wide."""
        # Global map (empty on error).
        try:
            return await store.get_sim_shareable_global()
        except Exception:  # noqa: BLE001
            return {}

    async def _sim_stacking(tenant_id: str = "") -> dict:
        """The GLOBAL sim-stacking knobs (sim_weights / stack_cap /
        stack_rotation_s) pushed to every spoke's SimQuotaEngine._reconcile_stacked.
        Platform-wide like ``_sim_shareable`` — ``tenant_id`` accepted but ignored."""
        # Global stacking knobs (empty on error).
        try:
            return {
                "sim_weights": await store.get_sim_weights_global(),
                "stack_cap": await store.get_stack_cap_global(),
                "stack_rotation_s": await store.get_stack_rotation_s_global(),
                "harvest_cooldown_s": await store.get_harvest_cooldown_s_global(),
            }
        except Exception:  # noqa: BLE001
            return {}

    async def _record_alert_insight_history(browse: dict, source: str = "central") -> None:
        """Upsert the alerts/insights from a browse result into the shared history.
        ``source`` is ``'central'`` / ``'mist'`` / ``'central_on_prem'`` — which
        product's browse this is (stamped on every item so the picker can prefix
        the id and the engine can fire it against the matching source). An
        unknown source falls back to ``central`` (legacy bare ids are Central).
        Best-effort: swallows everything so recording can never break a browse."""
        try:
            # Ignore anything that is not a browse dict.
            if not isinstance(browse, dict):
                return
            # Unknown sources default to Central.
            if source not in sim_quota.SOURCE_PREFIXES:
                source = "central"
            # Build one history item per named alert.
            items: list = []
            for a in (browse.get("alerts") or []):
                ident = str((a.get("name") or a.get("category") or "")).strip()
                if ident:
                    items.append({"type": "alert", "id": ident, "name": a.get("name") or ident,
                                  "site": a.get("site") or "", "source": source,
                                  # Rich browse objects carry these; the poller path
                                  # doesn't. Recorded to enrich the global catalog.
                                  "category": a.get("category") or "",
                                  "severity": a.get("severity") or "",
                                  "device_type": a.get("device_type") or a.get("deviceType") or ""})
            # And one per named insight.
            for i in (browse.get("insights") or []):
                ident = str((i.get("name") or i.get("category") or "")).strip()
                if ident:
                    items.append({"type": "insight", "id": ident, "name": i.get("name") or ident,
                                  "site": i.get("site") or "", "source": source,
                                  "category": i.get("category") or "",
                                  "severity": i.get("severity") or "",
                                  "device_type": i.get("device_type") or i.get("deviceType") or ""})
            # Save them all.
            if items:
                await store.record_alert_insight_seen(items)
        except Exception:  # noqa: BLE001
            pass

    async def _alert_insight_catalog() -> tuple[list, list]:
        """The shared alert/insight history split into (alerts, insights), each a
        list of {id, name, site, source} sorted by display name — the option
        source for every Sim-Quota "Alert / Insight ID" picker (tenant + system
        defaults). The ``id`` is PREFIXED with the product (``Central:`` /
        ``Mist:``) so a Central alert and a Mist alert with the same bare name
        are distinct picker options and the engine can route a row to its source;
        the stored id stays BARE (dashboard / reports / firing compare bare)."""
        # Load the history (empty on error).
        try:
            hist = await store.get_alert_insight_history()
        except Exception:  # noqa: BLE001
            hist = []
        def _sort(rows):
            """Return rows as sorted picker options with source-prefixed ids."""
            # Prefixed id, display name, site and source; sorted by name.
            return sorted(
                [{"id": prefixed_alert_id(h.get("source") or "central", h.get("id")),
                  "name": h.get("name") or h.get("id"),
                  "site": h.get("site") or "",
                  "source": h.get("source") or "central"}
                 for h in rows if h.get("id")],
                key=lambda r: str(r.get("name") or r.get("id") or "").lower(),
            )
        # Split into alerts and insights.
        alerts = _sort([h for h in hist if h.get("type") == "alert"])
        insights = _sort([h for h in hist if h.get("type") == "insight"])
        return alerts, insights

    async def _sim_na(tenant_id: str = "") -> dict:
        """The GLOBAL per-simulation N/A (does-not-apply) UI hide map — used only
        to hide sims from the Setup → Simulations Sharing tile. Stored under the
        store's ``__global__`` key. ``tenant_id`` accepted but ignored."""
        # Global map (empty on error).
        try:
            return await store.get_sim_na_global()
        except Exception:  # noqa: BLE001
            return {}

    async def _pool_config(tenant_id: str) -> dict:
        """The tenant's pool / SSID config, pulled from central_sites_config and
        flattened into the CS_CONFIG_UPDATE keys the spoke applies (see
        docs/simulation-pool-and-quota-design.md). Missing keys are omitted so a
        tenant that hasn't configured pools pushes nothing extra."""
        # Tenant's Central site config (empty on error).
        try:
            csc = await store.get_central_sites_config(tenant_id) or {}
        except Exception:  # noqa: BLE001
            csc = {}
        # Copy each pool/SSID key only if it has the expected type.
        out: dict = {}
        if isinstance(csc.get("site_source"), str):
            out["site_source"] = csc["site_source"]
        if isinstance(csc.get("randomizable_sims"), list):
            out["randomizable_sims"] = csc["randomizable_sims"]
        if isinstance(csc.get("random_pool"), dict):
            out["random_pool"] = csc["random_pool"]
        if isinstance(csc.get("ssid_matrix"), list):
            out["ssid_matrix"] = csc["ssid_matrix"]
        if isinstance(csc.get("ssid_placement"), dict):
            out["ssid_placement"] = csc["ssid_placement"]
        if isinstance(csc.get("ssid_weights"), list):
            out["ssid_weights"] = csc["ssid_weights"]
        # Ambient distribution (HUB mode): ambient_pct is the LEVEL (% of fleet
        # ambient-active); ambient_control=on adds relative per-sim weights
        # (ambient_weights) that split the active clients and per-site load weights
        # (ambient_site_weights) that scale a site's level.
        # Clamp the ambient level to 0-100.
        if csc.get("ambient_pct") is not None:
            try:
                out["ambient_pct"] = max(0, min(100, int(csc["ambient_pct"])))
            except (TypeError, ValueError):
                pass
        # Ambient on/off and per-sim weights.
        if csc.get("ambient_control") is not None:
            out["ambient_control"] = bool(csc.get("ambient_control"))
        if isinstance(csc.get("ambient_weights"), dict):
            out["ambient_weights"] = csc["ambient_weights"]
        # Per-site load weight (relative, default 1) — folded into the served
        # ambient level on the spoke so a site weighted 3 gets 3x the load of one
        # weighted 1.
        if isinstance(csc.get("ambient_site_weights"), dict):
            out["ambient_site_weights"] = csc["ambient_site_weights"]
        # ignored_hostnames lives in the Hub Config card (tenant hub_config), but
        # the spoke's _apply_hub_config drops that copy — ride it on the pool push
        # (always applied) so the quota engine's exclude list reaches the spoke
        # regardless of the hub-source-of-truth toggle.
        try:
            hc = await store.get_hub_config(tenant_id) or {}
            ih = hc.get("ignored_hostnames")
            if isinstance(ih, list) and ih:
                out["ignored_hostnames"] = ih
        except Exception:  # noqa: BLE001
            pass
        # Dongle-quarantine exclusion sims: a per-tenant csc ``qt_exclude_sims``
        # overrides the platform-wide default; the spoke's SimQuotaEngine reads
        # the resolved set from its central_sites_config (the engine defaults to
        # the locked set when neither is set, so this is purely an admin override).
        try:
            # Use the tenant's own list if it has one; otherwise the global default.
            t_qt = csc.get("qt_exclude_sims")
            if isinstance(t_qt, list):
                out["qt_exclude_sims"] = [str(s) for s in t_qt if str(s).strip()]
            else:
                g_qt = await store.get_qt_exclude_sims()
                if g_qt:
                    out["qt_exclude_sims"] = g_qt
        except Exception:  # noqa: BLE001
            pass
        # Quota tier priority: T1 (dedicated PCI radios) vs T2 (USB dongles).
        # T1s are the reliable clients, so they should run the issue-generating
        # quota sims; T2s carry the background noise and fill quotas only when
        # the T1s run out. This sets the default tier for quotas that do not pin
        # one. It does NOT reserve a tier out of the ambient spread — every spare
        # client stays busy, and a quota preempts a background T1 when it needs
        # one. Absent → the spoke engine's 't1_first' default.
        tp = str(csc.get("tier_priority") or "").strip().lower()
        if tp in ("t1_first", "t2_first", "t1_only", "t2_only"):
            out["tier_priority"] = tp
        return out

    async def _push_sim_quotas(tenant_id: str, force_live: bool = False) -> int:
        """Push the tenant's effective sim quotas + per-sim shareable overrides +
        pool/SSID config to its cs spoke(s) as a CS_CONFIG_UPDATE the
        SimQuotaEngine reconciles against.

        ``force_live`` bypasses the drain-aware shortcut in ``_push_config`` so a
        spoke that's been queued-only (stale drain window / mailbox delivery that
        never settled) gets a real live attempt; used by the reconcile-push
        actuator after consecutive stalls. Default False preserves the existing
        drain-aware behavior for every other caller (Save buttons, adaptive
        state-change pushes, the hub seam)."""
        # Push quotas, sharing, knobs, stacking and pool config together.
        return await _push_config(tenant_id, {
            "effective_sim_quotas": await _effective_sim_quotas(tenant_id),
            "sim_shareable": await _sim_shareable(tenant_id),
            "sim_knob_overrides": await _knob_overrides_for_tenant(tenant_id),
            **await _sim_stacking(tenant_id),
            **await _pool_config(tenant_id),
        }, force_live=force_live)

    async def _push_sim_quotas_all_tenants() -> int:
        """Re-push effective sim quotas to every tenant after a global-defaults
        change (Setup → Simulations → Sim Quotas). Fanned out concurrently across
        tenants (per-spoke push inside is already concurrent); returns the total
        pushed. Any error propagates as before (gather re-raises)."""
        # Push to every tenant at the same time.
        counts = await asyncio.gather(
            *[_push_sim_quotas(tid) for tid in _all_tenant_ids()]
        )
        # Total spokes pushed.
        return sum(counts)

    # Expose the per-tenant push as a callable seam on the Hub (on-demand
    # re-push + a unit-test hook for the per-site apportionment in _push_config).
    try:
        hub._push_sim_quotas = _push_sim_quotas
    except Exception:  # noqa: BLE001
        pass

    # ── cs full-config sync (reconnect / CS_CONFIG_REQUEST / drift / backstop) ──
    # A cs spoke that was out of contact longer than the mailbox backlog window
    # (or restarted while the hub's reconnect push timed out) came back on stale
    # config: nothing re-delivered the ~20 per-route partial pushes it missed.
    # _cs_full_config assembles EVERY hub-owned key once; the spoke diffs a
    # full push per key (unchanged keys are no-ops, no side effects) and echoes
    # the push's config_hash in CS_TELEMETRY so the hub can detect drift.
    _CS_SYNC_INTERVAL_S = 300        # drift check cadence
    _CS_SYNC_BACKSTOP_S = 3600       # unconditional full push at least this often
    _CS_SYNC_DRIFT_GRACE_S = 120     # let telemetry catch up after a full push

    async def _cs_processing_modes(tenant_id: str) -> dict:
        """Resolved per-feature polling owner for the tenant's cs spokes. The
        spoke idles its Central / Central On-Prem / Mist poller for every
        "centralized" feature, because the hub's own poller owns it then."""
        # Stored modes, and the store class for its static predicates.
        modes = await store.get_processing_modes(tenant_id)
        S = SimulationsStore

        def _m(centralized: bool) -> str:
            """Return the mode name for a centralized flag."""
            # Map the flag to its name.
            return "centralized" if centralized else "distributed"
        # One mode per API feature.
        return {
            "central_api": _m(S.central_api_is_centralized(modes)),
            "central_on_prem_api": _m(S.central_on_prem_api_is_centralized(modes)),
            "mist_api": _m(S.mist_api_is_centralized(modes)),
        }

    async def _cs_full_config(tenant_id: str) -> dict:
        """Every hub-owned cs config key for the tenant (pre-_push_config: the
        effective USB/PCI lists, config_source, github_config and per-spoke
        quota apportionment are filled in there). Creds/sites/override text are
        included only when the hub actually holds them, so a hub with no data
        never wipes spoke-local state."""
        # Hub-owned override texts; include only the non-empty ones.
        p: dict = {}
        sim_ov = await store.get_sim_conf_content(tenant_id) or ""
        user_ov = await store.get_user_overrides_content(tenant_id) or ""
        if sim_ov:
            p["sim_conf_override"] = sim_ov
        if user_ov:
            p["user_conf_override"] = user_ov
        if sim_ov or user_ov:
            p["config_source"] = "hub"   # recomputed by _push_config
        try:
            # Relay timeouts from the global config.
            gc = hub.state.get_global_config() or {}
            for rk in ("agent_relay_timeout_long_s", "agent_relay_timeout_fast_s"):
                if gc.get(rk) is not None:
                    p[rk] = gc.get(rk)
        except Exception:  # noqa: BLE001
            pass
        # Hub-config keys, or just the non-empty USB/PCI lists when hub config is off.
        hc = await store.get_hub_config(tenant_id) or {}
        if hc.get("hub_config_enabled"):
            p.update(dict(hc.get("hub_config") or {}))
            # Placeholders: _push_config swaps in the effective (global+tenant) lists.
            for k in ("usb_vidpids", "usb_ignored_vidpids", "t1_pci_vidpids", "t3_pci_vidpids"):
                p[k] = "[]"
        else:
            # hub_config off: global approvals still reach the spoke (mirrors
            # push_cs_hub_config's USB-only branch), but only non-empty lists.
            for k, fn in (("usb_vidpids", _effective_usb_vidpids),
                          ("usb_ignored_vidpids", _effective_usb_ignored),
                          ("t1_pci_vidpids", _effective_t1_pci),
                          ("t3_pci_vidpids", _effective_t3_pci)):
                if await fn(tenant_id):
                    p[k] = "[]"
        # Credentials and site configs the hub holds (Central creds resolved).
        for key, getter in (("central_config", store.get_central_config),
                            ("central_sites_config", store.get_central_sites_config),
                            ("mist_config", store.get_mist_config),
                            ("mist_sites_config", store.get_mist_sites_config),
                            ("central_on_prem_config", store.get_central_on_prem_config),
                            ("central_on_prem_sites_config", store.get_central_on_prem_sites_config)):
            try:
                v = await getter(tenant_id)
                if key in ("central_config", "central_on_prem_config"):
                    v = await central_secrets.resolve(hub, v)
            except Exception:  # noqa: BLE001
                v = None
            # Include only non-empty dicts.
            if isinstance(v, dict) and v:
                p[key] = v
        # Polling ownership per feature.
        p["processing_modes"] = await _cs_processing_modes(tenant_id)
        # Quota / stacking / pool bundle — the same set _push_sim_quotas sends.
        p["effective_sim_quotas"] = await _effective_sim_quotas(tenant_id)
        p["sim_shareable"] = await _sim_shareable(tenant_id)
        p["sim_knob_overrides"] = await _knob_overrides_for_tenant(tenant_id)
        p.update(await _sim_stacking(tenant_id))
        p.update(await _pool_config(tenant_id))
        # Return the full payload.
        return p

    def _cs_tenant_of(spoke_id: str) -> Optional[str]:
        """Return the tenant a spoke is bound to, or None."""
        # None on lookup errors.
        try:
            return hub.state.get_spoke_tenant(spoke_id)
        except Exception:  # noqa: BLE001
            return None

    async def _cs_full_config_push(spoke_id: str, reason: str = "reconnect") -> int:
        """Full-config push to ONE spoke. Returns spokes reached (0 = the spoke
        isn't one of its tenant's connected cs spokes yet → caller falls back)."""
        # The spoke's tenant; unbound spokes are skipped.
        tenant_id = _cs_tenant_of(spoke_id)
        if not tenant_id:
            return 0
        # Pull GitHub config first if the hub has none yet.
        pull = getattr(hub, "_cs_github_pull_if_empty", None)
        if callable(pull):
            await pull(tenant_id)
        # Push the full config to this spoke only.
        res = await _push_config(tenant_id, await _cs_full_config(tenant_id),
                                 spoke_filter={spoke_id}, full=True)
        logger.info("cs full config push (%s) to %s (tenant %s): %s%s", reason,
                    spoke_id, tenant_id, int(res),
                    " queued" if getattr(res, "queued", False) else "")
        # Spokes reached.
        return int(res)

    async def _cs_expected_config_hash(spoke_id: str) -> str:
        """Return the config hash this spoke should report after a full push ("" if unknown)."""
        # The spoke's tenant; unbound means no hash.
        tenant_id = _cs_tenant_of(spoke_id)
        if not tenant_id:
            return ""
        # Compute without sending.
        hashes = await _push_config(tenant_id, await _cs_full_config(tenant_id),
                                    spoke_filter={spoke_id}, hash_only=True)
        # The single spoke's hash.
        return next(iter(hashes.values()), "") if hashes else ""

    async def _cs_config_sync_once(now: Optional[float] = None) -> int:
        """One drift/backstop pass. Only spokes whose telemetry carries
        ``cs_config_hash`` (they diff full pushes) are targeted; legacy spokes
        keep the reconnect push only. Returns spokes pushed."""
        # Default to now, and set up the per-spoke last-push timestamps.
        now = time.time() if now is None else now
        ts = getattr(hub, "_cs_full_push_ts", None)
        if ts is None:
            ts = {}
            hub._cs_full_push_ts = ts
        # Helpers: primary key, drain check, telemetry cache.
        pk = getattr(hub, "_primary_key", None) or (lambda s: s)
        is_draining = getattr(hub, "is_draining", None)
        cache = getattr(hub, "simulations_cache", {}) or {}
        pushed = 0
        # Check each tenant; one failure doesn't block the others.
        for tid in _all_tenant_ids():
            try:
                # Only spokes that report a config hash.
                sids = [s for s in (hub.get_client_sim_spokes(tid) or [])
                        if same_tenant(_cs_tenant_of(s), tid)
                        and "cs_config_hash" in (cache.get(s) or {})]
                if not sids:
                    continue
                # Build the payload and the expected hashes.
                payload = await _cs_full_config(tid)
                expected = await _push_config(tid, payload, spoke_filter=set(sids),
                                              hash_only=True)
                # Choose which spokes need a push.
                due = []
                for s in sids:
                    # Skip draining spokes.
                    if callable(is_draining) and is_draining(s):
                        continue
                    # Time since the last full push, and the reported hash.
                    since = now - ts.get(pk(s), 0.0)
                    reported = (cache.get(s) or {}).get("cs_config_hash") or ""
                    # Backstop: push unconditionally after an hour.
                    if since >= _CS_SYNC_BACKSTOP_S:
                        due.append(s)
                    # Drift: hash mismatch after the grace period.
                    elif since >= _CS_SYNC_DRIFT_GRACE_S and reported != expected.get(s):
                        logger.info("cs config drift on %s (tenant %s): spoke hash %s != hub %s",
                                    s, tid, reported[:12] or "<none>",
                                    str(expected.get(s) or "")[:12])
                        due.append(s)
                # Nothing due.
                if not due:
                    continue
                # Stamp, push, and count.
                for s in due:
                    ts[pk(s)] = now
                res = await _push_config(tid, payload, spoke_filter=set(due), full=True)
                pushed += int(res)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — one tenant never blocks the rest
                logger.warning("cs config sync for tenant %s failed: %s", tid, exc)
        # Total spokes pushed.
        return pushed

    async def _cs_config_sync_loop() -> None:
        """Background drift/backstop sync loop (5-minute cadence)."""
        # Wait for telemetry to settle before the first pass.
        await asyncio.sleep(_CS_SYNC_DRIFT_GRACE_S)
        # Run a pass every interval; a failure never kills the loop.
        while True:
            try:
                await _cs_config_sync_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning("cs config sync loop error: %s", exc)
            await asyncio.sleep(_CS_SYNC_INTERVAL_S)

    # Expose the sync functions on the hub for startup and tests.
    try:
        hub._cs_full_config = _cs_full_config
        hub._cs_full_config_push = _cs_full_config_push
        hub._cs_expected_config_hash = _cs_expected_config_hash
        hub._cs_config_sync_once = _cs_config_sync_once
        hub._cs_config_sync_loop = _cs_config_sync_loop
    except Exception:  # noqa: BLE001
        pass

    # ── aggregate reads (literal "aggregate" first segment) ────────────────
    @app.get("/sim/api/aggregate/dashboard")
    async def get_dashboard(tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's dashboard view."""
        # Built by the service from cached telemetry.
        return await service.get_dashboard_data(tenant_id)

    @app.get("/sim/api/aggregate/clients")
    async def get_clients(tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's clients view."""
        # Built by the service from cached telemetry.
        return await service.get_clients_data(tenant_id)

    @app.get("/sim/api/aggregate/simulations")
    async def get_simulations(tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's simulations view."""
        # Built by the service from cached telemetry.
        return await service.get_simulations_data(tenant_id)

    @app.get("/sim/api/aggregate/proxmox")
    async def get_proxmox(request: Request, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's Proxmox/VM-server view, with USB devices reclassified."""
        # Base view from the service.
        data = await service.get_proxmox_data(tenant_id)
        # Apply the effective USB certified/ignored sets (global + this tenant)
        # server-side so the tenant UI reflects admin/tenant decisions even
        # before the spoke re-filters its own telemetry: ignored devices are
        # hidden, certified devices no longer show as "to be certified", and each
        # certified device is tagged with its approval scope (global/local).
        # Merged ignored list, global certified types, and tenant certified types.
        ign = set(await _effective_usb_ignored(tenant_id))
        g_cert = {str(d.get("vidpid", "")).strip().lower(): str(d.get("type") or "wireless")
                  for d in await store.get_global_usb_vidpids() if d.get("vidpid")}
        hc = await store.get_hub_config(tenant_id)
        t_cert = {e["vidpid"]: str(e.get("type") or "wireless") for e in
                  _normalize_usb_vidpids((hc.get("hub_config") or {}).get("usb_vidpids"))}
        # Reclassify each host's USB devices.
        if ign or g_cert or t_cert:
            data["hosts"] = [_reclassify_host_usb(h, ign, g_cert, t_cert)
                             for h in (data.get("hosts") or [])]
        # Admin-only sidecar: where USB data lives in each cached cs spoke
        # payload, so a missing USB count can be diagnosed from the VM Server
        # page itself (no separate request). Keys + lengths only, never values.
        try:
            sess = session_user_fn(request)
            if is_admin_fn(sess):
                data["_usb_debug"] = [
                    {"spoke_id": sid, "online": hub._primary_key(sid) in getattr(hub, "active_connections", {}),
                     **_usb_structure_dump(raw)}
                    for sid, raw in service._spokes_for_tenant(tenant_id)
                ]
        except Exception:
            pass
        # Return the view.
        return data

    @app.get("/sim/api/aggregate/proxmox-debug")
    async def get_proxmox_debug(request: Request, tenant_id: str = Depends(get_tenant_id)):
        """Admin-only raw-structure dump of the cached CS_TELEMETRY payloads for
        the tenant's cs spokes, to localize a missing USB count in the VM Server
        Overview / USB tab. Returns keys + USB field locations/lengths only —
        NEVER values (a CS payload may carry Proxmox tokens in other frames)."""
        # Admin-only.
        _require_admin(request)
        # USB structure summary per spoke (keys and lengths only).
        return {
            "tenant_id": tenant_id,
            "spokes": [
                {"spoke_id": sid,
                 "online": hub._primary_key(sid) in getattr(hub, "active_connections", {}),
                 **_usb_structure_dump(raw)}
                for sid, raw in service._spokes_for_tenant(tenant_id)
            ],
        }

    @app.get("/sim/api/aggregate/central")
    async def get_central(tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's Central view."""
        # Built by the service from cached telemetry.
        return await service.get_central_data(tenant_id)

    @app.get("/sim/api/aggregate/central-health")
    async def get_central_health(request: Request, tenant_id: str = Depends(get_tenant_id)):
        """30-day per-check health history (green/yellow/red). Default: DAILY
        summaries for every check ({site:{check_id:[{d,o,w,e,n}]}}) — the strip.
        With ?site=&check= → that check's raw HOURLY buckets ([{h,o,w,e,n}]) for
        the on-hover breakdown. Merges the centralized hub-poller history with any
        DISTRIBUTED spoke's relayed daily summary (central_status.health); hourly for
        a distributed check is fetched on demand from the owning spoke (CS_GET_HEALTH)."""
        # Hub poller's health history, if available.
        poller = getattr(hub, "central_hub_poller", None)
        health = getattr(poller, "_health", None)
        # Optional site/check for the hourly breakdown.
        site = request.query_params.get("site")
        check = request.query_params.get("check")
        # Hourly breakdown for one check.
        if site and check:
            # Try the hub history first.
            hourly = health.hourly(tenant_id, site, check) if health else []
            if not hourly:  # distributed → ask the owning spoke
                try:
                    # Fall back to the owning spoke.
                    r = await _cs_forward(tenant_id, "CS_GET_HEALTH",
                                          {"site": site, "check": check}, timeout=10.0)
                    hourly = (r or {}).get("hourly") or []
                except Exception:  # noqa: BLE001 — no spoke / offline → empty
                    pass
            # Return the hourly buckets.
            return {"hourly": hourly}
        # Local import: daily-to-success helper.
        from .central_hub_poller import success_from_daily
        # Hub daily summaries and success stats.
        daily = dict(health.summary(tenant_id)) if health else {}
        success = dict(health.success_stats(tenant_id)) if health else {}
        # Merge relayed spoke health (distributed-mode tenants).
        # Add each spoke's relayed daily summaries.
        for _sid, data in service._spokes_for_tenant(tenant_id):
            sp = ((data or {}).get("central") or {}).get("health") or {}
            for site_name, checks in sp.items():
                daily.setdefault(site_name, {}).update(checks)
        # Success-% per check (ok / graded over 24h·7d·4w). Hub-poller history is
        # hourly-accurate; distributed checks (only in `daily`) fall back to their
        # daily buckets so every rendered check gets a score.
        # Fill any missing success stats from the daily buckets.
        for site_name, checks in daily.items():
            for cid, dlist in (checks or {}).items():
                if success.get(site_name, {}).get(cid) is None:
                    success.setdefault(site_name, {})[cid] = success_from_daily(dlist)
        # Return both.
        return {"daily": daily, "success": success}

    @app.get("/sim/api/aggregate/central-status")
    async def get_central_status(tenant_id: str = Depends(get_tenant_id)):
        """Return the Central status view, merged with the hub-owned Central config."""
        # Status from the service.
        data = await service.get_central_status_data(tenant_id)
        # Merge hub-owned central config (mode + cluster creds) from the store so
        # the Central tab's form populates.
        # Add the stored config (without mode) and its mode.
        cc = await store.get_central_config(tenant_id)
        data["hub_central_config"] = central_secrets.public_status_config(cc)
        if isinstance(cc, dict):
            if cc.get("mode"):
                data["mode"] = cc["mode"]
        # Return the merged view.
        return data

    @app.get("/sim/api/aggregate/central-browse")
    async def get_central_browse(tenant_id: str = Depends(get_tenant_id)):
        """FULL Central inventory (all sites / alerts / insights / clients),
        on-demand, for the Central → Sites/Alerts/Clients tabs — independent of
        site_mappings (which only scope the background Checks poller). Forwards
        CS_CENTRAL_BROWSE to the tenant's cs spoke (which holds the full Aruba
        client + caches). Returns an empty set + warning when the spoke is not
        connected (a centralized-only tenant has no spoke to browse from yet).

        Mode-aware, matching test-central / available-checks: in **centralized**
        processing mode the HUB holds the creds and runs browse_all itself (the
        spoke is a telemetry relay and has no Aruba client); in **distributed**
        mode it forwards CS_CENTRAL_BROWSE to the spoke. Without the centralized
        branch, a centralized tenant's creds validated (Test Central) but the
        Sites/Alerts/Clients tabs asked a credential-less spoke and got
        'Central not configured'."""
        # Polling mode for Central.
        modes = await store.get_processing_modes(tenant_id)
        if store.central_api_is_centralized(modes):  # unset defaults to centralized
            # Centralized: the hub browses with its own credentials.
            cc = await store.get_central_config(tenant_id)
            result = await browse_all_from_config(await central_secrets.resolve(hub, cc))
        else:
            # Distributed: ask the spoke; return an empty result if it is unavailable.
            try:
                result = await _cs_forward(tenant_id, "CS_CENTRAL_BROWSE", {}, timeout=30.0)
            except HTTPException as exc:
                return {"status": "ERROR", "sites": [], "alerts": [], "insights": [],
                        "clients": [], "devices_by_site": {}, "clients_by_site": {},
                        "warning": f"Central browse unavailable: {exc.detail}",
                        "fetched_at": time.time()}
        # Record every alert/insight name we just saw into the SHARED (all-tenant +
        # system-defaults) history so the Sim-Quota ID picker can offer it later,
        # even after it clears. Best-effort — never let it break the browse.
        await _record_alert_insight_history(result)
        # Return the browse result.
        return result

    @app.get("/sim/api/aggregate/api-server")
    async def get_api_server(tenant_id: str = Depends(get_tenant_id)):
        """Return the API-server view, adding each spoke's live repo status."""
        # Base view from the service.
        data = await service.get_api_server_data(tenant_id)
        # Enrich each spoke card with its LIVE repo/update status (branch +
        # served VERSION + key script versions) so Setup → Diagnostics shows,
        # from the UI, whether the spoke's checkout actually has the latest push
        # — the answer to "did my change reach the spoke?" without the CLI.
        try:
            # Ask each spoke for its repo status.
            repos = await _cs_forward_all(tenant_id, "CS_GET_REPO_STATUS", {}, timeout=10.0)
            # Map spoke id to repo status.
            by_sid = {sid: (r or {}).get("repo") for sid, r in (repos or [])
                      if isinstance(r, dict)}
            # Attach it to each spoke card.
            for sp in data.get("spokes", []):
                rp = by_sid.get(sp.get("spoke_id"))
                if rp:
                    sp.setdefault("api_server", {}).setdefault("health", {})["repo"] = rp
        except Exception:  # noqa: BLE001 — diagnostics enrich must never break the card
            logger.debug("api-server repo enrich failed", exc_info=True)
        # Return the view.
        return data

    # ── aggregate actions ──────────────────────────────────────────────────
    @app.post("/sim/api/aggregate/central")
    async def save_central(request: Request, tenant_id: str = Depends(get_tenant_id)):
        """Save the tenant's Central API config (SSRF-checked) and push it to the spokes."""
        _require_central_config_write(request, tenant_id)
        # Parse the body and fold the mode into the config.
        body = await request.json()
        mode = body.get("mode")
        hub_cc = body.get("hub_central_config") or {}
        cfg = dict(hub_cc)
        if mode:
            cfg["mode"] = mode
        existing = await store.get_central_config(tenant_id)
        try:
            cfg, cleared_secrets = central_secrets.merge_secret_updates(cfg, existing)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        # SSRF guard: ``cluster_url`` is the host the hub POSTs the Aruba
        # ``client_id``/``client_secret`` to (classic mode) and GETs monitoring
        # data from. A tenant full-write user can point the hub's
        # outbound HTTP at an internal host / cloud-metadata endpoint and have
        # the hub exfiltrate the stored Central creds there. Confine it to a
        # public HTTPS host, and DNS-resolve it to block rebinding to an
        # internal IP after the save. ``new_central`` mode uses a fixed HPE
        # token URL and ignores cluster_url, so only validate when present.
        cluster_url = (cfg.get("cluster_url") or "").strip()
        # Validate the cluster URL when present.
        if cluster_url:
            # Must be a public HTTPS URL.
            if not safe_external_url(cluster_url, require_https=True):
                raise HTTPException(
                    status_code=400,
                    detail="cluster_url must be a public https:// URL "
                           "(internal hosts, IP literals, and plain http are blocked).",
                )
            # And must resolve to an external address.
            host = urlsplit(cluster_url).hostname
            if host and not await asyncio.to_thread(host_resolves_external, host):
                raise HTTPException(
                    status_code=400,
                    detail="cluster_url resolves to an internal address — "
                           "DNS rebinding to a private/loopback host is blocked.",
                )
        # Optional SSO token URL for a cluster outside the public list. The hub
        # POSTs the client secret there, so it gets the same guard.
        await _check_token_url(cfg)
        # Central poll interval (seconds). Optional; coerce + floor at 60s here so
        # a bad value can't be stored (the poller also floors defensively).
        if "poll_interval_s" in cfg:
            # Clamp to at least 60s; invalid values become 300.
            try:
                cfg["poll_interval_s"] = max(60, int(cfg["poll_interval_s"] or 300))
            except (TypeError, ValueError):
                cfg["poll_interval_s"] = 300
        # Client-count CHECK thresholds (Dashboard Checks colouring, Setup →
        # Central API). Coerce + clamp so a bad value can't be stored; the pollers
        # (_cc_thresholds) also clamp defensively on read. error can't sit below
        # warn (red before amber). die_off_pct=0 disables the sustained-die-off rule.
        if isinstance(cfg.get("cc_thresholds"), dict):
            # Thresholds as provided.
            _t = cfg["cc_thresholds"]

            def _cnum(val, dflt, lo, hi):
                """Return val as a float clamped to [lo, hi], or dflt if it doesn't parse."""
                # Clamp; fall back to the default.
                try:
                    return max(lo, min(hi, float(val)))
                except (TypeError, ValueError):
                    return dflt

            # Warn and error percentages; error is never below warn.
            _warn = _cnum(_t.get("warn_pct"), 20.0, 0.0, 100.0)
            _err = _cnum(_t.get("error_pct"), 50.0, 0.0, 100.0)
            if _err < _warn:
                _err = _warn
            # Store the clamped thresholds.
            cfg["cc_thresholds"] = {
                "warn_pct": _warn,
                "error_pct": _err,
                "die_off_pct": _cnum(_t.get("die_off_pct"), 20.0, 0.0, 100.0),
                "min_peak": int(_cnum(_t.get("min_peak"), 5, 1, 1_000_000)),
            }
        # With a vault configured the secrets go there and only kv: references
        # are stored; spokes still get the real values.
        try:
            stored = await central_secrets.to_vault(hub, "central_config", tenant_id, cfg)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=502,
                                detail=f"Could not update the Central vault credentials: {exc}")
        # Save the stored form; resolve real values for the push.
        await store.set_central_config(tenant_id, stored)
        cfg = await central_secrets.resolve(hub, stored)
        # Push ``cfg`` (NOT ``hub_cc``): cfg carries ``mode`` on top of the
        # cluster creds, and the spoke's poller (_build_config) needs ``mode`` to
        # pick classic vs new_central. Pushing hub_cc dropped mode, so the spoke
        # defaulted to classic regardless of the operator's choice.
        push_config = {"central_config": cfg}
        if cleared_secrets:
            push_config["central_config_clear_secrets"] = cleared_secrets
        pushed = await _push_config(tenant_id, push_config)
        # Report the push result.
        return {"saved": True, "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    # ── Mist aggregate routes — mirror of Central (separate product) ──────────
    @app.get("/sim/api/aggregate/mist")
    async def get_mist(tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's Mist view."""
        # Built by the service from cached telemetry.
        return await service.get_mist_data(tenant_id)

    @app.get("/sim/api/aggregate/mist-health")
    async def get_mist_health(request: Request, tenant_id: str = Depends(get_tenant_id)):
        """30-day per-check health history for Mist checks (green/yellow/red).
        Mirror of /aggregate/central-health: DAILY summaries by default, raw
        HOURLY buckets with ?site=&check=. Merges the centralized MistHubPoller
        history (Phase 3) with any DISTRIBUTED spoke's relayed daily summary
        (mist_status.health); hourly for a distributed check is fetched on demand
        from the owning spoke (CS_GET_MIST_HEALTH)."""
        # Mist hub poller's health history, if available.
        poller = getattr(hub, "mist_hub_poller", None)
        health = getattr(poller, "_health", None)
        # Optional site/check for the hourly breakdown.
        site = request.query_params.get("site")
        check = request.query_params.get("check")
        # Hourly breakdown for one check.
        if site and check:
            # Try the hub history first.
            hourly = health.hourly(tenant_id, site, check) if health else []
            if not hourly:  # distributed → ask the owning spoke
                try:
                    # Fall back to the owning spoke.
                    r = await _cs_forward(tenant_id, "CS_GET_MIST_HEALTH",
                                          {"site": site, "check": check}, timeout=10.0)
                    hourly = (r or {}).get("hourly") or []
                except Exception:  # noqa: BLE001 — no spoke / offline → empty
                    pass
            # Return the hourly buckets.
            return {"hourly": hourly}
        # Local import: daily-to-success helper.
        from .central_hub_poller import success_from_daily
        # Hub daily summaries and success stats.
        daily = dict(health.summary(tenant_id)) if health else {}
        success = dict(health.success_stats(tenant_id)) if health else {}
        # Merge relayed spoke health (distributed-mode tenants).
        for _sid, data in service._spokes_for_tenant(tenant_id):
            sp = ((data or {}).get("mist") or {}).get("health") or {}
            for site_name, checks in sp.items():
                daily.setdefault(site_name, {}).update(checks)
        # Fill any missing success stats from the daily buckets.
        for site_name, checks in daily.items():
            for cid, dlist in (checks or {}).items():
                if success.get(site_name, {}).get(cid) is None:
                    success.setdefault(site_name, {})[cid] = success_from_daily(dlist)
        # Return both.
        return {"daily": daily, "success": success}

    @app.get("/sim/api/aggregate/mist-status")
    async def get_mist_status(tenant_id: str = Depends(get_tenant_id)):
        """Return the Mist status view, merged with the hub-owned Mist config."""
        # Status from the service.
        data = await service.get_mist_status_data(tenant_id)
        # Merge hub-owned mist config (token + org + host) from the store so the
        # Mist tab's form populates.
        mc = await store.get_mist_config(tenant_id)
        if isinstance(mc, dict):
            data["hub_mist_config"] = mc
        # Return the merged view.
        return data

    @app.get("/sim/api/aggregate/mist-browse")
    async def get_mist_browse(tenant_id: str = Depends(get_tenant_id)):
        """FULL Mist inventory (all sites / alerts / insights / clients), on-demand,
        for the Mist → Sites/Alerts/Clients tabs — independent of site_mappings.
        Mirror of /aggregate/central-browse: centralized mode → hub runs
        ``browse_mist_from_config`` itself; distributed → forwards CS_MIST_BROWSE
        to the spoke. Records every alert/insight seen into the SHARED history
        tagged ``source=mist`` so the Sim-Quota picker can offer ``Mist:`` ids."""
        # Polling mode for Mist.
        modes = await store.get_processing_modes(tenant_id)
        if store.mist_api_is_centralized(modes):  # unset defaults to centralized
            # Centralized: the hub browses with its own config.
            mc = await store.get_mist_config(tenant_id)
            result = await browse_mist_from_config(mc or {})
        else:
            # Distributed: ask the spoke; return an empty result if it is unavailable.
            try:
                result = await _cs_forward(tenant_id, "CS_MIST_BROWSE", {}, timeout=30.0)
            except HTTPException as exc:
                return {"status": "SUCCESS", "sites": [], "alerts": [], "insights": [],
                        "clients": [], "devices_by_site": {}, "clients_by_site": {},
                        "warning": f"Mist browse unavailable: {exc.detail}"}
        # Record alerts/insights as Mist entries.
        await _record_alert_insight_history(result, source="mist")
        # Return the browse result.
        return result

    @app.post("/sim/api/aggregate/mist")
    async def save_mist(request: Request, tenant_id: str = Depends(get_tenant_id)):
        """Save the tenant's Mist API config (host-validated) and push it to the spokes."""
        # Parse the body.
        body = await request.json()
        hub_mc = body.get("hub_mist_config") or {}
        cfg = dict(hub_mc)
        # Mist's API host is constrained to a fixed, well-known set of public
        # region hosts (api.mist.com / eu / gc1 / ac2 / ac5), so unlike Central's
        # arbitrary cluster_url there is no DNS-rebinding surface — but still
        # reject an unknown host server-side so a tenant user can't point the
        # hub's outbound Mist calls at an arbitrary endpoint. Coerce + validate.
        host = str(cfg.get("host") or "").strip() or _DEFAULT_MIST_HOST
        host = validate_mist_host(host)
        if host not in _KNOWN_MIST_HOSTS:
            raise HTTPException(
                status_code=400,
                detail="host must be a known Mist region "
                       "(api.mist.com / api.eu.mist.com / api.gc1.mist.com / "
                       "api.ac2.mist.com / api.ac5.mist.com).",
            )
        # Store the validated host.
        cfg["host"] = host
        # Poll interval (seconds). Optional; coerce + floor at 60s.
        # Clamp to at least 60s; invalid values become 300.
        if "poll_interval_s" in cfg:
            try:
                cfg["poll_interval_s"] = max(60, int(cfg["poll_interval_s"] or 300))
            except (TypeError, ValueError):
                cfg["poll_interval_s"] = 300
        # Client-count CHECK thresholds — same coerce+clamp as Central (Mist's
        # _mist_cc_thresholds reads the same cc_thresholds key from mist_config).
        if isinstance(cfg.get("cc_thresholds"), dict):
            # Thresholds as provided.
            _t = cfg["cc_thresholds"]

            def _cnum(val, dflt, lo, hi):
                """Return val as a float clamped to [lo, hi], or dflt if it doesn't parse."""
                # Clamp; fall back to the default.
                try:
                    return max(lo, min(hi, float(val)))
                except (TypeError, ValueError):
                    return dflt

            # Warn and error percentages; error is never below warn.
            _warn = _cnum(_t.get("warn_pct"), 20.0, 0.0, 100.0)
            _err = _cnum(_t.get("error_pct"), 50.0, 0.0, 100.0)
            if _err < _warn:
                _err = _warn
            # Store the clamped thresholds.
            cfg["cc_thresholds"] = {
                "warn_pct": _warn,
                "error_pct": _err,
                "die_off_pct": _cnum(_t.get("die_off_pct"), 20.0, 0.0, 100.0),
                "min_peak": int(_cnum(_t.get("min_peak"), 5, 1, 1_000_000)),
            }
        # Save, push, and report.
        await store.set_mist_config(tenant_id, cfg)
        pushed = await _push_config(tenant_id, {"mist_config": cfg})
        return {"saved": True, "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    # ── Central On-Prem aggregate routes — mirror of Central (same Aruba Central
    # API/ArubaClient, separate config + status slot). The on-prem instance is a
    # SECOND Aruba Central appliance; it shares browse_all_from_config /
    # test_central_from_config / get_central_available_from_config with cloud
    # Central (the Aruba API is identical), and differs ONLY in the config slot
    # it reads, the hub status slot it merges, and the source tag it records.
    @app.get("/sim/api/aggregate/central-on-prem")
    async def get_central_on_prem(tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's Central On-Prem view."""
        # Built by the service from cached telemetry.
        return await service.get_central_on_prem_data(tenant_id)

    @app.get("/sim/api/aggregate/compliance")
    async def get_compliance(tenant_id: str = Depends(get_tenant_id)):
        """Check compliance for leadership: % of graded polls that were OK, per
        check (all sites combined) and overall, for the rolling week / month /
        quarter / year, the last 12 calendar months and 4 quarters (UTC), plus a
        24-hour hourly bar and flap count. Combines Central, Central On-Prem and
        Mist; distributed spokes contribute their relayed daily history."""
        from .central_hub_poller import gather_compliance
        return gather_compliance(hub, service, tenant_id)

    @app.get("/sim/api/aggregate/central-on-prem-health")
    async def get_central_on_prem_health(request: Request,
                                          tenant_id: str = Depends(get_tenant_id)):
        """30-day per-check health history for the on-prem Central instance
        (green/yellow/red). Mirror of /aggregate/central-health: DAILY summaries
        by default, raw HOURLY buckets with ?site=&check=. Merges the centralized
        on-prem poller history (CentralHubPoller instance=central_on_prem._health)
        with any DISTRIBUTED spoke's relayed daily summary
        (central_on_prem_status.health); hourly for a distributed check is
        fetched on demand from the owning spoke (CS_GET_CENTRAL_ON_PREM_HEALTH)."""
        # On-prem hub poller's health history, if available.
        poller = getattr(hub, "central_on_prem_hub_poller", None)
        health = getattr(poller, "_health", None)
        # Optional site/check for the hourly breakdown.
        site = request.query_params.get("site")
        check = request.query_params.get("check")
        # Hourly breakdown for one check.
        if site and check:
            # Try the hub history first.
            hourly = health.hourly(tenant_id, site, check) if health else []
            if not hourly:  # distributed → ask the owning spoke
                try:
                    # Fall back to the owning spoke.
                    r = await _cs_forward(tenant_id, "CS_GET_CENTRAL_ON_PREM_HEALTH",
                                          {"site": site, "check": check}, timeout=10.0)
                    hourly = (r or {}).get("hourly") or []
                except Exception:  # noqa: BLE001 — no spoke / offline → empty
                    pass
            # Return the hourly buckets.
            return {"hourly": hourly}
        # Local import: daily-to-success helper.
        from .central_hub_poller import success_from_daily
        # Hub daily summaries and success stats.
        daily = dict(health.summary(tenant_id)) if health else {}
        success = dict(health.success_stats(tenant_id)) if health else {}
        # Merge relayed spoke health (distributed-mode tenants). The on-prem
        # telemetry is relayed under the ``central_on_prem`` key (Phase 5).
        for _sid, data in service._spokes_for_tenant(tenant_id):
            sp = ((data or {}).get("central_on_prem") or {}).get("health") or {}
            for site_name, checks in sp.items():
                daily.setdefault(site_name, {}).update(checks)
        # Fill any missing success stats from the daily buckets.
        for site_name, checks in daily.items():
            for cid, dlist in (checks or {}).items():
                if success.get(site_name, {}).get(cid) is None:
                    success.setdefault(site_name, {})[cid] = success_from_daily(dlist)
        # Return both.
        return {"daily": daily, "success": success}

    @app.get("/sim/api/aggregate/central-on-prem-status")
    async def get_central_on_prem_status(tenant_id: str = Depends(get_tenant_id)):
        """Return the Central On-Prem status view, merged with its hub-owned config."""
        # Status from the service.
        data = await service.get_central_on_prem_status_data(tenant_id)
        # Merge hub-owned on-prem config (mode + cluster creds) from the store so
        # the Central On-Prem tab's form populates (mirror of central-status).
        cc = await store.get_central_on_prem_config(tenant_id)
        data["hub_central_on_prem_config"] = central_secrets.public_status_config(cc)
        if isinstance(cc, dict):
            if cc.get("mode"):
                data["mode"] = cc["mode"]
        # Return the merged view.
        return data

    @app.get("/sim/api/aggregate/central-on-prem-browse")
    async def get_central_on_prem_browse(tenant_id: str = Depends(get_tenant_id)):
        """FULL on-prem Central inventory (all sites / alerts / insights /
        clients), on-demand, for the Central On-Prem → Sites/Alerts/Clients tabs.
        Mirror of /aggregate/central-browse: centralized mode → hub runs
        ``browse_all_from_config`` against the ON-PREM config (same Aruba API as
        cloud Central, so the SAME browse helper is reused); distributed →
        forwards CS_CENTRAL_ON_PREM_BROWSE to the spoke. Records every alert/
        insight seen into the SHARED history tagged ``source=central_on_prem`` so
        the Sim-Quota picker can offer ``Central On-Prem:`` ids."""
        # Polling mode for on-prem Central.
        modes = await store.get_processing_modes(tenant_id)
        if store.central_on_prem_api_is_centralized(modes):  # unset → centralized
            # Centralized: the hub browses with its own credentials.
            cc = await store.get_central_on_prem_config(tenant_id)
            result = await browse_all_from_config(await central_secrets.resolve(hub, cc))
        else:
            # Distributed: ask the spoke; return an empty result if it is unavailable.
            try:
                result = await _cs_forward(tenant_id, "CS_CENTRAL_ON_PREM_BROWSE",
                                           {}, timeout=30.0)
            except HTTPException as exc:
                return {"status": "SUCCESS", "sites": [], "alerts": [], "insights": [],
                        "clients": [], "devices_by_site": {}, "clients_by_site": {},
                        "warning": f"Central On-Prem browse unavailable: {exc.detail}"}
        # Record alerts/insights as on-prem entries.
        await _record_alert_insight_history(result, source="central_on_prem")
        # Return the browse result.
        return result

    @app.post("/sim/api/aggregate/central-on-prem")
    async def save_central_on_prem(request: Request,
                                   tenant_id: str = Depends(get_tenant_id)):
        """Save the tenant's Central On-Prem config (SSRF-checked) and push it to spokes."""
        _require_central_config_write(request, tenant_id)
        # Parse the body and fold the mode into the config.
        body = await request.json()
        mode = body.get("mode")
        hub_cc = body.get("hub_central_on_prem_config") or {}
        cfg = dict(hub_cc)
        if mode:
            cfg["mode"] = mode
        existing = await store.get_central_on_prem_config(tenant_id)
        try:
            cfg, cleared_secrets = central_secrets.merge_secret_updates(cfg, existing)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        # Optional SSO token URL for a cluster outside the public list. The hub
        # POSTs the client secret there, so it gets the same guard.
        await _check_token_url(cfg)
        # SSRF guard: same as cloud Central — on-prem cluster_url is still an
        # outbound hub target (the hub POSTs the Aruba client_id/secret to it in
        # classic mode and GETs monitoring data from it). Only full-write users
        # can save this config. Confine cluster_url to a public HTTPS host and
        # DNS-resolve it to block rebinding to an internal IP. Only validate
        # when present (new_central mode uses a fixed token URL).
        cluster_url = (cfg.get("cluster_url") or "").strip()
        # Validate the cluster URL when present.
        if cluster_url:
            # Must be a public HTTPS URL.
            if not safe_external_url(cluster_url, require_https=True):
                raise HTTPException(
                    status_code=400,
                    detail="cluster_url must be a public https:// URL "
                           "(internal hosts, IP literals, and plain http are blocked).",
                )
            # And must resolve to an external address.
            host = urlsplit(cluster_url).hostname
            if host and not await asyncio.to_thread(host_resolves_external, host):
                raise HTTPException(
                    status_code=400,
                    detail="cluster_url resolves to an internal address — "
                           "DNS rebinding to a private/loopback host is blocked.",
                )
        # Poll interval (seconds). Optional; coerce + floor at 60s (mirror of Central).
        if "poll_interval_s" in cfg:
            # Clamp to at least 60s; invalid values become 300.
            try:
                cfg["poll_interval_s"] = max(60, int(cfg["poll_interval_s"] or 300))
            except (TypeError, ValueError):
                cfg["poll_interval_s"] = 300
        # Client-count CHECK thresholds — same coerce+clamp as cloud Central (the
        # on-prem poller's _cc_thresholds reads the same cc_thresholds key).
        if isinstance(cfg.get("cc_thresholds"), dict):
            # Thresholds as provided.
            _t = cfg["cc_thresholds"]

            def _cnum(val, dflt, lo, hi):
                """Return val as a float clamped to [lo, hi], or dflt if it doesn't parse."""
                # Clamp; fall back to the default.
                try:
                    return max(lo, min(hi, float(val)))
                except (TypeError, ValueError):
                    return dflt

            # Warn and error percentages; error is never below warn.
            _warn = _cnum(_t.get("warn_pct"), 20.0, 0.0, 100.0)
            _err = _cnum(_t.get("error_pct"), 50.0, 0.0, 100.0)
            if _err < _warn:
                _err = _warn
            # Store the clamped thresholds.
            cfg["cc_thresholds"] = {
                "warn_pct": _warn,
                "error_pct": _err,
                "die_off_pct": _cnum(_t.get("die_off_pct"), 20.0, 0.0, 100.0),
                "min_peak": int(_cnum(_t.get("min_peak"), 5, 1, 1_000_000)),
            }
        # With a vault configured the secrets go there and only kv: references
        # are stored; spokes still get the real values.
        try:
            stored = await central_secrets.to_vault(hub, "central_on_prem_config", tenant_id, cfg)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=502,
                                detail=f"Could not update the Central vault credentials: {exc}")
        # Save the stored form; resolve real values for the push.
        await store.set_central_on_prem_config(tenant_id, stored)
        cfg = await central_secrets.resolve(hub, stored)
        # Push ``cfg`` (carries ``mode`` on top of the cluster creds) — mirror of
        # cloud Central's save; the spoke's on-prem poller needs ``mode`` to pick
        # classic vs new_central (Phase 5).
        push_config = {"central_on_prem_config": cfg}
        if cleared_secrets:
            push_config["central_on_prem_config_clear_secrets"] = cleared_secrets
        pushed = await _push_config(tenant_id, push_config)
        # Report the push result.
        return {"saved": True, "pushed_to_spokes": pushed,
                "queued": bool(getattr(pushed, "queued", False))}

    @app.post("/sim/api/aggregate/config-push")
    async def config_push(request: Request, tenant_id: str = Depends(get_tenant_id)):
        """Push an arbitrary config blob to the tenant's spokes."""
        # Accept either {"config": ...} or a bare config body.
        body = await request.json()
        cfg = body.get("config") if isinstance(body, dict) else body
        # Push it and report the result.
        pushed = await _push_config(tenant_id, {"config": cfg or {}})
        return {"pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    # ── spokes / checks (literal first segment) ────────────────────────────
    @app.get("/sim/api/spokes/diag")
    async def get_spokes_diag(tenant_id: str = Depends(get_tenant_id)):
        """Live, cache-derived diag per spoke for the tenant (replaces the former
        store.get_spokes_diag call that AttributeErrored)."""
        # One entry per cached spoke bound to this tenant.
        out = []
        for sid, data in (getattr(hub, "simulations_cache", {}) or {}).items():
            try:
                if not same_tenant(hub.state.get_spoke_tenant(sid), tenant_id):
                    continue
            except Exception:
                continue
            out.append({
                "spoke_id": sid,
                "spoke_name": (data or {}).get("spoke_name") or sid,
                "online": hub._primary_key(sid) in getattr(hub, "active_connections", {}),
                "last_seen": (data or {}).get("timestamp"),
                "telemetry_keys": sorted((data or {}).keys()),
            })
        # Return the entries.
        return {"tenant_id": tenant_id, "spokes": out}

    # Spoke-id prefix → module-type fallback (mirrors api.py:509-513) so an
    # offline spoke with no persisted module_type still shows a readable type.
    # Spoke-id prefix -> module type.
    _TYPE_PREFIX = {
        "pxmx": "hypervisor", "opn": "firewall", "cppm": "nac",
        "cs": "simulation", "netbox": "ipam", "ldap": "directory",
        "dns": "dns", "dhcp": "dhcp", "nw": "nw",
    }

    def _spoke_type(sid: str, live_types: dict, meta: dict) -> str:
        """Return the spoke's module type: live, then persisted, then guessed from its id prefix."""
        # Prefer the live or persisted type.
        t = live_types.get(sid) or (meta or {}).get("module_type")
        if t:
            return t
        # Otherwise guess from the id prefix.
        for pfx, typ in _TYPE_PREFIX.items():
            if sid.startswith(pfx):
                return typ
        # Unknown.
        return ""

    # Module types that count as a "Simulation" spoke for this module's
    # Spoke Management screen: the live registered "Client-Sim" (webui-spoke
    # relay) and "simulation" (legacy lm-spoke), plus the bare "cs" label.
    _SIM_TYPES = {"Client-Sim", "simulation", "cs"}

    def _is_sim_spoke(sid: str, live_types: dict, meta: dict) -> bool:
        """Return whether the spoke counts as a Simulation spoke."""
        # Resolve its type and check it against the sim types.
        t = _spoke_type(sid, live_types, meta)
        return bool(t) and t in _SIM_TYPES

    @app.get("/sim/api/spokes")
    async def get_spokes_list(request: Request, tenant_id: str = Depends(get_tenant_id)):
        """Spoke Management list: the selected tenant's spokes with module type,
        connection/approval state, tenant binding, and (for cs spokes) VM
        count. Always scoped to the requested tenant — another tenant's spokes
        are never listed, not even for a Global Admin. Non-admins see only the
        tenant's approved spokes; admins also see its pending spokes plus
        unbound (no tenant) ones so they can assign them. VM count is read from
        the simulations_cache (the cached CS_TELEMETRY relay payload)."""
        # Caller's session, admin flag and tenants.
        sess = session_user_fn(request)
        admin = bool(sess and is_admin_fn(sess))
        user_tenants = _user_tenants(sess)
        # Spoke metadata, approvals, live types, connections and telemetry.
        meta = hub.state.system_state.get("module_metadata", {}) or {}
        approved = hub.state.get_approved_modules()
        live_types = getattr(hub, "spoke_module_types", {}) or {}
        conns = getattr(hub, "active_connections", {}) or {}
        cache = getattr(hub, "simulations_cache", {}) or {}
        # Build one row per visible Simulation spoke.
        out = []
        for sid, m in meta.items():
            m = m or {}
            # This is the Simulations module's Spoke Management screen — only
            # Simulation spokes belong here. Other module types (pxmx/netbox/
            # opn/…) are managed from their own modules' screens.
            if not _is_sim_spoke(sid, live_types, m):
                continue
            # The spoke's bound tenant.
            t_id = m.get("tenant_id")
            # Admins see this tenant's spokes plus unbound ones.
            if admin:
                if t_id and not same_tenant(t_id, tenant_id):
                    continue
            # Others see only this tenant's approved spokes.
            elif (not same_tenant(t_id, tenant_id) or not tenant_among(t_id, user_tenants)
                  or not approved.get(hub._primary_key(sid), False)):
                continue
            # VM count from the Proxmox host inventory, if present.
            vm_count = None
            cdata = cache.get(sid) or {}
            hosts = cdata.get("proxmox_hosts") or []
            if hosts:
                vm_count = sum(int((h.get("proxmox") or {}).get("vm_count") or 0)
                               for h in hosts)
            # Otherwise from a single Proxmox block.
            elif isinstance(cdata.get("proxmox"), dict) and \
                    cdata["proxmox"].get("vm_count") is not None:
                vm_count = cdata["proxmox"].get("vm_count")
            if vm_count is None:
                # No Proxmox HOST inventory relayed (e.g. no pxmx agent reporting
                # VMs), but a Client-Sim spoke's sim clients each run in a VM — so
                # fall back to the registered sim-client count instead of blanking
                # the column when clients clearly exist.
                clients = cdata.get("clients")
                if isinstance(clients, list):
                    vm_count = len(clients)
            # Add the row.
            out.append({
                "spoke_id": sid,
                # Prefer a friendly name — an explicit display_name, else the
                # reported hostname — and only fall back to the raw guid when
                # neither exists, so Spoke Management's Name column isn't just the
                # spoke_id. hostname is also returned so the UI can fall back too.
                "display_name": node_name(hub.state.system_state, sid),
                "hostname": m.get("hostname") or "",
                "module_type": _spoke_type(sid, live_types, m),
                "connected": hub._primary_key(sid) in conns,
                "approved": bool(approved.get(hub._primary_key(sid), False)),
                "tenant_id": t_id,
                "vm_count": vm_count,
            })
        # Sort by spoke id and return.
        out.sort(key=lambda s: s["spoke_id"])
        return {"tenant_id": tenant_id, "spokes": out}

    @app.get("/sim/api/checks")
    async def get_checks():
        """Legacy checks endpoint; always returns an empty list."""
        # Nothing to return.
        return []

    # ── tenant-scoped config (literal "tenant" first segment) ──────────────
    @app.get("/sim/api/tenant/{tenant}/hypervisors-config")
    async def get_hypervisors_config(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Setup → Hypervisors config (backup/snapshot/per-host/confirm)."""
        # Return the stored config.
        return {"hypervisors_config": await store.get_hypervisors_config(tenant_id)}

    @app.put("/sim/api/tenant/{tenant}/hypervisors-config")
    async def set_hypervisors_config(request: Request, tenant: str,
                                     tenant_id: str = Depends(get_tenant_id)):
        """Save the tenant's Setup → Hypervisors config."""
        # Parse the body; the config must be a dict.
        body = await request.json()
        cfg = body.get("hypervisors_config") if isinstance(body, dict) else None
        if not isinstance(cfg, dict):
            raise HTTPException(status_code=400, detail="missing hypervisors_config")
        # Save it.
        await store.set_hypervisors_config(tenant_id, cfg)
        return {"saved": True}

    @app.get("/sim/api/tenant/{tenant}/hypervisor-storages")
    async def list_hypervisor_storages(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Live backup-storage list per host: fan PXMX_LIST_STORAGE out to every
        hypervisor/simulation spoke so the Setup dropdown offers real Proxmox
        storages (content=backup). Best-effort — a spoke that errors/omits it
        just contributes nothing. Returns {hosts:[{hostname, storages:[...]}]}."""
        # Collect storages from every hypervisor and simulation spoke.
        out: List[Dict[str, Any]] = []
        seen_hosts = set()
        for sid in (hub.get_all_spokes_by_type("hypervisor")
                    + hub.get_all_spokes_by_type("simulation")):
            # Skip duplicates.
            if sid in seen_hosts:
                continue
            seen_hosts.add(sid)
            # Ask the spoke for its storages.
            try:
                r = await hub.request_response(sid, "PXMX_LIST_STORAGE", {}, timeout=60.0)
                data = r.get("payload", {}).get("data", {}) if isinstance(r, dict) else {}
                # Keep every host entry that has a hostname.
                for h in (data.get("hosts") or []):
                    if isinstance(h, dict) and h.get("hostname"):
                        # Forward storage_types (name→type, e.g. pbs/dir/nfs/zfs)
                        # so the WebUI can filter non-file storages (PBS excluded
                        # from "Back up to Hub": vzdump-to-PBS isn't a streamable
                        # .vma.zst). Older agents without storage_types → {} .
                        out.append({"hostname": h["hostname"],
                                    "storages": h.get("storages") or [],
                                    "storage_types": h.get("storage_types") or {}})
            except Exception as e:  # noqa: BLE001
                # Ignore failing spokes.
                logger.debug("PXMX_LIST_STORAGE %s failed: %s", sid, e)
        # Return everything collected.
        return {"hosts": out}

    @app.get("/sim/api/tenant/{tenant}/hub-config")
    async def get_hub_config(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's hub-config (enable flag + knobs)."""
        # Read from the store.
        return await store.get_hub_config(tenant_id)

    @app.put("/sim/api/tenant/{tenant}/hub-config")
    async def set_hub_config(request: Request, tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Save the tenant's hub-config, pushing it to the spokes when enabled."""
        # Parse the body.
        body = await request.json()
        hc = body.get("hub_config") or {}
        # Fetch the stored snapshot up front — used to normalize list fields AND to
        # PRESERVE the enable state when a save OMITS the flag.
        try:
            # The stored config (None on error).
            stored = await store.get_hub_config(tenant_id)
        except Exception:
            stored = None
        stored_hc = (stored and stored.get("hub_config")) or {}
        # Preserve the stored enable state when the caller omits hub_config_enabled.
        # The old `default False` was a footgun: a partial save from another card
        # (e.g. the Auto-Provisioning card tabbing out of a field) that didn't carry
        # the flag SILENTLY flipped "hub as source of truth" off, hiding the Hub
        # Config fields. Only an EXPLICIT boolean in the body changes it now.
        enabled = bool(body.get("hub_config_enabled",
                                (stored or {}).get("hub_config_enabled", False)))
        # Normalize Setup/Proxmox list fields: the WebUI sends comma/space-
        # delimited text for usb_vidpids / usb_ignored_vidpids / t1/t3_pci_vidpids
        # / ignored_hostnames; downstream expects lists. Preserve usb_vidpids
        # type/label from the currently-stored entry.
        hc = normalize_hub_config_lists(hc, stored_hc)
        # Save, push when enabled, and report.
        await store.set_hub_config(tenant_id, enabled, hc)
        pushed = await _push_config(tenant_id, hc if enabled else {}) if enabled else 0
        remote_usb_delivery = []
        if "usb_vidpids" in hc:
            from routes.pxmx import refresh_remote_usb_allowlist
            remote_usb_delivery = await refresh_remote_usb_allowlist(hub, tenant_id)
        return {
            "saved": True,
            "pushed_to_spokes": pushed,
            "queued": bool(getattr(pushed, "queued", False)),
            "remote_usb_delivery": remote_usb_delivery,
        }

    @app.post("/sim/api/tenant/{tenant}/hub-config/reset")
    async def reset_hub_config(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Reset the tenant's Setup/Proxmox knobs to factory defaults (the
        ``_DEFAULT_HUB_CONFIG`` the cs speak ``_DEFAULTS`` mirror), preserving
        certified/ignored USB vidpids + ignored hostnames. Tenant-scoped — only
        this tenant's hub_config is touched. Pushes the reset config to the
        tenant's spoke when hub-as-source-of-truth is enabled so the spoke's
        settings clear to defaults too (the payload carries an explicit value
        for every owned knob so the spoke's set-present-only apply clears old
        user values)."""
        # Reset in the store.
        result = await store.reset_hub_config(tenant_id)
        # Push the reset config when enabled.
        pushed = await _push_config(tenant_id, result["hub_config"]) \
            if result["hub_config_enabled"] else 0
        # Report the result and the new config.
        return {"saved": True, "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False)),
                "hub_config_enabled": result["hub_config_enabled"],
                "hub_config": result["hub_config"]}

    @app.get("/sim/api/tenant/{tenant}/onboarding-psk")
    async def get_psks(request: Request, tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's onboarding PSKs (admins only)."""
        # Admin gate, then the stored PSKs.
        _require_tenant_admin_or_admin(request)
        return {"psks": await store.get_psks(tenant_id)}

    @app.post("/sim/api/tenant/{tenant}/onboarding-psk")
    async def gen_psk(request: Request, tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Generate a new onboarding PSK, store it, and push it to the spokes (admins only)."""
        # Admin gate.
        _require_tenant_admin_or_admin(request)
        # Random URL-safe PSK.
        import secrets as _secrets
        psk = _secrets.token_urlsafe(24)
        # Store it, push it, and return it.
        await store.add_psk(tenant_id, psk)
        pushed = await _push_config(tenant_id, {"relay_onboarding_psk": psk})
        return {"psk": psk, "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    @app.delete("/sim/api/tenant/{tenant}/onboarding-psk")
    async def revoke_psk(request: Request, tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Revoke an onboarding PSK and rotate it off the spokes (admins only)."""
        # Admin gate.
        _require_tenant_admin_or_admin(request)
        # The PSK to revoke from the body.
        body = await request.json()
        psk = body.get("psk") if isinstance(body, dict) else None
        # Remove it if present.
        removed = await store.remove_psk(tenant_id, psk) if psk else False
        # Rotate the spoke's PSK away from the revoked value.
        pushed = await _push_config(tenant_id, {"relay_onboarding_psk": ""}) if removed else 0
        # Report the result.
        return {"removed": removed, "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    @app.post("/sim/api/tenant/{tenant}/spokes/{spoke_id}/claim")
    async def claim_spoke(request: Request, tenant: str, spoke_id: str,
                         tenant_id: str = Depends(get_tenant_id)):
        """Claim an unapproved/unbound spoke for the caller's tenant by
        presenting the tenant's onboarding PSK — the PSK self-provisioning
        fallback for a spoke that already connected WITHOUT a PSK (so it is
        pending admin approval). Tenant-scoped: a non-admin may only claim for
        a tenant they belong to (enforced by get_tenant_id's access check);
        admins may claim for any tenant. The PSK is validated against the same
        onboarding_psks store the /onboarding-psk routes manage, then the spoke
        is approved + tenant-bound and (if connected) pushed its session key +
        APPROVED + config so it begins operating immediately."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # PSK and spoke id are both required.
        psk = str((body or {}).get("onboarding_psk") or "").strip()
        if not psk:
            raise HTTPException(status_code=400, detail="onboarding_psk required")
        if not spoke_id:
            raise HTTPException(status_code=400, detail="spoke_id required")
        # Only a Simulation spoke may be claimed from this (Simulations) screen.
        # A non-sim spoke connecting with this tenant's PSK would otherwise get
        # bound as if it were a Client-Sim spoke.
        # Look up the spoke's type info.
        live_types = getattr(hub, "spoke_module_types", {}) or {}
        spoke_meta = (hub.state.system_state.get("module_metadata", {}) or {}).get(spoke_id) or {}
        if not _is_sim_spoke(spoke_id, live_types, spoke_meta):
            raise HTTPException(status_code=409, detail="Only a Simulation spoke can be claimed here.")
        # Load the tenant's PSKs; failures are a 500.
        try:
            psks = await store.get_psks(tenant_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("claim_spoke: PSK read failed for tenant %s: %s", tenant_id, exc)
            raise HTTPException(status_code=500, detail="PSK store unavailable")
        # Constant-time comparison against each stored PSK.
        if not psks or not any(hmac.compare_digest(str(p), psk) for p in psks):
            raise HTTPException(status_code=403, detail="Invalid onboarding PSK")
        # Approve and bind the spoke.
        try:
            await hub.approve_and_bind_spoke(spoke_id, tenant_id)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            logger.error("claim_spoke: approve_and_bind failed for %s: %s", spoke_id, exc)
            raise HTTPException(status_code=500, detail=str(exc))
        # Log and report success.
        logger.info("Spoke %s claimed for tenant %s via PSK.", spoke_id, tenant_id)
        return {"status": "success", "spoke_id": spoke_id, "tenant_id": tenant_id}

    def _require_spoke_in_tenant(spoke_id: str, tenant_id, allow_unbound: bool = False):
        """404 unless ``spoke_id`` is bound to ``tenant_id`` (or, when
        ``allow_unbound``, bound to no tenant) — so a spoke-management action
        in tenant A's context can never read or touch tenant B's spoke."""
        # The spoke's bound tenant (None on error).
        try:
            bound = hub.state.get_spoke_tenant(spoke_id)
        except Exception:
            bound = None
        # Same tenant, in any case (a blank tag never matches): allowed.
        if bound:
            if tenant_among(bound, [tenant_id]):
                return
        # Unbound and unbound is allowed.
        elif allow_unbound:
            return
        # Anything else looks like a missing spoke.
        raise HTTPException(status_code=404, detail="Spoke not found")

    # ── spoke management parity (Wave 6) — admin-only {tenant}-first routes ──
    # label / assigned-site / approve / config-patch / delete / config-diag.
    @app.patch("/sim/api/{tenant}/spokes/{spoke_id}/label")
    async def cs_spoke_set_label(request: Request, tenant: str, spoke_id: str,
                                  tenant_id: str = Depends(get_tenant_id)):
        """Rename a spoke (admins only)."""
        # Admin gate; the spoke must be this tenant's or unbound.
        _require_admin(request)
        _require_spoke_in_tenant(spoke_id, tenant_id, allow_unbound=True)
        # The label is required.
        body = await request.json()
        label = (body or {}).get("label")
        if not label or not str(label).strip():
            raise HTTPException(status_code=400, detail="label required")
        # Save the new name.
        hub.state.set_module_name(spoke_id, str(label).strip())
        hub.state._mark_dirty()
        # Report the new label.
        return {"saved": True, "spoke_id": spoke_id, "label": str(label).strip()}

    @app.patch("/sim/api/{tenant}/spokes/{spoke_id}/assigned-site")
    async def cs_spoke_set_assigned_site(request: Request, tenant: str, spoke_id: str,
                                          tenant_id: str = Depends(get_tenant_id)):
        """Set a spoke's assigned site (admins only)."""
        # Admin gate; the spoke must be this tenant's or unbound.
        _require_admin(request)
        _require_spoke_in_tenant(spoke_id, tenant_id, allow_unbound=True)
        # Read the site from the body.
        body = await request.json()
        site = (body or {}).get("site", "")
        # Save it in the metadata.
        hub.state.update_module_metadata(spoke_id, {"assigned_site": site or ""})
        hub.state._mark_dirty()
        # Report the new site.
        return {"saved": True, "spoke_id": spoke_id, "assigned_site": site or ""}

    @app.post("/sim/api/{tenant}/spokes/{spoke_id}/approve")
    async def cs_spoke_approve(request: Request, tenant: str, spoke_id: str,
                                tenant_id: str = Depends(get_tenant_id)):
        """Approve or unapprove a spoke, optionally binding a tenant (admins only)."""
        # Admin gate; the spoke must be this tenant's or unbound.
        _require_admin(request)
        _require_spoke_in_tenant(spoke_id, tenant_id, allow_unbound=True)
        # Parse an optional JSON body.
        raw = await request.body()
        body = {}
        if raw:
            try:
                import json as _json
                body = _json.loads(raw)
            except Exception:
                body = {}
        # "unapprove" revokes; anything else approves.
        action = (body or {}).get("action", "approve")
        approved = action != "unapprove"
        # Update the persisted and in-memory approval.
        hub.state.register_module(spoke_id, approved=approved)
        hub.approved_modules[hub._primary_key(spoke_id)] = approved
        # Bind a tenant if one was given.
        if (body or {}).get("tenant_id"):
            try:
                hub.bind_spoke_tenant(spoke_id, body["tenant_id"])
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
        # Save now and report.
        await hub.state.save_state_now()
        return {"saved": True, "spoke_id": spoke_id, "approved": approved}

    @app.patch("/sim/api/{tenant}/spokes/{spoke_id}/config")
    async def cs_spoke_patch_config(request: Request, tenant: str, spoke_id: str,
                                     tenant_id: str = Depends(get_tenant_id)):
        """Push an arbitrary config patch to the tenant's spokes (admins only)."""
        # Admin gate.
        _require_admin(request)
        # The config must be an object.
        body = await request.json()
        cfg = (body or {}).get("config") or {}
        if not isinstance(cfg, dict):
            raise HTTPException(status_code=400, detail="config must be an object")
        # Push it and report.
        pushed = await _push_config(tenant_id, cfg)
        return {"saved": True, "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    @app.delete("/sim/api/spokes/{spoke_id}")
    async def cs_spoke_delete(request: Request, spoke_id: str,
                              tenant_id: str = Depends(get_tenant_id)):
        """Remove a spoke: close its socket and drop its registration and keys (admins only)."""
        # Admin gate; the spoke must be this tenant's or unbound.
        _require_admin(request)
        _require_spoke_in_tenant(spoke_id, tenant_id, allow_unbound=True)
        # Close the live WS (if any) then drop registration + metadata + keys.
        ws = hub.active_connections.get(hub._primary_key(spoke_id))
        if ws is not None:
            try:
                await ws.close(code=1008, reason="Removed by admin")
            except Exception as exc:
                logger.warning("cs_spoke_delete: close WS %s failed: %s", spoke_id, exc)
        # Remove its registration and metadata.
        try:
            hub.state.remove_module(spoke_id)
        except Exception as exc:
            logger.warning("cs_spoke_delete: remove_module %s failed: %s", spoke_id, exc)
        # Delete its session key.
        try:
            hub.key_manager.delete_spoke_key(hub._primary_key(spoke_id))
        except Exception as exc:
            logger.warning("cs_spoke_delete: delete_spoke_key %s failed: %s", spoke_id, exc)
        # Report removal.
        return {"removed": True, "spoke_id": spoke_id}

    @app.get("/sim/api/{tenant}/spokes/{spoke_id}/config-diag")
    async def cs_spoke_config_diag(tenant: str, spoke_id: str,
                                   tenant_id: str = Depends(get_tenant_id)):
        # Desired (store-pushed) vs applied (last relayed telemetry) for a spoke.
        """Return a spoke's applied config and cached telemetry info for diagnostics."""
        _require_spoke_in_tenant(spoke_id, tenant_id)
        # Base diagnostic record.
        diag = {"spoke_id": spoke_id, "tenant_id": tenant_id}
        # Applied config from the service; record any error.
        try:
            diag["applied_config"] = await service.get_spoke_config(tenant_id, spoke_id)
        except Exception as exc:
            diag["applied_config"] = None
            diag["applied_error"] = str(exc)
        # Last seen time and telemetry keys from the cache.
        cache = getattr(hub, "simulations_cache", {}) or {}
        entry = cache.get(spoke_id) or {}
        diag["last_seen"] = entry.get("last_seen")
        diag["telemetry_keys"] = sorted(list(entry.keys())) if isinstance(entry, dict) else []
        # Return the record.
        return diag

    # ── scheduled email health report (Setup → Notifications → Email Reports) ──
    # Default settings for the single-report feature.
    _EMAIL_REPORT_DEFAULTS = {
        "enabled": False,
        "sections": {"checks": True, "clients": True},
        "schedule": {"freq": "weekly", "dow": 0, "dom": 1, "hour": 7},
        "recipients": [],
    }

    # ── Reports: a global LIST of emailed reports (each with a target tenant) ──
    # Global Admin sees/manages all; a non-admin (reports right) sees only reports
    # for their own tenant and can only create for it. Stored in global_config via
    # email_report.get_reports / save_reports.
    # Report ids.
    import uuid as _uuid

    def _user_tenant(sess):
        """Return the session user's primary tenant id."""
        # Its tenant_id, or the first listed tenant.
        u = (sess or {}).get("user", {}) or {}
        return u.get("tenant_id") or ((u.get("tenants") or [None])[0])

    def _clean_report(body, sess, existing=None):
        """Validate and normalise a report body into a stored report record."""
        # Schedule fields and target tenant.
        sch = body.get("schedule") or {}
        freq = str(sch.get("freq", "weekly"))
        tenant = str(body.get("tenant") or "default")
        # Non-admins can only target their own tenant.
        if not is_admin_fn(sess):
            tenant = _user_tenant(sess) or "default"  # non-admin can only target own
        # Build the clean record with clamped schedule values.
        return {
            "id": (existing or {}).get("id") or _uuid.uuid4().hex[:12],
            "name": (str(body.get("name") or "Report").strip() or "Report")[:80],
            "tenant": tenant,
            "sections": {"checks": bool((body.get("sections") or {}).get("checks", True)),
                         "clients": bool((body.get("sections") or {}).get("clients", True))},
            "recipients": [str(r).strip() for r in (body.get("recipients") or []) if str(r).strip()][:20],
            "schedule": {
                "freq": freq if freq in ("daily", "weekly", "monthly") else "weekly",
                "dow": max(0, min(6, int(sch.get("dow", 0) or 0))),
                "dom": max(1, min(28, int(sch.get("dom", 1) or 1))),
                "hour": max(0, min(23, int(sch.get("hour", 7) or 7))),
            },
            "enabled": bool(body.get("enabled")),
            "last_sent": (existing or {}).get("last_sent"),
        }

    def _may_touch(sess, rep):
        """Return whether the session may modify this report."""
        # Admins, or users of the report's tenant: the same match list_reports
        # and reports_tenants use (any case, never blank), so a user may edit,
        # delete and test-send exactly the reports they are listed.
        return is_admin_fn(sess) or tenant_among(rep.get("tenant"), [_user_tenant(sess)])

    @app.get("/api/reports/list")
    async def list_reports(request: Request, tenant: str = None):
        """List reports visible to the caller, optionally scoped to one tenant."""
        # Caller session and all reports.
        sess = session_user_fn(request)
        reports = email_report.get_reports(hub)
        # Non-admins see only their tenant's reports.
        if not is_admin_fn(sess):
            tid = _user_tenant(sess)
            reports = [r for r in reports if tenant_among(r.get("tenant"), [tid])]
        elif tenant:
            # Admin + the picker: scope the view to the selected tenant (the
            # non-admin filter above stays the security floor; this is view
            # scope). "default" is the ADMIN tenant, NOT "All tenants" — under
            # it the admin sees UNASSIGNED + explicitly-default + shared
            # reports, never another tenant's. Only a call with no ?tenant= at
            # all (programmatic) keeps the full list.
            import access
            # Expand the tenant into its scope ids and filter by them.
            scope = access.tenant_scope_ids(tenant)
            if scope is not None:
                reports = [r for r in reports
                           if access.in_tenant_scope(r.get("tenant"), scope)]
        # Return the visible reports.
        return {"reports": reports}

    @app.get("/api/reports/tenants")
    async def reports_tenants(request: Request):
        """Tenants selectable as a report's dashboard (admin: all; else own only)."""
        # Caller session and the tenant map.
        sess = session_user_fn(request)
        tenants = hub.state.tenant_state.get("tenants", {}) or {}
        # One option per tenant ("ADMIN" for default).
        out = [{"id": tid, "name": "ADMIN" if tid == "default" else ((cfg or {}).get("name") or tid)} for tid, cfg in tenants.items()]
        # Make sure the ADMIN tenant is always listed.
        if "default" not in [t["id"] for t in out]:
            out.insert(0, {"id": "default", "name": "ADMIN"})
        # Non-admins see only their own tenant.
        if not is_admin_fn(sess):
            mine = _user_tenant(sess)
            out = [t for t in out if tenant_among(t["id"], [mine])]
        # Return the options.
        return {"tenants": out}

    @app.post("/api/reports")
    async def create_report(request: Request):
        """Create a new emailed report."""
        # Caller session, body and current reports.
        sess = session_user_fn(request)
        body = await request.json()
        reports = email_report.get_reports(hub)
        # Build the clean record, append it, and save.
        rep = _clean_report(body if isinstance(body, dict) else {}, sess)
        reports.append(rep)
        email_report.save_reports(hub, reports)
        # Return the new report.
        return {"saved": True, "report": rep}

    @app.put("/api/reports/{rid}")
    async def update_report(rid: str, request: Request):
        """Update an existing report, if the caller may touch it."""
        # Caller session, body and current reports.
        sess = session_user_fn(request)
        body = await request.json()
        reports = email_report.get_reports(hub)
        # Find the report by id.
        for i, r in enumerate(reports):
            if r.get("id") == rid:
                # Forbid other tenants' reports.
                if not _may_touch(sess, r):
                    raise HTTPException(status_code=403, detail="Not authorized for this report")
                # Replace, save and return it.
                reports[i] = _clean_report(body if isinstance(body, dict) else {}, sess, r)
                email_report.save_reports(hub, reports)
                return {"saved": True, "report": reports[i]}
        # No such report.
        raise HTTPException(status_code=404, detail="Report not found")

    @app.delete("/api/reports/{rid}")
    async def delete_report(rid: str, request: Request):
        """Delete a report, if the caller may touch it."""
        # Caller session and current reports.
        sess = session_user_fn(request)
        reports = email_report.get_reports(hub)
        # Keep every report except the target.
        keep, removed = [], False
        for r in reports:
            if r.get("id") == rid:
                # Forbid other tenants' reports.
                if not _may_touch(sess, r):
                    raise HTTPException(status_code=403, detail="Not authorized for this report")
                removed = True
                continue
            keep.append(r)
        # Save only if something was removed.
        if removed:
            email_report.save_reports(hub, keep)
        # Report the result.
        return {"removed": removed}

    @app.post("/api/reports/{rid}/test")
    async def test_report(rid: str, request: Request):
        """Send a report immediately as a test."""
        # Caller session and the report.
        sess = session_user_fn(request)
        rep = next((r for r in email_report.get_reports(hub) if r.get("id") == rid), None)
        # Missing report or no permission.
        if not rep:
            raise HTTPException(status_code=404, detail="Report not found")
        if not _may_touch(sess, rep):
            raise HTTPException(status_code=403, detail="Not authorized for this report")
        # Send now; failures are a 400.
        try:
            await email_report.send_now(hub, rep.get("tenant") or "default", rep)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail=f"Send failed: {exc}")
        # Report the recipients.
        return {"sent": True, "to": rep.get("recipients") or []}

    # ── realtime alert rules (per-tenant; the AlertEngine matches on these) ──
    # Valid alert-rule sources.
    from alert_engine import SOURCES as _ALERT_SOURCES

    def _clean_rule(body, existing=None):
        """Validate and normalise an alert-rule body into a stored rule record."""
        # Unknown sources fall back to the first one.
        src = str(body.get("source") or "")
        src = src if src in _ALERT_SOURCES else _ALERT_SOURCES[0]
        # Build the clean rule.
        return {
            "id": (existing or {}).get("id") or _uuid.uuid4().hex[:12],
            "name": (str(body.get("name") or "").strip() or src)[:80],
            "source": src,
            "recipients": [str(r).strip() for r in (body.get("recipients") or []) if str(r).strip()][:20],
            "enabled": bool(body.get("enabled", True)),
            # 'human' = formatted dashboard-style email; 'raw' = JSON body for automation.
            "format": "raw" if str(body.get("format") or "human").lower() == "raw" else "human",
        }

    @app.get("/api/alerts/rules")
    async def list_alert_rules(tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's alert rules and the valid sources."""
        # Read from the store.
        return {"rules": await store.get_alert_rules(tenant_id), "sources": list(_ALERT_SOURCES)}

    @app.post("/api/alerts/rules")
    async def create_alert_rule(request: Request, tenant_id: str = Depends(get_tenant_id)):
        """Create a new alert rule for the tenant."""
        # Body and current rules.
        body = await request.json()
        rules = await store.get_alert_rules(tenant_id)
        # Build, append and save.
        rule = _clean_rule(body if isinstance(body, dict) else {})
        rules.append(rule)
        await store.set_alert_rules(tenant_id, rules)
        # Return the new rule.
        return {"saved": True, "rule": rule}

    @app.put("/api/alerts/rules/{rid}")
    async def update_alert_rule(rid: str, request: Request, tenant_id: str = Depends(get_tenant_id)):
        """Update an existing alert rule."""
        # Body and current rules.
        body = await request.json()
        rules = await store.get_alert_rules(tenant_id)
        # Find the rule by id, then replace, save and return it.
        for i, r in enumerate(rules):
            if r.get("id") == rid:
                rules[i] = _clean_rule(body if isinstance(body, dict) else {}, r)
                await store.set_alert_rules(tenant_id, rules)
                return {"saved": True, "rule": rules[i]}
        # No such rule.
        raise HTTPException(status_code=404, detail="Rule not found")

    @app.delete("/api/alerts/rules/{rid}")
    async def delete_alert_rule(rid: str, tenant_id: str = Depends(get_tenant_id)):
        """Delete an alert rule."""
        # Drop the rule by id.
        rules = await store.get_alert_rules(tenant_id)
        keep = [r for r in rules if r.get("id") != rid]
        removed = len(keep) != len(rules)
        # Save only if something was removed.
        if removed:
            await store.set_alert_rules(tenant_id, keep)
        # Report the result.
        return {"removed": removed}

    @app.post("/api/alerts/rules/{rid}/test")
    async def test_alert_rule(rid: str, tenant_id: str = Depends(get_tenant_id)):
        """Send a test email for an alert rule."""
        # Find the rule; 404 if missing.
        rule = next((r for r in await store.get_alert_rules(tenant_id) if r.get("id") == rid), None)
        if not rule:
            raise HTTPException(status_code=404, detail="Rule not found")
        # It must have recipients.
        recips = rule.get("recipients") or []
        if not recips:
            raise HTTPException(status_code=400, detail="This rule has no recipients")
        # Local import: email sender.
        import notifications as _n
        # Strip angle brackets so the values are safe in HTML.
        _src = str(rule.get("source") or "").replace("<", "").replace(">", "")
        _tid = str(tenant_id).replace("<", "").replace(">", "")
        # Send the test email.
        ok = await _n.send_email(
            hub, f"[LM TEST] alert rule '{rule.get('name')}'",
            f"Test alert for source '{_src}' (tenant {_tid}).",
            to_emails=recips,
            html=f"<p>Test alert for <b>{_src}</b> (tenant {_tid}).</p>")
        # Report a failed send.
        if not ok:
            raise HTTPException(status_code=400, detail="Send failed — check Setup → Notifications")
        # Report the recipients.
        return {"sent": True, "to": recips}

    # ── hub tenant processing-modes (literal "hub" first segment) ──────────
    @app.patch("/sim/api/hub/tenants/{tenant}/processing-modes")
    async def set_processing_mode(request: Request, tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Set one processing mode for the tenant and push the change to its spokes."""
        # Take the single feature/value pair from the body.
        body = await request.json()
        feature, value = next(iter(body.items())) if body else (None, None)
        if not feature:
            raise HTTPException(status_code=400, detail="missing feature")
        # Save it.
        await store.set_processing_mode(tenant_id, feature, value)
        # central_api maps to the legacy webui-spoke's central_api.mode; every
        # polling feature also pushes the resolved processing_modes so the live
        # spoke idles its poller when the hub owns that API.
        payload: dict = {}
        if feature == "central_api" and value:
            payload = {"central_api": {"mode": "central" if value == "centralized" else "classic"}}
        if feature in ("central_api", "central_on_prem_api", "mist_api"):
            payload["processing_modes"] = await _cs_processing_modes(tenant_id)
        # Push only if there is something to send.
        pushed = await _push_config(tenant_id, payload) if payload else 0
        # Report the result.
        return {"saved": True, "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    # ── {tenant}/... param routes (registered last) ────────────────────────
    @app.get("/sim/api/{tenant}/spokes/{spoke_id}/config")
    async def get_spoke_config(tenant: str, spoke_id: str, tenant_id: str = Depends(get_tenant_id)):
        """Return a spoke's applied config."""
        # From the service.
        return await service.get_spoke_config(tenant_id, spoke_id)

    # ── Kill switch (global sim emergency stop) ───────────────────────────────
    # The legacy cs webui-spoke had a prominent kill-switch banner + one-click
    # toggle; the new arch buried kill_switch as a Sim Config field. These give
    # the hub a read + toggle that forward to the spoke's CS_GET_KILL_SWITCH /
    # CS_KILL_SWITCH (engine.set_kill_switch persists kill_switch.txt + short-
    # circuits every sim iteration to KILLED).
    @app.get("/sim/api/{tenant}/kill-switch")
    async def cs_get_kill_switch(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's kill-switch state from its spoke."""
        # Find the spoke; none means unknown.
        sid = hub.get_client_sim_spoke(tenant_id) if hasattr(hub, "get_client_sim_spoke") else None
        if not sid:
            return {"kill_switch": None, "spoke_connected": False}
        # Ask the spoke; failures mean unknown.
        try:
            result = await hub.request_response(sid, "CS_GET_KILL_SWITCH", {}, timeout=4.0)
        except Exception:
            return {"kill_switch": None, "spoke_connected": False}
        # Unwrap the reply and return the flag.
        data = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
        ks = data.get("kill_switch") if isinstance(data, dict) else None
        return {"kill_switch": bool(ks), "spoke_connected": True}

    @app.post("/sim/api/{tenant}/kill-switch")
    async def cs_set_kill_switch(request: Request, tenant: str,
                                 tenant_id: str = Depends(get_tenant_id)):
        """Turn the tenant's kill switch on or off on its spoke."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Forward the on/off flag.
        on = bool(body.get("on")) if isinstance(body, dict) else False
        return await _cs_forward(tenant_id, "CS_KILL_SWITCH", {"on": on})

    # ── Demo scenarios (named per-client failure presets, TTL + auto-expiry) ──
    # Ports the legacy cs webui-spoke demo system: trigger a named failure
    # (dns_fail/dhcp_fail/assoc_fail/auth_fail/ssidpw_fail/port_flap) on one
    # client for 120 min, or ``normal`` to clear. The override is ephemeral +
    # in-memory on the spoke (layered on top of persisted overrides at config
    # delivery), so it expires or clears back to the operator's prior setting.
    @app.post("/sim/api/{tenant}/demo/client/{hostname}/scenario")
    async def cs_demo_set_scenario(request: Request, tenant: str, hostname: str,
                                   tenant_id: str = Depends(get_tenant_id)):
        """Trigger a named demo failure scenario on one client."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # The scenario name is required.
        scenario = str(body.get("scenario") or "").strip() if isinstance(body, dict) else ""
        if not scenario:
            raise HTTPException(status_code=400, detail="missing 'scenario'")
        # Forward it to the spoke.
        return await _cs_forward(tenant_id, "CS_DEMO_SCENARIO",
                                 {"hostname": hostname, "scenario": scenario,
                                  "triggered_by": str(body.get("triggered_by") or "")})

    @app.delete("/sim/api/{tenant}/demo/client/{hostname}/scenario")
    async def cs_demo_clear_scenario(tenant: str, hostname: str,
                                     tenant_id: str = Depends(get_tenant_id)):
        """Clear a client's demo scenario."""
        # Forward to the spoke.
        return await _cs_forward(tenant_id, "CS_DEMO_CLEAR", {"hostname": hostname})

    @app.get("/sim/api/{tenant}/demo/active")
    async def cs_demo_active(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the active demo scenarios (empty if the spoke is offline)."""
        # Ask the spoke; offline means empty.
        try:
            return await _cs_forward(tenant_id, "CS_GET_DEMO_ACTIVE", {})
        except HTTPException:
            return {"active": [], "spoke_connected": False}

    @app.get("/sim/api/{tenant}/demo/scenarios")
    async def cs_demo_scenarios(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        # The scenario catalog is static; fall back to the canon if the spoke is
        # offline so the UI's dropdown still populates. (Mirrors
        # cs/lm-spoke/src/demo_scenarios.build_scenarios — kept in sync.)
        """Return the demo scenario catalog (built-in copy if the spoke is offline)."""
        _flags = ("dns_fail", "dhcp_fail", "assoc_fail", "auth_fail",
                  "ssidpw_fail", "mac_auth_fail", "port_flap")
        # Built-in catalog: normal (all off) plus one per flag.
        _canon = {"normal": {f: "off" for f in _flags}}
        for f in _flags:
            _canon[f] = {x: ("on" if x == f else "off") for x in _flags}
        # Prefer the spoke's catalog.
        try:
            return await _cs_forward(tenant_id, "CS_GET_DEMO_SCENARIOS", {})
        except HTTPException:
            return {"status": "SUCCESS", "scenarios": _canon}

    # ── per-client override Control Panel (ports the legacy cs webui-spoke) ──
    # Live sim-flag toggles per client + Apply / Clear / Apply-to-ALL, forwarded
    # to the spoke's CS_GET/SET/CLEAR/SET_ALL_CLIENT_OVERRIDES handlers (which
    # wrap the persisted ClientRegistry store — sticky across reconnects/reboots,
    # unlike the ephemeral demo flags). "control-all" is registered BEFORE the
    # {hostname} route so Starlette doesn't capture it as a hostname.
    @app.post("/sim/api/{tenant}/clients/control-all")
    async def cs_control_all(request: Request, tenant: str,
                             tenant_id: str = Depends(get_tenant_id)):
        """Apply the same overrides to every client on the tenant's spokes."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Accept {"overrides": {...}} or a bare flag dict.
        overrides = body.get("overrides") if isinstance(body, dict) else None
        if not isinstance(overrides, dict):
            overrides = {k: v for k, v in (body or {}).items()
                         if isinstance(body, dict)}
        # Forward to the spoke.
        return await _cs_forward(tenant_id, "CS_SET_ALL_CLIENT_OVERRIDES",
                                 {"overrides": overrides})

    # "Purge Clients" — drop every registered client on EVERY cs spoke bound
    # to the tenant (memory + clients.json on disk). Registered BEFORE the
    # {hostname}/control routes so Starlette doesn't capture a bare collection
    # DELETE as a hostname. After the spokes confirm, clear the hub's cached
    # `clients` for each of them so the next /aggregate/clients renders empty
    # immediately (the next CS_TELEMETRY at ~10s repopulates it if clients
    # beacon back).
    @app.delete("/sim/api/{tenant}/clients")
    async def cs_purge_clients(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        # Same multi-spoke bug as cs_delete_client (fixed in #146): _cs_forward
        # only hits the tenant's "primary" cs spoke. A multi-spoke tenant (e.g.
        # cs-svr-01..04) has clients registered across ALL of them, so purging
        # only the primary left the others' clients behind — "Purge Clients"
        # reported success while the untouched spokes' clients reappeared on
        # the next ~10s telemetry frame, looking like the purge never worked.
        """Purge every registered client on all of the tenant's spokes and clear the cache."""
        results = await _cs_forward_all(tenant_id, "CS_PURGE_CLIENTS", {})
        # Spokes that answered; 502 if none did.
        replied = [d for _sid, d in results if isinstance(d, dict)]
        if not replied:
            raise HTTPException(status_code=502,
                                detail="no client-sim spoke responded to the purge request")
        # Total purged across spokes.
        purged = sum(int(d.get("purged") or 0) for d in replied)
        try:
            # Drop cached clients for this tenant's spokes.
            for _sid, data in (getattr(hub, "simulations_cache", {}) or {}).items():
                try:
                    if not same_tenant(hub.state.get_spoke_tenant(_sid), tenant_id):
                        continue
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(data, dict):
                    data.pop("clients", None)
        except Exception:  # noqa: BLE001
            pass
        # Report the total.
        return {"status": "SUCCESS", "purged": purged}

    @app.delete("/sim/api/proxmox/host/{hostname}")
    async def cs_delete_proxmox_host(hostname: str, request: Request,
                                     tenant_id: str = Depends(get_tenant_id)):
        """Remove a Proxmox host row from the VM Server view + clear its cached
        data. For an intentionally shut-down host that otherwise lingers as a STALE
        row. Clears the hub's cached ``proxmox_hosts`` entry for this host across the
        tenant's cs spokes (immediate UI removal) and best-effort tells the owning
        spoke to drop it from ``proxmox_states`` so it isn't re-relayed. Works even
        if the spoke is offline (cache clear still applies)."""
        # Admin-only; the hostname is required.
        _require_admin(request)
        hn = (hostname or "").strip()
        if not hn:
            raise HTTPException(status_code=400, detail="hostname required")
        # Remove the host from each of this tenant's cached spokes.
        removed = 0
        cleared_sids = []
        cache = getattr(hub, "simulations_cache", None)
        if isinstance(cache, dict):
            for sid, cdata in list(cache.items()):
                # Skip malformed cache entries.
                if not isinstance(cdata, dict):
                    continue
                # Skip other tenants' spokes.
                try:
                    if not same_tenant(hub.state.get_spoke_tenant(sid), tenant_id):
                        continue
                except Exception:
                    pass
                # Drop the host's row from proxmox_hosts.
                touched = False
                ph = cdata.get("proxmox_hosts")
                if isinstance(ph, list):
                    new_ph = [h for h in ph
                              if str((h or {}).get("hostname", "")).strip() != hn]
                    if len(new_ph) != len(ph):
                        cdata["proxmox_hosts"] = new_ph
                        removed += len(ph) - len(new_ph)
                        touched = True
                # Prune the flat single-host mirrors that belong to this host too.
                for k in ("proxmox_vms", "usb_devices"):
                    lst = cdata.get(k)
                    if isinstance(lst, list):
                        pruned = [x for x in lst
                                  if str((x or {}).get("_agent_hostname")
                                         or (x or {}).get("node", "")).strip() != hn]
                        if len(pruned) != len(lst):
                            cdata[k] = pruned
                            touched = True
                # Note which spokes were changed.
                if touched:
                    cleared_sids.append(sid)
        # Best-effort: tell EVERY cs spoke of this tenant to drop it from
        # proxmox_states (+ its pxmx_site_map entry) so it doesn't re-appear on the
        # next relay or in Config → Sites. A host can linger on any of the
        # tenant's spokes (e.g. after its pxmx server moved to another tenant), so
        # notifying only the primary spoke left the stale row behind.
        forwarded = False
        # Ask every spoke to purge it; note whether any answered.
        try:
            results = await _cs_forward_all(tenant_id, "CS_PURGE_HOST", {"hostname": hn}, timeout=8.0)
            forwarded = any(isinstance(d, dict) for _sid, d in results)
        except Exception:
            pass
        # Refresh the site-map cache.
        _invalidate_pxmx_site_map(tenant_id)
        # Report the result.
        return {"status": "ok", "removed": removed, "spoke_notified": forwarded,
                "message": (f"Removed host {hn}"
                            + ("" if forwarded else " (spoke offline — cache cleared; "
                               "it will reappear only if a spoke relays it again)"))}

    @app.delete("/sim/api/{tenant}/clients/overrides")
    async def cs_clear_all_client_overrides(tenant: str,
                                            tenant_id: str = Depends(get_tenant_id)):
        """Bulk-clear the legacy per-client REGISTRY override layer on the spoke.

        Model A moved per-user overrides to ``user-overrides.conf``, but stale
        registry overrides (set via the old Control Panel, a prior bulk set, or
        a since-removed SimQuotaEngine assignment that didn't revert) persist in
        the spoke's ``clients.json`` and are baked into ``[username]`` by
        ``/api/config`` (client_api.py:304-313) — invisible in the User
        Overrides card (which reads user-overrides.conf) and in the Control
        Panel (cs_get_client_control reads the same). This wipes them for every
        registered client so the served ``simulation.conf`` drops the stale
        ``[username]`` sim flags on the next client fetch. Mirrors the per-host
        CS_CLEAR_CLIENT_OVERRIDES but fan-out to all clients in one shot."""
        # Clear on the spoke.
        result = await _cs_forward(tenant_id, "CS_CLEAR_ALL_CLIENT_OVERRIDES", {})
        # Mirror the clear into the hub cache so the Clients tab sim bars drop
        # the flags before the next ~10s telemetry frame (otherwise a stale
        # override reappears until the frame lands).
        # Drop cached overrides for this tenant's clients.
        try:
            for _sid, data in (getattr(hub, "simulations_cache", {}) or {}).items():
                try:
                    if not same_tenant(hub.state.get_spoke_tenant(_sid), tenant_id):
                        continue
                except Exception:  # noqa: BLE001
                    continue
                for c in (data.get("clients") or []):
                    if isinstance(c, dict):
                        c.pop("overrides", None)
        except Exception:  # noqa: BLE001
            pass
        # Return the spoke's reply.
        return result

    # Remove ONE client's registry record — the surgical counterpart to
    # "Purge Clients" (which wipes the entire fleet's history). For a single
    # stale/unrecognized entry (a renamed/recloned VM's old hostname left
    # behind, a one-off manual test client, etc.) that never ages out on its
    # own. Registered here (after /clients/overrides, before
    # /clients/{hostname}/control) so it can't shadow the more specific
    # /overrides route — both are 5-segment paths and Starlette matches in
    # registration order.
    @app.delete("/sim/api/{tenant}/clients/{hostname}")
    async def cs_delete_client(tenant: str, hostname: str,
                               tenant_id: str = Depends(get_tenant_id)):
        """Remove one client's registry record from all of the tenant's spokes."""
        # Delete everywhere and report.
        removed = await _delete_client_everywhere(tenant_id, hostname)
        return {"status": "SUCCESS", "hostname": hostname, "removed": removed}

    async def _delete_client_everywhere(tenant_id: str, hostname: str) -> bool:
        """Remove ONE client's registry record from EVERY client-sim spoke
        bound to the tenant, then mirror the removal into the hub cache.
        Shared by cs_delete_client (single, human-clicked) and the fleet
        scrub below (many, machine-driven). Raises 502 if no spoke could
        even be asked (none bound, or every forward errored) — never
        silently reports removed=False for a transport failure."""
        # Fan out to EVERY client-sim spoke bound to the tenant, not just the
        # "primary" one _cs_forward targets. A client's registry entry can
        # live on whichever spoke it's actually connected to — or, per
        # _build_clients_data's dedup comment, a phantom override-stub can
        # exist on the primary spoke while the real entry sits on another.
        # Deleting only the primary spoke's copy left the OTHER spoke's entry
        # rendering forever (dedup-merged into the same row) while reporting
        # "removed: false" — the primary genuinely never had it.
        results = await _cs_forward_all(tenant_id, "CS_DELETE_CLIENT", {"hostname": hostname})
        # Distinguish "every spoke answered and none had it" (genuine
        # not-found) from "no spoke could even be asked" (empty results / no
        # spoke bound / transport failure on all of them, non-dict replies).
        # Collapsing both into removed=False + a hardcoded SUCCESS meant a
        # total forwarding failure silently masqueraded as "already gone" —
        # the same misleading-message failure mode this endpoint exists to
        # fix, just moved from the single-spoke path to the all-failed path.
        # Spokes that answered; 502 if none did.
        replied = [d for _sid, d in results if isinstance(d, dict)]
        if not replied:
            raise HTTPException(status_code=502,
                                detail="no client-sim spoke responded to the delete request")
        # Removed if any spoke had it.
        removed = any(d.get("removed") for d in replied)
        # Mirror the removal into the hub cache so the row disappears before
        # the next ~10s telemetry frame (same pattern as Purge Clients).
        # Drop the client from this tenant's cache.
        try:
            for _sid, data in (getattr(hub, "simulations_cache", {}) or {}).items():
                try:
                    if not same_tenant(hub.state.get_spoke_tenant(_sid), tenant_id):
                        continue
                except Exception:  # noqa: BLE001
                    continue
                clients = data.get("clients")
                if isinstance(clients, list):
                    data["clients"] = [c for c in clients
                                       if not (isinstance(c, dict) and c.get("hostname") == hostname)]
        except Exception:  # noqa: BLE001
            pass
        # Whether it was removed.
        return removed

    # Real batches finish fast; a freshly-provisioned VM's telemetry can lag
    # a tick behind its client's first check-in. Require a client to have been
    # quiet for this long, on TOP of matching no VM, before the automatic
    # sweep touches it — the existence check is the primary signal, this is
    # just a race-condition buffer so a VM that was created seconds ago can't
    # get its brand-new client scrubbed before proxmox_vms catches up.
    _SCRUB_GRACE_S = 600

    def _stale_clients_no_vm(tenant_id: str) -> List[str]:
        """Registered clients whose hostname matches NO currently-known VM
        anywhere in the tenant's fleet, AND have been quiet for at least
        _SCRUB_GRACE_S. VM teardown (manual delete, fleet reclone,
        quarantine-destroy, hostname-audit reclone, ...) never notifies the
        client registry — none of those pxmx-side code paths call
        CS_DELETE_CLIENT — so a torn-down VM's client record only ever went
        away via a full Purge Clients or the 48h age-based prune_stale sweep.
        A recently-active client whose VM was destroyed minutes ago still
        reads as fresh to that age check, so it can linger for up to ~48h; at
        fleet-reclone/quota-churn scale that's how a Clients tab ends up
        showing far more rows than could possibly be real. This is the
        immediate, existence-based signal instead: not "have we heard from
        you lately" but "does a VM with your name exist at all right now".
        VM names are read from the hub's cached proxmox_vms (last-known state
        survives a host going merely offline, so a host that's simply
        unreachable right now doesn't cause its VMs' clients to be wrongly
        flagged — only a VM that's genuinely gone from the inventory does).

        Returns [] (skips the tenant entirely) when the fleet has no VM
        inventory data at all — a telemetry outage that emptied proxmox_vms
        fleet-wide must never read as "every VM is gone", which would scrub
        the whole registry."""
        # Collect every known VM name across the tenant's hosts.
        vm_names = set()
        saw_any_host = False
        # Per-host VM inventories.
        for _sid, data in service._spokes_for_tenant(tenant_id):
            for h in (data.get("proxmox_hosts") or []):
                saw_any_host = True
                for v in (h.get("proxmox_vms") or []):
                    n = str((v or {}).get("name") or "").strip()
                    if n:
                        vm_names.add(n)
            # Legacy single-host VM list.
            if data.get("proxmox_vms"):  # legacy single-host shape
                saw_any_host = True
                for v in data["proxmox_vms"]:
                    n = str((v or {}).get("name") or "").strip()
                    if n:
                        vm_names.add(n)
        # No inventory at all: skip, so nothing is wrongly scrubbed.
        if not saw_any_host:
            return []
        # Find clients with no matching VM.
        now = time.time()
        stale = []
        for _sid, data in service._spokes_for_tenant(tenant_id):
            # One check per unique hostname.
            for c in (data.get("clients") or []):
                c = c or {}
                h = str(c.get("hostname") or "").strip()
                if not h or h in vm_names or h in stale:
                    continue
                # Last-seen time (0 when unknown).
                try:
                    ls = float(c.get("last_seen") or 0)
                except (TypeError, ValueError):
                    ls = 0.0
                # Skip clients seen within the grace period.
                if ls and (now - ls) < _SCRUB_GRACE_S:
                    continue
                # Stale.
                stale.append(h)
        # Return the stale hostnames.
        return stale

    async def _clients_scrub_loop() -> None:
        """Automatic fleet-vs-registry reconciliation — the same underlying
        delete _delete_client_everywhere uses for the human-clicked Remove
        button, just self-triggered per tenant instead of one hostname at a
        time on demand. See _stale_clients_no_vm for why this exists (VM
        teardown never notifies the client registry, so nothing else catches
        this on a useful timescale). Runs alongside the 15-min reconcile-push
        backstop; deliberately not gated on that loop's cadence or errors.
        Started from main.py."""
        # Sweep every 15 minutes; a failure never kills the loop.
        while True:
            try:
                # Check each tenant separately.
                for tid in _all_tenant_ids():
                    # Find stale clients; skip the tenant if the check fails.
                    try:
                        stale = _stale_clients_no_vm(tid)
                    except Exception as exc:  # noqa: BLE001
                        logger.warning(f"clients scrub: {tid} stale-check failed: {exc}")
                        continue
                    # Nothing stale.
                    if not stale:
                        continue
                    # Delete them all at the same time; exceptions are returned, not raised.
                    results = await asyncio.gather(
                        *[_delete_client_everywhere(tid, h) for h in stale],
                        return_exceptions=True)
                    # Log those actually removed.
                    removed = [h for h, r in zip(stale, results) if r is True]
                    if removed:
                        logger.info("clients scrub (%s): removed %d client(s) with no matching VM: %s",
                                   tid, len(removed), removed)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — a sweep must not kill the loop
                logger.warning(f"clients scrub loop: {exc}")
            await asyncio.sleep(900)

    # Expose the loop for startup scheduling.
    try:
        hub._clients_scrub_loop = _clients_scrub_loop
    except Exception:  # noqa: BLE001
        pass

    @app.get("/sim/api/{tenant}/clients/{hostname}/control")
    async def cs_get_client_control(tenant: str, hostname: str,
                                    tenant_id: str = Depends(get_tenant_id)):
        # Model A: per-client sim overrides live in user-overrides.conf
        # [username], so seed the control panel from there (the same place the
        # toggles write) rather than the legacy per-client registry.
        """Return a client's per-user sim overrides from user-overrides.conf."""
        # Map the hostname to its username.
        username = _username_for(hostname)
        # Read the current overrides text (empty overrides on any error).
        try:
            text = await _current_user_overrides_text(tenant_id)
            # Case-preserving parse; None if malformed.
            p = configparser.ConfigParser()
            p.optionxform = str
            try:
                p.read_string(text or "")
            except Exception:  # noqa: BLE001
                p = None
            # Collect the sim flags in the user's section.
            ov = {}
            if p is not None and p.has_section(username):
                for k in p.options(username):
                    if k in _CS_SIM_FLAGS:
                        ov[k] = p.get(username, k)
            # Return them.
            return {"status": "SUCCESS", "hostname": hostname,
                    "username": username, "overrides": ov}
        except Exception:  # noqa: BLE001
            return {"status": "SUCCESS", "hostname": hostname, "overrides": {}}

    @app.post("/sim/api/{tenant}/clients/{hostname}/control")
    async def cs_set_client_control(request: Request, tenant: str, hostname: str,
                                    tenant_id: str = Depends(get_tenant_id)):
        """Set a client's per-user sim overrides in user-overrides.conf."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Accept {"overrides": {...}} or inline flags.
        overrides = body.get("overrides") if isinstance(body, dict) else None
        if not isinstance(overrides, dict):
            # Also accept the flags inline ({"dns_fail":"on",...}) for parity with
            # the spoke's HTTP client_api endpoint.
            overrides = {k: v for k, v in (body or {}).items()
                         if isinstance(body, dict)}
        # Model A: write a per-USER override to user-overrides.conf (visible in
        # the Config Editor; synced to GitHub when a token is configured).
        return await _write_user_override(tenant_id, hostname, overrides, clear=False)

    @app.delete("/sim/api/{tenant}/clients/{hostname}/control")
    async def cs_clear_client_control(tenant: str, hostname: str,
                                      tenant_id: str = Depends(get_tenant_id)):
        """Clear a client's per-user sim overrides."""
        # Clear all sim flags for the user.
        return await _write_user_override(tenant_id, hostname, {}, clear=True)

    # ── per-host USB VMID overrides ─────────────────────────────────────────
    # Optional per-host vmid_start/vmid_end/vm_set_override that override the
    # global VMID range for one proxmox host. The pxmx agent derives each host's
    # batch from its hostname suffix by default; these let the cs speak pin a
    # specific host's range instead. Persisted by the cs spoke (cs_settings.json
    # ``host_usb_overrides``); the hub only forwards. Gated by the cs module
    # access right via the http access_control_middleware (same as /clients/*).
    @app.get("/sim/api/{tenant}/cs/host-usb-override")
    async def cs_get_host_usb_overrides(tenant: str,
                                        tenant_id: str = Depends(get_tenant_id)):
        """Return the per-host USB VMID overrides from the spoke."""
        # Forward to the spoke.
        return await _cs_forward(tenant_id, "CS_GET_HOST_USB_OVERRIDES", {})

    @app.post("/sim/api/{tenant}/cs/host-usb-override/{hostname}")
    async def cs_set_host_usb_override(request: Request, tenant: str, hostname: str,
                                       tenant_id: str = Depends(get_tenant_id)):
        """Set one host's USB VMID override on the spoke."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Accept {"knobs": {...}} or inline knobs.
        knobs = body.get("knobs") if isinstance(body, dict) else None
        if not isinstance(knobs, dict):
            # Accept the knobs inline ({"vmid_start":91000,"vmid_end":91999}).
            knobs = {k: v for k, v in (body or {}).items() if isinstance(body, dict)}
        # Forward to the spoke.
        return await _cs_forward(tenant_id, "CS_SET_HOST_USB_OVERRIDE",
                                 {"hostname": hostname, "knobs": knobs})

    @app.delete("/sim/api/{tenant}/cs/host-usb-override/{hostname}")
    async def cs_clear_host_usb_override(tenant: str, hostname: str,
                                         tenant_id: str = Depends(get_tenant_id)):
        """Clear one host's USB VMID override on the spoke."""
        # Forward to the spoke.
        return await _cs_forward(tenant_id, "CS_CLEAR_HOST_USB_OVERRIDE",
                                 {"hostname": hostname})

    @app.get("/sim/api/{tenant}/config/simulation-conf")
    async def get_sim_conf(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        # The spoke's actual simulation.conf content, relayed in telemetry.
        """Return the spoke's current simulation.conf text from telemetry."""
        sid = hub.get_client_sim_spoke(tenant_id) if hasattr(hub, "get_client_sim_spoke") else None
        # Its cached telemetry, if any.
        data = (getattr(hub, "simulations_cache", {}) or {}).get(sid, {}) if sid else {}
        # Return the content.
        return {"content": data.get("sim_conf_content") or "", "sha": ""}

    @app.put("/sim/api/{tenant}/config/simulation-conf")
    async def put_sim_conf(request: Request, tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Save simulation.conf (commit it to GitHub in GitHub mode) and push it to the spokes."""
        # The new content from the body.
        body = await request.json()
        content = body.get("content", "") if isinstance(body, dict) else ""
        # Fails with 403 if the tenant's config is read-only.
        source = await _require_config_writable(tenant_id)  # 403 if github + no key
        # Save as the hub-owned override.
        await store.set_sim_conf_content(tenant_id, content)
        # Hub is the sole GitHub client: on a GitHub-managed tenant the HUB
        # commits+pushes this edit to the repo (the spoke is a follower and no
        # longer pushes). Best-effort — a GitHub failure still saves + fans out.
        if source == "github":
            await _commit_config_to_github(
                tenant_id, github_config_client.SIM_CONF_PATH, content,
                "Update simulation.conf via Lab Manager")
        # Clear the quota catalog cache.
        _invalidate_sim_quota_catalog(tenant_id)  # sims/sites derive from this
        # Push the new text.
        pushed = await _push_config(tenant_id, {"sim_conf_override": content})
        # Re-merge + re-push effective quotas so a config change that removes a
        # sim primitive re-validates the tenant's quotas against SIM_META (a
        # quota pointing at a now-unknown sim is dropped) and the spoke
        # reconciles against the refreshed list.
        # Re-push quotas (0 on error).
        try:
            qpushed = await _push_sim_quotas(tenant_id)
        except Exception:  # noqa: BLE001
            qpushed = 0
        # Report the result.
        return {"saved": True, "synced_spokes": pushed, "quota_spokes": qpushed,
                "source": source}

    @app.get("/sim/api/{tenant}/clients/sim-overrides")
    async def get_client_overrides(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's stored per-user overrides."""
        # Read from the store.
        return await store.get_user_overrides(tenant_id)

    # ── Simulations Config tab (legacy solutions-hpe/client-sim port) ──────────
    # A structured editor for simulation.conf (sections [simulation]/[server]/
    # [address]/[s0]–[s9]) and user-overrides.conf (per-user sections). The hub
    # is the source of truth for hub-owned config: edits save as the hub-managed
    # override (``sim_conf_override`` / ``user_conf_override`` INI text →
    # CS_CONFIG_UPDATE → spoke writes configs/hub-*-overrides.conf → merged on
    # top of the repo base files by sim_config.load_configs). The spoke's
    # CS_GET_CONFIG returns the MERGED effective config, which is what the
    # editor reads back on Refresh (so the UI shows what's actually in effect,
    # not just the override layer).

    @app.get("/sim/api/{tenant}/config/simulation-conf-parsed")
    async def get_sim_conf_parsed(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Structured simulation.conf view — ``{sections: {section: {k:v}}}``.

        The HUB is the config authority: it pulls simulation.conf from GitHub
        (or owns it in Hub mode) into the store, so the editor shows that stored
        config DIRECTLY — the value pulled from GitHub / hub-owned — with no
        dependency on a spoke round-trip that can return blank. Falls back to the
        spoke's merged effective config only when the hub store is still empty
        (the brief pre-first-pull bootstrap for a github tenant). ``source`` says
        which: ``hub`` (authoritative store) | ``spoke`` (bootstrap fallback).
        """
        # Stored text; source defaults to hub.
        raw = (await store.get_sim_conf_content(tenant_id)) or ""
        source = "hub"
        # Hub or GitHub mode (GitHub on error).
        try:
            mode = "hub" if (await store.get_source_of_truth(tenant_id)) == "hub" else "github"
        except Exception:  # noqa: BLE001
            mode = "github"
        # Store empty: fall back to the spoke.
        if not raw.strip():
            # Hub store empty (github tenant not yet pulled) — ask the spoke for
            # its current effective config so the editor still renders.
            try:
                data = await _cs_forward(tenant_id, "CS_GET_CONFIG", {}, timeout=6.0)
                _sr = (data or {}).get("simulation_conf", "") if isinstance(data, dict) else ""
                if (_sr or "").strip():
                    raw = _sr
                    source = "spoke"
            except HTTPException as exc:
                logger.info("sim-conf-parsed: hub store empty + CS_GET_CONFIG failed (%s)", exc.detail)
        # Distinguish a truly-offline spoke from one that IS connected but whose
        # live CS_GET_CONFIG round-trip failed/timed out (e.g. its event loop was
        # momentarily busy) — the editor mislabeled the latter as "spoke offline".
        # Whether the spoke is connected.
        spoke_connected = False
        try:
            _sid = hub.get_client_sim_spoke(tenant_id) if hasattr(hub, "get_client_sim_spoke") else None
            spoke_connected = bool(_sid and hub._primary_key(_sid) in getattr(hub, "active_connections", {}))
        except Exception:
            spoke_connected = False
        # Return the parsed sections, raw text and metadata.
        return {"sections": _parse_ini_sections(raw), "raw": raw,
                "mode": mode, "source": source,
                "spoke_connected": spoke_connected,
                "fetched_at": _now_iso()}

    @app.get("/sim/api/{tenant}/config/user-overrides-conf")
    async def get_user_overrides_conf(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Raw user-overrides.conf for the per-user editor.

        The HUB is the config authority: show the stored user_overrides_content
        (pulled from GitHub / hub-owned) DIRECTLY. Falls back to the spoke's
        effective user_overrides only when the hub store is still empty AND the
        tenant hasn't been pulled yet (an empty store is otherwise the real value
        — user-overrides.conf is commonly empty). ``source``: ``hub`` | ``spoke``.
        """
        # Stored text; source defaults to hub.
        content = (await store.get_user_overrides_content(tenant_id)) or ""
        source = "hub"
        # Hub or GitHub mode (GitHub on error).
        try:
            mode = "hub" if (await store.get_source_of_truth(tenant_id)) == "hub" else "github"
        except Exception:  # noqa: BLE001
            mode = "github"
        if not content.strip() and not (await store.get_sim_conf_content(tenant_id) or "").strip():
            # Nothing pulled yet (bootstrap) — ask the spoke so the editor renders.
            try:
                data = await _cs_forward(tenant_id, "CS_GET_CONFIG", {}, timeout=6.0)
                _uo = (data or {}).get("user_overrides", "") if isinstance(data, dict) else ""
                if (_uo or "").strip():
                    content = _uo
                    source = "spoke"
            except HTTPException as exc:
                logger.info("user-overrides-conf: hub store empty + CS_GET_CONFIG failed (%s)", exc.detail)
        # Return the text and metadata.
        return {"content": content, "mode": mode, "source": source,
                "fetched_at": _now_iso()}

    @app.put("/sim/api/{tenant}/config/user-overrides-conf")
    async def put_user_overrides_conf(request: Request, tenant: str,
                                      tenant_id: str = Depends(get_tenant_id)):
        """Save the full user-overrides.conf override + push to the spoke.

        Validates the INI parses (422 on a malformed file) before persisting or
        pushing, mirroring the spoke-side ``sim_config.validate_ini_text`` gate.
        """
        # The new content from the body.
        body = await request.json()
        content = (body.get("content", "") if isinstance(body, dict) else "") or ""
        # Fails with 403 if the tenant's config is read-only.
        source = await _require_config_writable(tenant_id)  # 403 if github + no key
        # Validate parse before saving so a bad edit doesn't overwrite the canon.
        if content.strip() and not _parse_ini_sections(content):
            raise HTTPException(status_code=422, detail="Invalid INI: could not parse user-overrides.conf")
        # Save as the hub-owned override.
        await store.set_user_overrides_content(tenant_id, content)
        # Hub is the sole GitHub client: commit the edit to the repo on a
        # GitHub-managed tenant (best-effort; the spoke no longer pushes).
        if source == "github":
            await _commit_config_to_github(
                tenant_id, github_config_client.USER_OVERRIDES_PATH, content,
                "Update user-overrides.conf via Lab Manager")
        # Push the new text.
        pushed = await _push_config(tenant_id, {"user_conf_override": content})
        # Per-user wsite/sim-flag overrides shift a quota's site pool + sim
        # eligibility, so re-merge + re-push effective quotas (the spoke
        # reconciles against the refreshed list).
        try:
            qpushed = await _push_sim_quotas(tenant_id)
        except Exception:  # noqa: BLE001
            qpushed = 0
        # Report the result.
        return {"saved": True, "synced_spokes": pushed, "quota_spokes": qpushed,
                "source": source}

    @app.get("/sim/api/{tenant}/settings")
    async def get_settings(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's settings, with the SMTP password hidden."""
        # Load from the store.
        settings = await store.get_settings(tenant_id)
        # Never echo the password (legacy plaintext smtp_pass or the Fernet
        # ciphertext) to the UI — surface a has_password flag instead.
        # Copy the notifications, note whether a password exists, then remove it.
        notif = dict(settings.get("notifications") or {})
        has_pw = bool(notif.get("smtp_password_enc") or notif.get("smtp_pass"))
        for _k in ("smtp_pass", "smtp_password", "smtp_password_enc"):
            notif.pop(_k, None)
        # Expose only the flag.
        notif["has_password"] = has_pw
        settings["notifications"] = notif
        # Return the sanitised settings.
        return settings

    @app.post("/sim/api/{tenant}/settings/notifications")
    async def set_notifications(request: Request, tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Save the tenant's notification recipients (sender settings are hub-global)."""
        # Parse the body.
        body = await request.json()
        cfg = body if isinstance(body, dict) else {}
        # The hub sends this tenant's spoke out-of-contact alerts itself, using
        # the hub's global notifications config (provider / ACS creds /
        # from_email — see Hub → Setup → Notifications). The tenant only
        # supplies a recipient list; nothing is pushed to the spoke and no
        # sender creds are stored here (the spoke-sent email path is retired).
        # Legacy sender-config fields already on disk are preserved untouched
        # (non-destructive) in case the spoke-sent path is ever revived.
        # Update only the recipients, keeping any legacy fields.
        cur = await store.get_notifications(tenant_id) or {}
        stored = dict(cur)
        stored["to_emails"] = cfg.get("to_emails")
        # Save.
        await store.set_notifications(tenant_id, stored)
        return {"saved": True}

    @app.get("/sim/api/{tenant}/spokes")
    async def list_spokes(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Legacy per-tenant spokes endpoint; always returns an empty list."""
        # Nothing to return.
        return []

    # ── Client-Simulation command queue (D2) ───────────────────────────────
    # The cs UI (and any LM-native UI) enqueues VM actions here; the hub's
    # CSBridgePoller (gateway/cs_bridge.py) polls the cs spoke's inbox and
    # relays each command to the unified pxmx agent as CS_COMMAND, then acks
    # the terminal result. Body: {action, args?|<inline vmid...>, target?, type?}.
    @app.get("/sim/api/{tenant}/pools")
    async def cs_list_pools(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Proxmox resource pools across every Client-Sim spoke, for the
        sim-client Pool dropdown.

        Unioned tenant-wide, but each pool also reports WHICH hosts have it:
        pools are cluster-wide, yet a fleet of standalone nodes each has its own
        set, and picking one that only exists on some hosts would make clones
        fail on the rest. The UI flags a partial pool rather than hiding it."""
        # Ask every spoke for its pools.
        results = await _cs_forward_all(tenant_id, "CS_GET_POOLS", {}, timeout=20.0)
        # Accumulators for the union.
        by_pool: dict = {}
        hosts: set = set()
        errors: dict = {}
        selected = ""
        # Merge each spoke's reply.
        for _sid, data in results:
            # Skip spokes that failed.
            if not isinstance(data, dict):
                continue
            for pid, hs in (data.get("by_pool") or {}).items():
                by_pool.setdefault(str(pid), set()).update(hs or [])
            hosts.update(data.get("hosts") or [])
            errors.update(data.get("errors") or {})
            selected = selected or str(data.get("selected") or "")
        # Return the sorted union.
        return {"pools": sorted(by_pool),
                "by_pool": {k: sorted(v) for k, v in by_pool.items()},
                "hosts": sorted(hosts), "errors": errors,
                "selected": selected,
                "spokes": len([1 for _s, d in results if isinstance(d, dict)])}

    @app.post("/sim/api/{tenant}/pools/add-existing")
    async def cs_pool_add_existing(request: Request, tenant: str,
                                   tenant_id: str = Depends(get_tenant_id)):
        """Retrofit already-provisioned sim VMs into the configured pool.

        New clones join via ``qm clone --pool``; this exists for VMs created
        before a pool was set. The agent guards to the sim VMID range, so it can
        never sweep a non-sim VM in."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            body = {}
        # Target pool, sent to every spoke.
        pool = str((body or {}).get("pool") or "").strip()
        results = await _cs_forward_all(tenant_id, "CS_POOL_ADD_EXISTING",
                                        {"pool": pool}, timeout=90.0)
        # Total added and per-spoke errors.
        added, errors = 0, {}
        for _sid, data in results:
            # Unreachable spokes count as errors.
            if not isinstance(data, dict):
                errors[str(_sid)] = "spoke unreachable"
                continue
            added += int(data.get("added") or 0)
            errors.update(data.get("errors") or {})
        # No spokes at all.
        if not results:
            raise HTTPException(status_code=503, detail="No spoke connected")
        # SUCCESS or PARTIAL.
        return {"status": "SUCCESS" if not errors else "PARTIAL",
                "added": added, "errors": errors}

    @app.post("/sim/api/{tenant}/proxmx/command")
    async def cs_enqueue_command(request: Request, tenant: str,
                                 tenant_id: str = Depends(get_tenant_id)):
        """Queue a Proxmox VM command on the tenant's spoke, or on every spoke for fleet actions."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        body = body if isinstance(body, dict) else {}
        # The action is required.
        action = str(body.get("action") or "").strip()
        if not action:
            raise HTTPException(status_code=400, detail="missing 'action'")
        # Accept either an explicit "args" object or inline fields
        # ({action:"start_vm", vmid:90050}) — the legacy cs UI posts the latter.
        if isinstance(body.get("args"), dict):
            args = body["args"]
        else:
            args = {k: v for k, v in body.items()
                    if k not in ("action", "target", "type", "all_spokes")}
        # Command envelope for the spoke.
        payload = {"target": body.get("target") or "proxmox",
                   "action": action, "args": args, "type": body.get("type")}

        # FLEET-WIDE actions (all_spokes) fan out to every bound cs spoke instead
        # of the tenant's first one. The USB quarantine / exclusion lists are
        # PER-HOST state and each cs spoke owns its own Proxmox host(s), so
        # "clear the quarantine" is only meaningful across the whole fleet —
        # sending it to whichever spoke get_client_sim_spoke happened to return
        # cleared exactly one host and silently left the rest quarantined.
        # Everything else stays single-spoke: a start_vm/stop_vm targets one VM
        # on one host and must NOT be broadcast.
        if body.get("all_spokes"):
            # Prefer the plural spoke lookup.
            spoke_ids: list = []
            get_spokes = getattr(hub, "get_client_sim_spokes", None)
            if callable(get_spokes):
                try:
                    spoke_ids = list(get_spokes(tenant_id) or [])
                except Exception:  # noqa: BLE001
                    spoke_ids = []
            # Fall back to the singular lookup.
            if not spoke_ids:
                get_spoke = getattr(hub, "get_client_sim_spoke", None)
                sid = get_spoke(tenant_id) if callable(get_spoke) else None
                spoke_ids = [sid] if sid else []
            # No spokes: 503.
            if not spoke_ids:
                raise HTTPException(status_code=503, detail="No spoke connected")
            # Clearing the quarantine / exclusion list is idempotent and
            # self-repairing, so an unreachable spoke is QUEUED (delivered on
            # reconnect) rather than losing the operator's intent to a 502.
            # Destructive actions (clear_usb_history) are never queued: a
            # delayed purge could land after a hardware change it predates.
            queueable = action in _QUEUEABLE_FLEET_ACTIONS

            def _label(sid):
                """Return a friendly label for a spoke (its id on error)."""
                # Use the hub's label helper when present.
                fn = getattr(hub, "_spoke_label", None)
                try:
                    return str(fn(sid)) if callable(fn) else str(sid)
                except Exception:  # noqa: BLE001 — a label must never break the fan-out
                    return str(sid)

            async def _one(sid):
                """Send the command to one spoke and return (outcome, label-or-message)."""
                # Friendly name for messages.
                label = _label(sid)
                # Queue-able actions may be queued; others must be live.
                try:
                    if queueable:
                        r = await hub.push_or_queue_to_spoke(
                            sid, "CS_QUEUE_COMMAND", payload, timeout=5.0)
                        if isinstance(r, dict) and r.get("queued"):
                            return "queued", label
                        r = r.get("result") if isinstance(r, dict) else r
                    else:
                        r = await hub.request_response(sid, "CS_QUEUE_COMMAND", payload, timeout=5.0)
                except Exception as exc:  # noqa: BLE001 — one spoke must not abort the fan-out
                    return "error", f"{label}: {exc}"
                # Unwrap the reply; a spoke ERROR is a refusal.
                d = r.get("payload", {}).get("data", r) if isinstance(r, dict) else r
                if isinstance(d, dict) and d.get("status") == "ERROR":
                    return "refusal", f"{label}: {d.get('message', 'refused')}"
                # Delivered.
                return "pushed", label

            # Concurrent: N unresponsive spokes cost one timeout, not N.
            outcomes = await asyncio.gather(*(_one(sid) for sid in spoke_ids),
                                            return_exceptions=False)
            # Sort the outcomes into buckets.
            pushed = sum(1 for k, _ in outcomes if k == "pushed")
            queued = [t for k, t in outcomes if k == "queued"]
            errors = [t for k, t in outcomes if k == "error"]
            refusals = [t for k, t in outcomes if k == "refusal"]
            # Partial success is reported, not raised: clearing 3 of 4 spokes is
            # a materially different outcome from clearing none, and the operator
            # needs to know WHICH failed.
            # Nothing accepted: 502 with the reasons.
            if not (pushed or queued):
                raise HTTPException(
                    status_code=502,
                    detail="; ".join(errors + refusals) or "no spoke accepted the command")
            # Report the per-spoke outcome.
            return {"status": "SUCCESS", "pushed_to_spokes": pushed,
                    "queued_to_spokes": len(queued),
                    "spokes_total": len(spoke_ids),
                    "errors": errors, "refusals": refusals, "queued": queued}

        # Single-spoke path: find the spoke.
        sid = hub.get_client_sim_spoke(tenant_id) if hasattr(hub, "get_client_sim_spoke") else None
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        # Send live; transport errors give 502.
        try:
            result = await hub.request_response(sid, "CS_QUEUE_COMMAND", payload, timeout=5.0)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"enqueue failed: {exc}")
        # Unwrap the reply.
        data = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
        if isinstance(data, dict) and data.get("status") == "ERROR":
            # Safeguard refusal (protected vmid / below sim floor) → 403.
            raise HTTPException(status_code=403, detail=data.get("message", "refused"))
        # Return the spoke's data.
        return data

    @app.get("/sim/api/{tenant}/proxmx/commands")
    async def cs_list_commands(tenant: str, tenant_id: str = Depends(get_tenant_id),
                               live: bool = False):
        """List the tenant's command queue, merged across every Client-Sim spoke
        bound to it (cached unless live=1). Each spoke holds the commands filed
        under the agents connected to it, so reading only the elected broker's
        queue hid the rest."""
        # Find the spokes; no tenant (admin without a selection) or none means
        # an empty list, never every tenant's queue.
        sids = _cs_spoke_ids(tenant_id) if tenant_id else []
        if not sids:
            return {"commands": [], "spoke_connected": False}
        # Serve each spoke's queue from its cached CS_TELEMETRY payload (the cs
        # spoke includes its command queue in every ~10s telemetry frame) so the
        # VM Server → Command Queue view loads instantly instead of a live 15s
        # request_response that stalls when a spoke is busy. The WebUI passes
        # live=1 after a Send/Delete/Clear to reflect the mutation immediately;
        # only a spoke with no cached queue (cold start) or a live request is
        # fetched live, so one unreachable spoke never hides the others' queues.
        queues, live_sids = [], []
        for sid in sids:
            cq = None if live else _cached_command_queue(hub, sid)
            if cq is None:
                live_sids.append(sid)
            else:
                queues.append(cq)
        unreachable = 0
        if live_sids:
            results = await asyncio.gather(*[
                hub.request_response(sid, "CS_GET_COMMANDS", {}, timeout=15.0)
                for sid in live_sids], return_exceptions=True)
            for r in results:
                d = r.get("payload", {}).get("data", r) if isinstance(r, dict) else None
                if isinstance(d, dict) and d.get("status") != "ERROR" and isinstance(d.get("commands"), list):
                    queues.append(d["commands"])
                else:
                    unreachable += 1
        if not queues:
            raise HTTPException(status_code=502, detail="list failed: no spoke answered")
        out = {"commands": _merge_command_queues(queues), "spoke_connected": True}
        if unreachable:
            out["unreachable_spokes"] = unreachable
        return out

    @app.get("/sim/api/{tenant}/cs-bridge-status")
    async def cs_bridge_status(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Per-agent CS-bridge state for the WebUI "CS Bridge Status" panel —
        lets an Azure-hub operator diagnose 'why isn't svr-02 deleting' (is the
        bridge reaching it? are commands re-queued or failing?) without SSH.
        Reads the CSBridgePoller instance stored on the hub by
        run_cs_bridge_loop. Returns {} if the bridge hasn't started yet."""
        # No bridge yet: unavailable.
        bridge = getattr(hub, "cs_bridge", None)
        if bridge is None or not hasattr(bridge, "status_snapshot"):
            return {"agents": [], "available": False}
        # Snapshot it; errors are reported, never raised.
        try:
            snap = bridge.status_snapshot()
        except Exception as exc:  # noqa: BLE001 — never 500 the panel
            return {"agents": [], "available": False, "error": str(exc)}
        # Mark it available and return it.
        snap["available"] = True
        return snap

    # ── VM Server fleet operations + per-spoke actions (Wave 1) ──────────────
    # All forward to the cs spoke via CS_QUEUE_COMMAND (the spoke's CSBridge
    # dispatches fleet types through _apply_relay_command_batch and plain VM
    # actions through _queue_command). Spoke-connected status errors → 503.

    @app.post("/sim/api/{tenant}/spokes/{spoke_id}/proxmox-command")
    async def cs_spoke_proxmox_command(request: Request, tenant: str, spoke_id: str,
                                        tenant_id: str = Depends(get_tenant_id)):
        """Per-spoke/per-VM action. Body: {action, args?, target?}. ``target``
        defaults to the spoke's primary proxmox hostname (resolved from the
        cached telemetry) so the UI can address a host by spoke_id alone."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        body = body if isinstance(body, dict) else {}
        # Default host for items that don't specify their own target.
        def _default_target():
            """Return the spoke's primary Proxmox hostname from cached telemetry ("proxmox" if
            unknown).
            """
            # Read node.hostname from the cached Proxmox block.
            cache = _tenant_cache(tenant_id).get(spoke_id, {})
            px = cache.get("proxmox") or {}
            node = (px.get("node") or {}) if isinstance(px, dict) else {}
            return (node.get("hostname") or "proxmox") if isinstance(node, dict) else "proxmox"
        # Bulk path: an ``items`` list queues MANY VM commands in ONE forward to the
        # spoke (the UI groups a multi-VM action by spoke and sends one call each),
        # instead of one WS round-trip per VM. Each item keeps its own target so
        # VMs route to their own host.
        items = body.get("items")
        if isinstance(items, list) and items:
            # Normalise each valid item.
            norm = []
            for it in items:
                if not isinstance(it, dict):
                    continue
                # Skip items without an action.
                iact = str(it.get("action") or "").strip()
                if not iact:
                    continue
                norm.append({
                    "target": it.get("target") or _default_target(),
                    "action": iact,
                    "args": it.get("args") if isinstance(it.get("args"), dict) else {},
                    "type": it.get("type"),
                })
            # Nothing valid: 400.
            if not norm:
                raise HTTPException(status_code=400, detail="no valid items")
            # Refuse when the bridge can't reach a target.
            blocked = _bridge_undeliverable({it["target"] for it in norm})
            if blocked:
                raise HTTPException(status_code=409, detail=blocked)
            # Forward all items in one call.
            return await _cs_forward(tenant_id, "CS_QUEUE_COMMAND", {"items": norm})
        # Single-command path: the action is required.
        action = str(body.get("action") or "").strip()
        if not action:
            raise HTTPException(status_code=400, detail="missing 'action'")
        # Explicit args, or the remaining inline fields.
        args = body.get("args") if isinstance(body.get("args"), dict) else \
            {k: v for k, v in body.items() if k not in ("action", "target", "type")}
        # Target host (defaults to the spoke's primary host).
        target = body.get("target") or _default_target()
        # Refuse when the bridge can't reach it.
        blocked = _bridge_undeliverable({target})
        if blocked:
            raise HTTPException(status_code=409, detail=blocked)
        # Forward the command.
        payload = {"target": target, "action": action, "args": args, "type": body.get("type")}
        return await _cs_forward(tenant_id, "CS_QUEUE_COMMAND", payload)

    @app.post("/sim/api/{tenant}/vm-console")
    async def cs_vm_console(request: Request, tenant: str,
                            tenant_id: str = Depends(get_tenant_id)):
        """VNC console for a cs sim VM — the cs-VM-Server-table analogue of
        ``/api/pxmx/console``. Body: ``{spoke_id, vmid, node, agent_id?, type?}``.

        cs sim VMs are qemu VMs on Proxmox hosts whose pxmx agents dial the
        cs spoke (not the pxmx hypervisor spoke), so this mints a one-shot
        ``session_id`` + ``ws_token`` and sends ``VNC_START`` to the cs spoke
        that owns the VM — which relays it to its pxmx agent
        (``handlers_agents.py`` VNC_START: resolves the agent from ``node``/
        ``cluster`` against its connected agents, opens the Proxmox
        vncwebsocket, returns the ticket = the RFB password). The browser then
        connects to the SAME spoke-agnostic ``/ws/console/{session_id}?token=…``
        byte relay the pxmx console uses; only the registered ``spoke_id``
        differs (cs spoke vs pxmx hypervisor spoke).

        Auth mirrors the pxmx console: Global Admin → any VM; otherwise a
        write-user/tenant-admin (``has_edit_access`` — console is control-tier)
        AND the spoke must be bound to the session's tenant. ``tenant_id`` is
        already session-authorized by ``get_tenant_id``; the spoke-binding check
        is the per-VM ownership gate (a cs spoke is single-tenant, so a VM on a
        spoke bound to the session's tenant is the session's VM)."""
        # Local imports: ids and tokens.
        import uuid as _uuid
        import secrets as _secrets
        # Login required.
        sess = session_user_fn(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        body = body if isinstance(body, dict) else {}
        # Spoke, VM id (must be an int), node, agent and VM type.
        spoke_id = str(body.get("spoke_id") or "").strip()
        try:
            vmid = int(body.get("vmid"))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="invalid vmid")
        node = str(body.get("node") or "").strip()
        agent_id = str(body.get("agent_id") or "").strip()
        vm_type = str(body.get("type") or "qemu")
        # The cs spokes visible to this tenant (bound + an UNASSIGNED spoke the
        # tenant implicitly claims — see get_client_sim_spokes). A multi-spoke
        # tenant (cs-svr-02/03/04) MUST route VNC_START to the spoke whose agent
        # owns the VM's host, so the body's spoke_id (the VM's owning spoke,
        # supplied by the VM table row) is preferred; it must be one of the
        # tenant's spokes or the request is foreign → 403 (not a silent fallback
        # to the primary, which would route to the wrong host and 502).
        tenant_spokes = []
        # This tenant's cs spokes.
        get_spokes = getattr(hub, "get_client_sim_spokes", None)
        if callable(get_spokes):
            try:
                tenant_spokes = list(get_spokes(tenant_id) or [])
            except Exception:  # noqa: BLE001
                tenant_spokes = []
        # Non-admins need edit access and a spoke that belongs to their tenant.
        if not is_admin_fn(sess):
            if not has_edit_access(sess):
                raise HTTPException(status_code=403, detail="Edit access required for VM console")
            # Per-VM ownership: the VM's spoke must be one of the session
            # tenant's cs spokes (get_tenant_id already authorized the tenant for
            # the session; this confirms the VM's spoke is one of that tenant's,
            # including a claimable unassigned spoke). A foreign spoke_id → 403.
            if not spoke_id or spoke_id not in tenant_spokes:
                raise HTTPException(status_code=403,
                                    detail="not authorized for this VM's tenant")
        else:
            # Admin: prefer the body's spoke_id when it's a connected cs spoke
            # (any tenant); else fall back to the tenant's primary cs spoke.
            if spoke_id and spoke_id not in tenant_spokes:
                # Accept a foreign spoke id only if it is a connected cs spoke.
                all_cs = []
                get_all = getattr(hub, "get_all_spokes_by_type", None)
                if callable(get_all):
                    try:
                        all_cs = list(get_all("Client-Sim")
                                      or get_all("simulation") or [])
                    except Exception:  # noqa: BLE001
                        all_cs = []
                if spoke_id not in all_cs:
                    spoke_id = ""
            # Otherwise use the tenant's primary spoke.
            if not spoke_id:
                spoke_id = (hub.get_client_sim_spoke(tenant_id)
                            if hasattr(hub, "get_client_sim_spoke") else None) or ""
            if not spoke_id:
                raise HTTPException(status_code=503, detail="No spoke connected")
        # One-shot session id and websocket token.
        session_id = str(_uuid.uuid4())
        ws_token = _secrets.token_urlsafe(32)
        # Register the session for the console relay.
        hub.register_vnc_session(session_id, {
            "spoke_id": spoke_id,
            "tenant_id": tenant_id,
            "ws_token": ws_token,
            "vmid": vmid,
            "node": node,
        })
        # unique_id shape <cluster>/<node>/<vmid> — the cs spoke's VNC_START
        # handler reads only the cluster (split('/')[0]) to match a connected
        # agent's cluster_name; node is matched separately against hostname, so
        # a cs VM (which may not carry a cluster) uses node as the cluster
        # fallback. node is the authoritative agent-resolver here.
        unique_id = f"{node or 'cs'}/{node or 'cs'}/{vmid}"
        # Ask the spoke to start VNC; on failure remove the session and return 502.
        try:
            vnc_res = await hub.request_response(spoke_id, "VNC_START", {
                "session_id": session_id,
                "unique_id": unique_id,
                "vmid": vmid,
                "node": node,
                "type": vm_type,
                "agent_id": agent_id,
                "target_agent_id": agent_id,
            }, timeout=50.0)
        except Exception as e:
            hub.unregister_vnc_session(session_id)
            logger.exception("cs_vm_console VNC_START failed")
            raise HTTPException(status_code=502, detail=f"failed to start console: {e}")
        # Peel the relay envelope to the status-bearing dict (mirrors
        # pxmx_create_console's unwrap — spoke→agent may nest payload.data twice).
        for _ in range(3):
            if isinstance(vnc_res, dict) and "status" not in vnc_res and "payload" in vnc_res:
                vnc_res = vnc_res.get("payload", {}).get("data", vnc_res)
            else:
                break
        # Extract the ticket, or fail with the agent's reason.
        ticket = ""
        if isinstance(vnc_res, dict):
            if vnc_res.get("status") not in ("SUCCESS", "OK"):
                hub.unregister_vnc_session(session_id)
                if vnc_res.get("status") == "ACCEPTED":
                    detail = ("agent returned ACCEPTED (no ticket) — the pxmx agent "
                              "on the Proxmox host is still on the old VNC code; "
                              "wait for its self-update or restart lm-pxmx-agent")
                else:
                    detail = vnc_res.get("message") or vnc_res.get("error") or "agent refused VNC_START"
                raise HTTPException(status_code=502, detail=f"failed to start console: {detail}")
            ticket = str(vnc_res.get("ticket") or "")
        # Return what the browser needs to connect.
        return {"session_id": session_id, "ws_token": ws_token,
                "ticket": ticket, "expires_in": 60}

    @app.post("/sim/api/{tenant}/fleet-reclone")
    async def cs_fleet_reclone(request: Request, tenant: str,
                               tenant_id: str = Depends(get_tenant_id)):
        """Queue a `proxmox_reclone_all` command on the tenant's cs spoke
        (relayed to the pxmx agent by the CSBridgePoller). Body may carry
        `concurrency` (int) to cap parallel reclones; 0/omit = spoke default."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Requested concurrency (0 = default).
        concurrency = int((body or {}).get("concurrency", 0) or 0)
        # Reclone-all command envelope.
        payload = {"target": "proxmox", "action": "proxmox_reclone_all",
                    "type": "proxmox_reclone_all", "args": {"concurrency": concurrency}}
        # Fan out to EVERY server concurrently (was _cs_forward → only the first
        # bound spoke, so a 3-server tenant reclonled one host at a time). Each
        # agent then runs `concurrency` reclones in parallel internally, so the
        # fleet does concurrency×servers at once.
        results = await _cs_forward_all(tenant_id, "CS_QUEUE_COMMAND", payload,
                                        timeout=15.0, skip_disabled=True)
        # Report how many servers got it.
        return {"queued": True, "servers": len(results),
                "dispatched": sum(1 for _s, d in results if d is not None)}

    @app.post("/sim/api/{tenant}/fleet-reclone-stop")
    async def cs_fleet_reclone_stop(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Stop the running fleet reclone on every server. `proxmox_reclone_stop`
        is a FAST op on the agent (it only sets a flag), so it isn't blocked
        behind the batch that holds the agent's long-op semaphore; in-flight
        reclones finish, the rest are skipped."""
        # Stop command envelope.
        payload = {"target": "proxmox", "action": "proxmox_reclone_stop",
                   "type": "proxmox_reclone_stop", "args": {}}
        # Send to every server and count those that stopped.
        results = await _cs_forward_all(tenant_id, "CS_QUEUE_COMMAND", payload,
                                        timeout=10.0, skip_disabled=True)
        return {"stopped": sum(1 for _s, d in results
                               if isinstance(d, dict) and d.get("stopped")),
                "servers": len(results)}

    @app.post("/sim/api/{tenant}/fleet-reclone-clear")
    async def cs_fleet_reclone_clear(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Clear a FINISHED fleet reclone's errors on every server.

        The reclone state keeps its failed count + per-VM log after a batch ends
        so the operator can read what happened, but nothing ever cleared it — a
        batch that failed two VMs last week still renders as red errors under
        Reclone All, and a later clean run gets read against stale failures.
        Refused per-agent while a batch is RUNNING (stop it first), so this can
        never blank a progress view someone is watching."""
        # Clear command envelope.
        payload = {"target": "proxmox", "action": "proxmox_reclone_clear",
                   "type": "proxmox_reclone_clear", "args": {}}
        # Send to every server and count those that cleared.
        results = await _cs_forward_all(tenant_id, "CS_QUEUE_COMMAND", payload,
                                        timeout=10.0, skip_disabled=True)
        cleared = sum(1 for _s, d in results if isinstance(d, dict) and d.get("cleared"))
        # Report cleared versus refused.
        return {"cleared": cleared, "servers": len(results),
                "refused": len(results) - cleared}

    @app.post("/sim/api/{tenant}/update-all")
    async def cs_update_all(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Queue a pxmx agent self-update on the tenant's spoke."""
        # Update command envelope.
        payload = {"target": "proxmox", "action": "proxmox_agent_update",
                   "type": "proxmox_agent_update", "args": {}}
        # Forward to the spoke.
        return await _cs_forward(tenant_id, "CS_QUEUE_COMMAND", payload, timeout=10.0)

    @app.get("/sim/api/{tenant}/fleet-reclone-status")
    async def cs_fleet_reclone_status(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return each spoke's cached fleet-reclone state."""
        # One entry per tenant spoke.
        spokes = []
        for sid, data in _tenant_cache(tenant_id).items():
            rs = data.get("reclone_state") or {}
            spokes.append({"spoke_id": sid, "spoke_name": data.get("spoke_name") or sid,
                            "reclone_state": rs})
        # Return them.
        return {"spokes": spokes}

    @app.post("/sim/api/{tenant}/toggle-auto-provision")
    async def cs_toggle_auto_provision(request: Request, tenant: str,
                                        tenant_id: str = Depends(get_tenant_id)):
        """Toggle the tenant's `usb_auto_provision` hub-config flag (on/off),
        persist it, and push it to ALL bound cs spokes via `_push_config`
        (fans out to every approved connected Client-Sim spoke for the tenant,
        not just one). Also enables `hub_config_enabled` when turned on."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Desired state, and the current hub config.
        enabled = bool(body.get("enabled")) if isinstance(body, dict) else False
        hc = await store.get_hub_config(tenant_id)
        # Set the flag on a copy of the knobs.
        cfg = dict(hc.get("hub_config") or {})
        cfg["usb_auto_provision"] = "on" if enabled else "off"
        # Save it (turning on also enables hub config) and push it.
        await store.set_hub_config(tenant_id, bool(hc.get("hub_config_enabled", False)) or enabled, cfg)
        pushed = await _push_config(tenant_id, {"usb_auto_provision": cfg["usb_auto_provision"]})
        # Nudge the cs_bridge to re-sync usb_config to this tenant's connected
        # pxmx agents on its very next poll cycle instead of waiting up to the
        # passive usb_interval (60s) sweep — so a disable/enable reaches the
        # hosts within one cycle rather than lagging minutes behind the toggle.
        try:
            br = getattr(hub, "cs_bridge", None)
            if br is not None:
                br.request_usb_resync(tenant_id)
        except Exception:  # noqa: BLE001 — best-effort; passive sweep still applies
            pass
        # Report the result.
        return {"saved": True, "usb_auto_provision": cfg["usb_auto_provision"], "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    # ── L1 Switches (Virtual Switch Board) — per-tenant gate + nw relay ────
    # The "Configure L1 Switches" hub-config flag (default "off") decides
    # whether the Simulations nav exposes the L1 Switches submenu; while it is
    # off every /vsb/* route 403s, so a stale page can never act on the VSB.
    # The flag is hub-side only (never pushed to the cs spoke — the VSB runs on
    # the tenant's nw spoke), rides the GET-merge-PUT hub-config saves, and
    # reset restores its "off" default.

    async def _l1_switches_enabled(tenant_id: str) -> bool:
        """True when the tenant's 'Configure L1 Switches' hub-config flag is on.

        Accepts the on/off strings the store uses and real booleans (older
        hand-edited stores). A failed store read reads as "off" — the gate
        fails closed.
        """
        # Read the tenant's hub config.
        try:
            hc = await store.get_hub_config(tenant_id)
        except Exception:  # noqa: BLE001 — a failed read never exposes the VSB
            return False
        # Normalize the flag to a boolean.
        val = (hc.get("hub_config") or {}).get("configure_l1_switches", "off")
        return val is True or str(val).strip().lower() == "on"

    @app.get("/sim/api/{tenant}/l1-config")
    async def cs_get_l1_config(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's 'Configure L1 Switches' gate for the WebUI.

        Read by the nav (_refreshCsL1Flag in main.js) to decide whether the
        L1 Switches submenu is exposed for the active tenant, and by the
        Setup card that renders the toggle itself.
        """
        # Report the flag.
        return {"configure_l1_switches": await _l1_switches_enabled(tenant_id)}

    @app.post("/sim/api/{tenant}/toggle-l1-config")
    async def cs_toggle_l1_config(request: Request, tenant: str,
                                  tenant_id: str = Depends(get_tenant_id)):
        """Toggle the tenant's 'Configure L1 Switches' flag and persist it.

        Body: ``{"enabled": true|false}`` (a missing/invalid flag is a 400, not
        a silent off). Unlike the auto-provision toggle this is NOT pushed to
        the cs spoke: the VSB lives on the nw spoke, so the flag only gates the
        hub routes and the WebUI submenu. Requires full write scope on the
        tenant (mirrors ``_require_central_config_write``).
        """
        # Full write scope before mutating the tenant's config.
        if not tenant_id or write_scope(session_user_fn(request), tenant_id) != "full":
            raise HTTPException(
                status_code=403,
                detail="Full write access to this tenant's configuration is required")
        # Parse the body; anything but an explicit bool is a 400.
        try:
            body = await request.json()
        except Exception:
            body = None
        if not isinstance(body, dict) or not isinstance(body.get("enabled"), bool):
            raise HTTPException(status_code=400,
                                detail='Body must be JSON {"enabled": true|false}')
        enabled = body["enabled"]
        # GET-merge-set-PUT: set_hub_config REPLACES the stored knobs.
        hc = await store.get_hub_config(tenant_id)
        cfg = dict(hc.get("hub_config") or {})
        cfg["configure_l1_switches"] = "on" if enabled else "off"
        # Persist (hub_config_enabled is untouched — the flag is hub-side only).
        await store.set_hub_config(tenant_id,
                                   bool(hc.get("hub_config_enabled", False)), cfg)
        # Report the saved state.
        return {"saved": True, "configure_l1_switches": cfg["configure_l1_switches"]}

    def _vsb_device_visible(dev: dict, tenant_id: str) -> bool:
        """True when a fleet device belongs to the tenant or is shared infra.

        Shared-tenant devices are visible to every tenant (the
        shared-tenant-flag invariant); unassigned devices are never visible —
        no unassigned fallback, mirroring the nw resolver.
        """
        # The device's owning tenant must be the asking tenant or the shared one.
        dtid = dev.get("tenant_id", "") or ""
        return bool(same_tenant(dtid, tenant_id) or tenant_is_shared(dtid))

    def _vsb_device(tenant_id: str, switch_hint: str) -> dict:
        """Find the fleet device a VSB operation targets and check ownership.

        ``switch_hint`` matches a device by id first, then by name
        (case-insensitive). When empty, the tenant's first L1 switch
        (``object_type == "l1_switch"``) is the default, else the tenant's
        first visible device. Raises 404 when nothing matches and 403 when the
        match belongs to another (non-shared) tenant.
        """
        # The tenant-visible fleet devices.
        devices = ((hub.state.system_state.get("global_config", {}) or {})
                   .get("nw_devices", []) or [])
        devices = [d for d in devices if isinstance(d, dict)]
        # Resolve the target device.
        dev = None
        if switch_hint:
            hint = str(switch_hint).strip()
            # By id first, then by name.
            dev = next((d for d in devices if d.get("id") == hint), None)
            if not dev:
                dev = next((d for d in devices
                            if str(d.get("name") or "").lower() == hint.lower()), None)
            if not dev:
                raise HTTPException(status_code=404, detail="Network device not found")
        else:
            # Default to the tenant's first L1 switch, else its first device.
            mine = [d for d in devices if _vsb_device_visible(d, tenant_id)]
            l1 = [d for d in mine if d.get("object_type") == "l1_switch"]
            dev = (l1 or mine or [None])[0]
            if not dev:
                raise HTTPException(status_code=404,
                                    detail="No network device found for this tenant")
        # Ownership: the device belongs to the tenant or is shared infrastructure.
        if not _vsb_device_visible(dev, tenant_id):
            raise HTTPException(status_code=403,
                                detail="You do not have access to this network device")
        return dev

    def _vsb_spoke(dev: dict, tenant_id: str) -> str:
        """Resolve the nw spoke that can reach ``dev``; 503 when none is live.

        The record's own ``spoke_id`` wins when it is still connected; else the
        tenant/shared resolver runs — both return only connected, approved,
        tenant-bound spokes, so a cross-tenant relay is structurally impossible.
        """
        # The record's spoke, when live.
        spoke_id = dev.get("spoke_id") or ""
        if not spoke_id or hub._primary_key(spoke_id) not in hub.active_connections:
            # Fall back to the shared resolver for shared devices, else the
            # tenant's bound nw spoke.
            dtid = dev.get("tenant_id", "") or ""
            spoke_id = (hub.get_nw_spoke_for_shared()
                        if tenant_is_shared(dtid)
                        else hub.get_nw_spoke_for_tenant(dtid or tenant_id)) or ""
        # Only a connected spoke can run the command.
        if not spoke_id or hub._primary_key(spoke_id) not in hub.active_connections:
            raise HTTPException(
                status_code=503,
                detail="No Network Devices (nw) spoke connected for this tenant")
        return spoke_id

    async def _vsb_relay(spoke_id: str, cmd: str, payload: dict,
                         timeout: float = 30.0) -> dict:
        """Relay a NW_VSB_* command to the nw spoke and unwrap the reply.

        Shared by the VSB status/connect/disconnect routes. Transport failures
        become 502; a spoke ERROR envelope becomes 502 (504 on timeout, and a
        clear "update the nw spoke" message when the spoke predates the VSB
        commands) so the WebUI never reads a failure as success.
        """
        # Send the command; transport errors become 502.
        try:
            result = await hub.request_response(spoke_id, cmd, payload, timeout=timeout)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"{cmd} failed: {exc}")
        # Unwrap the reply's data.
        data = unwrap_spoke(result)
        # The spoke refused, failed, or does not know the command.
        if isinstance(data, dict) and data.get("status") == "ERROR":
            msg = str(data.get("message") or data.get("error") or "the spoke returned an error")
            ml = msg.lower()
            if "unknown command" in ml:
                raise HTTPException(
                    status_code=502,
                    detail="The Network Devices spoke does not support the "
                           "Virtual Switch Board commands yet — update the nw spoke")
            code = 504 if ("timed out" in ml or "timeout" in ml) else 502
            raise HTTPException(status_code=code, detail=msg)
        # Return the data, wrapping non-dict results.
        return data if isinstance(data, dict) else {"status": "SUCCESS", "result": data}

    def _vsb_ports(body: dict, minimum: int) -> list:
        """Validate the ``ports`` field of a VSB connect/disconnect body.

        Accepts a list or a comma/space-separated string; strips blanks,
        de-duplicates case-insensitively (preserving order) and requires at
        least ``minimum`` unique ports. Raises 400 on anything else.
        """
        # Accept a list or a delimited string.
        raw = body.get("ports")
        if isinstance(raw, str):
            parts = [p for p in re.split(r"[,\s]+", raw) if p]
        elif isinstance(raw, list):
            parts = [str(p).strip() for p in raw if str(p).strip()]
        else:
            raise HTTPException(status_code=400,
                                detail="ports must be a list of switch ports")
        # De-duplicate case-insensitively, preserving order.
        seen = set()
        ports = []
        for p in parts:
            key = p.casefold()
            if key not in seen:
                seen.add(key)
                ports.append(p)
        # The VSB needs at least `minimum` ports.
        if len(ports) < minimum:
            raise HTTPException(
                status_code=400,
                detail=f"At least {minimum} switch port(s) are required "
                       f"(got {len(ports)})")
        return ports

    @app.get("/sim/api/{tenant}/vsb/status")
    async def cs_vsb_status(tenant: str, switch: str = "",
                            tenant_id: str = Depends(get_tenant_id)):
        """Virtual-switchboard status (``show virtual-switchboard``) for the
        tenant's L1 switch, relayed to its nw spoke as ``NW_VSB_STATUS``.

        403 while the tenant's 'Configure L1 Switches' gate is off; 404/403
        when the named switch is unknown or foreign; 503 when the tenant has no
        connected nw spoke; the spoke's ERROR envelope becomes 502/504.
        """
        # The gate: off means the VSB does not exist for this tenant.
        if not await _l1_switches_enabled(tenant_id):
            raise HTTPException(status_code=403,
                                detail="Configure L1 Switches is disabled for this tenant")
        # Resolve the device + its spoke, then relay.
        dev = _vsb_device(tenant_id, switch)
        spoke_id = _vsb_spoke(dev, tenant_id)
        data = await _vsb_relay(spoke_id, "NW_VSB_STATUS", {
            "device": dev.get("id"), "device_name": dev.get("name", ""),
            "tenant": tenant_id})
        # Pass the spoke's reply through (output/status fields).
        return data

    @app.post("/sim/api/{tenant}/vsb/connect")
    async def cs_vsb_connect(request: Request, tenant: str,
                             tenant_id: str = Depends(get_tenant_id)):
        """Connect 2+ switch ports on the tenant's L1 switch as a Virtual
        Switch Board, relayed as ``NW_VSB_CONNECT``.

        Body: ``{switch?, ports[2+], svlan_start?=1, tap_port?, oobm?=false}``.
        SVLANs start at ``svlan_start`` (default 1) and increment per port;
        ``tap_port`` is an optional extra port carrying the tap; ``oobm``
        enables out-of-band management on the connected ports. An ISL is
        deliberately NOT part of the contract — a truthy ``isl`` is a 400.
        Requires full write scope on the tenant; 403 while the gate is off.
        """
        # The gate + full write scope before any mutation.
        if not await _l1_switches_enabled(tenant_id):
            raise HTTPException(status_code=403,
                                detail="Configure L1 Switches is disabled for this tenant")
        if not tenant_id or write_scope(session_user_fn(request), tenant_id) != "full":
            raise HTTPException(
                status_code=403,
                detail="Full write access to this tenant's configuration is required")
        # Parse the body; bad JSON is a 400.
        try:
            body = await request.json()
        except Exception:
            body = None
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Body must be a JSON object")
        # No ISL: the Virtual Switch Board connects ports without an ISL.
        if body.get("isl"):
            raise HTTPException(
                status_code=400,
                detail="ISL is not supported — the Virtual Switch Board connects "
                       "ports without an ISL")
        # 2+ unique ports.
        ports = _vsb_ports(body, 2)
        # SVLAN start: an int >= 1 (default 1); bools are not numbers.
        svlan_start = body.get("svlan_start", 1)
        if isinstance(svlan_start, bool) or not isinstance(svlan_start, (int, str)):
            raise HTTPException(status_code=400,
                                detail="svlan_start must be an integer >= 1")
        try:
            svlan_start = int(str(svlan_start).strip())
        except ValueError:
            raise HTTPException(status_code=400,
                                detail="svlan_start must be an integer >= 1")
        if svlan_start < 1:
            raise HTTPException(status_code=400,
                                detail="svlan_start must be an integer >= 1")
        # Optional tap port: must not collide with the connected ports.
        tap_port = str(body.get("tap_port") or "").strip()
        if tap_port and tap_port.casefold() in {p.casefold() for p in ports}:
            raise HTTPException(status_code=400,
                                detail="tap_port must differ from the connected ports")
        # OOBM management (default off).
        oobm = bool(body.get("oobm", False))
        # Resolve the device + its spoke, then relay.
        dev = _vsb_device(tenant_id, str(body.get("switch") or ""))
        spoke_id = _vsb_spoke(dev, tenant_id)
        data = await _vsb_relay(spoke_id, "NW_VSB_CONNECT", {
            "device": dev.get("id"), "device_name": dev.get("name", ""),
            "tenant": tenant_id, "ports": ports, "svlan_start": svlan_start,
            "tap_port": tap_port, "oobm": oobm})
        # Report the spoke's reply (status/output fields).
        return data

    @app.post("/sim/api/{tenant}/vsb/disconnect")
    async def cs_vsb_disconnect(request: Request, tenant: str,
                                tenant_id: str = Depends(get_tenant_id)):
        """Disconnect 1+ switch ports from the tenant's Virtual Switch Board,
        relayed as ``NW_VSB_DISCONNECT``.

        Body: ``{switch?, ports[1+]}``. Requires full write scope on the
        tenant; 403 while the gate is off.
        """
        # The gate + full write scope before any mutation.
        if not await _l1_switches_enabled(tenant_id):
            raise HTTPException(status_code=403,
                                detail="Configure L1 Switches is disabled for this tenant")
        if not tenant_id or write_scope(session_user_fn(request), tenant_id) != "full":
            raise HTTPException(
                status_code=403,
                detail="Full write access to this tenant's configuration is required")
        # Parse the body; bad JSON is a 400.
        try:
            body = await request.json()
        except Exception:
            body = None
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Body must be a JSON object")
        # 1+ unique ports.
        ports = _vsb_ports(body, 1)
        # Resolve the device + its spoke, then relay.
        dev = _vsb_device(tenant_id, str(body.get("switch") or ""))
        spoke_id = _vsb_spoke(dev, tenant_id)
        data = await _vsb_relay(spoke_id, "NW_VSB_DISCONNECT", {
            "device": dev.get("id"), "device_name": dev.get("name", ""),
            "tenant": tenant_id, "ports": ports})
        # Report the spoke's reply (status/output fields).
        return data

    @app.get("/sim/api/{tenant}/usb-provisioning-status")
    async def cs_usb_provisioning_status(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's USB auto-provisioning status for the UI."""
        # Hub config, then build the status from config, cache and agent config.
        hc = await store.get_hub_config(tenant_id)
        return _usb_provisioning_status_payload(
            hc.get("hub_config") or {}, _tenant_cache(tenant_id),
            hub.state.system_state.get("agent_config", {}) or {}, tenant_id)

    @app.delete("/sim/api/{tenant}/proxmx/commands")
    async def cs_clear_commands(tenant: str, target: str = "",
                                tenant_id: str = Depends(get_tenant_id)):
        """Clear the tenant's command queue on every cs spoke, optionally for one target only."""
        # Forward to every spoke.
        return await _cs_forward_queue_edit(tenant_id, "CS_CLEAR_COMMANDS", {"target": target or ""})

    @app.delete("/sim/api/{tenant}/proxmx/commands/pending")
    async def cs_expire_pending(tenant: str, target: str,
                                tenant_id: str = Depends(get_tenant_id)):
        """Expire in-flight commands for one target before VM destroy so they
        don't fire against a gone VM. Registered BEFORE the ``{cmd_id}`` route so
        the literal ``pending`` segment isn't captured as a command id."""
        # The target is required.
        if not target:
            raise HTTPException(status_code=400, detail="missing 'target'")
        # Forward to every spoke.
        return await _cs_forward_queue_edit(tenant_id, "CS_CLEAR_COMMANDS", {"target": target})

    @app.delete("/sim/api/{tenant}/proxmx/commands/{cmd_id}")
    async def cs_delete_command(tenant: str, cmd_id: str,
                                tenant_id: str = Depends(get_tenant_id)):
        """Remove a single queued command (per-row delete) from whichever spoke holds it."""
        # Forward to every spoke.
        return await _cs_forward_queue_edit(tenant_id, "CS_DELETE_COMMAND", {"id": cmd_id})

    @app.post("/sim/api/{tenant}/usb-vidpids")
    async def cs_usb_vidpids(request: Request, tenant: str,
                            tenant_id: str = Depends(get_tenant_id)):
        """Certify / ignore a USB vid:pid. Body: {vid, pid, action, type?} where
        action is ``certify`` (→ usb_vidpids) or ``ignore`` (→ usb_ignored_vidpids),
        or ``remove`` (removes from both). ``type`` (optional, certify only) is the
        dongle class — one of {_USB_TYPES}; it defaults to "wireless" and, on
        re-certify of an already-certified vid:pid, updates the stored class.
        Persists in the hub_config bucket and pushes the updated list to the spoke.

        Format matches the cs speak's re-filter (server.py _apply_proxmox_
        telemetry_state): ``usb_vidpids`` is a JSON array of
        ``{vidpid, type, label}`` dicts and ``usb_ignored_vidpids`` is a JSON
        array of bare lowercased vidpid strings. The speak stores them verbatim
        under hub_managed and parses with _parse_json_list, so the hub MUST
        send these exact shapes (a bare comma string would parse to an empty
        certified set and silently break certify/ignore)."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        body = body if isinstance(body, dict) else {}
        # vid, pid and a valid action are required.
        vid = str(body.get("vid") or "").strip()
        pid = str(body.get("pid") or "").strip()
        action = str(body.get("action") or "").strip().lower()
        if not vid or not pid or action not in ("certify", "ignore", "remove"):
            raise HTTPException(status_code=400, detail="required: {vid, pid, action: certify|ignore|remove}")
        # Lowercased vid:pid.
        token = f"{vid.lower()}:{pid.lower()}"
        # Current hub config.
        hc = await store.get_hub_config(tenant_id)
        cfg = dict(hc.get("hub_config") or {})
        # Normalize existing stored values: accept the current JSON-array shape
        # OR a legacy comma-joined bare-vidpid string (so already-stored comma
        # values migrate cleanly on the first action).
        cert_list = _normalize_usb_vidpids(cfg.get("usb_vidpids"))
        ign_set = set(_normalize_usb_ignored(cfg.get("usb_ignored_vidpids")))
        # Index the certified entries by VID:PID.
        cert_by_vid = {e["vidpid"]: e for e in cert_list}
        # Certify: set or update the type; remove it from ignored.
        if action == "certify":
            # Unknown types default to wireless.
            dtype = str(body.get("type") or "").strip().lower()
            if dtype not in _USB_TYPES:
                dtype = "wireless"
            existing = cert_by_vid.get(token)
            if existing:
                # Re-certify: update the type so a tenant can reclassify a
                # dongle (e.g. wired ↔ wireless) without removing/re-adding.
                existing["type"] = dtype
            else:
                cert_by_vid[token] = {"vidpid": token, "type": dtype, "label": token}
            ign_set.discard(token)
        # Ignore: add to ignored and remove from certified.
        elif action == "ignore":
            ign_set.add(token)
            cert_by_vid.pop(token, None)
        # Remove: drop it from both lists.
        else:  # remove
            cert_by_vid.pop(token, None)
            ign_set.discard(token)
        # Serialise both lists in the shapes the spoke expects.
        cert_list = sorted(cert_by_vid.values(), key=lambda e: e["vidpid"])
        ign_list = sorted(ign_set)
        cfg["usb_vidpids"] = json.dumps(cert_list)
        cfg["usb_ignored_vidpids"] = json.dumps(ign_list)
        # Save, enabling hub config.
        await store.set_hub_config(tenant_id, bool(hc.get("hub_config_enabled", False)) or True, cfg)
        # Push the EFFECTIVE list (global + tenant) so a per-tenant certify/ignore
        # still respects superadmin-global approvals, and vice versa.
        pushed = await _push_usb_to_tenant(tenant_id)
        # Report the new lists.
        return {"saved": True, "usb_vidpids": cfg["usb_vidpids"],
                "usb_ignored_vidpids": cfg["usb_ignored_vidpids"], "pushed_to_spokes": pushed,
                "queued": bool(getattr(pushed, "queued", False)),
                "remote_usb_delivery": getattr(pushed, "remote_usb", [])}

    # ── Setup subtabs (Wave 2) ────────────────────────────────────────────────
    @app.get("/sim/api/{tenant}/settings/github")
    async def get_github(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's GitHub config with the token hidden."""
        # Load from the store.
        cfg = await store.get_github_config(tenant_id)
        # Never echo the token back to the UI — return only whether one is set.
        safe = dict(cfg or {})
        safe["has_token"] = bool(safe.get("github_token"))
        safe.pop("github_token", None)
        # Return the safe copy.
        return safe

    @app.post("/sim/api/{tenant}/settings/github")
    async def set_github(request: Request, tenant: str,
                         tenant_id: str = Depends(get_tenant_id)):
        """Save the tenant's GitHub repo/branch/token and push them to the spokes."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        body = body if isinstance(body, dict) else {}
        # Start from the existing config.
        existing = await store.get_github_config(tenant_id)
        cfg = dict(existing) if isinstance(existing, dict) else {}
        # Update the repo and branch when provided.
        for k in ("repo_url", "repo_branch"):
            if k in body:
                cfg[k] = str(body.get(k) or "").strip()
        # Token: only overwrite when a non-empty value is posted (UI sends blank
        # to keep the existing secret). The spoke's GitHub PAT is persisted
        # hub-side and pushed to the spoke via CS_CONFIG_UPDATE — intended flow.
        if body.get("github_token"):
            cfg["github_token"] = str(body.get("github_token"))
        # Save, push, and report.
        await store.set_github_config(tenant_id, cfg)
        pushed = await _push_config(tenant_id, {"github_config": cfg})
        return {"saved": True, "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    @app.delete("/sim/api/{tenant}/settings/github")
    async def clear_github(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Clear the tenant's GitHub config here and on the spokes."""
        # Wipe locally, then push None to wipe the spoke's copy.
        await store.set_github_config(tenant_id, {})
        pushed = await _push_config(tenant_id, {"github_config": None})
        # Report the result.
        return {"cleared": True, "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    # ── Config Source of Truth (Config screen: Hub vs GitHub) ────────────────
    async def _config_gate(tenant_id: str):
        """(source, has_token) for the tenant's config ownership. Writes are only
        allowed when source='hub' OR source='github' with a token configured."""
        # Source of truth and whether a token exists.
        source = await store.get_source_of_truth(tenant_id)
        gh = await store.get_github_config(tenant_id) or {}
        return source, bool(gh.get("github_token"))

    async def _require_config_writable(tenant_id: str) -> str:
        """Raise 403 if the tenant's config is read-only (GitHub source with no token); else return
        the source.
        """
        # Check the source and token.
        source, has_token = await _config_gate(tenant_id)
        if source == "github" and not has_token:
            raise HTTPException(
                status_code=403,
                detail=("GitHub is the source of truth but no API key is configured — "
                        "the config is read-only. Add a GitHub API key, or switch "
                        "Source of Truth to Hub."))
        # Writable: return the source.
        return source

    # ── Hub-as-sole-GitHub-client helpers ────────────────────────────────────
    async def _spoke_config_source(tenant_id: str) -> str:
        """The config mode to advertise to an ATTACHED spoke (``config_source``).

        The hub is the config authority whenever it can serve the config, so the
        spoke runs as a follower (``'hub'``): repo_sync no-ops and the spoke
        serves the hub-delivered files as its whole config. Returns ``'github'``
        ONLY during the brief bootstrap window for a github-managed tenant before
        the hub's first pull has populated the store — so the spoke isn't handed
        an empty whole-config (it keeps self-pulling until the hub takes over).
        Hub-owned tenants are always ``'hub'``."""
        # Stored source of truth (GitHub on error).
        try:
            sot = await store.get_source_of_truth(tenant_id)
        except Exception:  # noqa: BLE001
            sot = "github"
        # Hub-owned tenants always use hub mode.
        if sot == "hub":
            return "hub"
        # GitHub tenant: hub mode once config has been pulled.
        try:
            has_cfg = bool((await store.get_sim_conf_content(tenant_id) or "").strip())
        except Exception:  # noqa: BLE001
            has_cfg = False
        return "hub" if has_cfg else "github"

    async def _pull_github_into_store(tenant_id: str) -> bool:
        """Pull the tenant's simulation.conf / user-overrides.conf from GitHub
        (the hub is the sole GitHub client) into the hub store. Returns True when
        the stored content CHANGED (caller then re-distributes to spokes). No-op
        (False) for a tenant not github-managed or without creds, and on any
        network/auth error (logged, retried next cycle)."""
        # Only GitHub-managed tenants with credentials; any error skips this cycle.
        try:
            if await store.get_source_of_truth(tenant_id) != "github":
                return False
            gh = await store.get_github_config(tenant_id, resolve=True) or {}
            if not github_config_client.is_configured(gh):
                return False
            pulled = await github_config_client.pull(gh)
        except Exception as exc:  # noqa: BLE001 — network/auth → skip this cycle
            logger.info("github pull for %s failed: %s", tenant_id, exc)
            return False
        # Nothing pulled.
        if not pulled:
            return False
        # Save each file whose content changed.
        changed = False
        sim_txt = pulled.get("sim_conf")
        if sim_txt is not None and sim_txt != (await store.get_sim_conf_content(tenant_id) or ""):
            await store.set_sim_conf_content(tenant_id, sim_txt)
            changed = True
        user_txt = pulled.get("user_overrides")
        if user_txt is not None and user_txt != (await store.get_user_overrides_content(tenant_id) or ""):
            await store.set_user_overrides_content(tenant_id, user_txt)
            changed = True
        # Whether anything changed.
        return changed

    async def _commit_config_to_github(tenant_id: str, path: str, content: str,
                                       message: str) -> None:
        """Commit a config edit to the tenant's GitHub repo (the hub is the sole
        GitHub client). Best-effort: a GitHub failure is logged, not raised — the
        edit is already saved hub-side and fanned out to spokes, so the repo just
        lags until the next successful commit / poll."""
        # Commit if credentials exist; failures are only logged.
        try:
            gh = await store.get_github_config(tenant_id, resolve=True) or {}
            if not github_config_client.is_configured(gh):
                return
            await github_config_client.push(gh, path, content, message)
            logger.info("committed %s to GitHub for tenant %s", path, tenant_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("github commit of %s for %s failed: %s", path, tenant_id, exc)

    async def _github_config_sync_once() -> None:
        """One GitHub pull pass over all tenants; redistribute any config that changed."""
        # Check each tenant separately.
        for tid in list(store.tenant_ids()):
            try:
                # Pull; if changed, push the new texts to the spokes.
                if await _pull_github_into_store(tid):
                    logger.info("github config for tenant %s changed on repo — redistributing", tid)
                    await _push_config(tid, {
                        "sim_conf_override": await store.get_sim_conf_content(tid),
                        "user_conf_override": await store.get_user_overrides_content(tid),
                    })
                    # Refresh quotas too (best-effort).
                    try:
                        await _push_sim_quotas(tid)
                    except Exception:  # noqa: BLE001 — best-effort quota refresh
                        pass
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.debug("github sync for %s: %s", tid, exc)

    async def _github_config_sync_loop() -> None:
        """Hub is the single GitHub client: periodically pull each github-managed
        tenant's config from its repo and, when it changed on GitHub (an external
        commit, or catch-up after a hub restart), re-distribute to that tenant's
        spokes. ONE central puller for the whole fleet — replaces the per-spoke
        repo_sync. Interval via ``LM_HUB_GITHUB_SYNC_INTERVAL`` (default 3600s /
        hourly — external repo edits are rare; human edits push immediately via
        the save routes, so the poll only catches out-of-band commits; floor
        30s). Started from main.py."""
        # Local import: environment access.
        import os
        # Interval from the environment (default 1 hour, at least 30s).
        try:
            interval = int(os.environ.get("LM_HUB_GITHUB_SYNC_INTERVAL", "3600"))
        except ValueError:
            interval = 3600
        interval = max(30, interval)
        # Initial pull shortly after startup so a github-managed tenant's config
        # is populated hub-side (and pushed to spokes as they connect) without
        # waiting a full interval — closes the cold-start blank-config window.
        await asyncio.sleep(5)
        # Pull on each interval; a failure never kills the loop.
        while True:
            try:
                await _github_config_sync_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — a sweep must not kill the loop
                logger.warning("github config sync loop: %s", exc)
            await asyncio.sleep(interval)

    # Expose the loop for startup scheduling.
    try:
        hub._github_config_sync_loop = _github_config_sync_loop
    except Exception:  # noqa: BLE001
        pass

    @app.get("/sim/api/{tenant}/config/source")
    async def get_config_source(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's config source of truth, whether it is writable, and the repo."""
        # Source, token presence, and the GitHub config.
        source, has_token = await _config_gate(tenant_id)
        gh = await store.get_github_config(tenant_id) or {}
        # Return the summary.
        return {"source": source, "has_token": has_token,
                "writable": (source == "hub") or has_token,
                "repo_url": gh.get("repo_url", ""), "repo_branch": gh.get("repo_branch", "")}

    @app.post("/sim/api/{tenant}/config/source")
    async def set_config_source(request: Request, tenant: str,
                                tenant_id: str = Depends(get_tenant_id)):
        """Switch the tenant between Hub and GitHub source of truth, seeding hub config if needed.
        """
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Anything except "hub" means GitHub.
        source = "hub" if str((body or {}).get("source")) == "hub" else "github"
        # Seed the hub-owned config on the FIRST switch to Hub mode. In hub mode
        # the hub-owned override files ARE the whole config (repo base ignored);
        # until they exist the spoke's load_configs falls back to the repo copy —
        # a window where "Hub" silently serves the GitHub version. Close it: if a
        # hub-owned bucket is still empty, seed it from the current EFFECTIVE
        # config (repo base + any existing override, read live from the spoke) and
        # bundle it into the SAME push as the config_source flag so the spoke
        # writes the hub-owned files and flips mode atomically (no empty-override
        # gap). Only EMPTY buckets are seeded, so hub→github→hub never clobbers a
        # prior edit; an offline spoke skips seeding gracefully (the first save
        # still seeds later).
        seeded = {}
        # Seed only when switching to Hub.
        if source == "hub":
            # Which hub-owned files are still empty.
            need_sim = not (await store.get_sim_conf_content(tenant_id) or "").strip()
            need_user = not (await store.get_user_overrides_content(tenant_id) or "").strip()
            if need_sim or need_user:
                # Read the effective config from the spoke (skip seeding if offline).
                eff = None
                try:
                    eff = await _cs_forward(tenant_id, "CS_GET_CONFIG", {}, timeout=6.0)
                except HTTPException as exc:
                    logger.info("config/source→hub: skipping seed, spoke round-trip "
                                "failed (%s); first save will seed instead", exc.detail)
                # Seed each empty file from the spoke's effective text.
                if isinstance(eff, dict):
                    if need_sim:
                        sim_txt = (eff.get("simulation_conf", "") or "")
                        if sim_txt.strip():
                            await store.set_sim_conf_content(tenant_id, sim_txt)
                            seeded["sim_conf_override"] = sim_txt
                    if need_user:
                        user_txt = (eff.get("user_overrides", "") or "")
                        if user_txt.strip():
                            await store.set_user_overrides_content(tenant_id, user_txt)
                            seeded["user_conf_override"] = user_txt
        # Save the new source of truth.
        await store.set_source_of_truth(tenant_id, source)
        # Tell the spoke which mode so load_configs resolves the effective conf
        # accordingly (hub = hub-owned full file, never git-reverted; github =
        # repo file is the base). Bundle any freshly-seeded hub-owned override
        # text in the same message so mode + files land together.
        pushed = await _push_config(tenant_id, {"config_source": source, **seeded})
        # Report the result.
        return {"saved": True, "source": source, "pushed_to_spokes": pushed,
                "seeded": sorted(seeded.keys())}

    @app.get("/sim/api/{tenant}/settings/security")
    async def get_security(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's security settings."""
        # Read from the store.
        return await store.get_security_config(tenant_id)

    @app.post("/sim/api/{tenant}/settings/security")
    async def set_security(request: Request, tenant: str,
                           tenant_id: str = Depends(get_tenant_id)):
        """Save the tenant's security settings and push them to the spokes."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        body = body if isinstance(body, dict) else {}
        # Keep only the known keys.
        cfg = {k: str(body.get(k) or "").strip() for k in ("session_timeout_minutes", "auth_provider") if k in body}
        # Save, push, and report.
        await store.set_security_config(tenant_id, cfg)
        pushed = await _push_config(tenant_id, {"security_config": cfg})
        return {"saved": True, "pushed_to_spokes": pushed, "queued": bool(getattr(pushed, "queued", False))}

    @app.get("/sim/api/{tenant}/central-sites-config")
    async def get_central_sites(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's Central sites config."""
        # Read from the store.
        return await store.get_central_sites_config(tenant_id)

    @app.post("/sim/api/{tenant}/central-sites-config")
    async def set_central_sites(request: Request, tenant: str,
                                tenant_id: str = Depends(get_tenant_id)):
        """Merge a partial Central sites-config save, validate quotas, and push to the spokes."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        body = body if isinstance(body, dict) else {}
        # MERGE the incoming body into the existing config so a PARTIAL save (just
        # quotas, just the Pool & SSID card, just Site Links, just the sharing
        # toggle) updates only the keys it sends and never wipes the other
        # sections. Each editor fetches + resends the sections it owns; anything
        # it omits is preserved here. (Previously this replaced the whole config,
        # so saving quotas dropped the pool config, saving pool dropped the links,
        # etc.) Validate the sim_quotas field the same way.
        # Existing config (empty on error).
        try:
            existing = await store.get_central_sites_config(tenant_id) or {}
        except Exception:  # noqa: BLE001
            existing = {}
        # Merge the new keys over it.
        cfg = {**existing, **body}
        # Sanitize the per-site minimum client floor: coerce to a {site: int>0}
        # dict, dropping anything malformed. Sent whole by the WebUI toggle
        # (shallow top-level merge), like site_mappings.
        # Keep only positive integer minimums per site.
        _smc = cfg.get("site_min_clients") or {}
        if isinstance(_smc, dict):
            clean_smc: dict = {}
            for k, v in _smc.items():
                try:
                    n = int(v)
                except (TypeError, ValueError):
                    continue
                if n > 0:
                    clean_smc[str(k)] = n
            cfg["site_min_clients"] = clean_smc
        # Remove a malformed value.
        else:
            cfg.pop("site_min_clients", None)
        # Defaults in case validation fails.
        sim_quota_errors: list[str] = []
        clean: list = list(cfg.get("sim_quotas") or [])
        wipe_blocked = False
        # Validate quotas against the sims in simulation.conf.
        try:
            sim_txt = await store.get_sim_conf_content(tenant_id) or ""
            sim_ids = [s["sim_id"] for s in available_sims_from_ini(sim_txt)] if sim_txt.strip() else None
            clean, sim_quota_errors = validate_sim_quotas(cfg.get("sim_quotas"), sim_ids)
            if sim_quota_errors:
                logger.warning("set_central_sites(%s): sim_quotas errors: %s", tenant_id, sim_quota_errors)
            # Anti-blast safeguard: never let a save take sim_quotas from N>0 to
            # 0 without an explicit force_sim_quotas_clear. A stale
            # simulation.conf (sim_ids no longer lists the quota sims) makes
            # validate_sim_quotas drop every row on ANY save that re-sends or
            # re-validates the merged config — wiping the whole table. Keep the
            # existing quotas and report the block instead.
            # Keep existing quotas instead of letting a save wipe them all.
            existing_quotas = existing.get("sim_quotas") or []
            clean, wipe_blocked = guard_sim_quota_wipe(existing_quotas, clean, body)
            if wipe_blocked:
                logger.error("set_central_sites(%s): sim_quotas wipe BLOCKED — save "
                             "would drop %d quota(s) to 0 (stale sim_ids or empty send) "
                             "without force_sim_quotas_clear; existing quotas preserved",
                             tenant_id, len(existing_quotas))
            # Store the cleaned quotas.
            cfg = {**cfg, "sim_quotas": clean}
        except Exception as exc:  # noqa: BLE001 — never block the save
            logger.warning("set_central_sites(%s): sim_quotas validate failed: %s", tenant_id, exc)
        # Save and clear the catalog cache.
        await store.set_central_sites_config(tenant_id, cfg)
        _invalidate_sim_quota_catalog(tenant_id)  # site_mappings feed the catalog
        # Push the config, effective quotas, sharing and pool settings.
        pushed = await _push_config(tenant_id, {
            "central_sites_config": cfg,
            "effective_sim_quotas": await _effective_sim_quotas(tenant_id),
            "sim_shareable": await _sim_shareable(tenant_id),
            **await _pool_config(tenant_id),
        })
        # Report the result and any validation issues.
        return {"saved": True, "pushed_to_spokes": pushed,
                "queued": bool(getattr(pushed, "queued", False)),
                "sim_quotas": clean,
                "sim_quota_errors": sim_quota_errors,
                "sim_quotas_wipe_blocked": wipe_blocked}

    @app.get("/sim/api/{tenant}/mist-sites-config")
    async def get_mist_sites(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's Mist sites config."""
        # Read from the store.
        return await store.get_mist_sites_config(tenant_id)

    @app.post("/sim/api/{tenant}/mist-sites-config")
    async def set_mist_sites(request: Request, tenant: str,
                             tenant_id: str = Depends(get_tenant_id)):
        """Mirror of set_central_sites for Mist (separate product). MERGES the
        incoming body into the existing mist_sites_config so a partial save
        updates only the keys it sends. ``sim_quotas`` here carry ``Mist:``-
        prefixed alert_ids; the shared engine unions them with Central's in
        ``_effective_sim_quotas`` (Phase 4). Pool/SSID config stays with Central
        (central_sites_config) — Mist pushes only its sites config + the unioned
        effective quotas + shareable map."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        body = body if isinstance(body, dict) else {}
        # Existing config (empty on error).
        try:
            existing = await store.get_mist_sites_config(tenant_id) or {}
        except Exception:  # noqa: BLE001
            existing = {}
        # Merge the new keys over it.
        cfg = {**existing, **body}
        # Keep only positive integer minimums per site.
        _smc = cfg.get("site_min_clients") or {}
        if isinstance(_smc, dict):
            clean_smc: dict = {}
            for k, v in _smc.items():
                try:
                    n = int(v)
                except (TypeError, ValueError):
                    continue
                if n > 0:
                    clean_smc[str(k)] = n
            cfg["site_min_clients"] = clean_smc
        # Remove a malformed value.
        else:
            cfg.pop("site_min_clients", None)
        # Defaults in case validation fails.
        sim_quota_errors: list[str] = []
        clean: list = list(cfg.get("sim_quotas") or [])
        wipe_blocked = False
        # Validate quotas against the sims in simulation.conf.
        try:
            sim_txt = await store.get_sim_conf_content(tenant_id) or ""
            sim_ids = [s["sim_id"] for s in available_sims_from_ini(sim_txt)] if sim_txt.strip() else None
            clean, sim_quota_errors = validate_sim_quotas(cfg.get("sim_quotas"), sim_ids)
            if sim_quota_errors:
                logger.warning("set_mist_sites(%s): sim_quotas errors: %s", tenant_id, sim_quota_errors)
            # Keep existing quotas instead of letting a save wipe them all.
            existing_quotas = existing.get("sim_quotas") or []
            clean, wipe_blocked = guard_sim_quota_wipe(existing_quotas, clean, body)
            if wipe_blocked:
                logger.error("set_mist_sites(%s): sim_quotas wipe BLOCKED — save "
                             "would drop %d quota(s) to 0 (stale sim_ids or empty send) "
                             "without force_sim_quotas_clear; existing quotas preserved",
                             tenant_id, len(existing_quotas))
            # Store the cleaned quotas.
            cfg = {**cfg, "sim_quotas": clean}
        except Exception as exc:  # noqa: BLE001 — never block the save
            logger.warning("set_mist_sites(%s): sim_quotas validate failed: %s", tenant_id, exc)
        # Save and clear the catalog cache.
        await store.set_mist_sites_config(tenant_id, cfg)
        _invalidate_sim_quota_catalog(tenant_id)
        # Push the config, effective quotas and sharing.
        pushed = await _push_config(tenant_id, {
            "mist_sites_config": cfg,
            "effective_sim_quotas": await _effective_sim_quotas(tenant_id),
            "sim_shareable": await _sim_shareable(tenant_id),
        })
        # Report the result and any validation issues.
        return {"saved": True, "pushed_to_spokes": pushed,
                "queued": bool(getattr(pushed, "queued", False)),
                "sim_quotas": clean,
                "sim_quota_errors": sim_quota_errors,
                "sim_quotas_wipe_blocked": wipe_blocked}

    @app.get("/sim/api/{tenant}/central-on-prem-sites-config")
    async def get_central_on_prem_sites(tenant: str,
                                        tenant_id: str = Depends(get_tenant_id)):
        """Return the tenant's Central On-Prem sites config."""
        # Read from the store.
        return await store.get_central_on_prem_sites_config(tenant_id)

    @app.post("/sim/api/{tenant}/central-on-prem-sites-config")
    async def set_central_on_prem_sites(request: Request, tenant: str,
                                        tenant_id: str = Depends(get_tenant_id)):
        """Mirror of set_central_sites for the on-prem Central instance (same
        Aruba API, separate config slot). MERGES the incoming body into the
        existing central_on_prem_sites_config so a partial save updates only the
        keys it sends. ``sim_quotas`` here carry ``Central On-Prem:``-prefixed
        alert_ids; the shared engine unions them with Central's and Mist's in
        ``_effective_sim_quotas`` (Phase 3). Pool/SSID config stays with cloud
        Central (central_sites_config) — on-prem pushes only its sites config +
        the unioned effective quotas + shareable map (same as Mist)."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        body = body if isinstance(body, dict) else {}
        # Existing config (empty on error).
        try:
            existing = await store.get_central_on_prem_sites_config(tenant_id) or {}
        except Exception:  # noqa: BLE001
            existing = {}
        # Merge the new keys over it.
        cfg = {**existing, **body}
        # Keep only positive integer minimums per site.
        _smc = cfg.get("site_min_clients") or {}
        if isinstance(_smc, dict):
            clean_smc: dict = {}
            for k, v in _smc.items():
                try:
                    n = int(v)
                except (TypeError, ValueError):
                    continue
                if n > 0:
                    clean_smc[str(k)] = n
            cfg["site_min_clients"] = clean_smc
        # Remove a malformed value.
        else:
            cfg.pop("site_min_clients", None)
        # Defaults in case validation fails.
        sim_quota_errors: list[str] = []
        clean: list = list(cfg.get("sim_quotas") or [])
        wipe_blocked = False
        # Validate quotas against the sims in simulation.conf.
        try:
            sim_txt = await store.get_sim_conf_content(tenant_id) or ""
            sim_ids = [s["sim_id"] for s in available_sims_from_ini(sim_txt)] if sim_txt.strip() else None
            clean, sim_quota_errors = validate_sim_quotas(cfg.get("sim_quotas"), sim_ids)
            if sim_quota_errors:
                logger.warning("set_central_on_prem_sites(%s): sim_quotas errors: %s",
                               tenant_id, sim_quota_errors)
            # Keep existing quotas instead of letting a save wipe them all.
            existing_quotas = existing.get("sim_quotas") or []
            clean, wipe_blocked = guard_sim_quota_wipe(existing_quotas, clean, body)
            if wipe_blocked:
                logger.error("set_central_on_prem_sites(%s): sim_quotas wipe BLOCKED — "
                             "save would drop %d quota(s) to 0 (stale sim_ids or empty send) "
                             "without force_sim_quotas_clear; existing quotas preserved",
                             tenant_id, len(existing_quotas))
            # Store the cleaned quotas.
            cfg = {**cfg, "sim_quotas": clean}
        except Exception as exc:  # noqa: BLE001 — never block the save
            logger.warning("set_central_on_prem_sites(%s): sim_quotas validate failed: %s",
                           tenant_id, exc)
        # Save and clear the catalog cache.
        await store.set_central_on_prem_sites_config(tenant_id, cfg)
        _invalidate_sim_quota_catalog(tenant_id)
        # Push the config, effective quotas and sharing.
        pushed = await _push_config(tenant_id, {
            "central_on_prem_sites_config": cfg,
            "effective_sim_quotas": await _effective_sim_quotas(tenant_id),
            "sim_shareable": await _sim_shareable(tenant_id),
        })
        # Report the result and any validation issues.
        return {"saved": True, "pushed_to_spokes": pushed,
                "queued": bool(getattr(pushed, "queued", False)),
                "sim_quotas": clean,
                "sim_quota_errors": sim_quota_errors,
                "sim_quotas_wipe_blocked": wipe_blocked}

    @app.get("/sim/api/{tenant}/sim-quota-catalog")
    async def get_sim_quota_catalog(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Catalog the Sim-Quota UI (Config → Sim Quotas) renders against: the
        sims + sites derived from the tenant's ``simulation.conf`` + the global
        suggested alert→sim linkage + per-sim metadata. Forwards to the cs
        spoke (which reads ``simulation.conf`` directly — the source of truth);
        falls back to parsing the hub's cached ``sim_conf_content`` when no
        spoke is connected so the editor still works offline.

        Cached per tenant for ``_SIM_QUOTA_CATALOG_TTL_S`` (60s) — see the cache
        note above. A live spoke result is cached; the offline fallback (with a
        ``warning``) is NOT, so a reconnecting spoke refreshes immediately."""
        # Return a fresh cached catalog if one exists.
        import time as _t
        now = _t.monotonic()
        hit = _sim_quota_catalog_cache.get(tenant_id)
        if hit and hit[0] > now:
            return hit[1]
        # Ask the spoke; if unreachable, build from the cached simulation.conf (not cached).
        cached_ok = True
        try:
            cat = await _cs_forward(tenant_id, "CS_GET_SIM_QUOTA_CATALOG", {}, timeout=15.0)
        except HTTPException:
            sim_txt = await store.get_sim_conf_content(tenant_id) or ""
            csc0 = await store.get_central_sites_config(tenant_id) or {}
            cat = sim_quota_catalog_from_ini(sim_txt, csc0.get("site_mappings"))
            cat["warning"] = "Client-Sim spoke not connected — catalog from cached config."
            cached_ok = False  # don't cache a degraded/offline result
        # Attach the tenant's saved per-sim shareable overrides so the Sim Sharing
        # tile renders current state (authoritative; empty = use the SIM_META default).
        # Add sharing, N/A flags and the alert/insight catalogs.
        if isinstance(cat, dict):
            cat["sim_shareable"] = await _sim_shareable(tenant_id)
            cat["sim_na"] = await _sim_na(tenant_id)
            cat["alerts"], cat["insights"] = await _alert_insight_catalog()
            # Learned operating points per alert (keyed "alert_type:alert_id"),
            # so the Sim-Quota editor can DEFAULT Min to the learned value and WARN
            # when Max sits below it. Per alert the value is max(this tenant's
            # stable learned_op across its sites, the global published op) —
            # exactly the ``applied_op`` the engine seeds from. Best-effort: a
            # failure here must never blank the catalog.
            try:
                # Collected learned values per alert key.
                learned: dict = {}

                def _put_learned(ak: str, entry: dict) -> None:
                    """Store an entry under the alert_key AND a prefix-stripped
                    (bare) alias, so the editor matches whether its row carries a
                    Central:/Mist:/Central On-Prem: prefix or a bare id. Highest op
                    wins on collision; the exact (prefixed) key is what the editor
                    tries first."""
                    # Store under the full key and the bare alias; highest op wins.
                    for key in {ak, f"{ak.partition(':')[0]}:{parse_alert_source(ak.partition(':')[2])[1]}"}:
                        # Skip empty keys.
                        if not key:
                            continue
                        # Keep the higher op.
                        cur = learned.get(key)
                        if cur is None or entry["op"] > cur.get("op", 0):
                            learned[key] = dict(entry)

                # Tenant learned values: stable states only.
                astate = await store.get_adaptive_state(tenant_id) or {}
                for skey, stx in astate.items():
                    # Skip malformed or not-yet-stable entries.
                    if not isinstance(stx, dict):
                        continue
                    if stx.get("phase") != "stable" or stx.get("learned_op") is None:
                        continue
                    # skey = "{alert_type}:{alert_id}:{site}" → alert_key drops the
                    # trailing site. alert_id itself may carry a "Central:"/"Mist:"
                    # prefix (extra colons), so strip only the LAST segment via
                    # rpartition — the head IS the alert_key (== _alert_key). Mirrors
                    # the global roll-up's derivation.
                    ak = str(skey).rpartition(":")[0] or str(skey)
                    # Learned op and floor as ints (skip bad values).
                    try:
                        op = int(stx["learned_op"])
                    except (TypeError, ValueError):
                        continue
                    try:
                        fl = int(stx["floor"]) if stx.get("floor") is not None else None
                    except (TypeError, ValueError):
                        fl = None
                    # Record it as a tenant value.
                    _put_learned(ak, {"op": op, "floor": fl, "source": "tenant"})
                # Global published values.
                glv = await store.get_global_learned_values() or {}
                for ak, gv in glv.items():
                    # Skip entries without an op.
                    if not isinstance(gv, dict) or gv.get("op") is None:
                        continue
                    # Op and floor as ints (skip bad values).
                    try:
                        gval = int(gv["op"])
                    except (TypeError, ValueError):
                        continue
                    try:
                        gfl = int(gv["floor"]) if gv.get("floor") is not None else None
                    except (TypeError, ValueError):
                        gfl = None
                    # Record it as a global value.
                    _put_learned(str(ak), {"op": gval, "floor": gfl, "source": "global"})
                # Attach the learned map.
                cat["learned"] = learned
            except Exception:
                logger.debug("sim-quota catalog: learned-value attach failed", exc_info=True)
        # Cache only a full live result.
        if cached_ok and isinstance(cat, dict) and not cat.get("warning"):
            _sim_quota_catalog_cache[tenant_id] = (now + _SIM_QUOTA_CATALOG_TTL_S, cat)
        return cat

    # ── PXMX server → site assignments (Config → PXMX Sites) ──────────────────
    # An operator assigns each connected pxmx server (agent host = short
    # hostname) to a site; the spoke's SimQuotaEngine resolves a client's site
    # via its hosting server's entry. Forwarded to the cs spoke (which owns the
    # agents + the map); 503 when no spoke is connected so the UI can say so.
    @app.get("/sim/api/{tenant}/sim-tag-health")
    async def get_sim_tag_health(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Why a Proxmox host shows no / stale / wrong ``sim-`` tags.

        Fans out to EVERY Client-Sim spoke: tagging is per-spoke (each dispatches
        only to the agents connected to IT), so the spoke that is failing is
        exactly the one an aggregate view would hide. Per host it reports whether
        the agent resolved, and per VM the DESIRED vs ACTUAL tags with the reason
        a VM was excluded — the three field faults (host never dispatched, tags
        frozen at an old assignment, tags stripped from a still-producing client)
        look identical in Proxmox and are only separable here.
        """
        # The hub, for node-name lookups.
        hub = app.state.hub

        def _name(sid):
            """Return the spoke's hostname, or "" when it has no name beyond its id."""
            # Look up the name; blank if it's just the id.
            nm = node_name(hub.state.system_state, sid)
            return "" if nm == sid else nm

        # Ask every cs spoke for its tag health.
        results = await _cs_forward_all(tenant_id, "CS_GET_SIM_TAG_HEALTH", {}, timeout=25.0)
        # One row per spoke: data on success, otherwise marked unreachable.
        spokes = []
        for sid, data in results:
            if isinstance(data, dict) and data.get("status") == "SUCCESS":
                row = dict(data)
                row["spoke_id"] = sid
                row["spoke_name"] = _name(sid)
                spokes.append(row)
            else:
                spokes.append({"spoke_id": sid, "spoke_name": _name(sid),
                               "unreachable": True,
                               "message": (data or {}).get("message")
                               if isinstance(data, dict) else "spoke did not answer",
                               "hosts": []})
        # Return the rows.
        return {"spokes": spokes}

    @app.get("/sim/api/{tenant}/dhcp-health")
    async def get_dhcp_health(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Per-cs-spoke sim-DHCP (Kea) health for the Setup -> Diagnostics panel.

        Fans out to EVERY Client-Sim spoke on the tenant, not just the elected
        broker: sim DHCP is per-spoke infrastructure, and the failing one is
        exactly the one you cannot see from the broker. Never raises -- a spoke
        that cannot answer is reported as unreachable so the panel still renders
        the spokes that did.
        """
        # The hub, for node-name lookups.
        hub = app.state.hub

        def _name(sid):
            """Human name for the card header. Spokes are keyed by guid, but an
            operator thinks in hostnames — a wall of UUIDs is unreadable when
            the whole point of the panel is "which box is broken". Reuses the
            hub's own labeller so this matches the alert log wording."""
            # Look up the name; blank if it's just the id.
            nm = node_name(hub.state.system_state, sid)
            return "" if nm == sid else nm

        # Ask every cs spoke for its DHCP health.
        results = await _cs_forward_all(tenant_id, "CS_GET_DHCP_HEALTH", {}, timeout=25.0)
        # One row per spoke: data on success, otherwise marked unreachable.
        spokes = []
        for sid, data in results:
            if isinstance(data, dict) and data.get("status") == "SUCCESS":
                row = dict(data)
                row["spoke_id"] = sid
                row["spoke_name"] = _name(sid)
                spokes.append(row)
            else:
                spokes.append({"spoke_id": sid, "spoke_name": _name(sid),
                               "unreachable": True,
                               "error": (data if isinstance(data, str)
                                         else (data or {}).get("message", "no response"))})
        # Return the rows, warning when there are no spokes.
        return {"status": "SUCCESS", "spokes": spokes,
                "warning": "" if results else "No Client-Sim spoke connected."}

    # Per tenant: {host: pool} of servers the site-map GET hid (Client-Sim off).
    _pxmx_site_map_hidden: dict = {}

    def _pxmx_hosts_owned_elsewhere(tenant_id: str, fresh_s: float = 3600.0) -> set:
        """Lower-cased pxmx hostnames that a cs spoke bound to a DIFFERENT tenant
        is relaying live (last_seen within ``fresh_s``). An unbound/orphaned
        spoke's frozen copy is not ownership evidence."""
        # Local import: the clock.
        import time as _t
        # Now, and the hosts found.
        now = _t.time()
        owned: set = set()
        # Check every cached spoke's data.
        for sid, data in list((getattr(hub, "simulations_cache", None) or {}).items()):
            # Its tenant (skip on error).
            try:
                other = hub.state.get_spoke_tenant(sid)
            except Exception:  # noqa: BLE001
                continue
            # Only other tenants' spokes count.
            if not other or same_tenant(other, tenant_id) or not isinstance(data, dict):
                continue
            # Each host it reports.
            for h in (data.get("proxmox_hosts") or []):
                # Hostname and last-seen time.
                hn = str((h or {}).get("hostname") or "").strip().lower()
                try:
                    seen = float(((h or {}).get("proxmox") or {}).get("last_seen") or 0)
                except (TypeError, ValueError):
                    seen = 0.0
                # Recent sightings count as owned.
                if hn and now - seen <= fresh_s:
                    owned.add(hn)
        # Return the owned hosts.
        return owned

    @app.get("/sim/api/{tenant}/pxmx-site-map")
    async def get_pxmx_site_map(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        # Cached per tenant for _PXMX_SITE_MAP_TTL_S (60s), invalidated on save.
        # Only a real (spoke-connected) merge is cached; the "not connected"
        # fallback is not, so a reconnecting spoke refreshes immediately.
        """Return the tenant's pxmx host-to-site map, merged with live hosts."""
        # Return a fresh cached result if one exists.
        import time as _t
        now = _t.monotonic()
        hit = _pxmx_site_map_cache.get(tenant_id)
        if hit and hit[0] > now:
            return hit[1]
        # Tenant-wide: merge the pxmx agents + site maps from ALL of the tenant's
        # Client-Sim spokes (cs-svr-02/03/04) so every pxmx server shows and can
        # be assigned, not just bound[0]'s.
        # Ask every cs spoke for its map and agents.
        results = await _cs_forward_all(tenant_id, "CS_GET_PXMX_SITE_MAP", {}, timeout=15.0)
        # Merged map and deduplicated agents.
        merged_map: dict = {}
        agents: list = []
        seen_agents: set = set()
        # Merge each spoke's reply.
        for _sid, data in results:
            if not isinstance(data, dict):
                continue
            # Map entries.
            for h, s in (data.get("pxmx_site_map") or {}).items():
                merged_map[str(h)] = s
            # Agents, first seen wins.
            for a in (data.get("agents") or []):
                key = a.get("agent_id") or a.get("hostname")
                if key and key not in seen_agents:
                    seen_agents.add(key)
                    agents.append(a)
        # No spokes: return an empty result (not cached).
        if not results:
            return {"status": "SUCCESS", "pxmx_site_map": {}, "agents": [],
                    "warning": "Client-Sim spoke not connected."}
        # Tenant scoping: a pxmx server that moved to ANOTHER tenant keeps a stale
        # map entry / offline row on this tenant's spokes. Hide any host whose
        # live telemetry is currently relayed by a spoke bound to a different
        # tenant — it is not this tenant's to assign.
        # Hide hosts another tenant currently owns.
        foreign = _pxmx_hosts_owned_elsewhere(tenant_id)
        if foreign:
            merged_map = {h: s for h, s in merged_map.items()
                          if str(h).strip().lower() not in foreign}
            agents = [a for a in agents
                      if str(a.get("agent_id") or a.get("hostname") or "").strip().lower()
                      not in foreign]
        # Hide servers with Client-Sim switched off: the CS bridge never relays
        # to them, so they host no sims and a pool assignment would do nothing.
        # Their saved pool is remembered and written back on save (the save
        # replaces the whole map), so re-enabling a server restores it.
        agents = [a for a in agents
                  if not _bridge_undeliverable([a.get("agent_id") or a.get("hostname")])]
        hidden = {h: s for h, s in merged_map.items() if _bridge_undeliverable([h])}
        _pxmx_site_map_hidden[tenant_id] = hidden
        merged_map = {h: s for h, s in merged_map.items() if h not in hidden}
        # Cache and return.
        out = {"status": "SUCCESS", "pxmx_site_map": merged_map, "agents": agents}
        _pxmx_site_map_cache[tenant_id] = (now + _PXMX_SITE_MAP_TTL_S, out)
        return out

    @app.post("/sim/api/{tenant}/pxmx-site-map")
    async def set_pxmx_site_map(tenant: str, request: Request,
                                tenant_id: str = Depends(get_tenant_id)):
        """Save the pxmx host-to-site map on every cs spoke and return the merged result."""
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Accept a wrapped body or a bare map.
        payload = body if isinstance(body, dict) else {}
        if "pxmx_site_map" not in payload and isinstance(body, dict):
            payload = {"pxmx_site_map": body}
        # Keep the pools of servers hidden because Client-Sim is off.
        if isinstance(payload.get("pxmx_site_map"), dict):
            payload["pxmx_site_map"] = {**_pxmx_site_map_hidden.get(tenant_id, {}),
                                        **payload["pxmx_site_map"]}
        # Fan the FULL map out to every cs spoke — each keeps only its own agents'
        # entries but a shared map is harmless (a spoke ignores hosts it doesn't
        # host). Returns the merged saved map.
        # Send to every cs spoke.
        results = await _cs_forward_all(tenant_id, "CS_SET_PXMX_SITE_MAP", payload, timeout=20.0)
        # Merge the saved maps and errors from spokes that succeeded.
        merged: dict = {}
        errors: list = []
        saved_any = False
        for _sid, data in results:
            if isinstance(data, dict) and data.get("status") == "SUCCESS":
                saved_any = True
                merged.update(data.get("pxmx_site_map") or {})
                errors.extend(data.get("errors") or [])
        # Clear the cache and report.
        _invalidate_pxmx_site_map(tenant_id)  # next GET re-fans-out the fresh map
        return {"saved": saved_any, "pxmx_site_map": merged, "errors": errors}

    @app.get("/sim/api/{tenant}/cs-agents")
    async def get_cs_agents(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Connected pxmx agents for the tenant's cs spoke (PXMX Sites dropdown)."""
        # Ask the spoke; with no spoke, return an empty list.
        try:
            return await _cs_forward(tenant_id, "GET_AGENTS", {}, timeout=15.0)
        except HTTPException as he:
            if he.status_code == 503:
                return {"status": "SUCCESS", "agents": [], "pending_agents": [],
                        "warning": "Client-Sim spoke not connected."}
            raise

    @app.get("/sim/api/{tenant}/sim-quota-state")
    async def get_sim_quota_state(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Live SimQuotaEngine ledger for Config → Quota State: effective quotas +
        which clients are currently assigned to each. Forwards to the cs spoke;
        empty ledger when the spoke is down."""
        # Tenant-wide: merge the ledgers from ALL of the tenant's Client-Sim
        # spokes so the counts are tenant totals (cs-svr-02/03/04 together), not
        # bound[0]'s slice. The effective target comes from the hub (the tenant
        # config); each spoke fills its split share and we sum the assignments.
        # Ask every cs spoke for its ledger.
        results = await _cs_forward_all(tenant_id, "CS_GET_SIM_QUOTA_STATE", {}, timeout=15.0)
        # Merged ledger and monitored checks.
        merged_ledger: dict = {}
        monitored: list = []
        # Live per-check firing status merged across the tenant's cs spokes —
        # {site: {check_id: {status, message}}}. Each spoke polls its own site
        # slice, so a per-site union is correct (a site's status comes from the
        # spoke that owns it). Forwarded to the Engine State view so it can show
        # whether each alert/insight is firing using the SAME indicator the
        # dashboard Checks table uses (csStatusBadge), with no extra API query.
        check_status: dict = {}
        pool = {"online": 0, "by_site": {}, "tenant_pool": 0}   # cheap tenant-wide sum
        # The spokes' ACTUAL effective_sim_quotas (what their engines are running
        # against) — the hub pushes count to each spoke, but until it lands a
        # spoke runs a stale count. Each spoke holds its APPORTIONED SHARE of the
        # tenant-total target, so SUM the per-quota count across spokes (see
        # ``_reduce_spoke_effective_counts``) — the tenant total is what compares
        # to the hub's applied count. First-wins here used to pick one spoke's
        # share and flag every quota in a multi-spoke tenant as a perpetual
        # "lags hub target" false positive (share can never equal total).
        spoke_counts: dict = {}
        # Per-quota "why (under)filled" diagnostics, summed across the tenant's cs
        # spokes (each fills its split share) — the same shape the spoke's
        # quota_diagnostics() returns. WITHOUT this the hub WebUI's Engine
        # Diagnostic is always empty (the spoke records it; the hub UI reads the
        # hub), so an underfilled quota gave no reason. blocked-reason counts sum;
        # target/assigned/eligible_free/not_harvestable sum; labels take first.
        merged_diag: dict = {}
        # Merge each spoke's reply.
        for _sid, data in results:
            if not isinstance(data, dict):
                continue
            # Ledger: append clients per key.
            for k, e in (data.get("ledger") or {}).items():
                m = merged_ledger.setdefault(
                    k, {"sim_id": e.get("sim_id"), "site": e.get("site"), "clients": []})
                m["clients"].extend(e.get("clients") or [])
            # Diagnostics: sum the counters per key.
            for d in (data.get("diagnostics") or []):
                if not isinstance(d, dict) or not d.get("key"):
                    continue
                # Create the merged entry on first sight.
                md = merged_diag.get(d["key"])
                if md is None:
                    md = {"key": d["key"], "sim_id": d.get("sim_id"), "site": d.get("site"),
                          "claim": d.get("claim"), "multi": d.get("multi"),
                          "target": 0, "producing": 0, "assigned": 0,
                          "eligible_free": 0, "not_harvestable": 0, "blocked": {}}
                    merged_diag[d["key"]] = md
                # Add the numeric fields and blocked reasons.
                for f in ("target", "producing", "assigned", "eligible_free", "not_harvestable"):
                    md[f] += int(d.get(f) or 0)
                for r, n in (d.get("blocked") or {}).items():
                    md["blocked"][r] = md["blocked"].get(r, 0) + int(n or 0)
            # Sum the effective counts.
            for q in (data.get("effective") or []):
                if isinstance(q, dict):
                    k = sim_quota.quota_dedup_key(q)
                    spoke_counts[k] = spoke_counts.get(k, 0) + int(q.get("count") or 0)
            # Sum the pool counts.
            p = data.get("pool") or {}
            pool["online"] += int(p.get("online") or 0)
            pool["tenant_pool"] += int(p.get("tenant_pool") or 0)
            for _s, _n in (p.get("by_site") or {}).items():
                pool["by_site"][_s] = pool["by_site"].get(_s, 0) + int(_n or 0)
            # Monitored checks: first spoke wins.
            if not monitored:
                monitored = data.get("monitored_checks") or []
            # Merge check status per site.
            for wsite, cmap in (data.get("check_status") or {}).items():
                if not isinstance(cmap, dict):
                    continue
                check_status.setdefault(wsite, {}).update(cmap)
        # CENTRALIZED mode: the HUB polls Central, so the spokes' check_status is
        # empty and the real per-check status lives in central_hub_status. Merge it
        # so the Engine-State firing badge AND the Central Diagnostic tab see the
        # SAME status the dashboard Checks table does — otherwise every check read
        # "unresolved" / "not firing" for a live, green check. (Distributed tenants
        # have no hub block; this is a no-op there.)
        # Merge hub-polled Central status when present.
        _hubc = service._hub_central(tenant_id)
        if isinstance(_hubc, dict):
            for wsite, cmap in (_hubc.get("status") or {}).items():
                if isinstance(cmap, dict):
                    check_status.setdefault(wsite, {}).update(cmap)
            if not monitored:
                monitored = _hubc.get("monitored_checks") or monitored
        # Remove duplicate clients.
        for m in merged_ledger.values():  # dedupe (a hostname is unique per tenant)
            m["clients"] = list(dict.fromkeys(m["clients"]))
        # No spokes: return an empty result.
        if not results:
            return {"status": "SUCCESS", "effective": [], "ledger": {},
                    "monitored_checks": [], "check_status": {},
                    "warning": "Client-Sim spoke not connected."}
        # Tenant-wide placement warnings: compare the merged fill to the tenant's
        # configured hold-N per cell (not each spoke's split share).
        # Placement cells below their target.
        placement_warnings: list = []
        try:
            csc = await store.get_central_sites_config(tenant_id) or {}
            for site, pcfg in (csc.get("ssid_placement") or {}).items():
                for cell, want in ((pcfg or {}).get("targets") or {}).items():
                    have = len((merged_ledger.get(f"placement:{site}:{cell}") or {}).get("clients") or [])
                    if have < int(want or 0):
                        placement_warnings.append(
                            {"site": site, "cell": cell, "have": have, "want": int(want or 0)})
        except Exception:  # noqa: BLE001
            pass
        # Hub's effective quotas.
        eff_quotas = await _effective_sim_quotas(tenant_id)
        # Flag quotas whose tenant-total spoke count (the SUM of the shares the
        # spokes adopted) lags the hub's applied count — a genuine push-propagation
        # gap (a spoke offline or missing its share), NOT the share-vs-total false
        # positive the old first-wins reduction produced in multi-spoke tenants.
        stale_push = _compute_stale_push(eff_quotas, spoke_counts)
        # Build the result.
        result = {"status": "SUCCESS",
                  "effective": eff_quotas,
                  "spoke_counts": spoke_counts,
                  "stale_push": stale_push,
                  "ledger": merged_ledger, "monitored_checks": monitored,
                  "placement_warnings": placement_warnings, "pool": pool,
                  "diagnostics": list(merged_diag.values()),
                  "check_status": check_status}
        # Add adaptive state (best-effort).
        try:
            result["adaptive_state"] = await store.get_adaptive_state(tenant_id)
        except Exception:  # noqa: BLE001
            pass
        # Return it.
        return result

    @app.post("/sim/api/{tenant}/sim-quota-reset")
    async def reset_sim_quota_state(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Clear the engine ledger + engine-set overrides on EVERY bound spoke and
        reconcile fresh — a clean re-shuffle. Use to flush stale assignments (a
        client stuck in two quotas, or an ignored host lingering) after config or
        engine-model changes."""
        # Reset every spoke; count those that succeeded.
        results = await _cs_forward_all(tenant_id, "CS_RESET_SIM_QUOTA", {}, timeout=30.0)
        return {"reset_spokes": sum(1 for _s, d in results
                                    if isinstance(d, dict) and d.get("status") != "ERROR"),
                "spokes": len(results)}

    # ── Sim-Quota global defaults (Setup → Simulations, superadmin) ──────────
    # Platform-wide default templates a tenant inherits unless it overrides per
    # alert_type:alert_id:site in Config → Sim Quotas. Validates against the full
    # SIM_META primitive set (global defaults aren't tied to one tenant's
    # simulation.conf). The catalog for this editor is the static SIM_META list
    # + the suggested linkage — no per-tenant site list (site is free-text /
    # "all sites" at the global level).
    @app.get("/sim/api/superadmin/sim-quota-defaults")
    async def get_sim_quota_defaults(request: Request):
        """Return the global Sim-Quota defaults catalog for the superadmin editor."""
        # Superadmin only.
        _require_admin(request)
        # Static catalog of every sim.
        from .sim_quota import sim_quota_catalog_from_ini
        catalog = sim_quota_catalog_from_ini("")
        # Platform-wide Site list for the Defaults editor dropdown: the union of
        # sites every tenant's simulation.conf offers (relayed sim_conf_content in
        # the simulations_cache OR the stored override) plus each tenant's Central
        # site_mappings. Sims stay the full primitive catalog (a tenant's
        # simulation.conf may offer a subset); sites are pulled from the confs so
        # the editor offers a dropdown instead of free-text.
        catalog["sites"] = await _platform_wide_sim_quota_sites()
        # Shared alert/insight history (all tenants) so the Defaults editor's
        # Alert / Insight ID can be a dropdown of every alert ever seen — same
        # source the per-tenant Config → Sim Quotas picker uses.
        catalog["alerts"], catalog["insights"] = await _alert_insight_catalog()
        # Global Simulation Sharing (stacking) + N/A hide maps live here now.
        catalog["sim_shareable"] = await _sim_shareable()
        catalog["sim_na"] = await _sim_na()
        # Global sim-stacking knobs (weighted multi-sim fill) for the Sim-Stacking
        # tile: per-sim breadth weight, max sims/client, re-shuffle cadence.
        catalog["sim_weights"] = await store.get_sim_weights_global()
        catalog["stack_cap"] = await store.get_stack_cap_global()
        catalog["stack_rotation_s"] = await store.get_stack_rotation_s_global()
        catalog["harvest_cooldown_s"] = await store.get_harvest_cooldown_s_global()
        # Dongle-quarantine: the platform-wide exclusion-sim set (sims whose
        # no-IP/no-SSID outcome is the point — don't QT a client running only
        # these). A tenant csc ``qt_exclude_sims`` overrides per-tenant; this
        # is the global default the Sim-Quota Defaults editor curates.
        catalog["qt_exclude_sims"] = await store.get_qt_exclude_sims()
        # Return the stored defaults and the catalog.
        return {"defaults": await store.get_sim_quota_defaults(),
                "catalog": catalog}

    # ── Observed Catalog (Setup → Simulations, superadmin) ───────────────────
    # A read-only view of the hub-wide catalog of every Central alert/insight
    # ever observed (all tenants), with occurrence counts — the same
    # __alert_insight_history__ that feeds every Sim-Quota picker, exposed whole
    # so an admin can browse/search what the poller and browse paths have seen.
    @app.get("/sim/api/superadmin/observed-catalog")
    async def get_observed_catalog(request: Request):
        """Admin-only: the full hub-wide alert/insight catalog, most-recent first."""
        # Superadmin only.
        _require_admin(request)
        # Load the history (empty on error).
        try:
            catalog = await store.get_alert_insight_history()
        except Exception:  # noqa: BLE001
            catalog = []
        # Newest first, with a count.
        catalog = sorted(catalog, key=lambda e: float(e.get("last_seen") or 0), reverse=True)
        return {"catalog": catalog, "count": len(catalog)}

    async def _platform_wide_sim_quota_sites() -> list:
        """Union of sites known across all tenants — from each tenant's
        simulation.conf (cached relayed ``sim_conf_content`` or the stored
        override) and ``central_sites_config.site_mappings`` — so the
        platform-wide Sim Quota Defaults editor can offer a Site dropdown
        sourced from the actual simulation.conf content."""
        # Local import: the site parser.
        from .sim_quota import available_sites_from_ini
        # Sites from every spoke's cached simulation.conf.
        sites: set = set()
        for data in (getattr(hub, "simulations_cache", {}) or {}).values():
            txt = (data or {}).get("sim_conf_content") or ""
            if txt:
                try:
                    sites.update(available_sites_from_ini(txt))
                except Exception:  # noqa: BLE001
                    pass
        # Plus each tenant's stored conf and site mappings.
        for tid in _all_tenant_ids():
            try:
                txt = await store.get_sim_conf_content(tid) or ""
                if txt:
                    sites.update(available_sites_from_ini(txt))
            except Exception:  # noqa: BLE001
                pass
            try:
                csc = await store.get_central_sites_config(tid) or {}
                for k, v in (csc.get("site_mappings") or {}).items():
                    if k:
                        sites.add(str(k))
                    if v:
                        sites.add(str(v))
            except Exception:  # noqa: BLE001
                pass
        # Sorted, without blanks.
        return sorted(s for s in sites if s)

    @app.put("/sim/api/superadmin/sim-quota-defaults")
    async def put_sim_quota_defaults(request: Request):
        """Save the global Sim-Quota defaults and global stacking knobs, then re-push all tenants.
        """
        # Superadmin only.
        _require_admin(request)
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Validate defaults against every known sim.
        from .sim_quota import SIM_META, validate_sim_quotas
        clean, errs = validate_sim_quotas(
            (body or {}).get("defaults"), list(SIM_META.keys()))
        if errs:
            logger.warning("set_sim_quota_defaults: errors: %s", errs)
        # Save the defaults.
        await store.set_sim_quota_defaults(clean)
        # GLOBAL Simulation Sharing (stacking) + N/A hide maps, if present.
        # Global sharing and N/A maps, when sent.
        if isinstance((body or {}).get("sim_shareable"), dict):
            await store.set_sim_shareable_global(
                {str(k): bool(v) for k, v in body["sim_shareable"].items()})
        if isinstance((body or {}).get("sim_na"), dict):
            await store.set_sim_na_global(
                {str(k): bool(v) for k, v in body["sim_na"].items()})
        # GLOBAL sim-stacking knobs (weighted multi-sim fill of the spare pool).
        # sim_weights = {sim_id: breadth weight} (coerce to float, drop bad/<0);
        # stack_cap / stack_rotation_s are ints (the store clamps). Each omitted →
        # leave the stored value as-is.
        # Sim weights: keep non-negative floats.
        if isinstance((body or {}).get("sim_weights"), dict):
            _sw = {}
            for k, v in body["sim_weights"].items():
                try:
                    fv = float(v)
                except (TypeError, ValueError):
                    continue
                if fv >= 0:
                    _sw[str(k)] = fv
            await store.set_sim_weights_global(_sw)
        # Integer knobs, when sent.
        if (body or {}).get("stack_cap") is not None:
            await store.set_stack_cap_global(body.get("stack_cap"))
        if (body or {}).get("stack_rotation_s") is not None:
            await store.set_stack_rotation_s_global(body.get("stack_rotation_s"))
        if (body or {}).get("harvest_cooldown_s") is not None:
            await store.set_harvest_cooldown_s_global(body.get("harvest_cooldown_s"))
        # Dongle-quarantine exclusion sims (global default). Coerce to a list of
        # known sim ids; unknown ids are dropped (an admin typo shouldn't widen
        # the exclusion set silently). Empty list = exclude nothing (every sim
        # that never connects is shed); omitted = leave the stored set as-is.
        # Exclusion sims: keep only known sim ids.
        if isinstance((body or {}).get("qt_exclude_sims"), list):
            known = set(SIM_META.keys())
            cleaned_qt = [s for s in (body["qt_exclude_sims"] or [])
                          if str(s).strip() in known]
            await store.set_qt_exclude_sims(cleaned_qt)
        # Global sharing/N-A feed every tenant's catalog — clear the whole cache.
        _sim_quota_catalog_cache.clear()
        # A global-defaults / sharing change can shift every tenant's effective
        # quotas — re-push so each cs spoke's SimQuotaEngine reconciles (the push
        # carries the new global sim_shareable too).
        # Re-push every tenant and report.
        pushed = await _push_sim_quotas_all_tenants()
        return {"status": "saved", "defaults": clean, "errors": errs,
                "pushed_to_spokes": pushed}

    # ── Global Learned Values (Setup → Global Learned Values, superadmin) ──────
    # A Global Admin curates the platform-wide published learned operating points
    # (per alert). A learning tenant's lab rows produce stable learned_op values;
    # the Admin selects one and Publishes it here so every other tenant's
    # learning-OFF consumer rows seed/lift from it (applied_op = max(own, global)).
    @app.get("/sim/api/superadmin/learned-values/candidates")
    async def get_learned_value_candidates(request: Request):
        """Roll up every tenant's stable learning-ON ``learned_op`` per alert, so
        the Global Admin can pick one to Publish. Returns one row per
        (tenant, alert, site) that has reached ``stable`` with a recorded op."""
        # Superadmin only.
        _require_admin(request)
        # Local import: the alert-key helper.
        from .sim_quota import _alert_key
        # Collect candidates from every tenant.
        out = []
        for tid in _all_tenant_ids():
            # Adaptive state (skip on error).
            try:
                state = await store.get_adaptive_state(tid)
            except Exception:  # noqa: BLE001
                continue
            # Only stable entries that have an op.
            for key, st in (state or {}).items():
                if not isinstance(st, dict) or st.get("phase") != "stable":
                    continue
                op = st.get("learned_op")
                if op is None:
                    continue
                # key = "{alert_type}:{alert_id}:{site}" (adaptive_key)
                # Split the key into type, id and site.
                head, _, site = key.rpartition(":")
                atype, _, aid = head.partition(":")
                # Add the row.
                out.append({"alert_key": _alert_key({"alert_type": atype, "alert_id": aid}),
                            "alert_type": atype or "alert", "alert_id": aid,
                            "site": site, "op": int(op),
                            "floor": st.get("floor"),
                            "source_tenant": tid})
        # Highest op per (tenant, alert_key) first for easy picking.
        # Sort and return.
        out.sort(key=lambda r: (r["alert_key"], r["source_tenant"], -r["op"]))
        return {"candidates": out}

    @app.get("/sim/api/superadmin/global-learned-values")
    async def get_global_learned_values(request: Request):
        """Return the published global learned values (superadmin only)."""
        # Superadmin only.
        _require_admin(request)
        # Return the registry.
        return {"published": await store.get_global_learned_values()}

    @app.put("/sim/api/superadmin/global-learned-values")
    async def put_global_learned_values(request: Request):
        """Publish the global learned-values registry. Body: ``{values: {
        alert_key: {op, floor, source_tenant, published_at?}}}``. Replaces the
        registry wholesale (the Admin curates the whole set in the UI). Each
        entry's ``published_at`` is stamped server-side when omitted. Force-pushes
        every tenant so consumers lift to the new op without waiting for a
        controller tick."""
        # Local import: the clock.
        import time as _t
        # Superadmin only.
        _require_admin(request)
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Raw values, and the cleaned registry.
        raw = (body or {}).get("values") or {}
        clean: dict = {}
        # Keep only entries with a valid op of at least 1.
        if isinstance(raw, dict):
            now = _t.time()
            for ak, v in raw.items():
                if not isinstance(v, dict) or v.get("op") is None:
                    continue
                try:
                    op = int(v.get("op"))
                except (TypeError, ValueError):
                    continue
                if op < 1:
                    continue
                # Store the normalised entry.
                clean[str(ak)] = {
                    "op": op,
                    "floor": int(v["floor"]) if v.get("floor") is not None else None,
                    # Preserve the lab's tuned [simulation] knobs so an admin-curated
                    # replacement doesn't strip them — consumers fold these into the
                    # delivered sim_knob_overrides (production runs the lab's config).
                    "knobs": {str(kk): vv for kk, vv in (v.get("knobs") or {}).items()
                              if isinstance(vv, (int, float)) or str(vv).strip() != ""},
                    "source_tenant": str(v.get("source_tenant") or ""),
                    "published_at": float(v.get("published_at") or now),
                }
        # Replace the registry and re-push all tenants.
        await store.set_global_learned_values(clean)
        pushed = await _push_sim_quotas_all_tenants()
        return {"status": "published", "values": clean, "pushed_to_spokes": pushed}

    # ── Known-good operating points (per tenant): view + reset-to-known-good ───
    @app.get("/sim/api/{tenant}/sim-quota/known-good")
    async def get_known_good_ops(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """The recorded known-good operating point per alert for this tenant —
        what the learner settled on ("exactly what it took"): count + the
        simulation.conf knobs + time-to-stable + when. Read-only; drives the UI."""
        # Read from the store.
        return {"known_good": await store.get_known_good(tenant_id)}

    @app.post("/sim/api/{tenant}/sim-quota/reset-to-known-good")
    async def reset_to_known_good(tenant: str, request: Request,
                                  tenant_id: str = Depends(get_tenant_id)):
        """Restore this tenant's adaptive controllers to their recorded
        known-good (count + learned knobs), then reshuffle. A learning-ON alert
        HOLDS at the known-good count for 1h (all clients spin up + every sim
        fires) then resumes learning from there; a learning-OFF alert jumps +
        holds. Body: optional ``{alert_key}`` to scope to one alert, else all."""
        # Admin only.
        _require_admin(request)
        # Local imports.
        import time as _t
        from .sim_quota import normalize_quota, _alert_key as _ak, seed_state_to_known_good
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Optional one-alert scope.
        only_ak = (body or {}).get("alert_key")
        now = _t.time()
        # Nothing recorded: say so.
        kg_map = await store.get_known_good(tenant_id)
        if not kg_map:
            return {"status": "no_known_good",
                    "message": "No known-good recorded yet — let an alert reach 'stable' first."}
        # Tenant quotas plus adaptive and knob state.
        csc = await store.get_central_sites_config(tenant_id) or {}
        quotas = [normalize_quota(r) for r in (csc.get("sim_quotas") or [])]
        state = await store.get_adaptive_state(tenant_id)
        knob_state = await store.get_knob_learn_state(tenant_id)
        # Restore each matching enabled adaptive quota.
        restored = 0
        for q in quotas:
            # Skip disabled or non-adaptive quotas.
            if not (q.get("enabled") and _adaptive_is_on(q)):
                continue
            # Apply the scope.
            ak = _ak(q)
            if only_ak and ak != only_ak:
                continue
            # This alert's known-good snapshot, if any.
            kg = kg_map.get(ak)
            if not kg:
                continue
            # Restore the COUNT controller to the known-good (held if learning).
            state[_adaptive_key(q)] = seed_state_to_known_good(kg, bool(q.get("learning")), now)
            # Restore the learned simulation.conf KNOBS to what the snapshot took.
            if kg.get("knobs"):
                ent = dict(knob_state.get(_adaptive_key(q)) or {})
                ent["values"] = dict(kg["knobs"])
                knob_state[_adaptive_key(q)] = ent
            # Count it as restored.
            restored += 1
        # Nothing matched: say so.
        if not restored:
            return {"status": "no_match",
                    "message": "No adaptive alert matched a recorded known-good."}
        # Save both states.
        await store.set_adaptive_state(tenant_id, state)
        await store.set_knob_learn_state(tenant_id, knob_state)
        # Reshuffle the placement ledger so clients redistribute to the restored
        # count, and push the restored quotas/knobs down to the spokes.
        await _cs_forward_all(tenant_id, "CS_RESET_SIM_QUOTA", {}, timeout=30.0)
        pushed = await _push_sim_quotas(tenant_id)
        # Report what was restored and the 1h hold.
        return {"status": "ok", "restored_alerts": restored,
                "hold_seconds": 3600, "pushed_to_spokes": pushed}

    # ── Global learned-value APPROVAL QUEUE (superadmin) ──────────────────────
    @app.get("/sim/api/superadmin/global-learned-pending")
    async def get_global_learned_pending(request: Request):
        """Known-good operating points proposed by learning tenants, awaiting
        admin approval before they seed every tenant. Each: ``{count, floor,
        knobs, time_to_stable_s, source_tenant, proposed_at}`` keyed per alert."""
        # Superadmin only.
        _require_admin(request)
        # Pending proposals and current published values.
        return {"pending": await store.get_global_learned_pending(),
                "published": await store.get_global_learned_values()}

    @app.post("/sim/api/superadmin/global-learned-pending/approve")
    async def approve_global_learned_pending(request: Request):
        """Approve a proposed known-good → publish into global_learned_values
        (seeds every tenant). Body: ``{alert_key}`` or ``{alert_keys:[...]}``."""
        # Local import: the clock.
        import time as _t
        # Superadmin only.
        _require_admin(request)
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Gather the keys (list or single) and require at least one.
        keys = list(body.get("alert_keys") or [])
        if body.get("alert_key"):
            keys.append(body["alert_key"])
        keys = [str(k) for k in keys if k]
        if not keys:
            raise HTTPException(status_code=400, detail="alert_key(s) required")
        # Move the valid proposals into the published values in one step.
        approved = await store.approve_global_learned(keys, _t.time())
        # None matched: 404.
        if not approved:
            raise HTTPException(status_code=404, detail="no matching pending entries")
        # Re-push all tenants and report.
        pushed = await _push_sim_quotas_all_tenants()
        return {"status": "approved", "approved": approved, "pushed_to_spokes": pushed}

    @app.post("/sim/api/superadmin/global-learned-pending/reject")
    async def reject_global_learned_pending(request: Request):
        """Discard a proposed known-good without publishing. Body: ``{alert_key}``."""
        # Superadmin only.
        _require_admin(request)
        # Parse the body; bad JSON is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # The alert key is required.
        ak = str((body or {}).get("alert_key") or "")
        if not ak:
            raise HTTPException(status_code=400, detail="alert_key required")
        # Remove it from pending (saved only when it was queued).
        existed = await store.reject_global_learned(ak)
        # Report the outcome.
        return {"status": "rejected" if existed else "not_found", "alert_key": ak}

    @app.get("/sim/api/{tenant}/central/available")
    async def get_central_available(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Available-checks catalog (alerts/insights/hardware) for the Central API
        editor's monitored-check picker. Behavior depends on the tenant's
        ``processing_modes.central_api``:

        - **centralized** — the HUB fetches the catalog itself via
          ``aruba.get_central_available_from_config`` (new_central returns a
          static default catalog with no API call; classic live-fetches alert/
          insight types from the cluster gateway with a known-types fallback).
          The cs spoke is not contacted.
        - **distributed** (or unset) — forwards to the tenant's spoke via
          CS_GET_CENTRAL_AVAILABLE; degrades to an empty catalog when no spoke is
          connected (the editor still works with manual checks)."""
        # Centralized mode: the hub builds the catalog from its own config.
        modes = await store.get_processing_modes(tenant_id)
        if store.central_api_is_centralized(modes):  # unset defaults to centralized
            cc = await store.get_central_config(tenant_id)
            return await get_central_available_from_config(await central_secrets.resolve(hub, cc))
        # Distributed: ask the spoke; empty catalog when offline.
        try:
            return await _cs_forward(tenant_id, "CS_GET_CENTRAL_AVAILABLE", {}, timeout=15.0)
        except HTTPException:
            return {"alerts": [], "insights": [], "warning": "Client-Sim spoke not connected."}

    @app.post("/sim/api/{tenant}/test-central")
    async def test_central(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Live central connectivity check. Behavior depends on the tenant's
        ``processing_modes.central_api``:

        - **centralized** — the HUB holds the Aruba Central creds (Setup →
          Central API → ``central_config``) and runs a real token exchange
          itself via ``aruba.test_central_from_config`` (the hub's own minimal
          ArubaClient). Returns a single ``Hub (centralized)`` row.
        - **distributed** (or unset) — fans ``CS_TEST_CENTRAL`` out to each of
          the tenant's cs spokes; the spoke's ``central_poller.test_connection``
          runs the token exchange and logs the outcome to the spoke log. Falls
          back to the spoke's last relayed ``central`` telemetry when it is
          unreachable (stalled/disconnected) so the UI renders a row, not a 502.

        Previously this route only read cached relayed telemetry, so the button
        showed all-— on a hub-connected deployment (it never ran a live probe).
        A distributed-mode row that still shows all-— after this change means
        the spoke didn't respond within the fan-out timeout — check the hub log
        for the warning below and the spoke log for the CentralPoller entry."""
        # Rows and this tenant's telemetry cache.
        out = []
        cache = _tenant_cache(tenant_id)
        # Centralized processing mode → the HUB holds the Aruba Central creds
        # (Setup → Central API → central_config) and makes the call itself; the
        # cs spoke is just a telemetry relay. Run a real token exchange on the
        # hub directly (the hub historically had no Aruba client, so this button
        # could never validate the creds the operator typed into the hub form).
        # Distributed mode → fan CS_TEST_CENTRAL out to the tenant's cs spokes.
        # Centralized mode: test from the hub with its own creds.
        modes = await store.get_processing_modes(tenant_id)
        if store.central_api_is_centralized(modes):  # unset defaults to centralized
            cc = await store.get_central_config(tenant_id)
            return {"spokes": [await test_central_from_config(await central_secrets.resolve(hub, cc), spoke_id="hub")]}
        # Registered Client-Sim spokes for this tenant (approved + bound, or
        # unassigned → claimable), looked up from module_metadata INDEPENDENT of
        # the CS_TELEMETRY cache. A stalled/flapping spoke that stopped relaying
        # telemetry drops out of `cache` but stays registered — without this
        # union the route returns an empty spokes list and the UI shows "No
        # spokes reporting central state" instead of a per-spoke "Spoke
        # unreachable" row that actually names the culprit spoke.
        # Registered, approved cs spokes for this tenant (or unassigned).
        md = hub.state.system_state.get("module_metadata", {}) or {}
        cs_types = {"Client-Sim", "simulation"}
        reg_sids = []
        # Keep cs spokes only.
        for sid, meta in md.items():
            if not isinstance(meta, dict) or meta.get("module_type") not in cs_types:
                continue
            # Must be approved.
            if not getattr(hub, "approved_modules", {}).get(hub._primary_key(sid), False):
                continue
            # Bound to this tenant, or unassigned.
            tid = meta.get("tenant_id")
            if not tid or same_tenant(tid, tenant_id):
                reg_sids.append(sid)
        # Cached and registered spokes, deduplicated.
        all_sids = list(dict.fromkeys(list(cache.keys()) + reg_sids))
        # Probe each spoke.
        for sid in all_sids:
            # Its cached telemetry.
            data = cache.get(sid, {})
            cached_central = data.get("central") or {}
            # Live test result, if the spoke answers.
            live_entry: Optional[dict] = None
            # Run the live test.
            try:
                result = await hub.request_response(sid, "CS_TEST_CENTRAL", {}, timeout=8.0)
                payload = (result.get("payload", {}) or {}).get("data", result) if isinstance(result, dict) else result
                spokes = (payload or {}).get("spokes") if isinstance(payload, dict) else None
                if spokes:
                    live_entry = spokes[0]
            except Exception as exc:
                logger.warning("test_central: CS_TEST_CENTRAL fan-out to %s failed: %s",
                               sid, exc)
            # Live result: use it.
            if live_entry:
                out.append({"spoke_id": sid,
                            "spoke_name": live_entry.get("spoke_name") or data.get("spoke_name") or sid,
                            "token_state": live_entry.get("token_state"),
                            "token_valid": live_entry.get("token_valid"),
                            "status": live_entry.get("status")})
            else:
                # Spoke unreachable (stalled/disconnected) — surface cached
                # relayed state so the UI renders a row, not a 502. A registered
                # spoke with no cached telemetry (never relayed / evicted) shows
                # "Spoke unreachable — see hub log." so the operator knows WHICH
                # spoke is the culprit instead of a generic "No spokes reporting".
                out.append({"spoke_id": sid, "spoke_name": data.get("spoke_name") or sid,
                            "token_state": cached_central.get("token_state"),
                            "token_valid": cached_central.get("token_valid"),
                            "status": cached_central.get("status") or "Spoke unreachable — see hub log."})
        # Return the rows.
        return {"spokes": out}

    @app.get("/sim/api/{tenant}/mist/available")
    async def get_mist_available(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Available-checks catalog (alerts/insights/hardware) for the Mist API
        editor's monitored-check picker. Mirror of /{tenant}/central/available:
        centralized mode → hub fetches via ``get_mist_available_from_config``;
        distributed → forwards CS_GET_MIST_AVAILABLE (degrades to empty when no
        spoke is connected)."""
        # Centralized mode: the hub builds the catalog from its own Mist config.
        modes = await store.get_processing_modes(tenant_id)
        if store.mist_api_is_centralized(modes):  # unset defaults to centralized
            mc = await store.get_mist_config(tenant_id)
            return await get_mist_available_from_config(mc or {})
        # Distributed: ask the spoke; empty catalog when offline.
        try:
            return await _cs_forward(tenant_id, "CS_GET_MIST_AVAILABLE", {}, timeout=15.0)
        except HTTPException:
            return {"alerts": [], "insights": [], "warning": "Client-Sim spoke not connected."}

    @app.post("/sim/api/{tenant}/test-mist")
    async def test_mist(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Live Mist connectivity check. Mirror of test_central: centralized mode
        → the HUB holds the Mist token/org and probes via ``test_mist_from_config``
        (single Hub (centralized) row); distributed → fans CS_TEST_MIST out to
        each of the tenant's cs spokes, falling back to the spoke's last relayed
        ``mist`` telemetry when it is unreachable so the UI renders a row, not a
        502."""
        # Centralized mode: test from the hub with its own token.
        modes = await store.get_processing_modes(tenant_id)
        if store.mist_api_is_centralized(modes):  # unset defaults to centralized
            mc = await store.get_mist_config(tenant_id)
            return {"spokes": [await test_mist_from_config(mc or {}, spoke_id="hub")]}
        # Rows and this tenant's telemetry cache.
        out: list = []
        cache = _tenant_cache(tenant_id)
        # Registered, approved cs spokes for this tenant (or unassigned).
        md = hub.state.system_state.get("module_metadata", {}) or {}
        cs_types = {"Client-Sim", "simulation"}
        reg_sids = []
        # Keep cs spokes only.
        for sid, meta in md.items():
            if not isinstance(meta, dict) or meta.get("module_type") not in cs_types:
                continue
            # Must be approved.
            if not getattr(hub, "approved_modules", {}).get(hub._primary_key(sid), False):
                continue
            # Bound to this tenant, or unassigned.
            tid = meta.get("tenant_id")
            if not tid or same_tenant(tid, tenant_id):
                reg_sids.append(sid)
        # Cached and registered spokes, deduplicated.
        all_sids = list(dict.fromkeys(list(cache.keys()) + reg_sids))
        # Probe each spoke.
        for sid in all_sids:
            # Its cached telemetry.
            data = cache.get(sid, {})
            cached_mist = data.get("mist") or {}
            # Live test result, if the spoke answers.
            live_entry: Optional[dict] = None
            # Run the live test.
            try:
                result = await hub.request_response(sid, "CS_TEST_MIST", {}, timeout=8.0)
                payload = (result.get("payload", {}) or {}).get("data", result) if isinstance(result, dict) else result
                spokes = (payload or {}).get("spokes") if isinstance(payload, dict) else None
                if spokes:
                    live_entry = spokes[0]
            except Exception as exc:
                logger.warning("test_mist: CS_TEST_MIST fan-out to %s failed: %s",
                               sid, exc)
            # Live result: use it.
            if live_entry:
                out.append({"spoke_id": sid,
                            "spoke_name": live_entry.get("spoke_name") or data.get("spoke_name") or sid,
                            "token_state": live_entry.get("token_state"),
                            "token_valid": live_entry.get("token_valid"),
                            "status": live_entry.get("status")})
            # Unreachable: fall back to cached state.
            else:
                out.append({"spoke_id": sid, "spoke_name": data.get("spoke_name") or sid,
                            "token_state": cached_mist.get("token_state"),
                            "token_valid": cached_mist.get("token_valid"),
                            "status": cached_mist.get("status") or "Spoke unreachable — see hub log."})
        # Return the rows.
        return {"spokes": out}

    @app.get("/sim/api/{tenant}/central-on-prem/available")
    async def get_central_on_prem_available(tenant: str,
                                             tenant_id: str = Depends(get_tenant_id)):
        """Available-checks catalog for the on-prem Central API editor's
        monitored-check picker. Mirror of /{tenant}/central/available: the on-prem
        instance uses the SAME Aruba Central API (so the SAME
        ``get_central_available_from_config`` helper is reused); centralized mode
        → hub fetches from the ON-PREM config; distributed → forwards
        CS_GET_CENTRAL_ON_PREM_AVAILABLE (degrades to empty when no spoke is
        connected)."""
        # Centralized mode: the hub builds the catalog from its on-prem config.
        modes = await store.get_processing_modes(tenant_id)
        if store.central_on_prem_api_is_centralized(modes):  # unset → centralized
            cc = await store.get_central_on_prem_config(tenant_id)
            return await get_central_available_from_config(await central_secrets.resolve(hub, cc))
        # Distributed: ask the spoke; empty catalog when offline.
        try:
            return await _cs_forward(tenant_id, "CS_GET_CENTRAL_ON_PREM_AVAILABLE",
                                     {}, timeout=15.0)
        except HTTPException:
            return {"alerts": [], "insights": [],
                    "warning": "Client-Sim spoke not connected."}

    @app.post("/sim/api/{tenant}/test-central-on-prem")
    async def test_central_on_prem(tenant: str,
                                   tenant_id: str = Depends(get_tenant_id)):
        """Live on-prem Central connectivity check. Mirror of test_central: the
        on-prem instance uses the SAME Aruba Central API (so the SAME
        ``test_central_from_config`` helper is reused). Centralized mode → the
        HUB holds the on-prem Aruba creds (Setup → Central On-Prem API →
        ``central_on_prem_config``) and runs a real token exchange itself (single
        ``Hub (centralized)`` row); distributed → fans CS_TEST_CENTRAL_ON_PREM
        out to each of the tenant's cs spokes, falling back to the spoke's last
        relayed ``central_on_prem`` telemetry when it is unreachable so the UI
        renders a row, not a 502."""
        # Centralized mode: test from the hub with its on-prem creds.
        modes = await store.get_processing_modes(tenant_id)
        if store.central_on_prem_api_is_centralized(modes):  # unset → centralized
            cc = await store.get_central_on_prem_config(tenant_id)
            return {"spokes": [await test_central_from_config(await central_secrets.resolve(hub, cc), spoke_id="hub")]}
        # Rows and this tenant's telemetry cache.
        out: list = []
        cache = _tenant_cache(tenant_id)
        # Registered, approved cs spokes for this tenant (or unassigned).
        md = hub.state.system_state.get("module_metadata", {}) or {}
        cs_types = {"Client-Sim", "simulation"}
        reg_sids = []
        # Keep cs spokes only.
        for sid, meta in md.items():
            if not isinstance(meta, dict) or meta.get("module_type") not in cs_types:
                continue
            # Must be approved.
            if not getattr(hub, "approved_modules", {}).get(hub._primary_key(sid), False):
                continue
            # Bound to this tenant, or unassigned.
            tid = meta.get("tenant_id")
            if not tid or same_tenant(tid, tenant_id):
                reg_sids.append(sid)
        # Cached and registered spokes, deduplicated.
        all_sids = list(dict.fromkeys(list(cache.keys()) + reg_sids))
        # Probe each spoke.
        for sid in all_sids:
            # Its cached telemetry.
            data = cache.get(sid, {})
            cached_on_prem = data.get("central_on_prem") or {}
            # Live test result, if the spoke answers.
            live_entry: Optional[dict] = None
            # Run the live test.
            try:
                result = await hub.request_response(sid, "CS_TEST_CENTRAL_ON_PREM",
                                                     {}, timeout=8.0)
                payload = (result.get("payload", {}) or {}).get("data", result) if isinstance(result, dict) else result
                spokes = (payload or {}).get("spokes") if isinstance(payload, dict) else None
                if spokes:
                    live_entry = spokes[0]
            except Exception as exc:
                logger.warning("test_central_on_prem: CS_TEST_CENTRAL_ON_PREM fan-out to %s failed: %s",
                               sid, exc)
            # Live result: use it.
            if live_entry:
                out.append({"spoke_id": sid,
                            "spoke_name": live_entry.get("spoke_name") or data.get("spoke_name") or sid,
                            "token_state": live_entry.get("token_state"),
                            "token_valid": live_entry.get("token_valid"),
                            "status": live_entry.get("status")})
            # Unreachable: fall back to cached state.
            else:
                out.append({"spoke_id": sid, "spoke_name": data.get("spoke_name") or sid,
                            "token_state": cached_on_prem.get("token_state"),
                            "token_valid": cached_on_prem.get("token_valid"),
                            "status": cached_on_prem.get("status") or "Spoke unreachable — see hub log."})
        # Return the rows.
        return {"spokes": out}

    @app.get("/sim/api/{tenant}/troubleshooting")
    async def get_troubleshooting(tenant: str, tenant_id: str = Depends(get_tenant_id)):
        """Return each spoke's API health and reclone state for troubleshooting."""
        # One row per spoke from the telemetry cache.
        spokes = []
        # API-server health and reclone state.
        for sid, data in _tenant_cache(tenant_id).items():
            api = data.get("api_server") or {}
            health = api.get("health") or {} if isinstance(api, dict) else {}
            spokes.append({"spoke_id": sid, "spoke_name": data.get("spoke_name") or sid,
                           "api_health": health,
                           "reclone_state": data.get("reclone_state") or {}})
        # Return the rows.
        return {"spokes": spokes}

    # --- WebSocket Route ---

    @app.websocket("/sim/ws")
    async def simulation_websocket(websocket: WebSocket):
        # The http access_control_middleware does not cover WebSocket handshakes,
        # so enforce the Simulations module right here: admin OR the explicit
        # ``cs`` right. Reject before subscribing so a non-authorized user gets
        # no Simulations telemetry stream. The session is read from the
        # handshake cookie — Starlette WebSocket exposes ``.cookies`` like
        # Request (it has no ``.request`` attribute, so the old lookup always
        # yielded None and rejected even admins with a 1008 close).
        """Simulations websocket: check access, then subscribe the socket to tenant telemetry."""
        # Admins or users with the cs right only.
        sess = session_user_fn(websocket)
        cs_ok = bool(is_admin_fn(sess)) or bool(has_cs_access_fn and has_cs_access_fn(sess))
        # Not allowed: accept, then close with 1008.
        if not cs_ok:
            await websocket.accept()
            await websocket.close(code=1008, reason="Simulations module access required")
            return
        # Tenant and admin flag.
        tenant_id = resolve_tenant_fn(websocket)
        is_admin = bool(is_admin_fn(sess))
        # Accept and subscribe.
        await websocket.accept()
        hub.simulations_broadcaster.subscribe(websocket, tenant_id, is_admin)
        # Read until the socket closes, then unsubscribe.
        try:
            while True:
                await websocket.receive_text() # Keep connection alive
        except Exception:
            hub.simulations_broadcaster.unsubscribe(websocket, tenant_id, is_admin)
