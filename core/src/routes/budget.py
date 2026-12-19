"""Budget module routes: purchase requests, settings, audit trail.

Phase 1 foundation:
- Request submission/edit/approve/reject/order/receive/close/purge/override
- Settings: apoc_url_template, fiscal_year_start_month, auto_close_period, module knob
- Audit trail: tenant-scoped visibility for requesters, full visibility for budget_admin
- Per-tenant encrypted JSON storage (isolated from system.json/tenants.json)
- No WebUI views in this phase

Phase 2 additions (catalog & stock/inventory):
- Global parts catalog stored in system.json under "catalog" dict (item_id keyed)
- Per-site stock/inventory in system.json under "stock" dict (item_id::location keyed)
- Catalog CRUD routes: GET /api/budget/catalog, GET /api/budget/catalog/{item_id},
  POST /api/budget/catalog (budget_admin), PUT /api/budget/catalog/{item_id} (budget_admin),
  DELETE /api/budget/catalog/{item_id} (budget_admin, with active-request guard)
- Stock routes: GET /api/budget/stock, POST /api/budget/stock/correct,
  POST /api/budget/stock/confirm-all, GET /api/budget/stock/overdue
- Request integration: POST /api/budget/requests accepts catalog_item_id
- Auto-cost computation: when catalog_item_id provided and unit_cost exists,
  cost = round(quantity * unit_cost, 2)
- Live cost recompute: changing catalog item unit_cost updates ALL active requests
  across tenants; archived/closed requests preserve their snapshot
- Delete guard: blocked with 409 while active requests reference the item
- Receipt integration: if catalog_item_id set AND stock_item=True, ADD quantity
  to stock count for (item_id, receipt_location)
- Encrypted storage: system.json and tenant_*.json written encrypted with hub_encryption

Roles:
- budget_admin: GLOBAL role (not tenant-scoped), acts across ALL tenants
- Can approve their own requests
- Can override any request at any time
- tenant_admin: Can ONLY access tenants in their tenant list (unless also budget_admin)

States: submitted -> approved | rejected -> ordered -> received -> closed
- cancelled: requester-only, only while submitted
- auto-close: 90 days after receipt (configurable), then archived
- archived: read-only, searchable, always available
- purge: permanent removal of archived requests (admin-only)

Fiscal Year:
- Starts NOVEMBER 1 (configurable)
- Quarters: Q1=Nov-Jan, Q2=Feb-Apr, Q3=May-Jul, Q4=Aug-Oct
- FY label uses the calendar year in which the FY ENDS
- All time computations use US Pacific Time (America/Los_Angeles, DST-aware)
"""
import copy
import json
import os
import re
import sys
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from zoneinfo import ZoneInfo

from api import (
    HTTPException, JSONResponse, Request, _hub_msg, logger, time,
)
from access import (
    check_tenant_access, granted_tenants, resolve_effective_permissions,
    session_effective_tenant, tenant_among,
)
# Import the bootstrap function for first-run initialization
from routes.budget_init import bootstrap_budget_admin  # noqa: E402

# ── Constants ──────────────────────────────────────────────────────────────────

# Budget data directory (encrypted, per the hub's state conventions)
# Uses the same data_dir as StateManager for consistency
_BUDGET_DATA_DIR = os.path.join(
    os.environ.get("LM_STATE_DIR", "/var/lib/lm/state"),
    "budget"
)

# Budget file naming
_SYSTEM_BUDGET_FILE = "system.json"
_TENANT_BUDGET_PREFIX = "tenant_"
_TENANT_BUDGET_SUFFIX = ".json"

# Request ID range: 4-7 digits
_REQUEST_ID_MIN = 1000
_REQUEST_ID_MAX = 9999999

# Fiscal year defaults
_DEFAULT_FISCAL_YEAR_START_MONTH = 11  # November
_DEFAULT_AUTO_CLOSE_DAYS = 90

# Inventory cadence defaults (Phase 2)
_DEFAULT_INVENTORY_CADENCE_DAYS = 90

# State machine
_STATES = ("submitted", "approved", "rejected", "ordered", "received", "closed")
_STATES_ORDERED = list(_STATES)
_VALID_TRANSITIONS = {
    "submitted": ["approved", "rejected", "cancelled"],
    "approved": ["ordered", "rejected"],
    "rejected": ["submitted", "cancelled"],
    "ordered": ["received"],
    "received": ["closed"],
    "closed": [],
    "cancelled": [],
}

# ── Fiscal Year Helpers ───────────────────────────────────────────────────────


def _get_pacific_time() -> datetime:
    """Return the current time in US Pacific Time (America/Los_Angeles, DST-aware)."""
    return datetime.now(ZoneInfo("America/Los_Angeles"))


def _derive_fiscal_year(fiscal_year_start_month: int, date: datetime) -> str:
    """Derive the FY label for a given date.

    Fiscal year starts on NOVEMBER 1 (or configurable month).
    The FY label uses the calendar year in which the fiscal year ENDS.

    Example: A request approved on 2026-11-15 is in FY2027-Q1
             (FY starting 2026-11-01 ends 2027-10-31).

    Args:
        fiscal_year_start_month: The month the fiscal year starts (1-12)
        date: The date to derive FY for (must be in Pacific Time)

    Returns:
        FY label string like "FY2027-Q1"
    """
    if not isinstance(date, datetime):
        date = datetime.fromtimestamp(date, tz=ZoneInfo("America/Los_Angeles"))

    month = date.month
    year = date.year

    # Determine which fiscal year period this date falls into
    # If month >= start_month, it's in the current year's FY
    # If month < start_month, it's in the previous year's FY
    if month >= fiscal_year_start_month:
        fy_start_year = year
    else:
        fy_start_year = year - 1

    # The FY label uses the year the fiscal year ENDS. With a January
    # start the fiscal year IS the calendar year, so the ending year
    # equals the starting year; for any other start month the FY runs
    # into the following calendar year.
    if fiscal_year_start_month == 1:
        fy_end_year = fy_start_year
    else:
        fy_end_year = fy_start_year + 1

    # Determine quarter: months elapsed since the fiscal-year start, wrapping
    # modulo 12 — correct for every start month, including the default
    # November (a branchy version of this excluded start_month > 10 and
    # produced an invalid Q0 for Nov-start fiscal years).
    q_offset = (month - fiscal_year_start_month) % 12

    # Map offset to quarter: Q1 = first 3 months of the FY, and so on.
    # For a Nov 1 start: Q1=Nov-Jan, Q2=Feb-Apr, Q3=May-Jul, Q4=Aug-Oct.
    if q_offset <= 2:
        quarter = 1
    elif q_offset <= 5:
        quarter = 2
    elif q_offset <= 8:
        quarter = 3
    else:
        quarter = 4

    return f"FY{fy_end_year}-Q{quarter}"


def _get_quarter_from_approval_date(approval_date: float, fiscal_year_start_month: int = None) -> str:
    """Get the quarter tag for an approval date.

    Args:
        approval_date: Unix timestamp of approval
        fiscal_year_start_month: Override fiscal year start month

    Returns:
        Quarter string like "FY2027-Q1"
    """
    if fiscal_year_start_month is None:
        fiscal_year_start_month = _DEFAULT_FISCAL_YEAR_START_MONTH

    date = datetime.fromtimestamp(approval_date, tz=ZoneInfo("America/Los_Angeles"))
    return _derive_fiscal_year(fiscal_year_start_month, date)


# Import encryption for Phase 2
from security.encryption import hub_encryption, plaintext_fallback_allowed

# ── Budget File Helpers ───────────────────────────────────────────────────────


def _get_budget_data_dir() -> str:
    """Ensure and return the budget data directory path."""
    os.makedirs(_BUDGET_DATA_DIR, exist_ok=True)
    try:
        os.chmod(_BUDGET_DATA_DIR, 0o700)
    except OSError:
        pass
    return _BUDGET_DATA_DIR


def _get_system_budget_path() -> str:
    """Return the path to the system-level budget file."""
    return os.path.join(_get_budget_data_dir(), _SYSTEM_BUDGET_FILE)


def _get_tenant_budget_path(tenant_id: str) -> str:
    """Return the path to a tenant's budget file."""
    safe_id = re.sub(r'[^a-zA-Z0-9_-]', '_', tenant_id)
    return os.path.join(_get_budget_data_dir(), f"{_TENANT_BUDGET_PREFIX}{safe_id}{_TENANT_BUDGET_SUFFIX}")


def _load_system_budget() -> Dict:
    """Load the system-level budget configuration with encryption support.

    Returns:
        Dict with system budget settings (apoc_url_template, fiscal_year_start_month,
        module_enabled, etc.)
    """
    path = _get_system_budget_path()
    if not os.path.exists(path):
        # Initialize with defaults
        default = {
            "apoc_url_template": "",
            "fiscal_year_start_month": _DEFAULT_FISCAL_YEAR_START_MONTH,
            "module_enabled": True,
            "auto_close_period_days": _DEFAULT_AUTO_CLOSE_DAYS,
            "inventory_cadence_days": _DEFAULT_INVENTORY_CADENCE_DAYS,
            "_initialized": True,
        }
        _save_system_budget(default)
        return default

    try:
        with open(path, "rb") as f:
            raw_data = f.read()

        # Try to decrypt with hub_encryption
        try:
            decrypted = hub_encryption.decrypt(raw_data)
            data = json.loads(decrypted)
        except Exception:
            # Fallback to plaintext if allowed (for migration)
            if plaintext_fallback_allowed():
                try:
                    with open(path, "r") as f:
                        data = json.load(f)
                except (json.JSONDecodeError, IOError) as e:
                    logger.error(f"Failed to load system budget (plaintext fallback): {e}")
                    return {
                        "apoc_url_template": "",
                        "fiscal_year_start_month": _DEFAULT_FISCAL_YEAR_START_MONTH,
                        "module_enabled": True,
                        "auto_close_period_days": _DEFAULT_AUTO_CLOSE_DAYS,
                        "inventory_cadence_days": _DEFAULT_INVENTORY_CADENCE_DAYS,
                        "_initialized": True,
                    }
            else:
                raise
    except (json.JSONDecodeError, IOError) as e:
        logger.error(f"Failed to load system budget: {e}")
        return {
            "apoc_url_template": "",
            "fiscal_year_start_month": _DEFAULT_FISCAL_YEAR_START_MONTH,
            "module_enabled": True,
            "auto_close_period_days": _DEFAULT_AUTO_CLOSE_DAYS,
            "inventory_cadence_days": _DEFAULT_INVENTORY_CADENCE_DAYS,
            "_initialized": True,
        }

    # Ensure defaults for missing fields
    data.setdefault("apoc_url_template", "")
    data.setdefault("fiscal_year_start_month", _DEFAULT_FISCAL_YEAR_START_MONTH)
    data.setdefault("module_enabled", True)
    data.setdefault("auto_close_period_days", _DEFAULT_AUTO_CLOSE_DAYS)
    data.setdefault("inventory_cadence_days", _DEFAULT_INVENTORY_CADENCE_DAYS)
    data.setdefault("_initialized", True)
    return data


def _save_system_budget(data: Dict) -> None:
    """Save the system-level budget configuration with encryption.

    Writes encrypted JSON to disk using hub_encryption.encrypt().
    """
    path = _get_system_budget_path()
    encrypted_data = hub_encryption.encrypt(json.dumps(data, indent=2))
    with open(path, "wb") as f:
        f.write(encrypted_data)
    # Set restrictive permissions
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _load_tenant_budget(tenant_id: str) -> Dict:
    """Load a tenant's budget data with encryption support.

    Returns:
        Dict with tenant budget data (requests, audit_log, etc.)
    """
    path = _get_tenant_budget_path(tenant_id)
    if not os.path.exists(path):
        # Initialize with empty structure
        default = {
            "requests": {},
            "audit_log": [],
            "_initialized": True,
        }
        _save_tenant_budget(tenant_id, default)
        return default

    try:
        with open(path, "rb") as f:
            raw_data = f.read()

        # Try to decrypt with hub_encryption
        try:
            decrypted = hub_encryption.decrypt(raw_data)
            data = json.loads(decrypted)
        except Exception:
            # Fallback to plaintext if allowed (for migration)
            if plaintext_fallback_allowed():
                try:
                    with open(path, "r") as f:
                        data = json.load(f)
                except (json.JSONDecodeError, IOError) as e:
                    logger.error(f"Failed to load tenant budget for {tenant_id} (plaintext fallback): {e}")
                    return {
                        "requests": {},
                        "audit_log": [],
                        "_initialized": True,
                    }
            else:
                raise
    except (json.JSONDecodeError, IOError) as e:
        logger.error(f"Failed to load tenant budget for {tenant_id}: {e}")
        return {
            "requests": {},
            "audit_log": [],
            "_initialized": True,
        }

    # Ensure structure
    data.setdefault("requests", {})
    data.setdefault("audit_log", [])
    data.setdefault("_initialized", True)
    return data


def _save_tenant_budget(tenant_id: str, data: Dict) -> None:
    """Save a tenant's budget data with encryption.

    Writes encrypted JSON to disk using hub_encryption.encrypt().
    """
    path = _get_tenant_budget_path(tenant_id)
    encrypted_data = hub_encryption.encrypt(json.dumps(data, indent=2))
    with open(path, "wb") as f:
        f.write(encrypted_data)
    # Set restrictive permissions
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _get_next_request_id(tenant_id: str) -> int:
    """Get AND reserve the next available request ID (4-7 digits, unique
    system-wide).

    The counter lives in the system budget file, so IDs are unique across
    ALL tenants. Reading an ID also advances the counter past it, so two
    callers can never be handed the same ID.

    Returns:
        Next request ID as an integer
    """
    # Load system budget to check all tenant request IDs
    system_budget = _load_system_budget()

    # Find the next ID (stored in system budget for cross-tenant uniqueness)
    next_id = system_budget.get("next_request_id", _REQUEST_ID_MIN)

    # Ensure we don't exceed the max
    if next_id > _REQUEST_ID_MAX:
        next_id = _REQUEST_ID_MIN

    # Reserve: advance the counter past the ID being handed out
    reserved = next_id + 1
    if reserved > _REQUEST_ID_MAX:
        reserved = _REQUEST_ID_MIN
    _update_next_request_id(tenant_id, reserved)

    return next_id


def _update_next_request_id(tenant_id: str, next_id: int) -> None:
    """Update the next request ID in the system budget."""
    system_budget = _load_system_budget()
    system_budget["next_request_id"] = next_id
    _save_system_budget(system_budget)


def _audit_log(tenant_id: str, actor_user_id: str, action: str,
               target_id: str, before: Any = None, after: Any = None,
               details: str = "") -> None:
    """Append an audit entry to the tenant's audit log.

    Args:
        tenant_id: The tenant this audit entry belongs to
        actor_user_id: The user performing the action
        action: The action type (e.g., "request_created", "request_approved")
        target_id: The ID of the target (e.g., request ID)
        before: The state before the change
        after: The state after the change
        details: Additional context
    """
    budget = _load_tenant_budget(tenant_id)
    entry = {
        "timestamp": time.time(),
        "actor_user_id": actor_user_id,
        "action": action,
        "target_id": target_id,
        "before": before,
        "after": after,
        "details": details,
    }
    budget["audit_log"].append(entry)
    _save_tenant_budget(tenant_id, budget)


# ── Custom Exceptions ──────────────────────────────────────────────────────────


class BudgetValidationError(Exception):
    """Invalid budget data or request state."""
    pass


class InvalidStateTransition(Exception):
    """Attempted an invalid state transition."""
    pass


class BudgetModuleDisabled(Exception):
    """Budget module is currently disabled."""
    pass


class RequestNotFoundError(Exception):
    """Requested budget request not found."""
    pass


# ── Shared Hub Context ─────────────────────────────────────────────────────────
# api.create_app() passes every route module a SimpleNamespace ``ctx``
# carrying the per-request helpers (``_session_user``, ``_is_admin``, ...).
# register() publishes the two values the budget gates need as module
# globals so the gates can be defined at module level (importable and
# testable) while the registered route handlers keep calling them.
_HUB = None
_SESSION_USER = None


def _check_budget_module_enabled():
    """Check if the budget module is enabled.

    Raises:
        BudgetModuleDisabled: If the module is disabled
    """
    system_budget = _load_system_budget()
    if not system_budget.get("module_enabled", True):
        raise BudgetModuleDisabled("Budget module is currently disabled")
    return system_budget


def _is_budget_admin(request: Request) -> bool:
    """Check whether the session user is a budget_admin (without raising).

    Returns True for:
    - Global admins (perms.get("admin"))
    - Users with budget_admin in their direct permissions
    - Users whose role is "budget_admin"
    - Users whose permission groups grant budget_admin
    """
    sess = _SESSION_USER(request) if _SESSION_USER else None
    if not sess:
        return False

    user = sess.get("user", {})
    try:
        perms = resolve_effective_permissions(_HUB, user)
    except Exception:  # noqa: BLE001
        return False

    if perms.get("admin"):
        return True
    if perms.get("budget_admin"):
        return True
    if perms.get("role") == "budget_admin":
        return True

    groups_store = {}
    try:
        groups_store = _HUB.state.system_state.get("permission_groups", {}) or {}
    except Exception:  # noqa: BLE001
        pass
    for gid in user.get("groups", []):
        if groups_store.get(gid, {}).get("permissions", {}).get("budget_admin"):
            return True

    return False


def _require_budget_admin(request: Request) -> dict:
    """Require budget_admin role.

    Returns:
        The user record

    Raises:
        HTTPException: 403 if not budget_admin
    """
    if not _is_budget_admin(request):
        raise HTTPException(status_code=403, detail="budget_admin role required")

    return (_SESSION_USER(request) or {}).get("user", {})


def _on_tenant_delete(tenant_id: str):
    """Hook called when a tenant is deleted.

    Purges all budget data for the tenant.
    The shared system file is untouched.

    Args:
        tenant_id: The tenant being deleted
    """
    budget_path = _get_tenant_budget_path(tenant_id)
    if os.path.exists(budget_path):
        try:
            os.remove(budget_path)
            logger.info(f"Budget data purged for deleted tenant: {tenant_id}")
        except OSError as e:
            logger.error(f"Failed to purge budget data for tenant {tenant_id}: {e}")


# ── Route Registration ─────────────────────────────────────────────────────────


def register(app, hub, ctx):
    """Register budget routes on the Hub app.

    Also runs the bootstrap: grants budget_admin role to admin@orange-tme.com
    at first run/install.
    """
    global _HUB, _SESSION_USER

    # Run bootstrap at module load time
    try:
        bootstrap_budget_admin(hub)
    except Exception as e:
        logger.debug(f"Budget bootstrap skipped: {e}")

    # Publish the hub/session interface for the module-level gates above
    # (ctx is the SimpleNamespace api.create_app() builds for every route
    # module: it carries _session_user, _is_admin, ...).
    _HUB = hub
    _SESSION_USER = ctx._session_user
    _session_user = ctx._session_user

    @app.exception_handler(BudgetModuleDisabled)
    async def budget_module_disabled_handler(request: Request, exc: BudgetModuleDisabled):
        return JSONResponse(status_code=403, content={
            "detail": "Budget module is currently disabled", "module_disabled": True})

    @app.exception_handler(RequestNotFoundError)
    async def request_not_found_handler(request: Request, exc: RequestNotFoundError):
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(BudgetValidationError)
    async def budget_validation_error_handler(request: Request, exc: BudgetValidationError):
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(InvalidStateTransition)
    async def invalid_state_transition_handler(request: Request, exc: InvalidStateTransition):
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    def _require_tenant_membership(request: Request, tenant_id: str) -> bool:
        """Check if the session user has access to the tenant.

        Args:
            request: The incoming request
            tenant_id: The tenant to check

        Returns:
            True if the user has access

        Raises:
            HTTPException: 403 if not authorized
        """
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        perms = resolve_effective_permissions(hub, user)

        # Global admin always passes
        if perms.get("admin"):
            return True

        # budget_admin can access any tenant
        if perms.get("budget_admin"):
            return True

        # Tenant admin MUST ONLY pass for tenants in their tenant list
        # (unless they ALSO hold budget_admin or global admin)
        if perms.get("role") == "tenant_admin":
            user_tenants = user.get("tenants", [])
            if tenant_id in user_tenants:
                return True
            # tenant_admin without budget_admin cannot cross into another tenant
            raise HTTPException(status_code=403, detail=f"tenant_admin role restricted to own tenants: {tenant_id}")

        # Regular user: must be a member of the tenant
        user_tenants = user.get("tenants", [])
        if tenant_id in user_tenants:
            return True

        raise HTTPException(status_code=403, detail=f"Access denied to tenant {tenant_id}")

    def _get_effective_tenant(request: Request, default: str = "default") -> str:
        """Get the effective tenant for the request.

        Requires authentication.  Unless the user is a budget_admin,
        cross-tenant access is enforced (raises 403).

        Args:
            request: The incoming request
            default: Default tenant if none specified

        Returns:
            The tenant ID
        """
        # Require authentication
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        # Resolve the tenant from query param or session
        tenant_id = request.query_params.get("tenant", default)

        # Enforce tenant membership unless budget_admin
        if str(tenant_id).strip() != str(default).strip():
            if not _is_budget_admin(request):
                _require_tenant_membership(request, tenant_id)

        # Validate it exists
        if tenant_id and tenant_id != "default":
            tenants = hub.state.tenant_state.get("tenants", {})
            if tenant_id not in tenants and not any(
                str(k).strip() == tenant_id for k in tenants.keys()
            ):
                raise HTTPException(status_code=404, detail=f"Tenant {tenant_id} not found")

        return tenant_id

    # ── Settings Routes ─────────────────────────────────────────────────────────

    @app.get("/api/budget/settings")
    async def get_budget_settings(request: Request):
        """Get budget module settings.

        budget_admin can view all settings.
        tenant users can view module_enabled status only.

        Returns:
            {
                "apoc_url_template": str,
                "fiscal_year_start_month": int,
                "module_enabled": bool,
                "auto_close_period_days": int,
                "inventory_cadence_days": int,
            }
        """
        _check_budget_module_enabled()

        system_budget = _load_system_budget()
        tenant_id = _get_effective_tenant(request)

        # budget_admin can see all settings
        try:
            _require_budget_admin(request)
            return {
                "apoc_url_template": system_budget.get("apoc_url_template", ""),
                "fiscal_year_start_month": system_budget.get("fiscal_year_start_month",
                                                              _DEFAULT_FISCAL_YEAR_START_MONTH),
                "module_enabled": system_budget.get("module_enabled", True),
                "auto_close_period_days": system_budget.get("auto_close_period_days",
                                                             _DEFAULT_AUTO_CLOSE_DAYS),
                "inventory_cadence_days": system_budget.get("inventory_cadence_days",
                                                             _DEFAULT_INVENTORY_CADENCE_DAYS),
            }
        except HTTPException:
            if "budget_admin" in str(sys.exc_info()[1]):
                # Not budget_admin, return limited view
                return {
                    "module_enabled": system_budget.get("module_enabled", True),
                }
            raise

    @app.post("/api/budget/settings")
    async def update_budget_settings(request: Request):
        """Update budget module settings.

        Only global admins can change settings.
        budget_admin can view settings but not modify them.

        Expects:
            {
                "apoc_url_template": str (optional),
                "fiscal_year_start_month": int (optional),
                "auto_close_period_days": int (optional),
                "inventory_cadence_days": int (optional),
            }

        Returns:
            {
                "status": "ok",
                "settings": {...}
            }
        """
        # Only global admins can update settings
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        perms = resolve_effective_permissions(hub, user)

        if not perms.get("admin"):
            raise HTTPException(status_code=403, detail="Global admin required to update settings")

        try:
            data = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        system_budget = _load_system_budget()

        # Validate and apply changes
        if "apoc_url_template" in data:
            system_budget["apoc_url_template"] = str(data["apoc_url_template"])

        if "fiscal_year_start_month" in data:
            month = data["fiscal_year_start_month"]
            if not isinstance(month, int) or month < 1 or month > 12:
                raise HTTPException(
                    status_code=400,
                    detail="fiscal_year_start_month must be an integer between 1 and 12"
                )
            system_budget["fiscal_year_start_month"] = month

        if "auto_close_period_days" in data:
            days = data["auto_close_period_days"]
            if not isinstance(days, int) or days < 1:
                raise HTTPException(
                    status_code=400,
                    detail="auto_close_period_days must be a positive integer"
                )
            system_budget["auto_close_period_days"] = days

        if "inventory_cadence_days" in data:
            days = data["inventory_cadence_days"]
            if not isinstance(days, int) or days < 1:
                raise HTTPException(
                    status_code=400,
                    detail="inventory_cadence_days must be a positive integer (>= 1)"
                )
            system_budget["inventory_cadence_days"] = days

        _save_system_budget(system_budget)
        _audit_log("default", user.get("user_id", "system"), "settings_updated",
                   "budget", before={}, after=system_budget,
                   details="Settings updated by global admin")

        return {
            "status": "ok",
            "settings": system_budget,
        }

    @app.post("/api/budget/toggle")
    async def toggle_budget_module(request: Request):
        """Enable/disable the budget module.

        Only global admins can toggle the module.
        The change is recorded in the audit trail.

        Expects:
            {"enabled": bool}

        Returns:
            {"status": "ok", "enabled": bool}
        """
        # Only global admins can toggle
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        perms = resolve_effective_permissions(hub, user)

        if not perms.get("admin"):
            raise HTTPException(status_code=403, detail="Global admin required")

        try:
            data = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        enabled = data.get("enabled", True)
        system_budget = _load_system_budget()
        before = {"module_enabled": system_budget.get("module_enabled", True)}
        system_budget["module_enabled"] = enabled
        _save_system_budget(system_budget)

        _audit_log("default", user.get("user_id", "system"), "module_toggled",
                   "budget", before=before, after={"module_enabled": enabled},
                   details=f"Module {'enabled' if enabled else 'disabled'}")

        return {
            "status": "ok",
            "enabled": enabled,
        }

    # ── Request Routes ──────────────────────────────────────────────────────────

    @app.get("/api/budget/requests")
    async def list_requests(request: Request):
        """List budget requests for the caller's tenant.

        Tenant users see their own requests + audit of their requests.
        budget_admin sees all requests across all tenants.

        Query params:
            tenant: Tenant ID (optional, defaults to session tenant)
            state: Filter by state (submitted, approved, rejected, ordered, received, closed)
            fy: Filter by fiscal year (e.g., "FY2027")
            q: Filter by quarter (e.g., "Q1")
            requester: Filter by requester user ID

        Returns:
            {"requests": [...], "count": int}
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        system_budget = _load_system_budget()

        # Load tenant budget
        budget = _load_tenant_budget(tenant_id)
        requests = budget.get("requests", {})

        # Apply filters
        state_filter = request.query_params.get("state")
        fy_filter = request.query_params.get("fy")
        q_filter = request.query_params.get("q")
        requester_filter = request.query_params.get("requester")

        filtered = []
        for req_id, req in requests.items():
            # State filter
            if state_filter and req.get("state") != state_filter:
                continue

            # Fiscal year filter
            if fy_filter:
                req_fy = req.get("fiscal_year_tag", "")
                if not req_fy.startswith(fy_filter):
                    continue

            # Quarter filter
            if q_filter:
                req_fy = req.get("fiscal_year_tag", "")
                if q_filter not in req_fy:
                    continue

            # Requester filter
            if requester_filter and req.get("requester_user_id") != requester_filter:
                continue

            filtered.append({"id": req_id, **req})

        return {
            "requests": filtered,
            "count": len(filtered),
            "tenant_id": tenant_id,
        }

    @app.get("/api/budget/requests/{request_id}")
    async def get_request(request: Request, request_id: str):
        """Get a specific budget request.

        Tenant users can see their own requests + audit.
        budget_admin can see any request.

        Returns:
            {
                "id": str,
                "state": str,
                "description": str,
                "quantity": int,
                "site": str,
                "cost": float,
                "fiscal_year_tag": str,
                ...
            }
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        budget = _load_tenant_budget(tenant_id)
        requests = budget.get("requests", {})

        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        req = requests[request_id]
        return {"id": request_id, **req}

    @app.post("/api/budget/requests")
    async def create_request(request: Request):
        """Create a new budget request.

        Any tenant member can submit a request.
        The request gets a 4-7 digit ID.

        Expects:
            {
                "description": str,
                "quantity": int,
                "site": str,
                "cost": float,
            }

        Returns:
            {
                "status": "ok",
                "request_id": str,
                "request": {...}
            }
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Check tenant membership
        _require_tenant_membership(request, tenant_id)

        try:
            data = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        # Validate required fields
        description = data.get("description")
        quantity = data.get("quantity", 1)
        site = data.get("site", "")
        cost = data.get("cost")  # Allow None for auto-compute from catalog
        catalog_item_id = data.get("catalog_item_id")  # Optional catalog reference

        if not description:
            raise HTTPException(status_code=400, detail="description is required")
        if not isinstance(quantity, int) or quantity < 1:
            raise HTTPException(status_code=400, detail="quantity must be a positive integer")

        # If catalog_item_id is provided, validate it exists and get catalog item data
        catalog_item_name = None
        catalog_item_stock_item = None
        catalog_item_serial = None
        catalog_unit_cost = None

        if catalog_item_id:
            system_budget = _load_system_budget()
            catalog = system_budget.get("catalog", {})
            if catalog_item_id not in catalog:
                raise HTTPException(status_code=404, detail=f"Catalog item {catalog_item_id} not found")

            catalog_item = catalog[catalog_item_id]
            catalog_item_name = catalog_item.get("name")
            catalog_item_stock_item = catalog_item.get("stock_item", True)
            catalog_item_serial = catalog_item.get("serial")
            catalog_unit_cost = catalog_item.get("unit_cost")

            # Auto-compute cost if not explicitly provided and catalog has unit_cost
            if cost is None and catalog_unit_cost is not None:
                cost = round(float(quantity) * float(catalog_unit_cost), 2)
            elif cost is None:
                cost = 0.0  # No unit_cost on catalog item, default to 0

        # Validate cost (if provided)
        if cost is not None and (not isinstance(cost, (int, float)) or cost < 0):
            raise HTTPException(status_code=400, detail="cost must be a non-negative number")

        # Get next request ID
        request_id = str(_get_next_request_id(tenant_id))
        _update_next_request_id(tenant_id, int(request_id) + 1)

        # Derive fiscal year tag from current time
        system_budget = _load_system_budget()
        fy_start_month = system_budget.get("fiscal_year_start_month",
                                            _DEFAULT_FISCAL_YEAR_START_MONTH)
        fiscal_year_tag = _derive_fiscal_year(fy_start_month, _get_pacific_time())

        # Create the request
        budget = _load_tenant_budget(tenant_id)
        budget.setdefault("requests", {})[request_id] = {
            "id": request_id,
            "state": "submitted",
            "description": description,
            "quantity": quantity,
            "site": site,
            "cost": float(cost) if cost is not None else 0.0,
            "requester_user_id": user_id,
            "requester_name": user.get("name", user_id),
            "fiscal_year_tag": fiscal_year_tag,
            "created_at": time.time(),
            "updated_at": time.time(),
            # Approval fields (empty until approved)
            "approver_user_id": None,
            "apoc_number": None,
            "approved_at": None,
            "rejected_at": None,
            "rejection_reason": None,
            # Ordering fields
            "ordered_at": None,
            "orderer_user_id": None,
            # Receipt fields
            "received_at": None,
            "receiver_user_id": None,
            "received_location": None,
            # Catalog fields (Phase 2)
            "catalog_item_id": catalog_item_id,
            "catalog_item_name": catalog_item_name,
            "stock_item": catalog_item_stock_item,
            "serial": catalog_item_serial,
            "unit_cost": catalog_unit_cost,
            # Closure fields
            "closed_at": None,
            "closed_by_user_id": None,
            "archived_at": None,
        }

        _save_tenant_budget(tenant_id, budget)
        _audit_log(tenant_id, user_id, "request_created", request_id,
                   before=None, after=budget["requests"][request_id],
                   details=f"Request created: {description}")

        return {
            "status": "ok",
            "request_id": request_id,
            "request": budget["requests"][request_id],
        }

    @app.put("/api/budget/requests/{request_id}")
    async def update_request(request: Request, request_id: str):
        """Update a budget request.

        Requesters can edit while "submitted" or "rejected".
        budget_admin can override at any time.

        Expects:
            {
                "description": str (optional),
                "quantity": int (optional),
                "site": str (optional),
                "cost": float (optional),
            }

        Returns:
            {"status": "ok", "request": {...}}
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        budget = _load_tenant_budget(tenant_id)
        requests = budget.get("requests", {})

        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        req = requests[request_id]
        before = copy.deepcopy(req)

        # Check permissions
        is_budget_admin = _is_budget_admin(request)

        # budget_admin can override anything
        if is_budget_admin:
            # budget_admin override
            try:
                data = await request.json()
            except json.JSONDecodeError:
                raise HTTPException(status_code=400, detail="Invalid JSON")

            # Apply changes
            if "description" in data:
                req["description"] = data["description"]
            if "quantity" in data:
                req["quantity"] = data["quantity"]
            if "site" in data:
                req["site"] = data["site"]
            if "cost" in data:
                req["cost"] = float(data["cost"])

            # Record as override
            req["last_modified_by_override"] = user_id

            _audit_log(tenant_id, user_id, "request_override", request_id,
                       before=before, after=req,
                       details=f"budget_admin override: {req.get('description', '')}")

        else:
            # Regular user: can only edit while submitted or rejected
            if req["state"] not in ("submitted", "rejected"):
                raise HTTPException(
                    status_code=403,
                    detail=f"Cannot edit request in state '{req['state']}'"
                )

            # Must be the requester
            if req["requester_user_id"] != user_id:
                raise HTTPException(status_code=403, detail="Can only edit your own requests")

            try:
                data = await request.json()
            except json.JSONDecodeError:
                raise HTTPException(status_code=400, detail="Invalid JSON")

            # Apply changes
            if "description" in data:
                req["description"] = data["description"]
            if "quantity" in data:
                req["quantity"] = data["quantity"]
            if "site" in data:
                req["site"] = data["site"]
            if "cost" in data:
                req["cost"] = float(data["cost"])
            # Support catalog_item_id updates
            if "catalog_item_id" in data:
                new_catalog_id = data["catalog_item_id"]
                # Validate new catalog item exists
                system_budget = _load_system_budget()
                catalog = system_budget.get("catalog", {})
                if new_catalog_id and new_catalog_id not in catalog:
                    raise HTTPException(status_code=404, detail=f"Catalog item {new_catalog_id} not found")

                # Update catalog fields
                req["catalog_item_id"] = new_catalog_id
                if new_catalog_id in catalog:
                    catalog_item = catalog[new_catalog_id]
                    req["catalog_item_name"] = catalog_item.get("name")
                    req["stock_item"] = catalog_item.get("stock_item", True)
                    req["serial"] = catalog_item.get("serial")
                    req["unit_cost"] = catalog_item.get("unit_cost")

                    # Auto-compute cost if not manually pinned
                    if "cost" not in data:
                        unit_cost = catalog_item.get("unit_cost")
                        if unit_cost is not None:
                            req["cost"] = round(float(req["quantity"]) * float(unit_cost), 2)
                        else:
                            req["cost"] = 0.0

        req["updated_at"] = time.time()
        requests[request_id] = req
        budget["requests"] = requests
        _save_tenant_budget(tenant_id, budget)

        return {
            "status": "ok",
            "request": req,
        }

    @app.delete("/api/budget/requests/{request_id}")
    async def delete_request(request: Request, request_id: str):
        """Delete (cancel) a budget request.

        Requesters can cancel while "submitted".
        budget_admin can purge archived requests.

        Returns:
            {"status": "ok"}
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        budget = _load_tenant_budget(tenant_id)
        requests = budget.get("requests", {})

        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        req = requests[request_id]

        # Check permissions
        is_budget_admin = _is_budget_admin(request)

        if is_budget_admin:
            # budget_admin can purge archived requests
            if req["state"] != "closed":
                raise HTTPException(
                    status_code=400,
                    detail="budget_admin can only purge archived (closed) requests"
                )
            # Permanently remove
            del requests[request_id]
            budget["requests"] = requests
            _save_tenant_budget(tenant_id, budget)
            _audit_log(tenant_id, user_id, "request_purged", request_id,
                       before=req, after=None,
                       details="Archived request permanently purged")
        else:
            # Regular user: can only cancel while submitted
            if req["state"] != "submitted":
                raise HTTPException(
                    status_code=403,
                    detail=f"Can only cancel requests in 'submitted' state"
                )

            # Must be the requester
            if req["requester_user_id"] != user_id:
                raise HTTPException(status_code=403, detail="Can only cancel your own requests")

            # Cancel the request
            req["state"] = "cancelled"
            req["cancelled_at"] = time.time()
            req["cancelled_by_user_id"] = user_id
            req["updated_at"] = time.time()
            requests[request_id] = req
            budget["requests"] = requests
            _save_tenant_budget(tenant_id, budget)
            _audit_log(tenant_id, user_id, "request_cancelled", request_id,
                       before=copy.deepcopy(req), after=req,
                       details="Request cancelled by requester")

        return {
            "status": "ok",
            "request_id": request_id,
        }

    # ── Approval Routes ──────────────────────────────────────────────────────────

    @app.post("/api/budget/requests/{request_id}/approve")
    async def approve_request(request: Request, request_id: str):
        """Approve a budget request.

        Requires budget_admin role.
        Requires an APOC number.

        Expects:
            {
                "apoc_number": str,
                "cost": float (optional, for confirmation),
            }

        Returns:
            {"status": "ok", "request": {...}}
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Require budget_admin
        _require_budget_admin(request)

        budget = _load_tenant_budget(tenant_id)
        requests = budget.get("requests", {})

        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        req = requests[request_id]

        # Can only approve submitted requests
        if req["state"] != "submitted":
            raise HTTPException(
                status_code=400,
                detail=f"Can only approve requests in 'submitted' state (current: {req['state']})"
            )

        try:
            data = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        apoc_number = data.get("apoc_number")
        if not apoc_number:
            raise HTTPException(
                status_code=400,
                detail="apoc_number is required for approval"
            )

        # Optional: confirm/override cost
        if "cost" in data:
            req["cost"] = float(data["cost"])

        # Approve the request
        before = copy.deepcopy(req)
        req["state"] = "approved"
        req["apoc_number"] = str(apoc_number)
        req["approver_user_id"] = user_id
        req["approved_at"] = time.time()
        req["updated_at"] = time.time()

        # Derive fiscal year tag at approval time
        system_budget = _load_system_budget()
        fy_start_month = system_budget.get("fiscal_year_start_month",
                                            _DEFAULT_FISCAL_YEAR_START_MONTH)
        req["fiscal_year_tag"] = _derive_fiscal_year(fy_start_month, req["approved_at"])

        requests[request_id] = req
        budget["requests"] = requests
        _save_tenant_budget(tenant_id, budget)

        _audit_log(tenant_id, user_id, "request_approved", request_id,
                   before=before, after=req,
                   details=f"Approved with APOC: {apoc_number}")

        return {
            "status": "ok",
            "request": req,
        }

    @app.post("/api/budget/requests/{request_id}/reject")
    async def reject_request(request: Request, request_id: str):
        """Reject a budget request.

        Requires budget_admin role.

        Expects:
            {
                "reason": str (optional),
            }

        Returns:
            {"status": "ok", "request": {...}}
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Require budget_admin
        _require_budget_admin(request)

        budget = _load_tenant_budget(tenant_id)
        requests = budget.get("requests", {})

        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        req = requests[request_id]

        # Can only reject submitted requests
        if req["state"] != "submitted":
            raise HTTPException(
                status_code=400,
                detail=f"Can only reject requests in 'submitted' state (current: {req['state']})"
            )

        try:
            data = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        reason = data.get("reason", "")

        # Reject the request
        before = copy.deepcopy(req)
        req["state"] = "rejected"
        req["rejected_at"] = time.time()
        req["rejection_reason"] = reason
        req["updated_at"] = time.time()

        requests[request_id] = req
        budget["requests"] = requests
        _save_tenant_budget(tenant_id, budget)

        _audit_log(tenant_id, user_id, "request_rejected", request_id,
                   before=before, after=req,
                   details=f"Rejected: {reason}")

        return {
            "status": "ok",
            "request": req,
        }

    @app.post("/api/budget/requests/{request_id}/order")
    async def order_request(request: Request, request_id: str):
        """Mark a request as ordered.

        Requires budget_admin role.
        Only approved requests can be ordered.

        Returns:
            {"status": "ok", "request": {...}}
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Require budget_admin
        _require_budget_admin(request)

        budget = _load_tenant_budget(tenant_id)
        requests = budget.get("requests", {})

        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        req = requests[request_id]

        # Can only order approved requests
        if req["state"] != "approved":
            raise HTTPException(
                status_code=400,
                detail=f"Can only order requests in 'approved' state (current: {req['state']})"
            )

        # Order the request
        before = copy.deepcopy(req)
        req["state"] = "ordered"
        req["ordered_at"] = time.time()
        req["orderer_user_id"] = user_id
        req["updated_at"] = time.time()

        requests[request_id] = req
        budget["requests"] = requests
        _save_tenant_budget(tenant_id, budget)

        _audit_log(tenant_id, user_id, "request_ordered", request_id,
                   before=before, after=req,
                   details="Request marked as ordered")

        return {
            "status": "ok",
            "request": req,
        }

    # ── Receipt Routes ───────────────────────────────────────────────────────────

    @app.post("/api/budget/requests/{request_id}/receive")
    async def receive_request(request: Request, request_id: str):
        """Mark a request as received.

        Any tenant member may complete a receipt.
        Requires receiver user ID and location.
        One receipt completes an order (no partial deliveries).
        If catalog_item_id is set AND stock_item=True, ADD quantity to stock.

        Expects:
            {
                "receiver_user_id": str,
                "location": str,
            }

        Returns:
            {"status": "ok", "request": {...}}
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        budget = _load_tenant_budget(tenant_id)
        requests = budget.get("requests", {})

        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        req = requests[request_id]

        # Can only receive ordered requests
        if req["state"] != "ordered":
            raise HTTPException(
                status_code=400,
                detail=f"Can only receive requests in 'ordered' state (current: {req['state']})"
            )

        try:
            data = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        receiver_user_id = data.get("receiver_user_id")
        location = data.get("location")

        if not receiver_user_id:
            raise HTTPException(
                status_code=400,
                detail="receiver_user_id is required"
            )
        if not location:
            raise HTTPException(
                status_code=400,
                detail="location is required"
            )

        # Check tenant membership for the receiver
        user_tenants = user.get("tenants", [])
        if tenant_id not in user_tenants and not user.get("permissions", {}).get("admin"):
            raise HTTPException(
                status_code=403,
                detail=f"Receiver must be a member of tenant {tenant_id}"
            )

        # Use the catalog helper for stock update logic
        stock_update = None
        catalog_item_id = req.get("catalog_item_id")
        stock_item = req.get("stock_item", False)

        if catalog_item_id and stock_item:
            # Call the catalog helper to handle stock update
            system_budget = _load_system_budget()
            catalog = system_budget.get("catalog", {})
            catalog_item = catalog.get(catalog_item_id)

            if catalog_item:
                stock_key = f"{catalog_item_id}::{location}"
                stock = system_budget.get("stock", {})

                old_quantity = stock.get(stock_key, {}).get("quantity", 0)
                new_quantity = old_quantity + int(req["quantity"])

                if stock_key not in stock:
                    stock[stock_key] = {
                        "item_id": catalog_item_id,
                        "location": location,
                        "quantity": new_quantity,
                        "created_at": time.time(),
                        "updated_at": time.time(),
                        "last_receipt_request_id": request_id,
                        "tenant_owners": [tenant_id],
                        "managing_tenants": [tenant_id],
                        "last_inventoried_by": None,
                        "last_inventoried_at": None,
                        "last_confirmed_by": None,
                        "last_confirmed_at": None,
                        "last_corrected_by": None,
                        "last_corrected_at": None,
                    }
                else:
                    stock[stock_key]["quantity"] = new_quantity
                    stock[stock_key]["last_receipt_request_id"] = request_id
                    stock[stock_key]["updated_at"] = time.time()

                    if tenant_id not in stock[stock_key].get("managing_tenants", []):
                        stock[stock_key]["managing_tenants"].append(tenant_id)

                system_budget["stock"] = stock
                _save_system_budget(system_budget)

                stock_update = {"stock_key": stock_key, "old_quantity": old_quantity,
                               "new_quantity": new_quantity}

                _audit_log("__system__", user_id, "stock_received", stock_key,
                           before={"quantity": old_quantity},
                           after={"quantity": new_quantity},
                           details=f"Received {req['quantity']} for {catalog_item_id} at {location}")

        # Receive the request
        before = copy.deepcopy(req)
        req["state"] = "received"
        req["received_at"] = time.time()
        req["receiver_user_id"] = receiver_user_id
        req["received_location"] = location
        req["updated_at"] = time.time()

        requests[request_id] = req
        budget["requests"] = requests
        _save_tenant_budget(tenant_id, budget)

        _audit_log(tenant_id, user_id, "request_received", request_id,
                   before=before, after=req,
                   details=f"Received at {location} by {receiver_user_id}")

        return {
            "status": "ok",
            "request": req,
        }

    # ── Closure Routes ───────────────────────────────────────────────────────────

    @app.post("/api/budget/requests/{request_id}/close")
    async def close_request(request: Request, request_id: str):
        """Close (archive) a budget request.

        budget_admin can close received requests manually.
        Requests auto-close 90 days after receipt (configurable).
        Captures catalog snapshot at close time for archived requests.

        Returns:
            {"status": "ok", "request": {...}}
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        budget = _load_tenant_budget(tenant_id)
        requests = budget.get("requests", {})

        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        req = requests[request_id]

        # Only budget_admin can manually close
        is_budget_admin = _is_budget_admin(request)

        if not is_budget_admin:
            raise HTTPException(
                status_code=403,
                detail="Only budget_admin can close requests"
            )

        # Can only close received requests
        if req["state"] != "received":
            raise HTTPException(
                status_code=400,
                detail=f"Can only close requests in 'received' state (current: {req['state']})"
            )

        # Capture catalog snapshot BEFORE closing
        catalog_snapshot = None
        catalog_item_id = req.get("catalog_item_id")
        if catalog_item_id:
            system_budget = _load_system_budget()
            catalog = system_budget.get("catalog", {})
            catalog_item = catalog.get(catalog_item_id)
            if catalog_item:
                catalog_snapshot = {
                    "id": catalog_item.get("id"),
                    "name": catalog_item.get("name"),
                    "description": catalog_item.get("description"),
                    "category": catalog_item.get("category"),
                    "unit_cost": catalog_item.get("unit_cost"),
                    "stock_item": catalog_item.get("stock_item"),
                    "serial": catalog_item.get("serial"),
                }

        # Close the request
        before = copy.deepcopy(req)
        req["state"] = "closed"
        req["closed_at"] = time.time()
        req["closed_by_user_id"] = user_id
        req["archived_at"] = req["closed_at"]
        req["updated_at"] = time.time()

        # Snapshot the data as-is for archival
        req["_archived_snapshot"] = copy.deepcopy(req)

        # Add catalog snapshot if available
        if catalog_snapshot:
            req["_catalog_snapshot"] = catalog_snapshot

        requests[request_id] = req
        budget["requests"] = requests
        _save_tenant_budget(tenant_id, budget)

        _audit_log(tenant_id, user_id, "request_closed", request_id,
                   before=before, after=req,
                   details="Request closed and archived")

        return {
            "status": "ok",
            "request": req,
        }

    @app.post("/api/budget/requests/{request_id}/auto-close")
    async def auto_close_requests(request: Request):
        """Auto-close requests that are past the auto-close period.

        budget_admin only. Runs the auto-close logic for received requests
        that exceed the configured auto_close_period_days.
        Captures catalog snapshots for archived requests.

        Returns:
            {"status": "ok", "closed_count": int}
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Require budget_admin
        _require_budget_admin(request)

        budget = _load_tenant_budget(tenant_id)
        requests = budget.get("requests", {})
        system_budget = _load_system_budget()

        auto_close_days = system_budget.get("auto_close_period_days", _DEFAULT_AUTO_CLOSE_DAYS)
        cutoff_time = time.time() - (auto_close_days * 86400)

        closed_count = 0
        for req_id, req in list(requests.items()):
            if req["state"] != "received":
                continue

            received_at = req.get("received_at", 0)
            if received_at < cutoff_time:
                # Capture catalog snapshot before closing
                catalog_snapshot = None
                catalog_item_id = req.get("catalog_item_id")
                if catalog_item_id:
                    catalog = system_budget.get("catalog", {})
                    catalog_item = catalog.get(catalog_item_id)
                    if catalog_item:
                        catalog_snapshot = {
                            "id": catalog_item.get("id"),
                            "name": catalog_item.get("name"),
                            "description": catalog_item.get("description"),
                            "category": catalog_item.get("category"),
                            "unit_cost": catalog_item.get("unit_cost"),
                            "stock_item": catalog_item.get("stock_item"),
                            "serial": catalog_item.get("serial"),
                        }

                # Close this request
                before = copy.deepcopy(req)
                req["state"] = "closed"
                req["closed_at"] = time.time()
                req["closed_by_user_id"] = "system"
                req["archived_at"] = req["closed_at"]
                req["updated_at"] = time.time()
                req["_archived_snapshot"] = copy.deepcopy(req)

                # Add catalog snapshot if available
                if catalog_snapshot:
                    req["_catalog_snapshot"] = catalog_snapshot

                requests[req_id] = req
                closed_count += 1

                _audit_log(tenant_id, "system", "request_auto_closed", req_id,
                           before=before, after=req,
                           details=f"Auto-closed {auto_close_days} days after receipt")

        if closed_count > 0:
            budget["requests"] = requests
            _save_tenant_budget(tenant_id, budget)

        return {
            "status": "ok",
            "closed_count": closed_count,
        }

    # ── Audit Trail Routes ───────────────────────────────────────────────────────

    @app.get("/api/budget/audit")
    async def get_audit_log(request: Request):
        """Get the audit trail for budget requests.

        Tenant users see audit of their own requests.
        budget_admin sees all audit entries.

        Query params:
            tenant: Tenant ID (optional, defaults to session tenant)
            request_id: Filter by request ID
            actor: Filter by actor user ID
            action: Filter by action type

        Returns:
            {"audit_log": [...], "count": int}
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        budget = _load_tenant_budget(tenant_id)
        audit_log = budget.get("audit_log", [])

        # Apply filters
        request_id_filter = request.query_params.get("request_id")
        actor_filter = request.query_params.get("actor")
        action_filter = request.query_params.get("action")

        filtered = []
        for entry in audit_log:
            if request_id_filter and entry.get("target_id") != request_id_filter:
                continue
            if actor_filter and entry.get("actor_user_id") != actor_filter:
                continue
            if action_filter and entry.get("action") != action_filter:
                continue

            filtered.append(entry)

        # Non-admin users: filter to their own actions AND actions on their requests
        if not _is_budget_admin(request):
            user_id = _session_user(request).get("user", {}).get("user_id")
            # Load tenant budgets to find requests where user is the requester
            user_request_ids: set = set()
            for tid in (tenant_id,):
                tb = _load_tenant_budget(tid)
                for req_id, req in tb.get("requests", {}).items():
                    if req.get("requester_user_id") == user_id:
                        user_request_ids.add(req_id)
            filtered = [
                e for e in filtered
                if e.get("actor_user_id") == user_id
                or e.get("target_id") in user_request_ids
            ]

        return {
            "audit_log": filtered,
            "count": len(filtered),
            "tenant_id": tenant_id,
        }

    @app.get("/api/budget/audit/{request_id}")
    async def get_request_audit(request: Request, request_id: str):
        """Get the audit trail for a specific request.

        Tenant users see audit of their own requests.
        budget_admin sees all request audits.

        Returns:
            {"request_id": str, "audit_log": [...]}
        """
        _check_budget_module_enabled()

        tenant_id = _get_effective_tenant(request)
        budget = _load_tenant_budget(tenant_id)
        audit_log = budget.get("audit_log", [])

        # Filter to this request
        request_audit = [e for e in audit_log if e.get("target_id") == request_id]

        # Non-admin users: allow only if they are the requester or the actor
        if not _is_budget_admin(request):
            user_id = _session_user(request).get("user", {}).get("user_id")
            # Load the request to check if user is the requester
            budget = _load_tenant_budget(tenant_id)
            req = budget.get("requests", {}).get(request_id, {})
            if req.get("requester_user_id") != user_id:
                # Also check if user is the actor on any audit entry for this request
                request_audit = [
                    e for e in request_audit
                    if e.get("actor_user_id") == user_id
                ]

        return {
            "request_id": request_id,
            "audit_log": request_audit,
            "count": len(request_audit),
        }

    # ── Tenant Deletion Hook ────────────────────────────────────────────────────

    # Register the module-level purge hook with the hub
    hub.on_tenant_delete = _on_tenant_delete

    # ── Catalog Routes Registration ─────────────────────────────────────────────
    # Register catalog routes from budget_catalog.py to complete the budget module
    # Only budget_catalog.register() is called here to avoid duplicate route definitions
    from routes.budget_catalog import register as catalog_register
    catalog_register(app, hub, ctx)

    # Wire up the catalog integration for the existing routes below
    # These routes are defined here (in budget.py) to avoid duplicate registration
    # The actual handler logic uses helpers from budget_catalog.py

    # ── Phase 3A Surface Routes Registration ───────────────────────────────────
    # Register budget surface routes (notifications, CSV export/import, attachments,
    # APOC tracker, spend summary, budget tracking) after catalog routes
    from routes.budget_surface import register as surface_register
    surface_register(app, hub, ctx)
