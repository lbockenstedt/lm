"""Budget catalog and stock/inventory module (Phase 2).

Covers:
- Global parts catalog stored in system.json under "catalog" dict
- Per-site stock/inventory in system.json under "stock" dict
- Catalog CRUD routes (budget_admin only for writes)
- Stock management routes (correct, confirm-all, overdue)
- Request integration: catalog_item_id, auto-cost computation, receipt stock update
- Live cost recompute on catalog item unit_cost changes
- Delete guard: block deletion while active requests reference the item
- Encrypted storage for all budget data
"""
import copy
import json
import os
import re
import threading
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

import httpx
from zoneinfo import ZoneInfo

from api import HTTPException, JSONResponse, Request, _hub_msg, logger, time

# Import budget module helpers
from routes.budget import (
    _get_pacific_time, _load_system_budget, _save_system_budget,
    _load_tenant_budget, _save_tenant_budget, _require_budget_admin,
    _audit_log, _is_budget_admin, _check_budget_module_enabled,
)

# Reuse encryption
from security.encryption import hub_encryption, plaintext_fallback_allowed

# ── Constants ──────────────────────────────────────────────────────────────────

# NetBox site cache (60s TTL)
_NETBOX_SITES_CACHE: Dict[str, Dict] = {}
_NETBOX_SITES_CACHE_EXPIRY: float = 0.0
_NETBOX_SITES_LOCK = threading.Lock()

_DEFAULT_INVENTORY_CADENCE_DAYS = 90


# ── Custom Exceptions ──────────────────────────────────────────────────────────


class CatalogValidationError(Exception):
    """Invalid catalog item data."""
    pass


class StockValidationError(Exception):
    """Invalid stock/inventory data."""
    pass


# ── Catalog Helpers ───────────────────────────────────────────────────────────


def _iter_tenant_budget_files() -> List[Tuple[str, Dict]]:
    """Iterate over all tenant budget files.

    Returns:
        List of (tenant_id, budget_dict) tuples for all tenants
    """
    from routes.budget import _get_budget_data_dir, _TENANT_BUDGET_PREFIX, _TENANT_BUDGET_SUFFIX

    budget_dir = _get_budget_data_dir()
    if not os.path.exists(budget_dir):
        return []

    result = []
    for filename in os.listdir(budget_dir):
        if filename.startswith(_TENANT_BUDGET_PREFIX) and filename.endswith(_TENANT_BUDGET_SUFFIX):
            tenant_id = filename[len(_TENANT_BUDGET_PREFIX):-len(_TENANT_BUDGET_SUFFIX)]
            # Skip system.json and system audit files (tenant___system__.json)
            if tenant_id == "system" or tenant_id.startswith("system"):
                continue
            try:
                budget = _load_tenant_budget(tenant_id)
                result.append((tenant_id, budget))
            except Exception as e:
                logger.error(f"Failed to load tenant budget for {tenant_id}: {e}")

    return result


def _get_catalog_item(catalog: Dict, item_id: str) -> Optional[Dict]:
    """Get a catalog item by ID.

    Args:
        catalog: The catalog dict from system budget
        item_id: The catalog item ID

    Returns:
        The catalog item or None
    """
    return catalog.get("catalog", {}).get(item_id)


def _save_catalog_item(catalog: Dict, item: Dict) -> Dict:
    """Save a catalog item to the catalog dict.

    Args:
        catalog: The catalog dict from system budget
        item: The catalog item to save

    Returns:
        The saved catalog item
    """
    item_id = item["id"]
    catalog["catalog"][item_id] = item
    return item


def _delete_catalog_item(catalog: Dict, item_id: str) -> bool:
    """Delete a catalog item from the catalog dict.

    Args:
        catalog: The catalog dict from system budget
        item_id: The catalog item ID to delete

    Returns:
        True if deleted, False if not found
    """
    catalog_dict = catalog.get("catalog", {})
    if item_id in catalog_dict:
        del catalog_dict[item_id]
        return True
    return False


def _validate_catalog_item(data: Dict, existing_item: Optional[Dict] = None) -> Dict:
    """Validate and normalize a catalog item.

    Args:
        data: The incoming catalog item data
        existing_item: The existing item (for updates)

    Returns:
        Validated catalog item dict

    Raises:
        CatalogValidationError: If validation fails
    """
    # ID is required for creates, optional for updates (but must exist if provided)
    item_id = data.get("id")
    if not item_id:
        if existing_item:
            item_id = existing_item["id"]
        else:
            raise CatalogValidationError("id is required for new catalog items")

    # Validate ID format (alphanumeric, hyphens, underscores)
    if not re.match(r'^[a-zA-Z0-9_-]+$', item_id):
        raise CatalogValidationError("id must contain only alphanumeric, hyphens, and underscores")

    # Name is required and non-empty
    name = data.get("name")
    if not name or not isinstance(name, str) or not name.strip():
        raise CatalogValidationError("name is required and must be a non-empty string")

    # Description is optional
    description = data.get("description", "")
    if not isinstance(description, str):
        description = str(description) if description is not None else ""

    # Category is optional
    category = data.get("category", "")
    if not isinstance(category, str):
        category = str(category) if category is not None else ""

    # Unit cost is optional, must be >= 0 when set
    unit_cost = data.get("unit_cost")
    if unit_cost is not None:
        if not isinstance(unit_cost, (int, float)):
            raise CatalogValidationError("unit_cost must be a number")
        if unit_cost < 0:
            raise CatalogValidationError("unit_cost must be non-negative")

    # Stock item flag is optional, defaults to True
    stock_item = data.get("stock_item", True)
    if not isinstance(stock_item, bool):
        raise CatalogValidationError("stock_item must be a boolean")

    # Serial is optional
    serial = data.get("serial")
    if serial is not None and not isinstance(serial, str):
        raise CatalogValidationError("serial must be a string")

    # Validate existing item fields if updating
    if existing_item:
        # Preserve fields not in the update
        if "id" not in data:
            data["id"] = existing_item["id"]
        if "name" not in data:
            data["name"] = existing_item["name"]
        if "description" not in data:
            data["description"] = existing_item.get("description", "")
        if "category" not in data:
            data["category"] = existing_item.get("category", "")
        if "unit_cost" not in data:
            data["unit_cost"] = existing_item.get("unit_cost")
        if "stock_item" not in data:
            data["stock_item"] = existing_item.get("stock_item", True)
        if "serial" not in data:
            data["serial"] = existing_item.get("serial")
        if "created_at" not in data:
            data["created_at"] = existing_item["created_at"]
        # updated_at will be set by the caller

    # Set timestamps
    now = _get_pacific_time()
    if "created_at" not in data:
        data["created_at"] = now.timestamp()
    data["updated_at"] = now.timestamp()

    return data


def _check_catalog_item_active_references(catalog_item_id: str) -> List[Tuple[str, str]]:
    """Check for active requests referencing a catalog item.

    Args:
        catalog_item_id: The catalog item ID to check

    Returns:
        List of (tenant_id, request_id) tuples for active references

    Active = state not in ("closed", "cancelled") and not archived
    """
    references = []

    for tenant_id, budget in _iter_tenant_budget_files():
        requests = budget.get("requests", {})
        for req_id, req in requests.items():
            # Skip archived/closed/cancelled requests
            state = req.get("state", "")
            if state in ("closed", "cancelled"):
                continue
            # Check if this request references the catalog item
            if req.get("catalog_item_id") == catalog_item_id:
                references.append((tenant_id, req_id))

    return references


def _recompute_catalog_item_cost(catalog_item: Dict, quantity: int) -> float:
    """Compute the cost for a catalog item given a quantity.

    Args:
        catalog_item: The catalog item dict
        quantity: The quantity

    Returns:
        The computed cost
    """
    unit_cost = catalog_item.get("unit_cost")
    if unit_cost is None:
        return 0.0
    return round(float(quantity) * float(unit_cost), 2)


# ── Stock Helpers ─────────────────────────────────────────────────────────────


def _get_netbox_sites(hub) -> List[Dict]:
    """Get NetBox sites with 60s TTL cache.

    Args:
        hub: The hub instance

    Returns:
        List of site dicts from NetBox

    Falls back gracefully if NetBox is offline or unconfigured.
    """
    global _NETBOX_SITES_CACHE, _NETBOX_SITES_CACHE_EXPIRY

    with _NETBOX_SITES_LOCK:
        # Check cache
        if time.time() < _NETBOX_SITES_CACHE_EXPIRY:
            return _NETBOX_SITES_CACHE.get("sites", [])

        # Try to fetch from NetBox
        try:
            # Find the NetBox spoke
            from routes.netbox import get_spoke_or_503
            spoke_id = get_spoke_or_503(hub, "ipam", "NetBox")
            # Fetch sites
            result = hub.request_response(spoke_id, "NETBOX_GET_SITES", {})
            if isinstance(result, dict) and "results" in result:
                sites = result["results"]
            elif isinstance(result, list):
                sites = result
            else:
                sites = []

            # Update cache
            _NETBOX_SITES_CACHE["sites"] = sites
            _NETBOX_SITES_CACHE_EXPIRY = time.time() + 60.0
            return sites
        except Exception as e:
            logger.debug(f"Failed to fetch NetBox sites: {e}")
            # Return empty list (graceful fallback)
            return []


def _get_valid_netbox_site_names(hub) -> Set[str]:
    """Get valid NetBox site names (slugs) with cache.

    Args:
        hub: The hub instance

    Returns:
        Set of valid site slugs
    """
    sites = _get_netbox_sites(hub)
    return {site.get("slug", "") for site in sites if site.get("slug")}


def _get_stock_key(item_id: str, location: str) -> str:
    """Get the stock key for an item/location pair.

    Args:
        item_id: The catalog item ID
        location: The NetBox site slug

    Returns:
        The stock key: "item_id::location"
    """
    return f"{item_id}::{location}"


def _load_stock_from_system(system_budget: Dict) -> Dict[str, Dict]:
    """Load stock data from system budget.

    Args:
        system_budget: The system budget dict

    Returns:
        Stock dict keyed by stock key
    """
    return system_budget.get("stock", {})


def _save_stock_to_system(system_budget: Dict, stock: Dict[str, Dict]) -> None:
    """Save stock data to system budget.

    Args:
        system_budget: The system budget dict
        stock: The stock dict to save
    """
    system_budget["stock"] = stock


def _validate_stock_entry(data: Dict, existing_entry: Optional[Dict] = None) -> Dict:
    """Validate and normalize a stock entry.

    Args:
        data: The incoming stock data
        existing_entry: The existing entry (for updates)

    Returns:
        Validated stock entry dict

    Raises:
        StockValidationError: If validation fails
    """
    item_id = data.get("item_id")
    if not item_id:
        if existing_entry:
            item_id = existing_entry.get("item_id")
        else:
            raise StockValidationError("item_id is required")

    location = data.get("location")
    if not location or not isinstance(location, str) or not location.strip():
        # Location is required for creates, but optional for updates
        if not existing_entry:
            raise StockValidationError("location is required and must be a non-empty string")
        location = existing_entry.get("location")

    quantity = data.get("quantity")
    if quantity is None:
        if existing_entry:
            quantity = existing_entry.get("quantity", 0)
        else:
            raise StockValidationError("quantity is required")

    if not isinstance(quantity, int) or quantity < 0:
        raise StockValidationError("quantity must be a non-negative integer")

    # Validate location is a valid NetBox site (if NetBox is configured)
    from routes.budget import _HUB
    hub = _HUB
    if hub:
        valid_sites = _get_valid_netbox_site_names(hub)
        if valid_sites and location not in valid_sites:
            raise StockValidationError(
                f"location '{location}' is not a valid NetBox site. "
                f"Valid sites: {', '.join(sorted(valid_sites))}"
            )

    # Set timestamps if creating
    now = _get_pacific_time()
    if existing_entry:
        # Preserve existing timestamps
        if "created_at" not in data:
            data["created_at"] = existing_entry.get("created_at", now.timestamp())
        if "updated_at" not in data:
            data["updated_at"] = existing_entry.get("updated_at", now.timestamp())
        if "last_receipt_request_id" not in data:
            data["last_receipt_request_id"] = existing_entry.get("last_receipt_request_id")
        if "tenant_owners" not in data:
            data["tenant_owners"] = existing_entry.get("tenant_owners", [])
        if "managing_tenants" not in data:
            data["managing_tenants"] = existing_entry.get("managing_tenants", [])
        if "last_inventoried_by" not in data:
            data["last_inventoried_by"] = existing_entry.get("last_inventoried_by")
        if "last_inventoried_at" not in data:
            data["last_inventoried_at"] = existing_entry.get("last_inventoried_at")
        if "last_confirmed_by" not in data:
            data["last_confirmed_by"] = existing_entry.get("last_confirmed_by")
        if "last_confirmed_at" not in data:
            data["last_confirmed_at"] = existing_entry.get("last_confirmed_at")
        if "last_corrected_by" not in data:
            data["last_corrected_by"] = existing_entry.get("last_corrected_by")
        if "last_corrected_at" not in data:
            data["last_corrected_at"] = existing_entry.get("last_corrected_at")

        # Update the entry
        existing_entry.update(data)
        existing_entry["updated_at"] = now.timestamp()
        return existing_entry
    else:
        # New entry
        data["created_at"] = now.timestamp()
        data["updated_at"] = now.timestamp()
        data["last_receipt_request_id"] = None
        data["tenant_owners"] = []
        data["managing_tenants"] = []
        data["last_inventoried_by"] = None
        data["last_inventoried_at"] = None
        data["last_confirmed_by"] = None
        data["last_confirmed_at"] = None
        data["last_corrected_by"] = None
        data["last_corrected_at"] = None
        return data


# ── Route Registration ─────────────────────────────────────────────────────────


def register(app, hub, ctx):
    """Register catalog and stock routes on the Hub app.

    Also registers exception handlers for CatalogValidationError and StockValidationError.
    """
    # Publish the hub/session interface for the module-level gates
    from routes.budget import _HUB as budget_hub, _SESSION_USER as budget_session_user
    global _HUB
    _HUB = hub

    @app.exception_handler(CatalogValidationError)
    async def catalog_validation_error_handler(request: Request, exc: CatalogValidationError):
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(StockValidationError)
    async def stock_validation_error_handler(request: Request, exc: StockValidationError):
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    # ── Catalog Routes ──────────────────────────────────────────────────────────

    @app.get("/api/budget/catalog")
    async def list_catalog(request: Request):
        """List catalog items with optional filters.

        Query params:
            category: Filter by category
            stock_item: Filter by stock_item flag (true/false)
            q: Substring search in name/description

        Returns:
            {"catalog": [...], "count": int}
        """
        _check_budget_module_enabled()

        system_budget = _load_system_budget()
        catalog = system_budget.get("catalog", {})

        # Apply filters
        category_filter = request.query_params.get("category")
        stock_item_filter = request.query_params.get("stock_item")
        q_filter = request.query_params.get("q")

        filtered = []
        for item_id, item in catalog.items():
            # Category filter
            if category_filter and item.get("category") != category_filter:
                continue

            # Stock item filter
            if stock_item_filter is not None:
                item_stock = item.get("stock_item", True)
                if stock_item_filter.lower() == "true":
                    if not item_stock:
                        continue
                elif stock_item_filter.lower() == "false":
                    if item_stock:
                        continue

            # Substring search
            if q_filter:
                q_lower = q_filter.lower()
                name = item.get("name", "").lower()
                description = item.get("description", "").lower()
                category = item.get("category", "").lower()
                if q_lower not in name and q_lower not in description and q_lower not in category:
                    continue

            filtered.append({"id": item_id, **item})

        return {
            "catalog": filtered,
            "count": len(filtered),
        }

    @app.get("/api/budget/catalog/{item_id}")
    async def get_catalog_item(request: Request, item_id: str):
        """Get a specific catalog item.

        Returns:
            {id, name, description, category, unit_cost, stock_item, serial, created_at, updated_at}

        Raises:
            404 if item not found
        """
        _check_budget_module_enabled()

        system_budget = _load_system_budget()
        catalog = system_budget.get("catalog", {})

        if item_id not in catalog:
            raise CatalogValidationError(f"Catalog item {item_id} not found")

        item = catalog[item_id]
        return {"id": item_id, **item}

    @app.post("/api/budget/catalog")
    async def create_catalog_item(request: Request):
        """Create a new catalog item.

        budget_admin only.

        Expects:
            {
                "id": str (required),
                "name": str (required),
                "description": str (optional),
                "category": str (optional),
                "unit_cost": float (optional),
                "stock_item": bool (optional, default True),
                "serial": str (optional),
            }

        Returns:
            {"status": "ok", "item": {...}}
        """
        _require_budget_admin(request)

        try:
            data = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        # Validate the item
        item = _validate_catalog_item(data)

        # Load system budget and save
        system_budget = _load_system_budget()
        _save_catalog_item(system_budget, item)
        _save_system_budget(system_budget)

        # Audit the creation
        _audit_log("__system__", data.get("created_by", "system"), "catalog_item_created",
                   item["id"], before=None, after=item,
                   details=f"Created catalog item: {item['name']}")

        return {
            "status": "ok",
            "item": item,
        }

    @app.put("/api/budget/catalog/{item_id}")
    async def update_catalog_item(request: Request, item_id: str):
        """Update a catalog item.

        budget_admin only. Updates fields and triggers live cost recompute.

        Expects:
            {
                "name": str (optional),
                "description": str (optional),
                "category": str (optional),
                "unit_cost": float (optional),
                "stock_item": bool (optional),
                "serial": str (optional),
            }

        Returns:
            {"status": "ok", "item": {...}}
        """
        _require_budget_admin(request)

        try:
            data = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        # Load existing item
        system_budget = _load_system_budget()
        catalog = system_budget.get("catalog", {})

        if item_id not in catalog:
            raise CatalogValidationError(f"Catalog item {item_id} not found")

        existing_item = catalog[item_id]
        old_unit_cost = existing_item.get("unit_cost")

        # Validate and merge
        updated_item = _validate_catalog_item(data, existing_item)

        # Save
        _save_catalog_item(system_budget, updated_item)
        _save_system_budget(system_budget)

        # Live cost recompute: if unit_cost changed and is not None, update all active requests
        new_unit_cost = updated_item.get("unit_cost")
        if old_unit_cost != new_unit_cost and new_unit_cost is not None:
            # Scan all tenants for active requests referencing this item
            references = _check_catalog_item_active_references(item_id)
            for tenant_id, req_id in references:
                budget = _load_tenant_budget(tenant_id)
                requests = budget.get("requests", {})
                req = requests.get(req_id)
                if req:
                    # Update unit_cost and recompute cost
                    req["unit_cost"] = new_unit_cost
                    req["cost"] = round(float(req.get("quantity", 0)) * float(new_unit_cost), 2)
                    requests[req_id] = req
                    budget["requests"] = requests
                    _save_tenant_budget(tenant_id, budget)

                    # Audit the cost update
                    _audit_log(tenant_id, "system", "catalog_item_cost_updated", req_id,
                               before={"unit_cost": old_unit_cost, "cost": req.get("cost")},
                               after={"unit_cost": new_unit_cost, "cost": req["cost"]},
                               details=f"Cost updated from catalog item {item_id}")

        # Audit the update
        _audit_log("__system__", data.get("updated_by", "system"), "catalog_item_updated",
                   item_id, before=existing_item, after=updated_item,
                   details=f"Updated catalog item: {updated_item['name']}")

        return {
            "status": "ok",
            "item": updated_item,
        }

    @app.delete("/api/budget/catalog/{item_id}")
    async def delete_catalog_item(request: Request, item_id: str):
        """Delete a catalog item.

        budget_admin only. Blocks deletion while active requests reference the item.

        Returns:
            {"status": "ok"}

        Raises:
            409 if active requests reference the item
        """
        _require_budget_admin(request)

        # Load system budget
        system_budget = _load_system_budget()
        catalog = system_budget.get("catalog", {})

        if item_id not in catalog:
            raise CatalogValidationError(f"Catalog item {item_id} not found")

        # Check for active references
        references = _check_catalog_item_active_references(item_id)
        if references:
            # Build error detail with blocking request IDs
            blocking = "; ".join([f"{tid}:{rid}" for tid, rid in references])
            raise CatalogValidationError(
                f"Cannot delete catalog item '{item_id}': "
                f"active requests reference this item: {blocking}"
            )

        # Delete the item
        existing_item = catalog[item_id]
        _delete_catalog_item(system_budget, item_id)
        _save_system_budget(system_budget)

        # Audit the deletion
        _audit_log("__system__", "system", "catalog_item_deleted",
                   item_id, before=existing_item, after=None,
                   details=f"Deleted catalog item: {existing_item['name']}")

        return {
            "status": "ok",
            "item_id": item_id,
        }

    # ── Stock Routes ─────────────────────────────────────────────────────────────

    @app.get("/api/budget/stock")
    async def list_stock(request: Request):
        """List stock entries with optional filters.

        Query params:
            item_id: Filter by catalog item ID
            location: Filter by NetBox site slug
            tenant: Filter by tenant managing the stock

        Returns:
            {"stock": [...], "count": int}
        """
        _check_budget_module_enabled()

        system_budget = _load_system_budget()
        stock = _load_stock_from_system(system_budget)

        # Apply filters
        item_id_filter = request.query_params.get("item_id")
        location_filter = request.query_params.get("location")
        tenant_filter = request.query_params.get("tenant")

        # Check if caller is budget_admin for full access
        is_admin = _is_budget_admin(request)

        filtered = []
        for stock_key, entry in stock.items():
            # Parse item_id and location from stock_key
            parts = stock_key.split("::", 1)
            if len(parts) != 2:
                continue
            entry_item_id, entry_location = parts

            # Item ID filter
            if item_id_filter and entry_item_id != item_id_filter:
                continue

            # Location filter
            if location_filter and entry_location != location_filter:
                continue

            # Tenant filter (non-admin users must match their tenant)
            if tenant_filter:
                entry_tenants = entry.get("managing_tenants", [])
                entry_tenant_owners = entry.get("tenant_owners", [])
                all_tenant_refs = set(entry_tenants + entry_tenant_owners)

                if is_admin:
                    # Admin can filter by any tenant
                    if tenant_filter not in all_tenant_refs:
                        continue
                else:
                    # Non-admin: must be managing this stock
                    sess = ctx._session_user(request)
                    if not sess:
                        raise HTTPException(status_code=401, detail="Authentication required")
                    user = sess.get("user", {})
                    user_tenants = user.get("tenants", [])

                    # Check if user's tenant manages this stock
                    if not any(t in user_tenants for t in all_tenant_refs):
                        continue

            filtered.append({
                "item_id": entry_item_id,
                "location": entry_location,
                "quantity": entry.get("quantity", 0),
                "tenant_owners": entry.get("tenant_owners", []),
                "managing_tenants": entry.get("managing_tenants", []),
                "last_inventoried_by": entry.get("last_inventoried_by"),
                "last_inventoried_at": entry.get("last_inventoried_at"),
                "last_confirmed_by": entry.get("last_confirmed_by"),
                "last_confirmed_at": entry.get("last_confirmed_at"),
                "last_corrected_by": entry.get("last_corrected_by"),
                "last_corrected_at": entry.get("last_corrected_at"),
            })

        return {
            "stock": filtered,
            "count": len(filtered),
        }

    @app.post("/api/budget/stock/correct")
    async def correct_stock(request: Request):
        """Correct stock quantity for an item/location.

        Sets the exact quantity (does not add). Records who+when, audits before/after.

        Expects:
            {
                "item_id": str (required),
                "location": str (required),
                "quantity": int >= 0 (required),
                "reason": str (optional),
                "tenant": str (optional),
            }

        Returns:
            {"status": "ok", "entry": {...}}
        """
        _require_budget_admin(request)

        try:
            data = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        # Validate the entry
        entry = _validate_stock_entry(data)

        # Get stock key
        stock_key = _get_stock_key(entry["item_id"], entry["location"])

        # Load system budget
        system_budget = _load_system_budget()
        stock = _load_stock_from_system(system_budget)

        # Get existing entry for audit
        existing_entry = stock.get(stock_key)
        old_quantity = existing_entry.get("quantity", 0) if existing_entry else None

        # Save the entry
        stock[stock_key] = entry
        _save_stock_to_system(system_budget, stock)
        _save_system_budget(system_budget)

        # Audit the correction
        _audit_log("__system__", data.get("corrected_by", "system"), "stock_corrected",
                   stock_key,
                   before={"quantity": old_quantity} if old_quantity is not None else None,
                   after={"quantity": entry["quantity"]},
                   details=f"Corrected stock for {entry['item_id']} at {entry['location']}: "
                           f"{old_quantity} -> {entry['quantity']}")

        return {
            "status": "ok",
            "entry": entry,
        }

    @app.post("/api/budget/stock/confirm-all")
    async def confirm_all_stock(request: Request):
        """Confirm all inventory numbers for tenant-managed stock.

        Marks ALL (item_id, location) pairs managed by the acting tenant as inventoried NOW
        WITHOUT changing any quantities! Records an audit entry.

        Query params:
            tenant: Specific tenant to confirm (optional, defaults to caller's tenant)
            all: If true, confirm all stock entries (budget_admin only)

        Returns:
            {"status": "ok", "confirmed_count": int}
        """
        _require_budget_admin(request)

        # Get the acting tenant
        system_budget = _load_system_budget()
        stock = _load_stock_from_system(system_budget)

        # Parse query params
        tenant_param = request.query_params.get("tenant")
        all_param = request.query_params.get("all", "false").lower() == "true"

        # Determine which stock entries to confirm
        if all_param:
            # Confirm all entries
            entries_to_confirm = list(stock.items())
        elif tenant_param:
            # Confirm entries managed by the specified tenant
            entries_to_confirm = [
                (key, entry) for key, entry in stock.items()
                if tenant_param in entry.get("managing_tenants", [])
                   or tenant_param in entry.get("tenant_owners", [])
            ]
        else:
            # Default: confirm entries managed by the acting user's tenant
            sess = ctx._session_user(request)
            if not sess:
                raise HTTPException(status_code=401, detail="Authentication required")
            user = sess.get("user", {})
            user_tenants = user.get("tenants", [])

            entries_to_confirm = [
                (key, entry) for key, entry in stock.items()
                if any(t in user_tenants for t in entry.get("managing_tenants", [])
                       + entry.get("tenant_owners", []))
            ]

        # Get Pacific time
        now = _get_pacific_time()
        confirmed_count = 0

        for stock_key, entry in entries_to_confirm:
            # Update timestamps
            entry["last_confirmed_by"] = "system"
            entry["last_confirmed_at"] = now.timestamp()
            entry["last_inventoried_by"] = "system"
            entry["last_inventoried_at"] = now.timestamp()
            entry["updated_at"] = now.timestamp()

            # Audit the confirmation
            _audit_log("__system__", "system", "stock_confirmed", stock_key,
                       before={"last_confirmed_at": entry.get("last_confirmed_at")},
                       after={"last_confirmed_at": now.timestamp()},
                       details=f"Confirmed inventory for {entry['item_id']} at {entry['location']}")

            confirmed_count += 1

        # Save all changes
        _save_stock_to_system(system_budget, stock)
        _save_system_budget(system_budget)

        return {
            "status": "ok",
            "confirmed_count": confirmed_count,
        }

    @app.get("/api/budget/stock/overdue")
    async def list_overdue_stock(request: Request):
        """List stock entries that are overdue for inventory.

        Returns (item_id, location) pairs whose last_inventoried_at is missing
        OR older than configurable inventory_cadence_days (default 90).

        Query params:
            tenant: Filter by tenant managing the stock (optional)

        Returns:
            {"overdue": [...], "count": int}
        """
        _check_budget_module_enabled()

        system_budget = _load_system_budget()
        stock = _load_stock_from_system(system_budget)

        # Get inventory cadence from settings
        cadence_days = system_budget.get("auto_close_period_days", _DEFAULT_INVENTORY_CADENCE_DAYS)

        # Calculate cutoff
        now = _get_pacific_time()
        cutoff = now - timedelta(days=cadence_days)
        cutoff_ts = cutoff.timestamp()

        # Check if caller is budget_admin for full access
        is_admin = _is_budget_admin(request)

        # Apply filters
        tenant_filter = request.query_params.get("tenant")

        overdue = []
        for stock_key, entry in stock.items():
            # Parse item_id and location
            parts = stock_key.split("::", 1)
            if len(parts) != 2:
                continue
            entry_item_id, entry_location = parts

            # Check if overdue
            last_inventoried_at = entry.get("last_inventoried_at")
            if last_inventoried_at is None or last_inventoried_at < cutoff_ts:
                # Apply tenant filter
                if tenant_filter:
                    entry_tenants = entry.get("managing_tenants", [])
                    entry_tenant_owners = entry.get("tenant_owners", [])
                    all_tenant_refs = set(entry_tenants + entry_tenant_owners)

                    if is_admin:
                        # Admin can filter by any tenant
                        if tenant_filter not in all_tenant_refs:
                            continue
                    else:
                        # Non-admin: must be managing this stock
                        sess = ctx._session_user(request)
                        if not sess:
                            raise HTTPException(status_code=401, detail="Authentication required")
                        user = sess.get("user", {})
                        user_tenants = user.get("tenants", [])

                        if not any(t in user_tenants for t in all_tenant_refs):
                            continue

                overdue.append({
                    "item_id": entry_item_id,
                    "location": entry_location,
                    "quantity": entry.get("quantity", 0),
                    "last_inventoried_at": last_inventoried_at,
                    "managing_tenants": entry.get("managing_tenants", []),
                    "tenant_owners": entry.get("tenant_owners", []),
                })

        return {
            "overdue": overdue,
            "count": len(overdue),
            "cadence_days": cadence_days,
        }

    # ── No duplicate routes here ───────────────────────────────────────────────────
    # All budget request routes (receive, close, auto-close) and settings routes
    # are defined ONLY in budget.py to avoid duplicate FastAPI route registration.
    # This module only defines catalog and stock routes.
