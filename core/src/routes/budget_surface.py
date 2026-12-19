"""Budget module Phase 3A: Notifications, CSV Export/Import, Attachments, APOC Tracker.

Phase 3A additions:
- Email templates & messages stored in system/tenant budget
- notify_new_request / notify_state_change helpers
- Daily Pacific-time receipt nag + overdue inventory nag
- CSV export (spend, stock, catalog, requests) & all-or-nothing import
- Request attachments (upload/list/download/delete) with size/quota limits
- APOC tracker (requests with apoc_number across tenants)
- Spend summary (FY totals for approved+ requests only)
- Budget tracking records (per-tenant/FY/category allocation)
"""
import asyncio
import base64
import concurrent.futures
import csv
import inspect
import io
import json
import os
import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from zoneinfo import ZoneInfo

from fastapi.responses import Response
from api import HTTPException, JSONResponse, Request, logger, time

# Import budget module helpers
from routes.budget import (
    _get_pacific_time, _load_system_budget, _save_system_budget,
    _load_tenant_budget, _save_tenant_budget, _require_budget_admin,
    _audit_log, _is_budget_admin, _check_budget_module_enabled,
    _derive_fiscal_year, _get_budget_data_dir,
    BudgetValidationError, BudgetModuleDisabled, RequestNotFoundError,
)

# Import notifications for email delivery
try:
    from notifications import send_email as notifications_send_email
    NOTIFICATIONS_AVAILABLE = True
except ImportError:
    NOTIFICATIONS_AVAILABLE = False


def _call_send_email_sync(hub, subject: str, body: str, to_emails: List[str]) -> bool:
    """Invoke notifications.send_email whether it is sync or async."""
    if not NOTIFICATIONS_AVAILABLE:
        return False
    res = notifications_send_email(hub, subject, body, to_emails=to_emails)
    if inspect.isawaitable(res):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return bool(asyncio.run(res))
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return bool(pool.submit(asyncio.run, res).result(timeout=15))
    return bool(res)

# ── Constants ──────────────────────────────────────────────────────────────────

# Email template defaults
_DEFAULT_EMAIL_TEMPLATES = {
    "new_request": {
        "subject": "New Budget Request: {request_id} - {description}",
        "body": "A new budget request has been created:\n\n"
                "Request ID: {request_id}\n"
                "Description: {description}\n"
                "Quantity: {quantity}\n"
                "Estimated Cost: ${cost}\n"
                "\nPlease review and approve.",
    },
    "state_change": {
        "subject": "Budget Request Status Update: {request_id}",
        "body": "The status of your budget request has changed:\n\n"
                "Request ID: {request_id}\n"
                "Description: {description}\n"
                "Previous State: {old_state}\n"
                "New State: {new_state}\n"
                "\n{notes}",
    },
    "receipt_nag": {
        "subject": "Receipt Reminder: {count} Ordered Request(s) Pending",
        "body": "You have {count} order(s) that have been placed but not yet received:\n\n"
                "Please process receipts for these requests at your earliest convenience.\n\n"
                "Thank you!",
    },
    "overdue_inventory": {
        "subject": "Overdue Inventory Alert: {count} Items Past Due",
        "body": "The following inventory items are overdue for physical count:\n\n"
                "{items}\n\n"
                "Please schedule an inventory count ASAP.",
    },
}

# Message storage constants
_MESSAGES_KEY = "messages"
_LAST_NAG_DATE_KEY = "last_receipt_nag_date"
_OVERDUE_NAG_SENT_KEY = "overdue_inventory_nag_sent"

# Attachment limits
_ATTACHMENT_MAX_SIZE = 10 * 1024 * 1024  # 10 MB per file
_DEFAULT_ATTACHMENT_QUOTA_MB = 500

# Path traversal protection
_FORBIDDEN_FILENAME_CHARS = ["..", "/", "\\", "\x00", ""]


# ── Notification Helpers ───────────────────────────────────────────────────────


def _get_budget_admins_for_tenant(hub, tenant_id: str) -> List[str]:
    """Get budget_admin user IDs for a specific tenant.

    Args:
        hub: The hub instance
        tenant_id: The tenant ID

    Returns:
        List of budget_admin user IDs
    """
    admins = []
    users = hub.state.system_state.get("users", {})
    for user_id, user_data in users.items():
        if isinstance(user_data, dict):
            perms = user_data.get("permissions", {})
            if perms.get("budget_admin") or perms.get("admin"):
                # Global admins are included for all tenants
                admins.append(user_id)
            elif tenant_id in user_data.get("tenants", []):
                # Tenant-specific budget_admin
                admins.append(user_id)
    return admins


def notify_new_request(hub, tenant_id: str, request_data: Dict) -> int:
    """Notify budget_admins of a new request.

    Sends email AND creates in-app messages.
    Returns the number of notifications sent.

    Args:
        hub: The hub instance
        tenant_id: The tenant ID
        request_data: The request data dict

    Returns:
        Number of notifications sent
    """
    if not NOTIFICATIONS_AVAILABLE:
        return 0

    budget_admins = _get_budget_admins_for_tenant(hub, tenant_id)
    if not budget_admins:
        return 0

    templates = _get_email_templates(hub)
    template = templates.get("new_request", _DEFAULT_EMAIL_TEMPLATES["new_request"])

    # Render template
    subject = template["subject"].format(
        request_id=request_data.get("id", ""),
        description=request_data.get("description", ""),
        quantity=request_data.get("quantity", 0),
        cost=request_data.get("cost", 0.0),
    )
    body = template["body"].format(
        request_id=request_data.get("id", ""),
        description=request_data.get("description", ""),
        quantity=request_data.get("quantity", 0),
        cost=request_data.get("cost", 0.0),
    )

    # Send emails
    sent_count = 0
    for admin_email in budget_admins:
        try:
            # Get user email from users dict
            user = hub.state.system_state.get("users", {}).get(admin_email, {})
            email = user.get("email", admin_email)
            if email:
                # Send email
                success = _call_send_email_sync(
                    hub, subject, body, [email]
                )
                if success:
                    sent_count += 1
        except Exception as e:
            logger.warning(f"Failed to send new_request email to {admin_email}: {e}")

    # Create in-app messages
    message_id = f"msg_{int(time.time())}_{tenant_id}"
    for admin_email in budget_admins:
        user = hub.state.system_state.get("users", {}).get(admin_email, {})
        admin_id = user.get("user_id", admin_email)

        message = {
            "id": message_id,
            "recipient_user_id": admin_id,
            "template_key": "new_request",
            "subject": subject,
            "body": body,
            "request_id": request_data.get("id"),
            "created_at": time.time(),
            "read": False,
        }

        # Save to tenant budget messages
        tenant_budget = _load_tenant_budget(tenant_id)
        if _MESSAGES_KEY not in tenant_budget:
            tenant_budget[_MESSAGES_KEY] = []
        tenant_budget[_MESSAGES_KEY].append(message)
        _save_tenant_budget(tenant_id, tenant_budget)

    return sent_count


def notify_state_change(
    hub, tenant_id: str, request_data: Dict, old_state: str, new_state: str
) -> int:
    """Notify requester of a state change.

    Sends email AND creates in-app messages.
    Returns the number of notifications sent.

    Args:
        hub: The hub instance
        tenant_id: The tenant ID
        request_data: The request data dict
        old_state: The previous state
        new_state: The new state

    Returns:
        Number of notifications sent
    """
    if not NOTIFICATIONS_AVAILABLE:
        return 0

    requester_id = request_data.get("requester_user_id")
    if not requester_id:
        return 0

    templates = _get_email_templates(hub)
    template = templates.get("state_change", _DEFAULT_EMAIL_TEMPLATES["state_change"])

    # Render template
    subject = template["subject"].format(
        request_id=request_data.get("id", ""),
    )
    body = template["body"].format(
        request_id=request_data.get("id", ""),
        description=request_data.get("description", ""),
        old_state=old_state,
        new_state=new_state,
        notes=f"Changed from {old_state} to {new_state}.",
    )

    # Send email
    sent_count = 0
    try:
        user = hub.state.system_state.get("users", {}).get(requester_id, {})
        email = user.get("email", requester_id)
        if email:
            success = _call_send_email_sync(
                hub, subject, body, [email]
            )
            if success:
                sent_count += 1
    except Exception as e:
        logger.warning(f"Failed to send state_change email to {requester_id}: {e}")

    # Create in-app message
    message_id = f"msg_{int(time.time())}_{tenant_id}"
    message = {
        "id": message_id,
        "recipient_user_id": requester_id,
        "template_key": "state_change",
        "subject": subject,
        "body": body,
        "request_id": request_data.get("id"),
        "created_at": time.time(),
        "read": False,
    }

    # Save to tenant budget messages
    tenant_budget = _load_tenant_budget(tenant_id)
    if _MESSAGES_KEY not in tenant_budget:
        tenant_budget[_MESSAGES_KEY] = []
    tenant_budget[_MESSAGES_KEY].append(message)
    _save_tenant_budget(tenant_id, tenant_budget)

    return sent_count


def _get_email_templates(hub) -> Dict[str, Dict]:
    """Get email templates from system budget.

    Args:
        hub: The hub instance

    Returns:
        Dict of template_key -> {subject, body}
    """
    system_budget = _load_system_budget()
    templates = system_budget.get("email_templates", {})

    # Apply defaults for missing templates
    for key, default_template in _DEFAULT_EMAIL_TEMPLATES.items():
        if key not in templates:
            templates[key] = default_template

    return templates


def _update_email_template(
    hub, template_key: str, subject: str, body: str
) -> Dict[str, str]:
    """Update an email template.

    Args:
        hub: The hub instance
        template_key: The template key
        subject: The new subject
        body: The new body

    Returns:
        The updated template
    """
    system_budget = _load_system_budget()
    if "email_templates" not in system_budget:
        system_budget["email_templates"] = {}

    system_budget["email_templates"][template_key] = {
        "subject": subject,
        "body": body,
    }

    _save_system_budget(system_budget)

    return {"subject": subject, "body": body}


# ── Receipt Nag Helpers ─────────────────────────────────────────────────────────


def _get_pacific_date(date: datetime) -> str:
    """Get Pacific date as YYYY-MM-DD string.

    Args:
        date: The date in Pacific time

    Returns:
        YYYY-MM-DD string
    """
    return date.strftime("%Y-%m-%d")


def check_receipt_nags(hub, tenant_id: str, user_id: str) -> Dict[str, Any]:
    """Check and send daily receipt nags for ordered requests.

    Returns status info including nags_sent count.

    Args:
        hub: The hub instance
        tenant_id: The tenant ID
        user_id: The user ID

    Returns:
        Dict with status and nags_sent count
    """
    # Check if module is enabled
    try:
        system_budget = _check_budget_module_enabled()
    except BudgetModuleDisabled:
        return {"status": "paused", "nags_sent": 0}

    # Get tenant budget
    tenant_budget = _load_tenant_budget(tenant_id)

    # Get Pacific date
    pacific_now = _get_pacific_time()
    today = _get_pacific_date(pacific_now)

    # Check if nag already sent today
    last_nag_date = tenant_budget.get(_LAST_NAG_DATE_KEY, "")
    if last_nag_date == today:
        return {"status": "ok", "nags_sent": 0, "already_sent_today": True}

    # Find ordered requests for this user
    requests = tenant_budget.get("requests", {})
    ordered_requests = []
    for req_id, req in requests.items():
        if (req.get("state") == "ordered" and
            req.get("requester_user_id") == user_id):
            ordered_requests.append(req)

    if not ordered_requests:
        return {"status": "ok", "nags_sent": 0, "no_ordered_requests": True}

    # Get templates
    templates = _get_email_templates(hub)
    template = templates.get("receipt_nag", _DEFAULT_EMAIL_TEMPLATES["receipt_nag"])

    # Render template
    subject = template["subject"].format(count=len(ordered_requests))
    body = template["body"].format(count=len(ordered_requests))

    # Get user email
    user = hub.state.system_state.get("users", {}).get(user_id, {})
    email = user.get("email", user_id)

    # Send email
    sent_count = 0
    if email and NOTIFICATIONS_AVAILABLE:
        try:
            success = _call_send_email_sync(
                hub, subject, body, [email]
            )
            if success:
                sent_count += 1
        except Exception as e:
            logger.warning(f"Failed to send receipt_nag email to {user_id}: {e}")

    # Update last nag date
    tenant_budget[_LAST_NAG_DATE_KEY] = today
    _save_tenant_budget(tenant_id, tenant_budget)

    return {
        "status": "ok",
        "nags_sent": sent_count,
        "ordered_count": len(ordered_requests),
        "nag_date": today,
    }


def check_overdue_inventory_nag(hub, tenant_id: str) -> Dict[str, Any]:
    """Check and send overdue inventory nag for budget_admins.

    Returns status info including nags_sent count.

    Args:
        hub: The hub instance
        tenant_id: The tenant ID

    Returns:
        Dict with status and nags_sent count
    """
    # Permission check is enforced by the HTTP route caller; check module status here.

    # Check if module is enabled
    try:
        system_budget = _check_budget_module_enabled()
    except BudgetModuleDisabled:
        return {"status": "paused", "nags_sent": 0}

    # Get Pacific date
    pacific_now = _get_pacific_time()
    today = _get_pacific_date(pacific_now)

    # Check if nag already sent today
    last_nag_date = system_budget.get(_OVERDUE_NAG_SENT_KEY, "")
    if last_nag_date == today:
        return {"status": "ok", "nags_sent": 0, "already_sent_today": True}

    # Get inventory cadence
    cadence_days = system_budget.get("inventory_cadence_days", 90)
    cutoff = pacific_now - timedelta(days=cadence_days)
    cutoff_ts = cutoff.timestamp()

    # Find overdue stock entries
    stock = system_budget.get("stock", {})
    overdue_items = []
    for stock_key, entry in stock.items():
        last_inventoried_at = entry.get("last_inventoried_at")
        if last_inventoried_at is None or last_inventoried_at < cutoff_ts:
            overdue_items.append({
                "item_id": entry.get("item_id"),
                "location": entry.get("location"),
                "quantity": entry.get("quantity", 0),
            })

    if not overdue_items:
        return {"status": "ok", "nags_sent": 0, "no_overdue_items": True}

    # Get templates
    template = system_budget.get("email_templates", {}).get(
        "overdue_inventory", _DEFAULT_EMAIL_TEMPLATES["overdue_inventory"]
    )

    # Render template
    subject = template["subject"].format(count=len(overdue_items))
    items_list = "\n".join(
        f"- {item['item_id']} at {item['location']}: {item['quantity']} units"
        for item in overdue_items
    )
    body = template["body"].format(items=items_list)

    # Get budget_admin emails
    budget_admins = _get_budget_admins_for_tenant(hub, tenant_id)
    sent_count = 0

    for admin_email in budget_admins:
        user = hub.state.system_state.get("users", {}).get(admin_email, {})
        email = user.get("email", admin_email)
        if email and NOTIFICATIONS_AVAILABLE:
            try:
                success = _call_send_email_sync(
                    hub, subject, body, [email]
                )
                if success:
                    sent_count += 1
            except Exception as e:
                logger.warning(
                    f"Failed to send overdue_inventory email to {admin_email}: {e}"
                )

    # Update last nag date
    system_budget[_OVERDUE_NAG_SENT_KEY] = today
    _save_system_budget(system_budget)

    return {
        "status": "ok",
        "nags_sent": sent_count,
        "overdue_count": len(overdue_items),
        "nag_date": today,
    }


# ── CSV Export/Import Helpers ───────────────────────────────────────────────────


def _export_requests_csv(requests: Dict[str, Dict], kind: str) -> str:
    """Export requests to CSV.

    Args:
        requests: Dict of request_id -> request data
        kind: The export kind (requests, spend)

    Returns:
        CSV string
    """
    output = io.StringIO()
    writer = csv.writer(output)

    if kind == "requests":
        # Headers for requests export
        writer.writerow([
            "request_id", "state", "description", "quantity", "site",
            "cost", "fiscal_year_tag", "requester_user_id", "created_at",
            "approved_at", "ordered_at", "received_at", "closed_at"
        ])
        for req_id, req in requests.items():
            writer.writerow([
                req.get("id", req_id),
                req.get("state", ""),
                req.get("description", ""),
                req.get("quantity", 0),
                req.get("site", ""),
                req.get("cost", 0.0),
                req.get("fiscal_year_tag", ""),
                req.get("requester_user_id", ""),
                req.get("created_at", 0),
                req.get("approved_at", 0),
                req.get("ordered_at", 0),
                req.get("received_at", 0),
                req.get("closed_at", 0),
            ])
    elif kind == "spend":
        # Headers for spend export (only approved+ states)
        writer.writerow([
            "request_id", "state", "description", "quantity", "cost",
            "fiscal_year_tag", "approved_at"
        ])
        for req_id, req in requests.items():
            if req.get("state") in ("approved", "ordered", "received", "closed"):
                writer.writerow([
                    req.get("id", req_id),
                    req.get("state", ""),
                    req.get("description", ""),
                    req.get("quantity", 0),
                    req.get("cost", 0.0),
                    req.get("fiscal_year_tag", ""),
                    req.get("approved_at", 0),
                ])

    return output.getvalue()


def _export_catalog_csv(catalog: Dict[str, Dict]) -> str:
    """Export catalog to CSV.

    Args:
        catalog: Dict of item_id -> catalog item data

    Returns:
        CSV string
    """
    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "item_id", "name", "description", "category", "unit_cost",
        "stock_item", "serial", "created_at", "updated_at"
    ])
    for item_id, item in catalog.items():
        writer.writerow([
            item.get("id", item_id),
            item.get("name", ""),
            item.get("description", ""),
            item.get("category", ""),
            item.get("unit_cost", 0.0),
            item.get("stock_item", True),
            item.get("serial", ""),
            item.get("created_at", 0),
            item.get("updated_at", 0),
        ])

    return output.getvalue()


def _export_stock_csv(stock: Dict[str, Dict]) -> str:
    """Export stock to CSV.

    Args:
        stock: Dict of stock_key -> stock entry data

    Returns:
        CSV string
    """
    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "item_id", "location", "quantity", "tenant_owners",
        "managing_tenants", "last_inventoried_at"
    ])
    for stock_key, entry in stock.items():
        parts = stock_key.split("::", 1)
        if len(parts) != 2:
            continue
        item_id, location = parts
        writer.writerow([
            entry.get("item_id", item_id),
            location,
            entry.get("quantity", 0),
            ",".join(entry.get("tenant_owners", [])),
            ",".join(entry.get("managing_tenants", [])),
            entry.get("last_inventoried_at", 0),
        ])

    return output.getvalue()


def _validate_import_catalog(rows: List[Dict]) -> List[Dict[str, Any]]:
    """Validate catalog import rows.

    Args:
        rows: List of catalog row dicts

    Returns:
        List of {row, error} dicts for invalid rows (empty if all valid)
    """
    errors = []
    required_fields = ["id", "name"]

    for i, row in enumerate(rows):
        row_errors = []

        # Check required fields
        for field in required_fields:
            if field not in row or not row[field]:
                row_errors.append(f"Missing required field: {field}")

        # Validate ID format
        if "id" in row and row["id"]:
            if not re.match(r'^[a-zA-Z0-9_-]+$', row["id"]):
                row_errors.append("id must contain only alphanumeric, hyphens, and underscores")

        # Validate unit_cost (allow blank/empty string)
        if "unit_cost" in row and row["unit_cost"] not in (None, ""):
            try:
                cost = float(row["unit_cost"])
                if cost < 0:
                    row_errors.append("unit_cost must be non-negative")
            except (ValueError, TypeError):
                row_errors.append("unit_cost must be a number")

        # Validate stock_item (accept bool or boolean strings from CSV)
        if "stock_item" in row and row["stock_item"] not in (None, ""):
            val = row["stock_item"]
            if isinstance(val, str):
                if val.strip().lower() not in ("true", "false", "1", "0", "yes", "no"):
                    row_errors.append("stock_item must be a boolean")
            elif not isinstance(val, bool):
                row_errors.append("stock_item must be a boolean")

        if row_errors:
            errors.append({"row": i + 2, "error": "; ".join(row_errors)})  # +2 for header + 0-index

    return errors


def _validate_import_stock(rows: List[Dict]) -> List[Dict[str, Any]]:
    """Validate stock import rows.

    Args:
        rows: List of stock row dicts

    Returns:
        List of {row, error} dicts for invalid rows
    """
    errors = []
    required_fields = ["item_id", "location", "quantity"]

    for i, row in enumerate(rows):
        row_errors = []

        # Check required fields
        for field in required_fields:
            if field not in row or (isinstance(row[field], str) and not row[field].strip()):
                row_errors.append(f"Missing required field: {field}")

        # Validate quantity
        if "quantity" in row:
            try:
                qty = int(row["quantity"])
                if qty < 0:
                    row_errors.append("quantity must be non-negative")
            except (ValueError, TypeError):
                row_errors.append("quantity must be an integer")

        if row_errors:
            errors.append({"row": i + 2, "error": "; ".join(row_errors)})

    return errors


def _validate_import_requests(rows: List[Dict]) -> List[Dict[str, Any]]:
    """Validate requests import rows.

    Args:
        rows: List of request row dicts

    Returns:
        List of {row, error} dicts for invalid rows
    """
    errors = []
    required_fields = ["description", "quantity"]

    for i, row in enumerate(rows):
        row_errors = []

        # Check required fields
        for field in required_fields:
            if field not in row or (isinstance(row[field], str) and not row[field].strip()):
                row_errors.append(f"Missing required field: {field}")

        # Validate quantity
        if "quantity" in row:
            try:
                qty = int(row["quantity"])
                if qty < 1:
                    row_errors.append("quantity must be a positive integer")
            except (ValueError, TypeError):
                row_errors.append("quantity must be an integer")

        # Validate cost
        if "cost" in row and row["cost"] not in (None, ""):
            try:
                cost = float(row["cost"])
                if cost < 0:
                    row_errors.append("cost must be non-negative")
            except (ValueError, TypeError):
                row_errors.append("cost must be a number")

        # Validate fiscal_year_tag format (if provided; ignored on import)
        if "fiscal_year_tag" in row and str(row["fiscal_year_tag"] or "").strip():
            fy_tag = str(row["fiscal_year_tag"]).strip()
            if not re.match(r'^FY\d{4}-Q[1-4]$', fy_tag):
                row_errors.append("fiscal_year_tag must be FYYYYY-Q# format")

        if row_errors:
            errors.append({"row": i + 2, "error": "; ".join(row_errors)})

    return errors


# ── Attachment Helpers ───────────────────────────────────────────────────────────


def _sanitize_filename(filename: str) -> Tuple[bool, str]:
    """Sanitize filename, rejecting path traversal attempts.

    Args:
        filename: The filename to sanitize

    Returns:
        Tuple of (is_valid, sanitized_filename or error_message)
    """
    if not filename:
        return False, "Filename is required"

    # Check for forbidden patterns
    if ".." in filename:
        return False, "Filename cannot contain '..'"
    if "/" in filename:
        return False, "Filename cannot contain '/'"
    if "\\" in filename:
        return False, "Filename cannot contain '\\'"
    if "\x00" in filename:
        return False, "Filename cannot contain null bytes"
    if filename.startswith("."):
        return False, "Hidden files (starting with '.') are not allowed"

    # Check for empty filename after stripping
    if not filename.strip():
        return False, "Filename cannot be empty"

    return True, filename.strip()


def _get_attachment_dir(tenant_id: str, request_id: str) -> str:
    """Get the attachment directory for a request.

    Args:
        tenant_id: The tenant ID
        request_id: The request ID

    Returns:
        Path to the attachment directory
    """
    return os.path.join(_get_budget_data_dir(), "attachments", tenant_id, request_id)


def _get_attachment_size(tenant_id: str) -> int:
    """Get total attachment size for a tenant in bytes.

    Args:
        tenant_id: The tenant ID

    Returns:
        Total size in bytes
    """
    tenant_attach_dir = os.path.join(_get_budget_data_dir(), "attachments", tenant_id)

    total_size = 0
    if os.path.exists(tenant_attach_dir):
        for root, dirs, files in os.walk(tenant_attach_dir):
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    total_size += os.path.getsize(file_path)
                except OSError:
                    pass

    return total_size


def _check_attachment_quota(tenant_id: str, additional_bytes: int) -> Tuple[bool, str]:
    """Check if adding additional_bytes would exceed quota.

    Args:
        tenant_id: The tenant ID
        additional_bytes: Bytes to add

    Returns:
        Tuple of (is_within_quota, error_message or "")
    """
    system_budget = _load_system_budget()
    quota_mb = system_budget.get("attachment_quota_mb", _DEFAULT_ATTACHMENT_QUOTA_MB)
    quota_bytes = quota_mb * 1024 * 1024

    current_size = _get_attachment_size(tenant_id)
    if current_size + additional_bytes > quota_bytes:
        return False, f"Attachment quota exceeded. Current: {current_size}, Limit: {quota_bytes}"

    return True, ""


def _delete_attachment(tenant_id: str, request_id: str, filename: str) -> bool:
    """Delete an attachment file.

    Args:
        tenant_id: The tenant ID
        request_id: The request ID
        filename: The filename to delete

    Returns:
        True if deleted, False if not found
    """
    attach_dir = _get_attachment_dir(tenant_id, request_id)
    file_path = os.path.join(attach_dir, filename)

    if os.path.exists(file_path):
        try:
            os.remove(file_path)
            return True
        except OSError as e:
            logger.error(f"Failed to delete attachment {file_path}: {e}")

    return False


# ── APOC Tracker & Spend Summary Helpers ─────────────────────────────────────────


def _get_apoc_url_template(hub) -> str:
    """Get the APOC URL template from system budget.

    Args:
        hub: The hub instance

    Returns:
        The URL template string
    """
    system_budget = _load_system_budget()
    return system_budget.get("apoc_url_template", "")


def render_apoc_url(apoc_number: str, template: str) -> str:
    """Render an APOC URL from a template and number.

    Args:
        apoc_number: The APOC number
        template: The URL template with {apoc} placeholder

    Returns:
        The rendered URL
    """
    if not template:
        return apoc_number

    # URL-encode the APOC number
    encoded = quote(str(apoc_number), safe="")
    return template.replace("{apoc}", encoded)


def get_apoc_tracker(hub) -> List[Dict[str, Any]]:
    """Get all requests with APOC numbers across tenants.

    Args:
        hub: The hub instance

    Returns:
        List of requests with apoc_number
    """
    results = []

    # Iterate all tenants
    tenants = hub.state.system_state.get("tenants", {})
    for tenant_id in tenants.keys():
        try:
            tenant_budget = _load_tenant_budget(tenant_id)
            requests = tenant_budget.get("requests", {})

            for req_id, req in requests.items():
                apoc_number = req.get("apoc_number")
                if apoc_number:
                    # Get tenant name
                    tenant_info = tenants.get(tenant_id, {})
                    tenant_name = tenant_info.get("name", tenant_id)

                    # Render APOC URL
                    template = _get_apoc_url_template(hub)
                    apoc_url = render_apoc_url(apoc_number, template)

                    results.append({
                        "request_id": req_id,
                        "tenant_id": tenant_id,
                        "tenant_name": tenant_name,
                        "apoc_number": apoc_number,
                        "apoc_url": apoc_url,
                        "description": req.get("description", ""),
                        "state": req.get("state", ""),
                        "cost": req.get("cost", 0.0),
                    })
        except Exception as e:
            logger.error(f"Failed to load tenant {tenant_id} for APOC tracker: {e}")

    return results


def get_spend_summary(hub, tenant_id: str) -> Dict[str, Any]:
    """Get spend summary for current Pacific-time fiscal year.

    Only includes approved, ordered, received, closed requests.
    NO over-budget warnings or blocking logic.

    Args:
        hub: The hub instance
        tenant_id: The tenant ID

    Returns:
        Spend summary dict with FY totals
    """
    system_budget = _load_system_budget()
    fy_start_month = system_budget.get("fiscal_year_start_month", 11)

    # Get Pacific time
    pacific_now = _get_pacific_time()
    current_fy = _derive_fiscal_year(fy_start_month, pacific_now)
    current_q = current_fy.split("-")[1]

    # Load tenant budget
    tenant_budget = _load_tenant_budget(tenant_id)
    requests = tenant_budget.get("requests", {})

    # Compute totals for approved+ states only
    fy_totals = {
        "fiscal_year": current_fy,
        "quarter": current_q,
        "total_spend": 0.0,
        "by_state": {
            "approved": 0.0,
            "ordered": 0.0,
            "received": 0.0,
            "closed": 0.0,
        },
        "by_category": {},
        "request_count": 0,
    }

    for req_id, req in requests.items():
        state = req.get("state", "")
        if state not in ("approved", "ordered", "received", "closed"):
            continue

        cost = req.get("cost", 0.0) or 0.0
        fy_totals["total_spend"] += cost
        fy_totals["by_state"][state] += cost
        fy_totals["request_count"] += 1

        # Group by category (from catalog_item_id if available)
        catalog_item_id = req.get("catalog_item_id")
        if catalog_item_id:
            # Get catalog item category
            catalog = system_budget.get("catalog", {})
            catalog_item = catalog.get(catalog_item_id, {})
            category = catalog_item.get("category", "Uncategorized")

            if category not in fy_totals["by_category"]:
                fy_totals["by_category"][category] = 0.0
            fy_totals["by_category"][category] += cost

    return fy_totals


def get_budget_tracking_records(hub, tenant_id: str) -> List[Dict[str, Any]]:
    """Get budget tracking records for a tenant.

    Tracking records are per-tenant/FY/category allocations (no enforcement).

    Args:
        hub: The hub instance
        tenant_id: The tenant ID

    Returns:
        List of budget tracking records
    """
    tenant_budget = _load_tenant_budget(tenant_id)
    records = tenant_budget.get("budget_tracking", [])

    return records


def save_budget_tracking_records(hub, tenant_id: str, records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Save budget tracking records for a tenant.

    Args:
        hub: The hub instance
        tenant_id: The tenant ID
        records: List of budget tracking records

    Returns:
        Saved records
    """
    tenant_budget = _load_tenant_budget(tenant_id)
    tenant_budget["budget_tracking"] = records
    _save_tenant_budget(tenant_id, tenant_budget)

    return records


# ── Route Registration ───────────────────────────────────────────────────────────

from types import SimpleNamespace


def register(app, hub, ctx):
    """Register budget surface routes on the Hub app.

    Args:
        app: The FastAPI app
        hub: The hub instance
        ctx: The context with _session_user
    """
    # Wire up tenant deletion hook for attachments
    original_delete = getattr(hub, "on_tenant_delete", None)

    def on_tenant_delete(tenant_id: str):
        """Delete tenant budget and attachments."""
        # Call original hook if exists
        if original_delete:
            original_delete(tenant_id)

        # Delete attachments
        attach_dir = os.path.join(_get_budget_data_dir(), "attachments", tenant_id)
        if os.path.exists(attach_dir):
            try:
                import shutil
                shutil.rmtree(attach_dir)
                logger.info(f"Budget attachments purged for deleted tenant: {tenant_id}")
            except OSError as e:
                logger.error(f"Failed to purge attachments for tenant {tenant_id}: {e}")

    hub.on_tenant_delete = on_tenant_delete

    # ── Email Templates Routes ──────────────────────────────────────────────────

    @app.get("/api/budget/email-templates")
    async def get_email_templates_route(request: Request):
        """Get all email templates.

        budget_admin only.

        Returns:
            {templates: {...}}
        """
        _require_budget_admin(request)

        templates = _get_email_templates(hub)
        return {"templates": templates}

    @app.put("/api/budget/email-templates/{template_key}")
    async def update_email_template_route(
        request: Request, template_key: str
    ):
        """Update an email template.

        budget_admin only.

        Expects:
            {
                "subject": str,
                "body": str,
            }

        Returns:
            {subject, body}
        """
        _require_budget_admin(request)

        try:
            data = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        subject = data.get("subject")
        body = data.get("body")

        if not subject or not body:
            raise HTTPException(
                status_code=400,
                detail="subject and body are required"
            )

        template = _update_email_template(hub, template_key, subject, body)
        return template

    # ── Messages Routes ──────────────────────────────────────────────────────────

    @app.get("/api/budget/messages")
    async def get_messages_route(request: Request):
        """Get current user's budget messages.

        Returns:
            {messages: [...]}
        """
        tenant_id = request.query_params.get("tenant", "default")

        # Get effective tenant
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Check tenant membership
        perms = user.get("permissions", {})
        if not perms.get("admin") and not perms.get("budget_admin"):
            if tenant_id != "default" and tenant_id not in user.get("tenants", []):
                raise HTTPException(
                    status_code=403,
                    detail=f"Access denied to tenant {tenant_id}"
                )

        # Load tenant budget
        tenant_budget = _load_tenant_budget(tenant_id)
        messages = tenant_budget.get(_MESSAGES_KEY, [])

        # Filter to current user's messages
        user_messages = [m for m in messages if m.get("recipient_user_id") == user_id]

        return {"messages": user_messages, "count": len(user_messages)}

    @app.post("/api/budget/messages/{message_id}/read")
    async def mark_message_read_route(request: Request, message_id: str):
        """Mark a message as read.

        Returns:
            {status: "ok"}
        """
        tenant_id = request.query_params.get("tenant", "default")

        # Get effective tenant
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Load tenant budget
        tenant_budget = _load_tenant_budget(tenant_id)
        messages = tenant_budget.get(_MESSAGES_KEY, [])

        # Find and update message
        for msg in messages:
            if msg.get("id") == message_id:
                if msg.get("recipient_user_id") == user_id:
                    msg["read"] = True
                    _save_tenant_budget(tenant_id, tenant_budget)
                    return {"status": "ok"}
                else:
                    raise HTTPException(
                        status_code=403,
                        detail="Cannot mark other users' messages as read"
                    )

        raise HTTPException(status_code=404, detail="Message not found")

    # ── Nags Routes ───────────────────────────────────────────────────────────────

    @app.post("/api/budget/nags/check-login")
    async def check_login_nags_route(request: Request):
        """Check and send daily receipt nags.

        Returns:
            {status, nags_sent, ...}
        """
        tenant_id = request.query_params.get("tenant", "default")

        # Get effective tenant
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Check tenant membership
        perms = user.get("permissions", {})
        if not perms.get("admin") and not perms.get("budget_admin"):
            if tenant_id != "default" and tenant_id not in user.get("tenants", []):
                raise HTTPException(
                    status_code=403,
                    detail=f"Access denied to tenant {tenant_id}"
                )

        return check_receipt_nags(hub, tenant_id, user_id)

    @app.post("/api/budget/nags/overdue-inventory")
    async def overdue_inventory_nags_route(request: Request):
        """Check and send overdue inventory nag.

        budget_admin only.

        Returns:
            {status, nags_sent, ...}
        """
        _require_budget_admin(request)

        tenant_id = request.query_params.get("tenant", "default")

        return check_overdue_inventory_nag(hub, tenant_id)

    # ── CSV Export Routes ────────────────────────────────────────────────────────

    @app.get("/api/budget/export/{kind}")
    async def export_csv_route(request: Request, kind: str):
        """Export budget data to CSV.

        kind: spend, stock, catalog, requests

        budget_admin can scope by tenant. Others scoped to their tenant.

        Returns:
            text/csv with Content-Disposition: attachment
        """
        _check_budget_module_enabled()

        if kind not in ("spend", "stock", "catalog", "requests"):
            raise HTTPException(
                status_code=400,
                detail=f"Invalid kind: {kind}. Must be one of: spend, stock, catalog, requests"
            )

        # Get effective tenant
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        perms = user.get("permissions", {})

        # budget_admin can specify tenant
        if perms.get("admin") or perms.get("budget_admin"):
            tenant_id = request.query_params.get("tenant", "default")
        else:
            tenant_id = request.query_params.get("tenant", "default")
            user_tenants = user.get("tenants", [])
            if tenant_id != "default" and tenant_id not in user_tenants:
                raise HTTPException(
                    status_code=403,
                    detail=f"Access denied to tenant {tenant_id}"
                )

        # Generate CSV based on kind
        if kind == "requests":
            tenant_budget = _load_tenant_budget(tenant_id)
            requests = tenant_budget.get("requests", {})
            csv_data = _export_requests_csv(requests, "requests")
            filename = f"budget_requests_{tenant_id}.csv"

        elif kind == "spend":
            tenant_budget = _load_tenant_budget(tenant_id)
            requests = tenant_budget.get("requests", {})
            csv_data = _export_requests_csv(requests, "spend")
            filename = f"budget_spend_{tenant_id}.csv"

        elif kind == "catalog":
            system_budget = _load_system_budget()
            catalog = system_budget.get("catalog", {})
            csv_data = _export_catalog_csv(catalog)
            filename = "budget_catalog.csv"

        elif kind == "stock":
            system_budget = _load_system_budget()
            stock = system_budget.get("stock", {})
            csv_data = _export_stock_csv(stock)
            filename = "budget_stock.csv"

        else:
            raise HTTPException(status_code=400, detail=f"Unknown kind: {kind}")

        return Response(
            content=csv_data,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f"attachment; filename={filename}"
            }
        )

    # ── CSV Import Routes ─────────────────────────────────────────────────────────

    @app.post("/api/budget/import/{kind}")
    async def import_csv_route(request: Request, kind: str):
        """Import budget data from CSV.

        kind: catalog, stock, requests

        All-or-nothing validation: if ANY row fails, return 400 with errors.

        Returns:
            {status, imported_count, errors: [...]}
        """
        if kind not in ("catalog", "stock", "requests"):
            raise HTTPException(
                status_code=400,
                detail=f"Invalid kind: {kind}. Must be one of: catalog, stock, requests"
            )

        # Permission checks
        if kind in ("catalog", "stock"):
            _require_budget_admin(request)
        else:  # requests
            # Tenant membership required
            tenant_id = request.query_params.get("tenant", "default")
            sess = ctx._session_user(request)
            if not sess:
                raise HTTPException(status_code=401, detail="Authentication required")

            user = sess.get("user", {})
            user_id = user.get("user_id")
            if not user_id:
                raise HTTPException(status_code=401, detail="User ID required")

            perms = user.get("permissions", {})
            if not perms.get("admin") and not perms.get("budget_admin"):
                if tenant_id != "default" and tenant_id not in user.get("tenants", []):
                    raise HTTPException(
                        status_code=403,
                        detail=f"Access denied to tenant {tenant_id}"
                    )

        # Parse CSV from request body
        try:
            # Check if JSON with "csv" field or raw CSV
            data = await request.json()
            if isinstance(data, dict) and "csv" in data:
                csv_content = data["csv"]
            else:
                # Raw CSV
                csv_content = json.dumps(data)
        except json.JSONDecodeError:
            # Try raw CSV
            csv_content = await request.body()
            if isinstance(csv_content, bytes):
                csv_content = csv_content.decode("utf-8")

        # Parse CSV
        reader = csv.DictReader(io.StringIO(csv_content))
        rows = list(reader)

        if not rows:
            raise HTTPException(
                status_code=400,
                detail="CSV file is empty"
            )

        # Validate all rows first
        errors = []
        if kind == "catalog":
            errors = _validate_import_catalog(rows)
        elif kind == "stock":
            errors = _validate_import_stock(rows)
        elif kind == "requests":
            errors = _validate_import_requests(rows)

        if errors:
            return JSONResponse(
                status_code=400,
                content={
                    "detail": "Import failed",
                    "errors": errors
                }
            )

        # All rows valid - commit changes
        imported_count = 0

        if kind == "catalog":
            system_budget = _load_system_budget()
            if "catalog" not in system_budget:
                system_budget["catalog"] = {}

            for row in rows:
                item_id = row["id"]
                raw_stock = row.get("stock_item", True)
                if isinstance(raw_stock, str):
                    stock_item_val = raw_stock.strip().lower() in ("true", "1", "yes")
                elif raw_stock in (None, ""):
                    stock_item_val = True
                else:
                    stock_item_val = bool(raw_stock)
                system_budget["catalog"][item_id] = {
                    "id": item_id,
                    "name": row["name"],
                    "description": row.get("description", ""),
                    "category": row.get("category", ""),
                    "unit_cost": float(row["unit_cost"]) if row.get("unit_cost") else None,
                    "stock_item": stock_item_val,
                    "serial": row.get("serial", ""),
                    "created_at": time.time(),
                    "updated_at": time.time(),
                }
                imported_count += 1

            _save_system_budget(system_budget)

        elif kind == "stock":
            system_budget = _load_system_budget()
            if "stock" not in system_budget:
                system_budget["stock"] = {}

            for row in rows:
                stock_key = f"{row['item_id']}::{row['location']}"
                system_budget["stock"][stock_key] = {
                    "item_id": row["item_id"],
                    "location": row["location"],
                    "quantity": int(row["quantity"]),
                    "tenant_owners": [],
                    "managing_tenants": [],
                    "last_inventoried_by": None,
                    "last_inventoried_at": None,
                    "last_confirmed_by": None,
                    "last_confirmed_at": None,
                    "last_corrected_by": None,
                    "last_corrected_at": None,
                    "created_at": time.time(),
                    "updated_at": time.time(),
                }
                imported_count += 1

            _save_system_budget(system_budget)

        elif kind == "requests":
            tenant_budget = _load_tenant_budget(tenant_id)
            if "requests" not in tenant_budget:
                tenant_budget["requests"] = {}

            sys_b = _load_system_budget()
            next_id = int(sys_b.get("next_request_id", 1000) or 1000)
            for row in rows:
                while str(next_id) in tenant_budget["requests"]:
                    next_id += 1
                request_id = str(next_id)
                next_id += 1

                # Create request in submitted state (never pre-approved)
                tenant_budget["requests"][request_id] = {
                    "id": request_id,
                    "state": "submitted",
                    "description": row["description"],
                    "quantity": int(row["quantity"]),
                    "site": row.get("site", ""),
                    "cost": float(row["cost"]) if row.get("cost") else 0.0,
                    "requester_user_id": user_id,
                    "requester_name": user.get("name", user_id),
                    "fiscal_year_tag": None,  # Not set until approved
                    "created_at": time.time(),
                    "updated_at": time.time(),
                    "approver_user_id": None,
                    "apoc_number": None,
                    "approved_at": None,
                    "rejected_at": None,
                    "rejection_reason": None,
                    "ordered_at": None,
                    "orderer_user_id": None,
                    "received_at": None,
                    "receiver_user_id": None,
                    "received_location": None,
                    "catalog_item_id": row.get("catalog_item_id"),
                    "catalog_item_name": row.get("catalog_item_name"),
                    "stock_item": row.get("stock_item", True),
                    "serial": row.get("serial"),
                    "unit_cost": row.get("unit_cost"),
                    "closed_at": None,
                    "closed_by_user_id": None,
                    "archived_at": None,
                }
                imported_count += 1

            _save_tenant_budget(tenant_id, tenant_budget)
            sys_b["next_request_id"] = next_id
            _save_system_budget(sys_b)

        return {
            "status": "ok",
            "imported_count": imported_count,
            "errors": []
        }

    # ── Attachment Routes ─────────────────────────────────────────────────────────

    @app.post("/api/budget/requests/{request_id}/attachments")
    async def upload_attachment_route(
        request: Request, request_id: str
    ):
        """Upload an attachment for a request.

        Supports multipart form data or base64 JSON:
        {"filename": "...", "content_base64": "..."}

        Returns:
            {status, filename, size}
        """
        _check_budget_module_enabled()

        tenant_id = request.query_params.get("tenant", "default")

        # Get effective tenant
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Check tenant membership
        perms = user.get("permissions", {})
        is_budget_admin = perms.get("admin") or perms.get("budget_admin")

        if not is_budget_admin:
            if tenant_id != "default" and tenant_id not in user.get("tenants", []):
                raise HTTPException(
                    status_code=403,
                    detail=f"Access denied to tenant {tenant_id}"
                )

        # Verify request exists
        tenant_budget = _load_tenant_budget(tenant_id)
        requests = tenant_budget.get("requests", {})
        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        req = requests[request_id]

        # Check upload permissions
        if not is_budget_admin:
            if req.get("requester_user_id") != user_id:
                raise HTTPException(
                    status_code=403,
                    detail="Can only upload attachments for your own requests"
                )

        # Parse request (JSON base64 or multipart form)
        content_type = (request.headers.get("content-type") or "").lower()
        form_data = {}
        if "application/json" in content_type:
            try:
                json_body = await request.json()
                if isinstance(json_body, dict):
                    form_data = json_body
            except Exception:
                raise HTTPException(status_code=400, detail="Invalid JSON")
        else:
            try:
                form_data = await request.form()
            except Exception:
                raise HTTPException(status_code=400, detail="Invalid form data")

        # Check if base64 JSON or multipart
        if "content_base64" in form_data and "filename" in form_data:
            # Base64 JSON format
            filename = form_data["filename"]
            content_base64 = form_data["content_base64"]

            # Validate filename
            is_valid, result = _sanitize_filename(filename)
            if not is_valid:
                raise HTTPException(status_code=400, detail=result)

            # Decode base64
            try:
                content = base64.b64decode(content_base64)
            except Exception as e:
                raise HTTPException(status_code=400, detail=f"Invalid base64: {e}")

            # Check size limit
            if len(content) > _ATTACHMENT_MAX_SIZE:
                raise HTTPException(
                    status_code=413,
                    detail=f"File too large. Max size: {_ATTACHMENT_MAX_SIZE} bytes"
                )

            # Check quota
            within_quota, quota_error = _check_attachment_quota(tenant_id, len(content))
            if not within_quota:
                raise HTTPException(status_code=413, detail=quota_error)

            # Save file
            attach_dir = _get_attachment_dir(tenant_id, request_id)
            os.makedirs(attach_dir, exist_ok=True)
            file_path = os.path.join(attach_dir, filename)

            with open(file_path, "wb") as f:
                f.write(content)

            return {
                "status": "ok",
                "filename": filename,
                "size": len(content),
            }

        elif "file" in form_data:
            # Multipart form data
            file = form_data["file"]
            filename = file.filename or "uploaded_file"

            # Validate filename
            is_valid, result = _sanitize_filename(filename)
            if not is_valid:
                raise HTTPException(status_code=400, detail=result)

            # Read content
            content = await file.read()

            # Check size limit
            if len(content) > _ATTACHMENT_MAX_SIZE:
                raise HTTPException(
                    status_code=413,
                    detail=f"File too large. Max size: {_ATTACHMENT_MAX_SIZE} bytes"
                )

            # Check quota
            within_quota, quota_error = _check_attachment_quota(tenant_id, len(content))
            if not within_quota:
                raise HTTPException(status_code=413, detail=quota_error)

            # Save file
            attach_dir = _get_attachment_dir(tenant_id, request_id)
            os.makedirs(attach_dir, exist_ok=True)
            file_path = os.path.join(attach_dir, filename)

            with open(file_path, "wb") as f:
                f.write(content)

            return {
                "status": "ok",
                "filename": filename,
                "size": len(content),
            }

        else:
            raise HTTPException(
                status_code=400,
                detail="Must provide either 'file' (multipart) or 'filename' + 'content_base64'"
            )

    @app.get("/api/budget/requests/{request_id}/attachments")
    async def list_attachments_route(request: Request, request_id: str):
        """List attachments for a request.

        Returns:
            {attachments: [{filename, size, created_at}]}
        """
        _check_budget_module_enabled()

        tenant_id = request.query_params.get("tenant", "default")

        # Get effective tenant
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Check tenant membership
        perms = user.get("permissions", {})
        is_budget_admin = perms.get("admin") or perms.get("budget_admin")

        if not is_budget_admin:
            if tenant_id != "default" and tenant_id not in user.get("tenants", []):
                raise HTTPException(
                    status_code=403,
                    detail=f"Access denied to tenant {tenant_id}"
                )

        # Verify request exists
        tenant_budget = _load_tenant_budget(tenant_id)
        requests = tenant_budget.get("requests", {})
        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        # List attachments
        attach_dir = _get_attachment_dir(tenant_id, request_id)
        attachments = []

        if os.path.exists(attach_dir):
            for filename in os.listdir(attach_dir):
                file_path = os.path.join(attach_dir, filename)
                if os.path.isfile(file_path):
                    try:
                        size = os.path.getsize(file_path)
                        attachments.append({
                            "filename": filename,
                            "size": size,
                            "created_at": os.path.getmtime(file_path),
                        })
                    except OSError:
                        pass

        return {"attachments": attachments, "count": len(attachments)}

    @app.get("/api/budget/requests/{request_id}/attachments/{filename}")
    async def download_attachment_route(
        request: Request, request_id: str, filename: str
    ):
        """Download an attachment for a request.

        Returns:
            File content with appropriate Content-Type
        """
        _check_budget_module_enabled()

        tenant_id = request.query_params.get("tenant", "default")

        # Get effective tenant
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Check tenant membership
        perms = user.get("permissions", {})
        is_budget_admin = perms.get("admin") or perms.get("budget_admin")

        if not is_budget_admin:
            if tenant_id != "default" and tenant_id not in user.get("tenants", []):
                raise HTTPException(
                    status_code=403,
                    detail=f"Access denied to tenant {tenant_id}"
                )

        # Verify request exists
        tenant_budget = _load_tenant_budget(tenant_id)
        requests = tenant_budget.get("requests", {})
        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        # Sanitize filename (prevent path traversal)
        is_valid, result = _sanitize_filename(filename)
        if not is_valid:
            raise HTTPException(status_code=400, detail=result)

        # Find and serve file
        attach_dir = _get_attachment_dir(tenant_id, request_id)
        file_path = os.path.join(attach_dir, filename)

        if not os.path.exists(file_path):
            raise HTTPException(status_code=404, detail="Attachment not found")

        if not os.path.isfile(file_path):
            raise HTTPException(status_code=400, detail="Not a file")

        # Read and serve file
        with open(file_path, "rb") as f:
            content = f.read()

        # Determine content type
        if filename.endswith(".pdf"):
            content_type = "application/pdf"
        elif filename.endswith(".png"):
            content_type = "image/png"
        elif filename.endswith(".jpg") or filename.endswith(".jpeg"):
            content_type = "image/jpeg"
        elif filename.endswith(".txt"):
            content_type = "text/plain"
        else:
            content_type = "application/octet-stream"

        return Response(
            content=content,
            media_type=content_type,
            headers={
                "Content-Disposition": f"attachment; filename={filename}"
            }
        )

    @app.delete("/api/budget/requests/{request_id}/attachments/{filename}")
    async def delete_attachment_route(
        request: Request, request_id: str, filename: str
    ):
        """Delete an attachment for a request.

        Requester can delete if request is submitted. budget_admin always allowed.

        Returns:
            {status: "ok"}
        """
        _check_budget_module_enabled()

        tenant_id = request.query_params.get("tenant", "default")

        # Get effective tenant
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Check tenant membership
        perms = user.get("permissions", {})
        is_budget_admin = perms.get("admin") or perms.get("budget_admin")

        if not is_budget_admin:
            if tenant_id != "default" and tenant_id not in user.get("tenants", []):
                raise HTTPException(
                    status_code=403,
                    detail=f"Access denied to tenant {tenant_id}"
                )

        # Verify request exists
        tenant_budget = _load_tenant_budget(tenant_id)
        requests = tenant_budget.get("requests", {})
        if request_id not in requests:
            raise RequestNotFoundError(f"Request {request_id} not found")

        req = requests[request_id]

        # Check delete permissions
        if not is_budget_admin:
            # Requester can only delete if request is submitted
            if req.get("state") != "submitted":
                raise HTTPException(
                    status_code=403,
                    detail="Can only delete attachments for submitted requests"
                )
            # Must be the requester
            if req.get("requester_user_id") != user_id:
                raise HTTPException(
                    status_code=403,
                    detail="Can only delete your own attachments"
                )

        # Delete file
        success = _delete_attachment(tenant_id, request_id, filename)
        if not success:
            raise HTTPException(status_code=404, detail="Attachment not found")

        return {"status": "ok"}

    # ── APOC Tracker Route ────────────────────────────────────────────────────────

    @app.get("/api/budget/apoc-tracker")
    async def apoc_tracker_route(request: Request):
        """Get all requests with APOC numbers across tenants.

        budget_admin only.

        Returns:
            {requests: [{request_id, tenant_id, tenant_name, apoc_number, apoc_url, ...}]}
        """
        _require_budget_admin(request)

        requests = get_apoc_tracker(hub)

        return {"requests": requests, "count": len(requests)}

    # ── Spend Summary Route ───────────────────────────────────────────────────────

    @app.get("/api/budget/spend-summary")
    async def spend_summary_route(request: Request):
        """Get spend summary for current fiscal year.

        Tenant-scoped. Only includes approved+ states (no over-budget blocking).

        Returns:
            {fiscal_year, quarter, total_spend, by_state, by_category, request_count}
        """
        tenant_id = request.query_params.get("tenant", "default")

        # Get effective tenant
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        perms = user.get("permissions", {})

        # Check tenant membership
        if not perms.get("admin") and not perms.get("budget_admin"):
            if tenant_id != "default" and tenant_id not in user.get("tenants", []):
                raise HTTPException(
                    status_code=403,
                    detail=f"Access denied to tenant {tenant_id}"
                )

        summary = get_spend_summary(hub, tenant_id)

        return summary

    # ── Budget Tracking Routes ────────────────────────────────────────────────────

    @app.get("/api/budget/budgets")
    async def get_budgets_route(request: Request):
        """Get budget tracking records for a tenant.

        Tenant-scoped tracking records (no enforcement).

        Returns:
            {records: [...]}
        """
        tenant_id = request.query_params.get("tenant", "default")

        # Get effective tenant
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")

        user = sess.get("user", {})
        user_id = user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=401, detail="User ID required")

        # Check tenant membership
        perms = user.get("permissions", {})
        if not perms.get("admin") and not perms.get("budget_admin"):
            if tenant_id != "default" and tenant_id not in user.get("tenants", []):
                raise HTTPException(
                    status_code=403,
                    detail=f"Access denied to tenant {tenant_id}"
                )

        records = get_budget_tracking_records(hub, tenant_id)

        return {"records": records, "count": len(records)}

    @app.post("/api/budget/budgets")
    async def save_budgets_route(request: Request):
        """Save budget tracking records for a tenant.

        budget_admin only.

        Expects:
            {
                "records": [
                    {
                        "fiscal_year": "FY2027",
                        "category": "Servers",
                        "allocated": 50000.00,
                        "notes": "..."
                    },
                    ...
                ]
            }

        Returns:
            {status, records: [...]}
        """
        _require_budget_admin(request)

        try:
            data = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        records = data.get("records", [])

        # Validate records
        for record in records:
            if "fiscal_year" not in record:
                raise HTTPException(
                    status_code=400,
                    detail="Each record must have fiscal_year"
                )
            if "allocated" not in record:
                raise HTTPException(
                    status_code=400,
                    detail="Each record must have allocated"
                )
            if not isinstance(record["allocated"], (int, float)):
                raise HTTPException(
                    status_code=400,
                    detail="allocated must be a number"
                )

        tenant_id = request.query_params.get("tenant", "default")
        saved_records = save_budget_tracking_records(hub, tenant_id, records)

        return {
            "status": "ok",
            "records": saved_records,
            "count": len(saved_records),
        }

    # ── Notification Wrappers for budget.py ───────────────────────────────────────

    # Attach notification helpers to the module level for use in budget.py
    import sys
    budget_module = sys.modules[__name__]
    budget_module.notify_new_request = notify_new_request
    budget_module.notify_state_change = notify_state_change
    budget_module.check_receipt_nags = check_receipt_nags
    budget_module.check_overdue_inventory_nag = check_overdue_inventory_nag
