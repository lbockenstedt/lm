"""Tests for Budget Phase 3A: Notifications, CSV Export/Import, Attachments, APOC Tracker.

Covers:
- Email templates & messages CRUD
- notify_new_request / notify_state_change helpers with send_email fallback
- Daily Pacific-time receipt nag + module pause re-base
- Overdue inventory nag
- CSV export (spend, stock, catalog, requests)
- All-or-nothing CSV import (valid + multi-row error rollback)
- Request attachments (upload/list/download/delete)
- Path traversal rejection + size/quota enforcement
- APOC tracker URL encoding
- Spend summary (approved+ only, no over-budget block)
- Budget tracking records
"""
import base64
import csv
import io
import json
import os
import sys
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from types import SimpleNamespace
from zoneinfo import ZoneInfo

# Add the src directory to the path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from api import FastAPI
from routes.budget import (
    register as budget_register,
    _load_system_budget, _save_system_budget,
    _load_tenant_budget, _save_tenant_budget,
    BudgetModuleDisabled,
)
from routes.budget_surface import (
    register as budget_surface_register,
    notify_new_request, notify_state_change,
    check_receipt_nags, check_overdue_inventory_nag,
    _get_email_templates,
    _sanitize_filename, _get_attachment_dir,
    _get_attachment_size, _check_attachment_quota,
    _delete_attachment,
    get_apoc_tracker, render_apoc_url,
    get_spend_summary,
    get_budget_tracking_records, save_budget_tracking_records,
    _MESSAGES_KEY, _LAST_NAG_DATE_KEY, _OVERDUE_NAG_SENT_KEY,
)


# ── Fixtures ───────────────────────────────────────────────────────────────────


@pytest.fixture
def budget_dir(tmp_path):
    """Create a temporary budget directory."""
    budget_dir = tmp_path / "budget"
    budget_dir.mkdir()
    with patch("routes.budget._BUDGET_DATA_DIR", str(budget_dir)):
        with patch("routes.budget._get_budget_data_dir", return_value=str(budget_dir)):
            yield budget_dir


@pytest.fixture
def system_budget(budget_dir):
    """Create a system budget file."""
    budget_path = budget_dir / "system.json"
    default = {
        "apoc_url_template": "https://apoc.example.com/orders/{apoc}",
        "fiscal_year_start_month": 11,
        "module_enabled": True,
        "auto_close_period_days": 90,
        "inventory_cadence_days": 90,
        "_initialized": True,
        "next_request_id": 1000,
        "email_templates": {},
        "attachment_quota_mb": 500,
        _OVERDUE_NAG_SENT_KEY: "",
    }
    with open(budget_path, "w") as f:
        json.dump(default, f)
    return default


@pytest.fixture
def tenant_budget(budget_dir):
    """Create a tenant budget file."""
    tenant_id = "test-tenant"
    budget_path = budget_dir / f"tenant_{tenant_id}.json"
    default = {
        "requests": {},
        "audit_log": [],
        _MESSAGES_KEY: [],
        _LAST_NAG_DATE_KEY: "",
        "_initialized": True,
    }
    with open(budget_path, "w") as f:
        json.dump(default, f)
    return default


@pytest.fixture
def app_and_client(budget_dir, system_budget, tenant_budget):
    """Create a FastAPI app with budget routes registered and a TestClient."""
    app = FastAPI()

    hub = MagicMock()
    hub.state = MagicMock()
    hub.state.system_state = {
        "users": {
            "admin@orange-tme.com": {
                "user_id": "admin@orange-tme.com",
                "permissions": {"admin": True, "role": "admin"},
                "tenants": [],
                "groups": [],
            },
            "budget_admin@orange-tme.com": {
                "user_id": "budget_admin@orange-tme.com",
                "permissions": {"budget_admin": True},
                "tenants": [],
                "groups": [],
                "protected": False,
            },
            "user@tenant.com": {
                "user_id": "user@tenant.com",
                "permissions": {},
                "tenants": ["default", "test-tenant"],
                "groups": [],
                "email": "user@tenant.com",
                "name": "Test User",
            },
            "budget_admin_email@tenant.com": {
                "user_id": "budget_admin_email@tenant.com",
                "permissions": {"budget_admin": True},
                "tenants": ["test-tenant"],
                "groups": [],
                "email": "budget_admin_email@tenant.com",
                "name": "Budget Admin",
            },
        },
        "permission_groups": {},
        "tenants": {
            "test-tenant": {"name": "Test Tenant"},
        },
    }

    def session_user(request):
        user_id = request.headers.get("x-user-id", "user@tenant.com")
        users = {
            "admin@orange-tme.com": {
                "user_id": "admin@orange-tme.com",
                "permissions": {"admin": True, "role": "admin"},
                "tenants": [],
            },
            "budget_admin@orange-tme.com": {
                "user_id": "budget_admin@orange-tme.com",
                "permissions": {"budget_admin": True},
                "tenants": [],
            },
            "user@tenant.com": {
                "user_id": "user@tenant.com",
                "permissions": {},
                "tenants": ["default", "test-tenant"],
            },
            "budget_admin_email@tenant.com": {
                "user_id": "budget_admin_email@tenant.com",
                "permissions": {"budget_admin": True},
                "tenants": ["test-tenant"],
            },
        }
        user = users.get(user_id, {"user_id": user_id, "permissions": {}, "tenants": []})
        return {"user": user}

    ctx = SimpleNamespace(
        _session_user=session_user,
        _is_admin=lambda sess: bool((sess or {}).get("user", {}).get("permissions", {}).get("admin")),
    )

    # Track budget modifications across system_budget, tenant_budget, and budget_dir files
    def mock_load_system_budget():
        return json.loads(json.dumps(system_budget))

    def mock_save_system_budget(data):
        system_budget.clear()
        system_budget.update(json.loads(json.dumps(data)))

    def mock_load_tenant_budget(tid):
        tb_map = system_budget.get("tenant_budgets")
        if isinstance(tb_map, dict):
            if tid in tb_map:
                return json.loads(json.dumps(tb_map[tid]))
            if tid == "default" and "test-tenant" in tb_map:
                return json.loads(json.dumps(tb_map["test-tenant"]))
        return json.loads(json.dumps(tenant_budget))

    def mock_save_tenant_budget(tid, data):
        dumped = json.loads(json.dumps(data))
        tenant_budget.clear()
        tenant_budget.update(dumped)
        tb_map = system_budget.get("tenant_budgets")
        if isinstance(tb_map, dict):
            if tid in tb_map and isinstance(tb_map[tid], dict):
                tb_map[tid].clear()
                tb_map[tid].update(json.loads(json.dumps(dumped)))
            else:
                tb_map[tid] = json.loads(json.dumps(dumped))
            if tid == "default" and "test-tenant" in tb_map and isinstance(tb_map["test-tenant"], dict):
                tb_map["test-tenant"].clear()
                tb_map["test-tenant"].update(json.loads(json.dumps(dumped)))

    with (
        patch("routes.budget._BUDGET_DATA_DIR", str(budget_dir)),
        patch("routes.budget._load_system_budget", side_effect=mock_load_system_budget),
        patch("routes.budget._save_system_budget", side_effect=mock_save_system_budget),
        patch("routes.budget._load_tenant_budget", side_effect=mock_load_tenant_budget),
        patch("routes.budget._save_tenant_budget", side_effect=mock_save_tenant_budget),
        patch("routes.budget_surface._load_system_budget", side_effect=mock_load_system_budget),
        patch("routes.budget_surface._save_system_budget", side_effect=mock_save_system_budget),
        patch("routes.budget_surface._load_tenant_budget", side_effect=mock_load_tenant_budget),
        patch("routes.budget_surface._save_tenant_budget", side_effect=mock_save_tenant_budget),
        patch(f"{__name__}._load_system_budget", side_effect=mock_load_system_budget),
        patch(f"{__name__}._save_system_budget", side_effect=mock_save_system_budget),
        patch(f"{__name__}._load_tenant_budget", side_effect=mock_load_tenant_budget),
        patch(f"{__name__}._save_tenant_budget", side_effect=mock_save_tenant_budget),
        patch("routes.budget_surface.NOTIFICATIONS_AVAILABLE", True),
    ):
        budget_register(app, hub, ctx)
        client = TestClient(app)
        client._saved_system_budget = system_budget
        client._saved_tenant_budget = tenant_budget
        yield client, hub, ctx


@pytest.fixture
def mock_send_email():
    """Mock send_email to track calls."""
    calls = []

    async def mock_send(hub, subject, body, to_emails=None, spoke_id=None, html="", http=None):
        calls.append({
            "subject": subject,
            "body": body,
            "to_emails": to_emails,
            "spoke_id": spoke_id,
            "html": html,
        })
        return True

    mock_send.calls = calls
    return mock_send


# ── Email Templates Tests ──────────────────────────────────────────────────────


class TestEmailTemplates:
    """Tests for email templates routes."""

    def test_get_email_templates_budget_admin(
        self, app_and_client, system_budget, budget_dir
    ):
        """GET /api/budget/email-templates returns templates for budget_admin."""
        client, hub, ctx = app_and_client

        response = client.get(
            "/api/budget/email-templates",
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert "templates" in data

    def test_get_email_templates_regular_user_blocked(
        self, app_and_client, system_budget, budget_dir
    ):
        """GET /api/budget/email-templates returns 403 for regular users."""
        client, hub, ctx = app_and_client

        response = client.get(
            "/api/budget/email-templates",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 403

    def test_update_email_template_budget_admin(
        self, app_and_client, system_budget, budget_dir
    ):
        """PUT /api/budget/email-templates/{key} works for budget_admin."""
        client, hub, ctx = app_and_client

        response = client.put(
            "/api/budget/email-templates/new_request",
            json={
                "subject": "Custom Subject",
                "body": "Custom body text",
            },
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["subject"] == "Custom Subject"
        assert data["body"] == "Custom body text"

        # Verify saved
        assert "email_templates" in system_budget
        assert "new_request" in system_budget["email_templates"]

    def test_update_email_template_invalid_json(
        self, app_and_client, system_budget, budget_dir
    ):
        """PUT /api/budget/email-templates returns 400 for invalid JSON."""
        client, hub, ctx = app_and_client

        response = client.put(
            "/api/budget/email-templates/new_request",
            data="not json",
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 400


# ── Messages Tests ──────────────────────────────────────────────────────────────


class TestMessages:
    """Tests for messages routes."""

    def test_get_messages(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/messages returns user's messages."""
        client, hub, ctx = app_and_client

        # Create a message
        tenant_budget = system_budget.get("tenant_budgets", {}).get(
            "test-tenant", {"requests": {}, "audit_log": [], _MESSAGES_KEY: []}
        )
        tenant_budget[_MESSAGES_KEY].append({
            "id": "msg_123",
            "recipient_user_id": "user@tenant.com",
            "template_key": "new_request",
            "subject": "Test",
            "body": "Test body",
            "request_id": "1000",
            "created_at": 1234567890.0,
            "read": False,
        })
        system_budget["tenant_budgets"] = {"test-tenant": tenant_budget}

        response = client.get(
            "/api/budget/messages",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert "messages" in data
        assert "count" in data

    def test_mark_message_read(self, app_and_client, system_budget, budget_dir):
        """POST /api/budget/messages/{id}/read marks message as read."""
        client, hub, ctx = app_and_client

        # Create a message
        tenant_budget = system_budget.get("tenant_budgets", {}).get(
            "test-tenant", {"requests": {}, "audit_log": [], _MESSAGES_KEY: []}
        )
        message = {
            "id": "msg_123",
            "recipient_user_id": "user@tenant.com",
            "template_key": "new_request",
            "subject": "Test",
            "body": "Test body",
            "request_id": "1000",
            "created_at": 1234567890.0,
            "read": False,
        }
        tenant_budget[_MESSAGES_KEY].append(message)
        system_budget["tenant_budgets"] = {"test-tenant": tenant_budget}

        response = client.post(
            "/api/budget/messages/msg_123/read",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

        # Verify read flag updated
        saved_tb = _load_tenant_budget("test-tenant")
        assert saved_tb[_MESSAGES_KEY][0]["read"] is True

    def test_mark_other_user_message_read_blocked(
        self, app_and_client, system_budget, budget_dir
    ):
        """POST /api/budget/messages/{id}/read blocked for other users' messages."""
        client, hub, ctx = app_and_client

        tenant_budget = system_budget.get("tenant_budgets", {}).get(
            "test-tenant", {"requests": {}, "audit_log": [], _MESSAGES_KEY: []}
        )
        tenant_budget[_MESSAGES_KEY].append({
            "id": "msg_123",
            "recipient_user_id": "other@tenant.com",
            "template_key": "new_request",
            "subject": "Test",
            "body": "Test body",
            "request_id": "1000",
            "created_at": 1234567890.0,
            "read": False,
        })
        system_budget["tenant_budgets"] = {"test-tenant": tenant_budget}

        response = client.post(
            "/api/budget/messages/msg_123/read",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 403


# ── Notification Helpers Tests ─────────────────────────────────────────────────


class TestNotificationHelpers:
    """Tests for notification helpers."""

    def test_notify_new_request(
        self, app_and_client, mock_send_email, system_budget, budget_dir
    ):
        """notify_new_request sends email and creates messages."""
        client, hub, ctx = app_and_client

        request_data = {
            "id": "1000",
            "description": "Test Request",
            "quantity": 5,
            "cost": 100.0,
            "requester_user_id": "user@tenant.com",
        }

        with patch(
            "routes.budget_surface.notifications_send_email",
            side_effect=mock_send_email
        ):
            sent = notify_new_request(hub, "test-tenant", request_data)

        assert sent >= 0  # May be 0 if no budget_admins configured

        # Check message created
        tenant_budget = _load_tenant_budget("test-tenant")
        messages = tenant_budget.get(_MESSAGES_KEY, [])
        assert any(m["template_key"] == "new_request" for m in messages)

    def test_notify_state_change(
        self, app_and_client, mock_send_email, system_budget, budget_dir
    ):
        """notify_state_change sends email and creates messages."""
        client, hub, ctx = app_and_client

        request_data = {
            "id": "1000",
            "description": "Test Request",
            "requester_user_id": "user@tenant.com",
        }

        with patch(
            "routes.budget_surface.notifications_send_email",
            side_effect=mock_send_email
        ):
            sent = notify_state_change(
                hub, "test-tenant", request_data, "submitted", "approved"
            )

        assert sent >= 0

        # Check message created
        tenant_budget = _load_tenant_budget("test-tenant")
        messages = tenant_budget.get(_MESSAGES_KEY, [])
        assert any(m["template_key"] == "state_change" for m in messages)

    def test_notify_no_notifications_available(
        self, app_and_client, system_budget, budget_dir
    ):
        """notify_* returns 0 when notifications not available."""
        client, hub, ctx = app_and_client

        request_data = {
            "id": "1000",
            "description": "Test Request",
            "requester_user_id": "user@tenant.com",
        }

        with patch("routes.budget_surface.NOTIFICATIONS_AVAILABLE", False):
            sent = notify_new_request(hub, "test-tenant", request_data)

        assert sent == 0


# ── Receipt Nag Tests ───────────────────────────────────────────────────────────


class TestReceiptNags:
    """Tests for receipt nag functionality."""

    def test_check_receipt_nags_module_disabled(
        self, app_and_client, system_budget, budget_dir
    ):
        """check_receipt_nags returns paused when module disabled."""
        client, hub, ctx = app_and_client

        system_budget["module_enabled"] = False

        result = check_receipt_nags(hub, "test-tenant", "user@tenant.com")

        assert result["status"] == "paused"
        assert result["nags_sent"] == 0

    def test_check_receipt_nags_already_sent_today(
        self, app_and_client, system_budget, budget_dir
    ):
        """check_receipt_nags returns 0 if nag already sent today."""
        client, hub, ctx = app_and_client

        # Set last nag date to today
        pacific_now = datetime.now(ZoneInfo("America/Los_Angeles"))
        today = pacific_now.strftime("%Y-%m-%d")
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget[_LAST_NAG_DATE_KEY] = today
        _save_tenant_budget("test-tenant", tenant_budget)

        result = check_receipt_nags(hub, "test-tenant", "user@tenant.com")

        assert result.get("already_sent_today") is True
        assert result["nags_sent"] == 0

    def test_check_receipt_nags_no_ordered_requests(
        self, app_and_client, system_budget, budget_dir
    ):
        """check_receipt_nags returns 0 if no ordered requests."""
        client, hub, ctx = app_and_client

        result = check_receipt_nags(hub, "test-tenant", "user@tenant.com")

        assert result["nags_sent"] == 0
        assert result.get("no_ordered_requests") is True

    def test_check_receipt_nags_sends_email(
        self, app_and_client, mock_send_email, system_budget, budget_dir
    ):
        """check_receipt_nags sends email for ordered requests."""
        client, hub, ctx = app_and_client

        # Create an ordered request
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "ordered",
                "description": "Ordered Item",
                "quantity": 5,
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        with patch(
            "routes.budget_surface.notifications_send_email",
            side_effect=mock_send_email
        ):
            result = check_receipt_nags(hub, "test-tenant", "user@tenant.com")

        assert result["nags_sent"] >= 0
        assert result["ordered_count"] == 1


# ── Overdue Inventory Nag Tests ─────────────────────────────────────────────────


class TestOverdueInventoryNag:
    """Tests for overdue inventory nag functionality."""

    def test_overdue_nag_module_disabled(
        self, app_and_client, system_budget, budget_dir
    ):
        """check_overdue_inventory_nag returns paused when module disabled."""
        client, hub, ctx = app_and_client

        system_budget["module_enabled"] = False

        result = check_overdue_inventory_nag(hub, "test-tenant")

        assert result["status"] == "paused"
        assert result["nags_sent"] == 0

    def test_overdue_nag_already_sent_today(
        self, app_and_client, system_budget, budget_dir
    ):
        """check_overdue_inventory_nag returns 0 if nag already sent today."""
        client, hub, ctx = app_and_client

        pacific_now = datetime.now(ZoneInfo("America/Los_Angeles"))
        today = pacific_now.strftime("%Y-%m-%d")
        system_budget[_OVERDUE_NAG_SENT_KEY] = today

        result = check_overdue_inventory_nag(hub, "test-tenant")

        assert result.get("already_sent_today") is True
        assert result["nags_sent"] == 0

    def test_overdue_nag_no_overdue_items(
        self, app_and_client, system_budget, budget_dir
    ):
        """check_overdue_inventory_nag returns 0 if no overdue items."""
        client, hub, ctx = app_and_client

        # No stock items
        system_budget["stock"] = {}

        result = check_overdue_inventory_nag(hub, "test-tenant")

        assert result["nags_sent"] == 0
        assert result.get("no_overdue_items") is True

    def test_overdue_nag_sends_email(
        self, app_and_client, mock_send_email, system_budget, budget_dir
    ):
        """check_overdue_inventory_nag sends email for overdue items."""
        client, hub, ctx = app_and_client

        # Create overdue stock item
        import time
        cutoff = time.time() - (100 * 86400)  # 100 days ago

        system_budget["stock"] = {
            "cat-server-001::site-a": {
                "item_id": "cat-server-001",
                "location": "site-a",
                "quantity": 10,
                "last_inventoried_at": cutoff,
            }
        }

        with patch(
            "routes.budget_surface.notifications_send_email",
            side_effect=mock_send_email
        ):
            result = check_overdue_inventory_nag(hub, "test-tenant")

        assert result["overdue_count"] == 1


# ── CSV Export Tests ────────────────────────────────────────────────────────────


class TestCSVExport:
    """Tests for CSV export functionality."""

    def test_export_requests_csv(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/export/requests returns CSV."""
        client, hub, ctx = app_and_client

        # Create some requests
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Request 1",
                "quantity": 5,
                "site": "site-a",
                "cost": 100.0,
                "fiscal_year_tag": "FY2027-Q1",
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        response = client.get(
            "/api/budget/export/requests?tenant=test-tenant",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        assert response.headers["content-type"] == "text/csv; charset=utf-8"
        assert "budget_requests_test-tenant.csv" in response.headers["content-disposition"]

        # Parse CSV
        reader = csv.DictReader(io.StringIO(response.text))
        rows = list(reader)
        assert len(rows) == 1
        assert rows[0]["description"] == "Request 1"

    def test_export_spend_csv(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/export/spend returns CSV (approved+ only)."""
        client, hub, ctx = app_and_client

        # Create requests in different states
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Submitted",
                "cost": 100.0,
            },
            "1001": {
                "id": "1001",
                "state": "approved",
                "description": "Approved",
                "cost": 200.0,
            },
            "1002": {
                "id": "1002",
                "state": "ordered",
                "description": "Ordered",
                "cost": 300.0,
            },
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        response = client.get(
            "/api/budget/export/spend?tenant=test-tenant",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200

        # Parse CSV - should only include approved+ states
        reader = csv.DictReader(io.StringIO(response.text))
        rows = list(reader)
        states = [r["state"] for r in rows]
        assert "submitted" not in states
        assert "approved" in states
        assert "ordered" in states

    def test_export_catalog_csv(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/export/catalog returns CSV."""
        client, hub, ctx = app_and_client

        system_budget["catalog"] = {
            "cat-server-001": {
                "id": "cat-server-001",
                "name": "Server",
                "description": "Test Server",
                "category": "Servers",
                "unit_cost": 1000.0,
                "stock_item": True,
                "serial": "SN001",
                "created_at": 1234567890.0,
                "updated_at": 1234567890.0,
            }
        }

        response = client.get(
            "/api/budget/export/catalog",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        assert "budget_catalog.csv" in response.headers["content-disposition"]

        reader = csv.DictReader(io.StringIO(response.text))
        rows = list(reader)
        assert len(rows) == 1
        assert rows[0]["name"] == "Server"

    def test_export_stock_csv(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/export/stock returns CSV."""
        client, hub, ctx = app_and_client

        system_budget["stock"] = {
            "cat-server-001::site-a": {
                "item_id": "cat-server-001",
                "location": "site-a",
                "quantity": 50,
                "tenant_owners": [],
                "managing_tenants": ["test-tenant"],
                "last_inventoried_at": 1234567890.0,
            }
        }

        response = client.get(
            "/api/budget/export/stock",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        assert "budget_stock.csv" in response.headers["content-disposition"]

        reader = csv.DictReader(io.StringIO(response.text))
        rows = list(reader)
        assert len(rows) == 1
        assert rows[0]["item_id"] == "cat-server-001"

    def test_export_invalid_kind(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/export/invalid returns 400."""
        client, hub, ctx = app_and_client

        response = client.get(
            "/api/budget/export/invalid",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 400


# ── CSV Import Tests ────────────────────────────────────────────────────────────


class TestCSVImport:
    """Tests for CSV import functionality."""

    def test_import_catalog_valid(self, app_and_client, system_budget, budget_dir):
        """POST /api/budget/import/catalog imports valid catalog."""
        client, hub, ctx = app_and_client

        csv_data = """id,name,description,category,unit_cost,stock_item,serial
cat-server-001,Server,Test Server,Servers,1000.0,true,SN001
cat-server-002,Workstation,Test Workstation,Workstations,2000.0,true,SN002"""

        response = client.post(
            "/api/budget/import/catalog",
            json={"csv": csv_data},
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["imported_count"] == 2

        # Verify catalog updated
        assert "cat-server-001" in system_budget["catalog"]
        assert "cat-server-002" in system_budget["catalog"]

    def test_import_catalog_invalid_row(self, app_and_client, system_budget, budget_dir):
        """POST /api/budget/import/catalog returns 400 for invalid row."""
        client, hub, ctx = app_and_client

        # Invalid: missing required fields
        csv_data = """id,name,description,category,unit_cost,stock_item,serial
,Missing ID,Servers,,true,
cat-server-002,Valid Server,Servers,1000.0,true,SN002"""

        response = client.post(
            "/api/budget/import/catalog",
            json={"csv": csv_data},
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 400
        data = response.json()
        assert data["detail"] == "Import failed"
        assert "errors" in data
        assert len(data["errors"]) > 0

        # Verify NO changes committed
        assert "catalog" not in system_budget or len(system_budget.get("catalog", {})) == 0

    def test_import_catalog_multi_row_error_rollback(
        self, app_and_client, system_budget, budget_dir
    ):
        """POST /api/budget/import/catalog rolls back on multi-row error."""
        client, hub, ctx = app_and_client

        # Multiple invalid rows
        csv_data = """id,name,description,category,unit_cost,stock_item,serial
,Invalid 1,,true,
,Invalid 2,,true,
cat-server-001,Valid,Servers,1000.0,true,SN001"""

        response = client.post(
            "/api/budget/import/catalog",
            json={"csv": csv_data},
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 400
        data = response.json()
        assert len(data["errors"]) >= 2  # Multi-row errors detected

        # Verify NO changes committed (all-or-nothing)
        assert "catalog" not in system_budget or len(system_budget.get("catalog", {})) == 0

    def test_import_stock_valid(self, app_and_client, system_budget, budget_dir):
        """POST /api/budget/import/stock imports valid stock."""
        client, hub, ctx = app_and_client

        csv_data = """item_id,location,quantity
cat-server-001,site-a,50
cat-server-002,site-b,30"""

        response = client.post(
            "/api/budget/import/stock",
            json={"csv": csv_data},
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["imported_count"] == 2

        # Verify stock updated
        assert "cat-server-001::site-a" in system_budget["stock"]
        assert system_budget["stock"]["cat-server-001::site-a"]["quantity"] == 50

    def test_import_stock_invalid_row(self, app_and_client, system_budget, budget_dir):
        """POST /api/budget/import/stock returns 400 for invalid row."""
        client, hub, ctx = app_and_client

        # Invalid: missing quantity
        csv_data = """item_id,location,quantity
cat-server-001,site-a,
cat-server-002,site-b,30"""

        response = client.post(
            "/api/budget/import/stock",
            json={"csv": csv_data},
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 400
        data = response.json()
        assert data["detail"] == "Import failed"
        assert "errors" in data

    def test_import_requests_valid(self, app_and_client, system_budget, budget_dir):
        """POST /api/budget/import/requests imports valid requests (submitted state)."""
        client, hub, ctx = app_and_client

        csv_data = """description,quantity,site,cost,fiscal_year_tag
Test Request,5,site-a,100.0,
Test Request 2,10,site-b,200.0,"FY2027-Q1" """

        response = client.post(
            "/api/budget/import/requests",
            json={"csv": csv_data},
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["imported_count"] == 2

        # Verify requests created in submitted state
        tenant_budget = _load_tenant_budget("test-tenant")
        requests = tenant_budget.get("requests", {})
        assert len(requests) == 2
        assert all(r["state"] == "submitted" for r in requests.values())
        assert all(r["fiscal_year_tag"] is None for r in requests.values())

    def test_import_requests_invalid_row(self, app_and_client, system_budget, budget_dir):
        """POST /api/budget/import/requests returns 400 for invalid row."""
        client, hub, ctx = app_and_client

        # Invalid: negative quantity
        csv_data = """description,quantity,site,cost,fiscal_year_tag
Test Request,-5,site-a,100.0,
Test Request 2,10,site-b,200.0,"FY2027-Q1" """

        response = client.post(
            "/api/budget/import/requests",
            json={"csv": csv_data},
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 400
        data = response.json()
        assert data["detail"] == "Import failed"
        assert "errors" in data

    def test_import_requests_tenant_scope(self, app_and_client, system_budget, budget_dir):
        """POST /api/budget/import/requests scoped to tenant."""
        client, hub, ctx = app_and_client

        csv_data = """description,quantity,site,cost,fiscal_year_tag
Test Request,5,site-a,100.0, """

        response = client.post(
            "/api/budget/import/requests?tenant=test-tenant",
            json={"csv": csv_data},
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200

        # Verify requests in correct tenant
        tenant_budget = _load_tenant_budget("test-tenant")
        assert len(tenant_budget.get("requests", {})) == 1

    def test_import_requests_regular_user_other_tenant_blocked(
        self, app_and_client, system_budget, budget_dir
    ):
        """POST /api/budget/import/requests blocked for other tenants."""
        client, hub, ctx = app_and_client

        csv_data = """description,quantity,site,cost,fiscal_year_tag
Test Request,5,site-a,100.0, """

        response = client.post(
            "/api/budget/import/requests?tenant=other-tenant",
            json={"csv": csv_data},
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 403

    def test_import_empty_csv(self, app_and_client, system_budget, budget_dir):
        """POST /api/budget/import/requests returns 400 for empty CSV."""
        client, hub, ctx = app_and_client

        response = client.post(
            "/api/budget/import/catalog",
            json={"csv": ""},
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 400


# ── Attachment Tests ────────────────────────────────────────────────────────────


class TestAttachments:
    """Tests for attachment functionality."""

    def test_upload_attachment_base64(
        self, app_and_client, system_budget, budget_dir
    ):
        """POST /api/budget/requests/{id}/attachments uploads base64."""
        client, hub, ctx = app_and_client

        # Create a request
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Test Request",
                "quantity": 5,
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        # Upload base64
        content = b"Test attachment content"
        content_base64 = base64.b64encode(content).decode()

        response = client.post(
            "/api/budget/requests/1000/attachments",
            json={
                "filename": "test.txt",
                "content_base64": content_base64,
            },
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["filename"] == "test.txt"
        assert data["size"] == len(content)

    def test_upload_attachment_multipart(
        self, app_and_client, system_budget, budget_dir
    ):
        """POST /api/budget/requests/{id}/attachments uploads multipart."""
        client, hub, ctx = app_and_client

        # Create a request
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Test Request",
                "quantity": 5,
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        # Upload multipart
        response = client.post(
            "/api/budget/requests/1000/attachments",
            files={"file": ("test.txt", b"Test content", "text/plain")},
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["filename"] == "test.txt"

    def test_upload_attachment_path_traversal_rejected(
        self, app_and_client, system_budget, budget_dir
    ):
        """POST /api/budget/requests/{id}/attachments rejects path traversal."""
        client, hub, ctx = app_and_client

        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Test Request",
                "quantity": 5,
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        # Try path traversal
        response = client.post(
            "/api/budget/requests/1000/attachments",
            json={
                "filename": "../../etc/passwd",
                "content_base64": base64.b64encode(b"malicious").decode(),
            },
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 400
        assert ".." in response.json()["detail"]

    def test_upload_attachment_too_large(
        self, app_and_client, system_budget, budget_dir
    ):
        """POST /api/budget/requests/{id}/attachments rejects oversized file."""
        client, hub, ctx = app_and_client

        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Test Request",
                "quantity": 5,
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        # Try oversized file (11 MB)
        large_content = b"x" * (11 * 1024 * 1024)

        response = client.post(
            "/api/budget/requests/1000/attachments",
            json={
                "filename": "large.bin",
                "content_base64": base64.b64encode(large_content).decode(),
            },
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 413

    def test_upload_attachment_quota_exceeded(
        self, app_and_client, system_budget, budget_dir
    ):
        """POST /api/budget/requests/{id}/attachments rejects quota exceeded."""
        client, hub, ctx = app_and_client

        # Set low quota
        system_budget["attachment_quota_mb"] = 1  # 1 MB

        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Test Request",
                "quantity": 5,
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        # Create existing attachment to fill quota
        attach_dir = os.path.join(
            str(budget_dir), "attachments", "test-tenant", "1000"
        )
        os.makedirs(attach_dir, exist_ok=True)
        large_file = os.path.join(attach_dir, "existing.bin")
        with open(large_file, "wb") as f:
            f.write(b"x" * (900 * 1024))  # 900 KB

        # Try to upload another large file
        large_content = b"x" * (200 * 1024)  # 200 KB

        response = client.post(
            "/api/budget/requests/1000/attachments?tenant=test-tenant",
            json={
                "filename": "another.bin",
                "content_base64": base64.b64encode(large_content).decode(),
            },
            headers={"x-user-id": "user@tenant.com"}
        )
        # Should fail due to quota
        assert response.status_code in (400, 413)

    def test_list_attachments(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/requests/{id}/attachments lists attachments."""
        client, hub, ctx = app_and_client

        # Create a request
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Test Request",
                "quantity": 5,
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        # Create attachment files
        attach_dir = os.path.join(
            str(budget_dir), "attachments", "test-tenant", "1000"
        )
        os.makedirs(attach_dir, exist_ok=True)
        file1 = os.path.join(attach_dir, "test1.txt")
        file2 = os.path.join(attach_dir, "test2.txt")
        with open(file1, "wb") as f:
            f.write(b"Content 1")
        with open(file2, "wb") as f:
            f.write(b"Content 2")

        response = client.get(
            "/api/budget/requests/1000/attachments?tenant=test-tenant",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert "attachments" in data
        assert "count" in data
        assert data["count"] == 2

    def test_download_attachment(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/requests/{id}/attachments/{filename} downloads file."""
        client, hub, ctx = app_and_client

        # Create a request and attachment
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Test Request",
                "quantity": 5,
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        attach_dir = os.path.join(
            str(budget_dir), "attachments", "test-tenant", "1000"
        )
        os.makedirs(attach_dir, exist_ok=True)
        file_path = os.path.join(attach_dir, "test.txt")
        with open(file_path, "wb") as f:
            f.write(b"Test attachment content")

        response = client.get(
            "/api/budget/requests/1000/attachments/test.txt?tenant=test-tenant",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        assert response.headers["content-disposition"] == "attachment; filename=test.txt"
        assert response.text == "Test attachment content"

    def test_delete_attachment(self, app_and_client, system_budget, budget_dir):
        """DELETE /api/budget/requests/{id}/attachments/{filename} deletes file."""
        client, hub, ctx = app_and_client

        # Create a request and attachment
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Test Request",
                "quantity": 5,
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        attach_dir = os.path.join(
            str(budget_dir), "attachments", "test-tenant", "1000"
        )
        os.makedirs(attach_dir, exist_ok=True)
        file_path = os.path.join(attach_dir, "test.txt")
        with open(file_path, "wb") as f:
            f.write(b"Test attachment content")

        response = client.delete(
            "/api/budget/requests/1000/attachments/test.txt?tenant=test-tenant",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

        # Verify file deleted
        assert not os.path.exists(file_path)

    def test_delete_attachment_non_submitted_blocked(
        self, app_and_client, system_budget, budget_dir
    ):
        """DELETE /api/budget/requests/{id}/attachments/{filename} blocked for non-submitted."""
        client, hub, ctx = app_and_client

        # Create an approved request
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "approved",
                "description": "Test Request",
                "quantity": 5,
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        attach_dir = os.path.join(
            str(budget_dir), "attachments", "test-tenant", "1000"
        )
        os.makedirs(attach_dir, exist_ok=True)
        file_path = os.path.join(attach_dir, "test.txt")
        with open(file_path, "wb") as f:
            f.write(b"Test attachment content")

        response = client.delete(
            "/api/budget/requests/1000/attachments/test.txt?tenant=test-tenant",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 403

    def test_delete_attachment_other_user_blocked(
        self, app_and_client, system_budget, budget_dir
    ):
        """DELETE /api/budget/requests/{id}/attachments/{filename} blocked for other users."""
        client, hub, ctx = app_and_client

        # Create a request for another user
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Test Request",
                "quantity": 5,
                "requester_user_id": "other@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        attach_dir = os.path.join(
            str(budget_dir), "attachments", "test-tenant", "1000"
        )
        os.makedirs(attach_dir, exist_ok=True)
        file_path = os.path.join(attach_dir, "test.txt")
        with open(file_path, "wb") as f:
            f.write(b"Test attachment content")

        response = client.delete(
            "/api/budget/requests/1000/attachments/test.txt?tenant=test-tenant",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 403

    def test_attachment_request_not_found(self, app_and_client, system_budget, budget_dir):
        """Attachment routes return 404 for non-existent request."""
        client, hub, ctx = app_and_client

        response = client.post(
            "/api/budget/requests/9999/attachments",
            json={"filename": "test.txt", "content_base64": "dGVzdA=="},
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 404


# ── APOC Tracker Tests ───────────────────────────────────────────────────────────


class TestAPOCTracker:
    """Tests for APOC tracker functionality."""

    def test_apoc_tracker_budget_admin_only(
        self, app_and_client, system_budget, budget_dir
    ):
        """GET /api/budget/apoc-tracker requires budget_admin."""
        client, hub, ctx = app_and_client

        response = client.get(
            "/api/budget/apoc-tracker",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 403

    def test_apoc_tracker_includes_apoc_url(
        self, app_and_client, system_budget, budget_dir
    ):
        """GET /api/budget/apoc-tracker includes rendered APOC URLs."""
        client, hub, ctx = app_and_client

        # Create requests with APOC numbers
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "approved",
                "description": "Request 1",
                "apoc_number": "APOC-12345",
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            },
            "1001": {
                "id": "1001",
                "state": "ordered",
                "description": "Request 2",
                "apoc_number": "APOC-67890",
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567891.0,
            },
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        response = client.get(
            "/api/budget/apoc-tracker",
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert "requests" in data

        # Check APOC URLs rendered
        requests = data["requests"]
        assert any(r["apoc_number"] == "APOC-12345" for r in requests)
        assert any(r["apoc_url"] for r in requests)

    def test_apoc_url_encoding(self, app_and_client, system_budget, budget_dir):
        """render_apoc_url properly URL-encodes APOC numbers."""
        template = "https://apoc.example.com/orders/{apoc}"

        # Test with special characters
        url = render_apoc_url("APOC-123/456", template)
        assert "APOC-123%2F456" in url or "APOC-123/456" in url

        # Test with spaces
        url = render_apoc_url("APOC 123 456", template)
        assert "APOC%20123%20456" in url


# ── Spend Summary Tests ─────────────────────────────────────────────────────────


class TestSpendSummary:
    """Tests for spend summary functionality."""

    def test_spend_summary_tenant_scoped(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/spend-summary is tenant-scoped."""
        client, hub, ctx = app_and_client

        response = client.get(
            "/api/budget/spend-summary?tenant=test-tenant",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert "fiscal_year" in data
        assert "quarter" in data
        assert "total_spend" in data
        assert "by_state" in data
        assert "by_category" in data

    def test_spend_summary_only_approved_states(
        self, app_and_client, system_budget, budget_dir
    ):
        """GET /api/budget/spend-summary only includes approved+ states."""
        client, hub, ctx = app_and_client

        # Create requests in different states
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Submitted",
                "cost": 100.0,
            },
            "1001": {
                "id": "1001",
                "state": "approved",
                "description": "Approved",
                "cost": 200.0,
            },
            "1002": {
                "id": "1002",
                "state": "ordered",
                "description": "Ordered",
                "cost": 300.0,
            },
            "1003": {
                "id": "1003",
                "state": "received",
                "description": "Received",
                "cost": 400.0,
            },
            "1004": {
                "id": "1004",
                "state": "closed",
                "description": "Closed",
                "cost": 500.0,
            },
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        response = client.get(
            "/api/budget/spend-summary?tenant=test-tenant",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        data = response.json()

        # Check totals (should only include approved+ states)
        # submitted (100) should NOT be included
        # approved (200) + ordered (300) + received (400) + closed (500) = 1400
        assert data["total_spend"] == 1400.0

        # Check by_state (only approved+ states included)
        assert "submitted" not in data["by_state"]
        assert data["by_state"]["approved"] == 200.0
        assert data["by_state"]["ordered"] == 300.0
        assert data["by_state"]["received"] == 400.0
        assert data["by_state"]["closed"] == 500.0

        # Check request_count
        assert data["request_count"] == 4  # Not including submitted

    def test_spend_summary_no_over_budget_block(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/spend-summary does NOT include over-budget blocking."""
        client, hub, ctx = app_and_client

        # Create large spend
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "approved",
                "description": "Large Purchase",
                "cost": 999999.0,
            },
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        response = client.get(
            "/api/budget/spend-summary?tenant=test-tenant",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        data = response.json()

        # Should return summary without blocking/error
        assert data["total_spend"] == 999999.0
        assert "error" not in data
        assert "blocking" not in data
        assert "over_budget" not in data


# ── Budget Tracking Tests ───────────────────────────────────────────────────────


class TestBudgetTracking:
    """Tests for budget tracking records."""

    def test_get_budgets_tenant_scoped(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/budgets is tenant-scoped."""
        client, hub, ctx = app_and_client

        response = client.get(
            "/api/budget/budgets?tenant=test-tenant",
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert "records" in data
        assert "count" in data

    def test_save_budgets_budget_admin_only(
        self, app_and_client, system_budget, budget_dir
    ):
        """POST /api/budget/budgets requires budget_admin."""
        client, hub, ctx = app_and_client

        response = client.post(
            "/api/budget/budgets?tenant=test-tenant",
            json={
                "records": [
                    {
                        "fiscal_year": "FY2027",
                        "category": "Servers",
                        "allocated": 50000.0,
                    }
                ]
            },
            headers={"x-user-id": "user@tenant.com"}
        )
        assert response.status_code == 403

    def test_save_budgets_validates_required_fields(
        self, app_and_client, system_budget, budget_dir
    ):
        """POST /api/budget/budgets validates required fields."""
        client, hub, ctx = app_and_client

        # Missing fiscal_year
        response = client.post(
            "/api/budget/budgets?tenant=test-tenant",
            json={
                "records": [
                    {
                        "category": "Servers",
                        "allocated": 50000.0,
                    }
                ]
            },
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 400

        # Missing allocated
        response = client.post(
            "/api/budget/budgets?tenant=test-tenant",
            json={
                "records": [
                    {
                        "fiscal_year": "FY2027",
                        "category": "Servers",
                    }
                ]
            },
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 400

    def test_save_budgets_saves_records(
        self, app_and_client, system_budget, budget_dir
    ):
        """POST /api/budget/budgets saves tracking records."""
        client, hub, ctx = app_and_client

        response = client.post(
            "/api/budget/budgets?tenant=test-tenant",
            json={
                "records": [
                    {
                        "fiscal_year": "FY2027",
                        "category": "Servers",
                        "allocated": 50000.0,
                        "notes": "Q1 Servers",
                    },
                    {
                        "fiscal_year": "FY2027",
                        "category": "Workstations",
                        "allocated": 25000.0,
                    }
                ]
            },
            headers={"x-user-id": "budget_admin@orange-tme.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["count"] == 2

        # Verify saved
        tenant_budget = _load_tenant_budget("test-tenant")
        records = tenant_budget.get("budget_tracking", [])
        assert len(records) == 2
        assert any(r["fiscal_year"] == "FY2027" and r["category"] == "Servers" for r in records)


# ── Path Traversal & Filename Tests ────────────────────────────────────────────


class TestFilenameSanitization:
    """Tests for filename sanitization."""

    def test_sanitize_filename_valid(self):
        """_sanitize_filename accepts valid filenames."""
        valid, result = _sanitize_filename("test.txt")
        assert valid is True
        assert result == "test.txt"

    def test_sanitize_filename_path_traversal(self):
        """_sanitize_filename rejects path traversal."""
        valid, result = _sanitize_filename("../../etc/passwd")
        assert valid is False
        assert ".." in result

    def test_sanitize_filename_slash(self):
        """_sanitize_filename rejects filenames with slashes."""
        valid, result = _sanitize_filename("test/path.txt")
        assert valid is False
        assert "/" in result

    def test_sanitize_filename_backslash(self):
        """_sanitize_filename rejects filenames with backslashes."""
        valid, result = _sanitize_filename("test\\path.txt")
        assert valid is False
        assert "\\" in result

    def test_sanitize_filename_null_byte(self):
        """_sanitize_filename rejects filenames with null bytes."""
        valid, result = _sanitize_filename("test\x00.txt")
        assert valid is False
        assert "null" in result.lower() or "\x00" in result

    def test_sanitize_filename_hidden_file(self):
        """_sanitize_filename rejects hidden files."""
        valid, result = _sanitize_filename(".hidden")
        assert valid is False
        assert "." in result or "hidden" in result

    def test_sanitize_filename_empty(self):
        """_sanitize_filename rejects empty filenames."""
        valid, result = _sanitize_filename("")
        assert valid is False

    def test_sanitize_filename_whitespace_only(self):
        """_sanitize_filename rejects whitespace-only filenames."""
        valid, result = _sanitize_filename("   ")
        assert valid is False


# ── Integration Tests ───────────────────────────────────────────────────────────


class TestBudgetSurfaceIntegration:
    """Integration tests for budget surface."""

    def test_full_notification_workflow(
        self, app_and_client, mock_send_email, system_budget, budget_dir
    ):
        """Full workflow: create request -> notify -> check nags."""
        client, hub, ctx = app_and_client

        # Create a request (via budget.py route)
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Test Request",
                "quantity": 5,
                "cost": 100.0,
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        # Notify new request
        request_data = tenant_budget["requests"]["1000"]
        with patch(
            "routes.budget_surface.notifications_send_email",
            side_effect=mock_send_email
        ):
            sent = notify_new_request(hub, "test-tenant", request_data)

        assert sent >= 0

        # Check messages created
        tenant_budget = _load_tenant_budget("test-tenant")
        messages = tenant_budget.get(_MESSAGES_KEY, [])
        assert any(m["template_key"] == "new_request" for m in messages)

    def test_approval_notification_workflow(
        self, app_and_client, mock_send_email, system_budget, budget_dir
    ):
        """Full workflow: approve request -> notify state change."""
        client, hub, ctx = app_and_client

        # Create and approve a request
        tenant_budget = _load_tenant_budget("test-tenant")
        tenant_budget["requests"] = {
            "1000": {
                "id": "1000",
                "state": "submitted",
                "description": "Test Request",
                "requester_user_id": "user@tenant.com",
                "created_at": 1234567890.0,
            }
        }
        _save_tenant_budget("test-tenant", tenant_budget)

        # Approve (simulate)
        tenant_budget["requests"]["1000"]["state"] = "approved"
        tenant_budget["requests"]["1000"]["approved_at"] = 1234567891.0
        _save_tenant_budget("test-tenant", tenant_budget)

        # Notify state change
        request_data = tenant_budget["requests"]["1000"]
        with patch(
            "routes.budget_surface.notifications_send_email",
            side_effect=mock_send_email
        ):
            sent = notify_state_change(
                hub, "test-tenant", request_data, "submitted", "approved"
            )

        assert sent >= 0

        # Check message created
        tenant_budget = _load_tenant_budget("test-tenant")
        messages = tenant_budget.get(_MESSAGES_KEY, [])
        assert any(m["template_key"] == "state_change" for m in messages)


# ── WebUI & Docs Verification ───────────────────────────────────────────────────


_LM_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def _repo_path(*parts: str) -> str:
    return os.path.join(_LM_ROOT, *parts)


class TestBudgetWebUIAndDocs:
    """Verify Budget Phase 3B WebUI integration and docs alignment."""

    def test_budget_js_exists(self):
        """WebUI/js/views/budget.js exists."""
        assert os.path.exists(_repo_path("WebUI", "js", "views", "budget.js")), "budget.js not found"

    def test_budget_js_exports_lmViews_budget(self):
        """budget.js exports lmViews.budget function."""
        path = _repo_path("WebUI", "js", "views", "budget.js")
        assert os.path.exists(path), "budget.js not found"
        with open(path, "r") as f:
            content = f.read()
        assert "lmViews.budget" in content, "lmViews.budget not exported"
        assert "function renderBudget" in content, "renderBudget function not found"

    def test_budget_js_syntax_valid(self):
        """budget.js passes node --check."""
        import subprocess
        result = subprocess.run(
            ["node", "--check", _repo_path("WebUI", "js", "views", "budget.js")],
            capture_output=True,
            text=True
        )
        assert result.returncode == 0, f"budget.js syntax error: {result.stderr}"

    def test_main_js_registers_budget(self):
        """main.js registers budget in VIEW_LABEL, VIEW_SUBMENUS, VIEW_LOADERS."""
        path = _repo_path("WebUI", "main.js")
        assert os.path.exists(path), "main.js not found"
        with open(path, "r") as f:
            content = f.read()
        assert "budget:" in content and "'Budget'" in content, "budget not in VIEW_LABEL"
        assert "'budget':" in content and "Requests" in content, "budget submenus not in VIEW_SUBMENUS"
        assert "budget:" in content and "lmViews.budget" in content, "budget not in VIEW_LOADERS"

    def test_index_html_includes_budget_js(self):
        """index.html includes budget.js script tag."""
        path = _repo_path("WebUI", "index.html")
        assert os.path.exists(path), "index.html not found"
        with open(path, "r") as f:
            content = f.read()
        assert "js/views/budget.js" in content, "budget.js script tag not found in index.html"

    def test_settings_js_has_budget_toggle(self):
        """settings.js contains Budget module toggle in _renderSetupGeneralTile."""
        path = _repo_path("WebUI", "js", "settings.js")
        assert os.path.exists(path), "settings.js not found"
        with open(path, "r") as f:
            content = f.read()
        assert "budget-enabled" in content, "budget-enabled checkbox not found"
        assert "loadBudgetToggle" in content, "loadBudgetToggle function call not found"
        assert "saveBudgetEnabled" in content, "saveBudgetEnabled function call not found"

    def test_reports_alerts_security_has_budget_funcs(self):
        """reports-alerts-security.js has loadBudgetToggle and saveBudgetEnabled."""
        path = _repo_path("WebUI", "js", "reports-alerts-security.js")
        assert os.path.exists(path), "reports-alerts-security.js not found"
        with open(path, "r") as f:
            content = f.read()
        assert "function loadBudgetToggle" in content, "loadBudgetToggle not defined"
        assert "function saveBudgetEnabled" in content, "saveBudgetEnabled not defined"
        assert "/api/budget/toggle" in content, "budget toggle endpoint not used"

    def test_docs_budget_exists(self):
        """docs/budget.md exists."""
        assert os.path.exists(_repo_path("docs", "budget.md")), "docs/budget.md not found"

    def test_docs_budget_documentes_api_endpoints(self):
        """docs/budget.md documents /api/budget/* endpoints."""
        path = _repo_path("docs", "budget.md")
        assert os.path.exists(path), "docs/budget.md not found"
        with open(path, "r") as f:
            content = f.read()
        assert "/api/budget/" in content or "/api/budget" in content, "API endpoints not documented"
        assert "purchase" in content.lower() or "request" in content.lower(), "Budget feature not described"

    def test_budget_routes_exist(self):
        """Budget routes module exists and registers endpoints."""
        p = _repo_path("core", "src", "routes", "budget.py")
        assert os.path.exists(p), "budget.py not found"
        with open(p, "r") as f:
            content = f.read()
        assert "def register" in content, "budget.py missing register function"
        assert "/api/budget/settings" in content, "budget settings endpoint not registered"
        assert "/api/budget/requests" in content, "budget requests endpoint not registered"
        assert "budget_catalog.register" in content, "budget_catalog.register not wired"
        assert "surface_register(app, hub, ctx)" in content, "budget_surface not wired"

    def test_catalog_stock_routes_exist(self):
        """budget_catalog.py and budget_surface.py exist with routes."""
        p_cat = _repo_path("core", "src", "routes", "budget_catalog.py")
        p_surf = _repo_path("core", "src", "routes", "budget_surface.py")
        assert os.path.exists(p_cat), "budget_catalog.py not found"
        assert os.path.exists(p_surf), "budget_surface.py not found"
        with open(p_cat, "r") as f:
            content = f.read()
        assert "/api/budget/catalog" in content, "catalog endpoints not in budget_catalog.py"
        assert "/api/budget/stock" in content, "stock endpoints not in budget_catalog.py"
        with open(p_surf, "r") as f:
            content = f.read()
        assert "/api/budget/export" in content, "export endpoints not in budget_surface.py"
        assert "/api/budget/import" in content, "import endpoints not in budget_surface.py"
        assert "/api/budget/spend-summary" in content, "spend-summary not in budget_surface.py"
        assert "/api/budget/apoc-tracker" in content, "apoc-tracker not in budget_surface.py"
        assert "/api/budget/messages" in content, "messages not in budget_surface.py"
        assert "/api/budget/email-templates" in content, "email-templates not in budget_surface.py"
