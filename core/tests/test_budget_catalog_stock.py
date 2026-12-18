"""Integration tests for budget catalog and stock module.

Uses a real FastAPI TestClient to verify:
- Catalog CRUD via /api/budget/catalog works when ONLY budget_register(app, hub, ctx) is called
- Stock routes work correctly
- Receipt adds stock for stock_item=True catalog requests
- Close captures catalog snapshot
- Settings include inventory_cadence_days
"""
import copy
import json
import os
import sys
import tempfile
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from types import SimpleNamespace

# Add the src directory to the path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from api import FastAPI
from routes.budget import register as budget_register
from routes.budget_catalog import register as catalog_register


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
    """Create a system budget file with catalog."""
    budget_path = budget_dir / "system.json"
    default = {
        "apoc_url_template": "https://apoc.example.com/orders/{apoc}",
        "fiscal_year_start_month": 11,
        "module_enabled": True,
        "auto_close_period_days": 90,
        "inventory_cadence_days": 90,
        "_initialized": True,
        "next_request_id": 1000,
        "catalog": {},
        "stock": {},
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
        "_initialized": True,
    }
    with open(budget_path, "w") as f:
        json.dump(default, f)
    return default


@pytest.fixture
def app_and_client(budget_dir, system_budget, tenant_budget):
    """Create a FastAPI app with budget routes registered and a TestClient."""
    # Create FastAPI app
    app = FastAPI()

    # Create mock hub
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
            },
        },
        "permission_groups": {},
    }

    # Create mock session user function - returns {"user": user} as expected by budget.py
    def session_user(request):
        user_id = request.headers.get("x-user-id", "user@tenant.com")
        users = {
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
            },
            "user@tenant.com": {
                "user_id": "user@tenant.com",
                "permissions": {},
                "tenants": ["default", "test-tenant"],
                "groups": [],
            },
        }
        user = users.get(user_id, {"user_id": user_id, "permissions": {}, "tenants": [], "groups": []})
        return {"user": user}

    # Create context
    ctx = SimpleNamespace(
        _session_user=session_user,
        _is_admin=lambda sess: bool((sess or {}).get("user", {}).get("permissions", {}).get("admin")),
    )

    # Track budget modifications in-place so system_budget and client._saved_system_budget stay live
    def mock_load_system_budget():
        return copy.deepcopy(system_budget)

    def mock_save_system_budget(data):
        system_budget.clear()
        system_budget.update(copy.deepcopy(data))

    def mock_load_tenant_budget(tenant_id):
        return copy.deepcopy(tenant_budget)

    def mock_save_tenant_budget(tenant_id, data):
        tenant_budget.clear()
        tenant_budget.update(copy.deepcopy(data))

    with (
        patch("routes.budget._BUDGET_DATA_DIR", str(budget_dir)),
        patch("routes.budget._load_system_budget", side_effect=mock_load_system_budget),
        patch("routes.budget._save_system_budget", side_effect=mock_save_system_budget),
        patch("routes.budget._load_tenant_budget", side_effect=mock_load_tenant_budget),
        patch("routes.budget._save_tenant_budget", side_effect=mock_save_tenant_budget),
        patch("routes.budget_catalog._load_system_budget", side_effect=mock_load_system_budget),
        patch("routes.budget_catalog._save_system_budget", side_effect=mock_save_system_budget),
        patch("routes.budget_catalog._load_tenant_budget", side_effect=mock_load_tenant_budget),
        patch("routes.budget_catalog._save_tenant_budget", side_effect=mock_save_tenant_budget),
    ):
        budget_register(app, hub, ctx)
        client = TestClient(app)
        client._saved_system_budget = system_budget
        client._saved_tenant_budget = tenant_budget
        yield client, hub, ctx


# ── Catalog Route Tests ─────────────────────────────────────────────────────────


class TestCatalogRoutes:
    """Tests for catalog routes via TestClient."""

    def test_catalog_list_empty(self, app_and_client, system_budget):
        """GET /api/budget/catalog returns empty catalog."""
        client, hub, ctx = app_and_client

        response = client.get("/api/budget/catalog",
                             headers={"x-user-id": "user@tenant.com"})
        assert response.status_code == 200
        data = response.json()
        assert "catalog" in data
        assert "count" in data
        assert data["count"] == 0

    def test_catalog_create_budget_admin(self, app_and_client, budget_dir):
        """POST /api/budget/catalog works for budget_admin."""
        client, hub, ctx = app_and_client

        # Create a catalog item
        catalog_item = {
            "id": "cat-server-001",
            "name": "Dell PowerEdge R740",
            "description": "1U Rack Server",
            "category": "Servers",
            "unit_cost": 4500.00,
            "stock_item": True,
        }

        response = client.post("/api/budget/catalog",
                              json=catalog_item,
                              headers={"x-user-id": "budget_admin@orange-tme.com"})
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["item"]["id"] == "cat-server-001"
        assert data["item"]["name"] == "Dell PowerEdge R740"

        # Verify the catalog was saved
        assert "cat-server-001" in client._saved_system_budget["catalog"]

    def test_catalog_create_regular_user_blocked(self, app_and_client, system_budget):
        """POST /api/budget/catalog returns 403 for regular users."""
        client, hub, ctx = app_and_client

        catalog_item = {
            "id": "cat-server-002",
            "name": "Test Item",
            "stock_item": True,
        }

        response = client.post("/api/budget/catalog",
                              json=catalog_item,
                              headers={"x-user-id": "user@tenant.com"})
        assert response.status_code == 403

    def test_catalog_get_item(self, app_and_client, system_budget, budget_dir):
        """GET /api/budget/catalog/{item_id} returns the item."""
        client, hub, ctx = app_and_client

        # First create the item
        catalog_item = {
            "id": "cat-server-003",
            "name": "HP ProLiant DL380",
            "stock_item": True,
        }

        client.post("/api/budget/catalog",
                   json=catalog_item,
                   headers={"x-user-id": "budget_admin@orange-tme.com"})

        # Now get it
        response = client.get("/api/budget/catalog/cat-server-003",
                             headers={"x-user-id": "user@tenant.com"})
        assert response.status_code == 200
        data = response.json()
        assert data["id"] == "cat-server-003"
        assert data["name"] == "HP ProLiant DL380"


# ── Stock Route Tests ───────────────────────────────────────────────────────────


class TestStockRoutes:
    """Tests for stock routes via TestClient."""

    def test_stock_list_empty(self, app_and_client, system_budget):
        """GET /api/budget/stock returns empty stock."""
        client, hub, ctx = app_and_client

        response = client.get("/api/budget/stock",
                             headers={"x-user-id": "user@tenant.com"})
        assert response.status_code == 200
        data = response.json()
        assert "stock" in data
        assert "count" in data
        assert data["count"] == 0

    def test_stock_correct_budget_admin(self, app_and_client, budget_dir):
        """POST /api/budget/stock/correct works for budget_admin."""
        client, hub, ctx = app_and_client

        # Correct stock
        correction = {
            "item_id": "cat-server-001",
            "location": "site-a",
            "quantity": 50,
        }

        response = client.post("/api/budget/stock/correct",
                              json=correction,
                              headers={"x-user-id": "budget_admin@orange-tme.com"})
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["entry"]["quantity"] == 50

        # Verify stock was saved
        stock_key = "cat-server-001::site-a"
        assert stock_key in client._saved_system_budget["stock"]
        assert client._saved_system_budget["stock"][stock_key]["quantity"] == 50


# ── Integration Tests ───────────────────────────────────────────────────────────


class TestBudgetCatalogIntegration:
    """Integration tests for budget + catalog workflow."""

    def test_full_catalog_request_workflow(self, app_and_client, system_budget, budget_dir):
        """Full workflow: create catalog item -> create request with catalog_item_id
        -> approve -> order -> receive (adds stock) -> close (captures snapshot).
        """
        client, hub, ctx = app_and_client

        # Step 1: Create catalog item
        catalog_item = {
            "id": "cat-server-004",
            "name": "Cisco Catalyst Switch",
            "category": "Network",
            "unit_cost": 2500.00,
            "stock_item": True,
        }
        response = client.post("/api/budget/catalog",
                              json=catalog_item,
                              headers={"x-user-id": "budget_admin@orange-tme.com"})
        assert response.status_code == 200

        # Step 2: Create request with catalog_item_id (auto-computes cost)
        request_data = {
            "description": "Network switch purchase",
            "quantity": 10,
            "site": "site-a",
            "catalog_item_id": "cat-server-004",
        }
        response = client.post("/api/budget/requests",
                              json=request_data,
                              headers={"x-user-id": "user@tenant.com"})
        assert response.status_code == 200
        req_data = response.json()
        request_id = req_data["request_id"]
        assert req_data["request"]["state"] == "submitted"
        # Cost should be auto-computed: 10 * 2500.00 = 25000.00
        assert req_data["request"]["cost"] == 25000.00

        # Step 3: Approve request
        response = client.post(f"/api/budget/requests/{request_id}/approve",
                              json={"apoc_number": "APOC-12345"},
                              headers={"x-user-id": "budget_admin@orange-tme.com"})
        assert response.status_code == 200
        assert response.json()["request"]["state"] == "approved"

        # Step 4: Order request
        response = client.post(f"/api/budget/requests/{request_id}/order",
                              headers={"x-user-id": "budget_admin@orange-tme.com"})
        assert response.status_code == 200
        assert response.json()["request"]["state"] == "ordered"

        # Step 5: Receive request (adds stock)
        receive_data = {
            "receiver_user_id": "user@tenant.com",
            "location": "site-a",
        }
        response = client.post(f"/api/budget/requests/{request_id}/receive",
                              json=receive_data,
                              headers={"x-user-id": "user@tenant.com"})
        assert response.status_code == 200
        assert response.json()["request"]["state"] == "received"

        # Verify stock was updated
        stock_key = "cat-server-004::site-a"
        assert stock_key in system_budget["stock"]
        assert system_budget["stock"][stock_key]["quantity"] == 10

        # Step 6: Close request (captures catalog snapshot)
        response = client.post(f"/api/budget/requests/{request_id}/close",
                              headers={"x-user-id": "budget_admin@orange-tme.com"})
        assert response.status_code == 200
        assert response.json()["request"]["state"] == "closed"
        assert "_catalog_snapshot" in response.json()["request"]
        assert response.json()["request"]["_catalog_snapshot"]["id"] == "cat-server-004"

    def test_settings_include_inventory_cadence_days(self, app_and_client, system_budget):
        """GET /api/budget/settings returns inventory_cadence_days."""
        client, hub, ctx = app_and_client

        response = client.get("/api/budget/settings",
                             headers={"x-user-id": "budget_admin@orange-tme.com"})
        assert response.status_code == 200
        data = response.json()
        assert "inventory_cadence_days" in data
        assert data["inventory_cadence_days"] == 90

    def test_settings_update_inventory_cadence_days(self, app_and_client, system_budget):
        """POST /api/budget/settings can update inventory_cadence_days."""
        client, hub, ctx = app_and_client

        response = client.post("/api/budget/settings",
                              json={"inventory_cadence_days": 120},
                              headers={"x-user-id": "admin@orange-tme.com"})
        assert response.status_code == 200
        assert response.json()["settings"]["inventory_cadence_days"] == 120

        # Verify it was saved
        assert system_budget["inventory_cadence_days"] == 120

    def test_receive_stock_item_true_adds_quantity(self, app_and_client, system_budget,
                                                    budget_dir):
        """POST /api/budget/requests/{id}/receive with stock_item=True adds quantity."""
        client, hub, ctx = app_and_client

        # Create a stock_item catalog item
        catalog_item = {
            "id": "cat-server-005",
            "name": "Dell Server 2",
            "unit_cost": 3000.00,
            "stock_item": True,
        }
        client.post("/api/budget/catalog",
                   json=catalog_item,
                   headers={"x-user-id": "budget_admin@orange-tme.com"})

        # Create and approve request
        response = client.post("/api/budget/requests",
                              json={"description": "Server", "quantity": 5,
                                   "catalog_item_id": "cat-server-005"},
                              headers={"x-user-id": "user@tenant.com"})
        request_id = response.json()["request_id"]

        client.post(f"/api/budget/requests/{request_id}/approve",
                   json={"apoc_number": "APOC-12346"},
                   headers={"x-user-id": "budget_admin@orange-tme.com"})
        client.post(f"/api/budget/requests/{request_id}/order",
                   headers={"x-user-id": "budget_admin@orange-tme.com"})

        # Receive with location
        receive_data = {"receiver_user_id": "user@tenant.com", "location": "site-b"}
        response = client.post(f"/api/budget/requests/{request_id}/receive",
                              json=receive_data,
                              headers={"x-user-id": "user@tenant.com"})
        assert response.status_code == 200

        # Verify stock was incremented
        stock_key = "cat-server-005::site-b"
        assert system_budget["stock"][stock_key]["quantity"] == 5

    def test_receive_stock_item_false_does_not_add_quantity(self, app_and_client,
                                                              system_budget, budget_dir):
        """POST /api/budget/requests/{id}/receive with stock_item=False does NOT add."""
        client, hub, ctx = app_and_client

        # Create a non-stock catalog item
        catalog_item = {
            "id": "cat-service-001",
            "name": "Consulting Hours",
            "stock_item": False,
        }
        client.post("/api/budget/catalog",
                   json=catalog_item,
                   headers={"x-user-id": "budget_admin@orange-tme.com"})

        # Create and approve request
        response = client.post("/api/budget/requests",
                              json={"description": "Consulting", "quantity": 10,
                                   "catalog_item_id": "cat-service-001"},
                              headers={"x-user-id": "user@tenant.com"})
        request_id = response.json()["request_id"]

        client.post(f"/api/budget/requests/{request_id}/approve",
                   json={"apoc_number": "APOC-12347"},
                   headers={"x-user-id": "budget_admin@orange-tme.com"})
        client.post(f"/api/budget/requests/{request_id}/order",
                   headers={"x-user-id": "budget_admin@orange-tme.com"})

        # Receive - should NOT add to stock
        receive_data = {"receiver_user_id": "user@tenant.com", "location": "site-c"}
        response = client.post(f"/api/budget/requests/{request_id}/receive",
                              json=receive_data,
                              headers={"x-user-id": "user@tenant.com"})
        assert response.status_code == 200

        # Verify stock was NOT created
        stock_key = "cat-service-001::site-c"
        assert stock_key not in system_budget["stock"]


# ── Close Request Snapshot Tests ───────────────────────────────────────────────


class TestCloseRequestSnapshot:
    """Tests for close request catalog snapshot."""

    def test_close_captures_catalog_snapshot(self, app_and_client, system_budget, budget_dir):
        """POST /api/budget/requests/{id}/close captures catalog snapshot."""
        client, hub, ctx = app_and_client

        # Create catalog item
        catalog_item = {
            "id": "cat-server-006",
            "name": "HP Server",
            "unit_cost": 4000.00,
            "stock_item": True,
        }
        client.post("/api/budget/catalog",
                   json=catalog_item,
                   headers={"x-user-id": "budget_admin@orange-tme.com"})

        # Create, approve, order, receive request
        response = client.post("/api/budget/requests",
                              json={"description": "Server", "quantity": 3,
                                   "catalog_item_id": "cat-server-006"},
                              headers={"x-user-id": "user@tenant.com"})
        request_id = response.json()["request_id"]

        client.post(f"/api/budget/requests/{request_id}/approve",
                   json={"apoc_number": "APOC-12348"},
                   headers={"x-user-id": "budget_admin@orange-tme.com"})
        client.post(f"/api/budget/requests/{request_id}/order",
                   headers={"x-user-id": "budget_admin@orange-tme.com"})
        receive_data = {"receiver_user_id": "user@tenant.com", "location": "site-d"}
        client.post(f"/api/budget/requests/{request_id}/receive",
                   json=receive_data,
                   headers={"x-user-id": "user@tenant.com"})

        # Close request
        response = client.post(f"/api/budget/requests/{request_id}/close",
                              headers={"x-user-id": "budget_admin@orange-tme.com"})
        assert response.status_code == 200
        assert "_catalog_snapshot" in response.json()["request"]
        assert response.json()["request"]["_catalog_snapshot"]["name"] == "HP Server"
        assert response.json()["request"]["_catalog_snapshot"]["unit_cost"] == 4000.00


# ── Settings Route Tests ────────────────────────────────────────────────────────


class TestSettingsRoutes:
    """Tests for settings routes."""

    def test_settings_get_inventory_cadence(self, app_and_client, system_budget):
        """GET /api/budget/settings returns inventory_cadence_days."""
        client, hub, ctx = app_and_client

        response = client.get("/api/budget/settings",
                             headers={"x-user-id": "budget_admin@orange-tme.com"})
        assert response.status_code == 200
        data = response.json()
        assert data["inventory_cadence_days"] == 90

    def test_settings_update_inventory_cadence(self, app_and_client, system_budget):
        """POST /api/budget/settings updates inventory_cadence_days."""
        client, hub, ctx = app_and_client

        response = client.post("/api/budget/settings",
                              json={"inventory_cadence_days": 60},
                              headers={"x-user-id": "admin@orange-tme.com"})
        assert response.status_code == 200
        assert response.json()["settings"]["inventory_cadence_days"] == 60
        assert system_budget["inventory_cadence_days"] == 60

    def test_settings_validate_inventory_cadence_minimum(self, app_and_client):
        """POST /api/budget/settings validates inventory_cadence_days >= 1."""
        client, hub, ctx = app_and_client

        response = client.post("/api/budget/settings",
                              json={"inventory_cadence_days": 0},
                              headers={"x-user-id": "admin@orange-tme.com"})
        assert response.status_code == 400

        response = client.post("/api/budget/settings",
                              json={"inventory_cadence_days": -1},
                              headers={"x-user-id": "admin@orange-tme.com"})
        assert response.status_code == 400
