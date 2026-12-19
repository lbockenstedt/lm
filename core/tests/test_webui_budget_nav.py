"""Regression: the opt-in Budget nav item follows the module_enabled flag.

Loads the real WebUI as an admin, with the real setView and permission gates.
Only /api/budget/settings is answered (from a mutable flag); the Budget view
loader is stubbed so the test checks navigation, not the Budget page itself.
No vendor systems are contacted.
"""
import os

import pytest
from routes import budget

from test_webui_browser_smoke import APP_READY, hub_url_and_session, sync_api  # noqa: F401


def _serve_budget_settings(page, enabled):
    """Use the real disabled-response contract, distinct from an authorization rejection."""
    page.route("**/api/budget/settings",
               lambda route: route.fulfill(
                   status=403 if enabled.get("forbidden") or not enabled["value"] else 200,
                   json={"detail": "Not authorized"} if enabled.get("forbidden") else
                   {"module_enabled": True} if enabled["value"] else
                   {"detail": "Budget module is currently disabled", "module_disabled": True}))


def test_budget_nav_follows_opt_in_flag(hub_url_and_session, monkeypatch):
    """Nav item appears only while enabled; clicking opens Budget; disabling leaves it for the dashboard."""
    base, token = hub_url_and_session
    monkeypatch.setattr(budget, "_load_system_budget", lambda: {"module_enabled": False})
    enabled = {"value": False}
    with sync_api.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as e:  # noqa: BLE001
            if os.environ.get("CI"):
                raise
            pytest.skip(f"Chromium not installed (python -m playwright install chromium): {e}")
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            # Certify the real hub response before the page's controlled flag transitions.
            disabled = context.request.get(base + "/api/budget/settings")
            assert disabled.status == 403
            assert disabled.json()["module_disabled"] is True
            page = context.new_page()
            _serve_budget_settings(page, enabled)
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            # Isolate nav behaviour from the Budget page's backend rendering.
            page.evaluate("VIEW_LOADERS.budget = () => {}")
            # The status poll that normally stores the nav args cannot run on the fake hub;
            # seed them so a flag change rebuilds the nav, as it does in production.
            page.evaluate("window.__lmNavArgs = [[], []]")

            page.evaluate("_refreshBudgetFlag(true)")
            assert page.locator("#nav-budget").count() == 0

            enabled["value"] = True
            page.evaluate("_refreshBudgetFlag(true)")
            page.locator("#nav-budget").wait_for(state="visible")
            page.locator("#nav-budget").click()
            page.wait_for_function("currentView === 'budget'")
            assert page.evaluate("currentView") == "budget"

            enabled["forbidden"] = True
            page.evaluate("_refreshBudgetFlag(true)")
            assert page.locator("#nav-budget").count() == 1
            assert page.evaluate("currentView") == "budget"
            enabled["forbidden"] = False
            enabled["value"] = False
            page.evaluate("_refreshBudgetFlag(true)")
            page.wait_for_function("currentView === 'dashboard'")
            assert page.locator("#nav-budget").count() == 0
            assert page.evaluate("currentView") == "dashboard"
        finally:
            browser.close()
