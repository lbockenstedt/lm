"""Click the real next-release Compliance tab without calling any vendor API."""
from test_webui_browser_smoke import APP_READY, hub_url_and_session, sync_api  # noqa: F401


def test_protected_credentials_named_confirmation_and_flag_icon(hub_url_and_session):
    """Protection saves, exact named consent and icon 128 work in the actual router."""
    base, token = hub_url_and_session
    data = {"instances": [{"id": "workspace", "name": "Workspace", "vault_name": "identity",
        "protected": [], "history": [], "fetched_at": None, "cached": False,
        "error": "", "deletion_blocked": False, "credentials": [
            {"id": "automation", "name": "LM automation", "status": "linked", "can_delete": False},
            {"id": "important", "name": "Important integration", "status": "available", "can_delete": True},
            {"id": "retired", "name": "Retired integration", "status": "available", "can_delete": True}]}]}
    writes = []
    reads = 0

    def respond(route):
        """Intercept the complete hub credential API subtree; no live delete is possible."""
        nonlocal reads
        if route.request.method == "GET":
            reads += 1
            if reads == 1:
                route.fulfill(status=503, json={"detail": "Cache temporarily unavailable"})
                return
        if route.request.method == "POST":
            body = route.request.post_data_json
            operation = route.request.url.rsplit("/", 1)[-1]
            writes.append((operation, body))
            instance = data["instances"][0]
            if operation == "protection":
                instance["protected"] = [k for k in instance["credentials"] if k["id"] in body["protected_ids"]]
                for key in instance["credentials"]:
                    if key["id"] in body["protected_ids"]:
                        key.update(status="protected", can_delete=False)
            elif operation == "delete":
                instance["history"].append({"id": body["credential_id"], "name": body["credential_name"],
                                            "at": 1, "outcome": "pending", "actor": "Tenant administrator"})
                for key in instance["credentials"]:
                    if key["id"] == body["credential_id"]:
                        key.update(status="pending", can_delete=False)
        route.fulfill(json=data)

    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/tenant/compliance/credentials**", respond)
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.wait_for_function("typeof lmViews.complianceCredentials === 'function'")
            page.evaluate("""() => {
                currentTenant = 't1'; currentUser = {permissions: {role: 'tenant_admin'}};
                _rebuildMainNav([], []);
                setView('compliance'); setSubView('API Credentials');
            }""")
            assert page.locator("#nav-compliance svg[data-icon='128']").count() == 1
            root = page.locator("#compliance-content")
            root.get_by_text("Cache temporarily unavailable", exact=True).wait_for()
            root.get_by_role("button", name="Retry cached report", exact=True).click()
            root.get_by_label("Important integration", exact=True).check()
            assert root.get_by_text("Cache temporarily unavailable", exact=True).count() == 0
            assert root.get_by_role("button", name="Inventory now", exact=True).is_disabled()
            root.get_by_role("button", name="Save protections", exact=True).click()
            page.wait_for_function("document.querySelector('#compliance-content [name=credential]').options.length === 2")
            root.locator("select[name=credential]").select_option("retired")
            delete = root.get_by_role("button", name="Delete named credential", exact=True)
            assert delete.is_disabled()
            root.get_by_label("I confirm deleting Retired integration", exact=False).check()
            delete.click()
            root.get_by_role("cell", name="pending", exact=True).first.wait_for()
            assert writes == [
                ("protection", {"tenant": "t1", "instance_id": "workspace", "protected_ids": ["important"]}),
                ("delete", {"tenant": "t1", "instance_id": "workspace", "credential_id": "retired",
                            "credential_name": "Retired integration", "confirm_integration_impact": True})]
            assert not errors
        finally:
            browser.close()


def test_inventory_provider_denial_is_visible_to_tenant_admin(hub_url_and_session):
    """A denied inventory displays the provider-specific guidance, not a generic server error."""
    base, token = hub_url_and_session
    data = {"instances": [{"id": "workspace", "name": "Workspace", "vault_name": "identity",
        "protected": [], "history": [], "fetched_at": None, "cached": False,
        "error": "", "deletion_blocked": True, "credentials": []}]}
    message = ("GreenLake denied credential inventory (HTTP 403). Check the API client's "
               "GreenLake Cloud Platform Workspace / View permission and workspace scope.")

    def respond(route):
        """Return synthetic cache and a sanitized provider denial."""
        if route.request.method == "POST":
            route.fulfill(status=403, json={"detail": message})
        else:
            route.fulfill(json=data)

    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            page.route("**/tenant/compliance/credentials**", respond)
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("""() => {
                currentTenant = 't1'; currentUser = {permissions: {role: 'tenant_admin'}};
                _rebuildMainNav([], []);
                setView('compliance'); setSubView('API Credentials');
            }""")
            root = page.locator("#compliance-content")
            root.get_by_role("button", name="Inventory now").click()
            root.get_by_text(message, exact=True).wait_for()
        finally:
            browser.close()
