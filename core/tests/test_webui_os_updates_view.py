"""OS Updates page in headless Chromium against the real app, with
/api/os-updates mocked: the node list survives its 5-second poll (open package
list stays open, picked package stays picked), the CVE lookup renders hostile
data as text, and the list is a drill-down: nothing is listed until a tenant or
a state is picked. Guards the React-lite migration of this pilot view
(docs/webui-react-lite-plan.md)."""
import json
import os
import re
import time

import pytest

from test_webui_browser_smoke import APP_READY, hub_url_and_session  # noqa: F401 (fixture)

if os.environ.get("CI"):
    from playwright import sync_api
else:
    sync_api = pytest.importorskip("playwright.sync_api")

EVIL = "<img src=x onerror=window.__pwned=1>"

NODES = {
    "totals": {"with_updates": 1, "packages": 2},
    "checked_at": 1700000000,
    "nodes": [{
        "kind": "agent", "id": "a1", "label": "web-01", "eligible": True, "count": 2,
        "features": ["packages", "reboot"], "checked": True,
        "packages": [
            {"package": "php8.2", "current": "1", "candidate": "2", "security": True},
            {"package": "curl", "current": "1", "candidate": "2"},
        ],
    }],
}

# Hostile text in every field the CVE panel shows.
CVES = {
    "feeds": {"bookworm": {"fetched_at": 1700000000, "error": EVIL}}, "query": "php", "kind": "package",
    "affected_nodes": 1, "checked_nodes": 1,
    "results": [{"cve": "CVE-2026-1", "urgency": EVIL, "description": EVIL, "affected": [
        {"node": "agent:a1", "label": "web-01", "release": EVIL, "package": EVIL,
         "version": EVIL, "binaries": ["php8.2"], "update_pending": True}],
        "patched": [{"node": "agent:b", "label": EVIL, "release": "bookworm", "package": "php8.2",
                     "version": "2", "binaries": ["php8.2"]}]}],
    "unknown": [{"label": EVIL, "reason": EVIL}],
}
FLEET = [{"cve": "CVE-2026-1", "nodes": 1, "urgency": "high", "description": EVIL}]


def test_cluster_reboot_is_disabled_without_readiness_evidence(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    data = {
        "totals": {"with_updates": 0, "packages": 0},
        "nodes": [{"kind": "agent", "id": "pve1", "label": "pve1", "eligible": True,
                   "checked": True, "count": 0, "reboot_required": True,
                   "features": ["reboot", "maintenance"],
                   "pve_cluster": {"name": "lab", "node": "pve1", "nodes": 2}}],
    }
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/check", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            row = page.locator("#osu-node-agent\\:pve1")
            row.wait_for()
            assert row.get_by_text(re.compile("unknown", re.I)).count() > 0
            tip = row.get_by_text("Readiness unknown", exact=True).get_attribute("title")
            assert "LM-coordinated operations only; external actions cannot be prevented." in tip
            assert row.get_by_role("button", name=re.compile("reboot", re.I)).is_disabled()
            data["nodes"][0]["reboot_readiness"] = {
                "state": "ready", "checked_at": time.time() - 2, "expires_at": time.time() + 60,
            }
            data["nodes"][0]["maintenance_status"] = {"status": "SUCCESS", "maintenance": True}
            page.get_by_role("button", name="Check for updates").click()
            row.get_by_text("Ready", exact=True).wait_for()
            assert row.get_by_role("button", name=re.compile("reboot", re.I)).is_enabled()
            # Readiness lost while the confirm dialog is open: nothing is sent.
            posts = []
            page.route("**/api/os-updates/reboot", lambda r: (posts.append(1), r.fulfill(
                content_type="application/json", body="{}")))
            page.evaluate("""() => {
                const now = Date.now;
                window.confirm = () => { Date.now = () => now() + 3600000; return true; };
                window._restoreNow = () => { Date.now = now; };
            }""")
            row.get_by_role("button", name=re.compile("reboot", re.I)).click()
            page.get_by_text("Reboot readiness is no longer verified.").first.wait_for()
            page.evaluate("window._restoreNow()")
            assert not posts
            data["nodes"][0]["unreachable"] = True
            page.get_by_role("button", name="Check for updates").click()
            row.get_by_text("Readiness unknown", exact=True).wait_for()
            assert row.get_by_role("button", name=re.compile("reboot", re.I)).is_disabled()
            data["nodes"][0]["unreachable"] = False
            data["nodes"][0]["reboot_readiness"].update(state="not_ready", reason=EVIL)
            data["nodes"][0]["evacuation_observation"] = {
                "state": "observed", "expires_at": time.time() + 60,
                "running_guest_count": 1, "observed_migration_count": 2,
                "drain_failure_detail": {"state": "failed", "code": "inventory_config_unreadable",
                                         "guest_kind": "qemu", "owner_scope": "remote"},
            }
            page.get_by_role("button", name="Check for updates").click()
            badge = row.get_by_text("Not ready", exact=True)
            badge.wait_for()
            assert EVIL in badge.get_attribute("title") and row.locator("img").count() == 0
            assert row.get_by_text(EVIL, exact=True).is_visible()
            assert "Evacuation movement and completion unknown" in badge.get_attribute("title")
            assert "Previous drain could not read a guest configuration" in badge.get_attribute("title")
            button = row.get_by_role("button", name=re.compile("reboot", re.I))
            assert button.is_disabled() and button.get_attribute("title") == EVIL
            data["nodes"][0]["reboot_readiness"].update(state="ready", expires_at=time.time() - 1)
            page.get_by_role("button", name="Check for updates").click()
            row.get_by_text("Readiness unknown", exact=True).wait_for()
            assert row.get_by_text("Readiness evidence is missing or stale.", exact=True).is_visible()
            assert row.get_by_role("button", name=re.compile("reboot", re.I)).is_disabled()
            data["run"] = {"status": "running", "items": [], "done": 0, "total": 1}
            page.get_by_role("button", name="Check for updates").click()
            row.get_by_text("Not ready", exact=True).wait_for()
            assert row.get_by_role("button", name=re.compile("reboot", re.I)).is_disabled()
        finally:
            browser.close()


def test_cluster_peer_maintenance_warns_until_rechecked(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    common = {"kind": "agent", "eligible": True, "checked": True, "count": 0,
              "tenant": "Acme", "tenant_key": "acme", "spoke_id": "spoke",
              "features": ["reboot", "maintenance"]}
    data = {"totals": {}, "nodes": [
        {**common, "id": "pve1", "label": "pve1", "reboot_required": True,
         "reboot_readiness": {"state": "ready", "checked_at": time.time() - 1,
                              "expires_at": time.time() + 60},
         "pve_cluster": {"name": "lab", "node": "pve1", "nodes": 2}},
        {**common, "id": "pve2", "label": "pve2", "maintenance_observed_at": time.time() + 30,
         "pve_cluster": {"name": "lab", "node": "pve2", "nodes": 2},
         "maintenance_status": {"status": "SUCCESS", "maintenance": True}},
    ]}
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            for url in ("**/api/os-updates", "**/api/os-updates/check"):
                page.route(url, lambda r: r.fulfill(
                    content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            page.locator('#osu-body [data-action="pickState"][data-pick="attention"]').click()
            row = page.locator("#osu-node-agent\\:pve1")
            badge = row.get_by_text("Not ready", exact=True)
            assert "PVE2 reported maintenance" in badge.get_attribute("title")
            assert row.get_by_role("button", name=re.compile("reboot", re.I)).is_disabled()
            # Safety evidence read after that observation takes over from it.
            data["nodes"][1]["maintenance_observed_at"] = time.time() - 600
            page.get_by_role("button", name="Check for updates").click()
            row.get_by_text("Ready", exact=True).wait_for()
            assert row.get_by_role("button", name=re.compile("reboot", re.I)).is_enabled()
            data["nodes"][1]["maintenance_status"]["maintenance"] = False
            data["nodes"][0]["reboot_readiness"]["state"] = "unknown"
            page.get_by_role("button", name="Check for updates").click()
            row.get_by_text("Readiness unknown", exact=True).wait_for()
            assert row.get_by_role("button", name=re.compile("reboot", re.I)).is_disabled()
        finally:
            browser.close()


def test_os_updates_list_survives_polling(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            polls = []

            data = dict(NODES)

            def nodes(route):
                polls.append(1)
                route.fulfill(content_type="application/json", body=json.dumps(data))

            page.route("**/api/os-updates", nodes)
            page.route("**/api/os-updates/check", nodes)
            page.route("**/api/os-updates/cves?*", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(CVES)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(FLEET)))
            page.goto(base + "/")
            # Login init ends with installClickFeedback(); setView('dashboard');
            # open OS Updates only after that.
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            details = page.locator("#osu-body details.osu-pkgs")
            details.locator("summary").click()

            # Each pick re-renders the list; the open package list stays open.
            page.get_by_label("curl").check()
            assert page.locator("#osu-apply-selected").inner_text() == "Deploy selected (1)"
            assert details.evaluate("d => d.open")

            # CVE lookup (a Preact component): suggestions come from the
            # fleet list; hostile data renders as text, never as markup.
            page.wait_for_selector("#osu-cve-list option[value='CVE-2026-1']", state="attached")
            page.fill("#osu-cve-q", "php")
            page.click("text=Look up")
            page.wait_for_selector("#osu-cve-body >> text=CVE-2026-1")
            body = page.locator("#osu-cve-body")
            assert body.inner_text().count(EVIL) >= 6
            assert body.locator("img").count() == 0
            assert "WEB-01 debian " in body.inner_text()
            # Picking a suggestion looks it up straight away.
            page.fill("#osu-cve-q", "CVE-2026-1")
            page.wait_for_selector("#osu-cve-body >> text=1 of 1 checked node(s) affected")
            page.click("text=Select fixes (1)")
            assert page.get_by_label("php8.2").is_checked()
            assert page.locator("#osu-apply-selected").inner_text() == "Deploy selected (1)"
            assert not page.evaluate("window.__pwned")

            # Declining the approval prompt leaves the node unapproved.
            prompts = []
            page.once("dialog", lambda d: (prompts.append(d.message), d.dismiss()))
            page.get_by_label("Auto-patch").click()
            assert prompts and prompts[0].startswith("Approve WEB-01 for auto-patching?")
            assert not page.get_by_label("Auto-patch").is_checked()

            # A running roll polls every 5 s; the open list survives each poll.
            data["run"] = {"status": "running", "done": 0, "total": 1, "current": "web-01", "items": []}
            page.click("text=Check for updates")
            first = len(polls)
            page.wait_for_timeout(5600)
            assert len(polls) > first, "page did not poll"
            assert "deploying 0/1" in page.locator("#osu-run").inner_text()
            assert details.evaluate("d => d.open")
            assert not errors, errors
        finally:
            browser.close()


def _node(label, tenant, count=0, **extra):
    """One mocked node: ``count`` pending packages, in ``tenant`` (key: lower-case name
    unless ``tenant_key`` is given)."""
    return {"kind": "agent", "id": label, "label": label, "tenant": tenant,
            "tenant_key": tenant.lower(), "eligible": True,
            "count": count, "features": ["packages"], "checked": True,
            "packages": [{"package": f"pkg{i}", "current": "1", "candidate": "2"} for i in range(count)],
            **extra}


def _pick(page, row, value):
    """Click a drill-down chip: ``row`` is "Tenant" or "State", ``value`` the
    chip's tenant group key or state id. Clicking a picked chip clears it."""
    page.click(f'#osu-body [data-action="pick{row}"][data-pick="{value}"]')


def _chips(page, row):
    """``(label, count)`` of each chip in the Tenant or State row."""
    return [tuple(c) for c in page.locator(f'#osu-body [data-action="pick{row}"]').evaluate_all(
        "els => els.map(e => [e.firstChild.textContent, e.lastChild.textContent])")]


def _failures(page):
    """``(headline, node labels)`` of each failure summary above the list."""
    return [tuple(f) for f in page.locator("#osu-body div.bg-red-50").evaluate_all(
        "els => els.map(e => [e.children[0].textContent, e.children[1].textContent])")]


def test_node_names_uppercase_without_changing_keys(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    data = {"totals": {}, "nodes": [
        _node("agent-name", "Acme", 1),
        _node("spoke-name", "Acme", 1, kind="spoke"),
        _node("hub name", "", 1, kind="hub"),
    ]}
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            _pick(page, "Tenant", "tenant-acme")
            assert "AGENT-NAME" in page.locator("#osu-node-agent\\:agent-name").inner_text()
            assert "SPOKE-NAME" in page.locator("#osu-node-spoke\\:spoke-name").inner_text()
            checkbox = page.locator('input[data-action="toggleNode"][data-node="agent:agent-name"]')
            checkbox.check()
            assert checkbox.is_checked()
            _pick(page, "Tenant", "hub")
            assert "hub name" in page.locator("#osu-node-hub\\:hub\\ name").inner_text()
        finally:
            browser.close()


def test_idle_page_observes_post_reboot_scan(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    data = {"totals": {}, "nodes": [_node("pve1", "Acme", 2)]}
    fail_next = [False]

    def respond(route):
        if fail_next[0]:
            fail_next[0] = False
            route.fulfill(status=503, content_type="application/json", body="{}")
        else:
            route.fulfill(content_type="application/json", body=json.dumps(data))

    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            page.route("**/api/os-updates", respond)
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            row = page.locator("#osu-node-agent\\:pve1")
            row.get_by_text("2 pending", exact=True).wait_for(state="attached")
            fail_next[0] = True
            data["nodes"][0].update(scan_status="scanning", count=0, eligible=None)
            row.get_by_text("scanning…", exact=True).wait_for(state="attached", timeout=22000)
            data["nodes"][0].update(scan_status=None, count=3, eligible=True)
            row.get_by_text("3 pending", exact=True).wait_for(state="attached", timeout=12000)
        finally:
            browser.close()


def test_failed_check_is_not_up_to_date(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    data = {"totals": {}, "nodes": [
        _node("pve1", "Acme", eligible=None, check_failed=True, scan_status="scanning",
              reason="package listing failed"),
    ]}
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/check", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            row = page.locator("#osu-node-agent\\:pve1")
            assert row.get_by_text("check failed", exact=True).is_visible()
            assert row.get_by_text("up to date", exact=True).count() == 0
            data["nodes"][0].update(scan_status="scanning", check_failed=False,
                                    reason="Startup package scan in progress")
            page.get_by_role("button", name="Check for updates").click()
            row.get_by_text("scanning…", exact=True).wait_for(state="attached")
            assert row.get_by_text("up to date", exact=True).count() == 0
            data["nodes"][0].update(scan_status=None, eligible=True, count=2,
                                    reason="", packages=[])
            row.get_by_text("2 pending", exact=True).wait_for(state="attached", timeout=10000)
        finally:
            browser.close()


def _check_toast(base, token, nodes):
    """Run "Check for updates" against ``nodes`` and return ``(text, colour)`` of the toast it
    raises: the message, and the toast's background (red for an error, green otherwise)."""
    data = {"totals": {}, "nodes": nodes}
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/check", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            page.get_by_role("button", name="Check for updates").click()
            # Other toasts (the button's "Loading…", a fixture hub's "busy" from an unmocked
            # config route) can show too; the result is the one that says "Update check".
            toast = page.locator(".lm-toast").filter(has_text="Update check").last
            toast.wait_for(state="attached")
            # The message is the first span; the dismiss button is a sibling, not part of the text.
            return (toast.locator("span").first.text_content(),
                    toast.evaluate("e => getComputedStyle(e).backgroundColor"))
        finally:
            browser.close()


# showToast colours: error red, info and success green (WebUI/main.js).
TOAST_ERROR, TOAST_GREEN = "rgb(204, 31, 26)", "rgb(6, 134, 103)"


def test_os_updates_check_toast_reports_failures_while_others_run(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    text, colour = _check_toast(base, token, [
        _node("fw-01", "Acme", eligible=None, unreachable=True),
        _node("pve1", "Acme", eligible=None, check_failed=True),
        _node("pve2", "Acme", eligible=None, scan_status="scanning"),
        _node("pve3", "Acme", eligible=None, scan_status="checking"),
    ])
    # Failures win over running work, and the running work is named as the right kind.
    assert text == ("Update check failed on 2 node(s): 1 unreachable, 1 failed. "
                    "1 still scanning for packages, 1 verifying a finished scan.")
    assert colour == TOAST_ERROR


def test_os_updates_check_toast_keeps_unreachable_over_an_overlaid_scan(hub_url_and_session):  # noqa: F811
    # The hub can overlay a live startup scan onto a row cached as unreachable. The row is still
    # unreachable (_osuClassify checks that first), so the toast must report a failure, not a scan.
    base, token = hub_url_and_session
    text, colour = _check_toast(base, token, [
        _node("pve1", "Acme", eligible=None, unreachable=True, scan_status="scanning"),
    ])
    assert text == "Update check failed on 1 node(s): 1 unreachable."
    assert colour == TOAST_ERROR


def test_os_updates_check_toast_names_a_scan_and_a_verification(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    text, colour = _check_toast(base, token, [
        _node("pve1", "Acme", eligible=None, scan_status="scanning"),
        _node("pve2", "Acme", eligible=None, scan_status="checking"),
        _node("pve3", "Acme", 2),
    ])
    assert text == "Update check running: 1 still scanning for packages, 1 verifying a finished scan."
    assert colour == TOAST_GREEN


def test_os_updates_check_toast_says_complete_only_when_every_node_is(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    text, colour = _check_toast(base, token, [_node("pve1", "Acme", 2), _node("pve2", "Acme")])
    assert text == "Update check complete."
    assert colour == TOAST_GREEN


# Two different tenants are both named "Zulu": they must stay separate groups.
GROUPED = {
    "totals": {"with_updates": 3, "packages": 6},
    "checked_at": 1700000000,
    "nodes": [_node("app-01", "Acme", 1, reboot_required=True), _node("fw-01", "Acme", unreachable=True),
              _node("db-02", "Acme"), _node("web-01", "Zulu", 3), _node("db-01", "Zulu"),
              _node("web-02", "Zulu", 2, tenant_key="zulu-2"), _node("db-03", "Zulu", tenant_key="zulu-2")],
}


def test_os_updates_groups_nodes_by_tenant_then_state(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            nodes = lambda r: r.fulfill(content_type="application/json", body=json.dumps(GROUPED))  # noqa: E731
            page.route("**/api/os-updates", nodes)
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")

            # Needs-attention groups are open. app-01 has pending updates AND a reboot
            # nobody scheduled, so it needs attention (not "Updates pending") alongside
            # the unreachable fw-01.
            _pick(page, "Tenant", "tenant-acme")
            assert page.locator("#osu-s-tenant-acme-attention").evaluate("d => d.open")
            assert "APP-01" in page.locator("#osu-s-tenant-acme-attention").inner_text()
            assert page.locator("#osu-s-tenant-acme-pending").count() == 0
            # Picking another tenant replaces the pick. Zulu's pending group is open, its
            # up-to-date group collapsed because the tenant has other states to look at.
            _pick(page, "Tenant", "tenant-zulu")
            assert page.locator("#osu-t-tenant-acme").count() == 0
            assert page.locator("#osu-s-tenant-zulu-pending").evaluate("d => d.open")
            assert not page.locator("#osu-s-tenant-zulu-current").evaluate("d => d.open")

            # A group's select-all ticks only the deployable nodes of that group, and
            # not those of another tenant that has the same name.
            page.locator('input[data-action="toggleGroup"][data-tenant="tenant-zulu"][data-state="pending"]').check()
            assert page.locator("#osu-apply-selected").inner_text() == "Deploy selected (1)"
            _pick(page, "Tenant", "tenant-zulu")

            # Every tenant has an up-to-date node. Worst first: Acme has an unreachable
            # node, the Zulus only pending updates.
            _pick(page, "State", "current")
            tenants = page.locator("#osu-body > details > summary > span:first-child")
            assert tenants.all_inner_texts() == ["Acme", "Zulu", "Zulu"]
            # Most updates first puts the Zulus (3 and 2 packages) ahead of Acme (1).
            page.select_option("#osu-sort", "updates")
            assert tenants.all_inner_texts() == ["Zulu", "Zulu", "Acme"]
            page.select_option("#osu-sort", "name")
            assert tenants.all_inner_texts() == ["Acme", "Zulu", "Zulu"]

            # A tenant the user closed stays closed when the list is redrawn in a new order.
            page.locator("#osu-t-tenant-zulu > summary").click()
            page.select_option("#osu-sort", "updates")
            assert tenants.all_inner_texts() == ["Zulu", "Zulu", "Acme"]
            assert not page.locator("#osu-t-tenant-zulu").evaluate("d => d.open")
            assert page.locator("#osu-t-tenant-zulu-2").evaluate("d => d.open")
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_lists_nothing_until_a_tenant_or_state_is_picked(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    data = json.loads(json.dumps(GROUPED))
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            nodes = lambda r: r.fulfill(content_type="application/json", body=json.dumps(data))  # noqa: E731
            page.route("**/api/os-updates", nodes)
            page.route("**/api/os-updates/check", nodes)
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            body = page.locator("#osu-body")
            page.locator('#osu-body [data-action="pickTenant"]').first.wait_for()

            # Nothing is listed: the bar asks for a pick. Same-name tenants are two chips.
            assert "7 nodes. Pick a tenant or a state above to list them." in body.inner_text()
            assert body.locator("details").count() == 0
            assert _chips(page, "Tenant") == [("Acme", "3"), ("Zulu", "2"), ("Zulu", "2")]
            assert _chips(page, "State") == [("Needs attention", "2"), ("Updates pending", "2"), ("Up to date", "3")]

            # Each row counts under the other row's pick; Acme has no pending node.
            _pick(page, "State", "pending")
            assert _chips(page, "Tenant") == [("Zulu", "1"), ("Zulu", "1")]
            _pick(page, "Tenant", "tenant-zulu")
            assert _chips(page, "State") == [("Updates pending", "1"), ("Up to date", "1")]
            assert body.locator("details").first.get_attribute("id") == "osu-t-tenant-zulu"
            assert page.locator("#osu-body > details").count() == 1
            assert "1 of 2 node(s)" in page.locator("#osu-t-tenant-zulu > summary").inner_text()

            # Changing the pick unticks every node, so none is left on a node it hides.
            page.locator('#osu-body input[data-action="toggleNode"][data-node="agent:web-01"]').check()
            assert page.locator("#osu-apply-selected").inner_text() == "Deploy selected (1)"
            _pick(page, "State", "pending")
            assert page.locator("#osu-apply-selected").inner_text() == "Deploy selected (0)"

            # A new pick is drawn afresh: the up-to-date group collapsed under the tenant
            # pick opens when up to date is picked.
            assert not page.locator("#osu-s-tenant-zulu-current").evaluate("d => d.open")
            _pick(page, "State", "current")
            assert page.locator("#osu-s-tenant-zulu-current").evaluate("d => d.open")

            # Clicking the picked chips again brings the prompt back.
            _pick(page, "State", "current")
            _pick(page, "Tenant", "tenant-zulu")
            assert body.locator("details").count() == 0

            # A new visit starts with nothing picked.
            _pick(page, "State", "pending")
            assert page.locator("#osu-body > details").count() == 2
            page.evaluate("setView('dashboard'); setView('osupdates')")
            page.wait_for_function("document.getElementById('osu-body')?.innerText.includes('7 nodes. Pick')")
            assert body.locator("details").count() == 0

            # A picked tenant whose nodes went away falls back to the prompt.
            _pick(page, "Tenant", "tenant-acme")
            data["nodes"] = [n for n in data["nodes"] if n["tenant"] != "Acme"]
            page.click('button:has-text("Check for updates")')
            page.wait_for_function("document.getElementById('osu-body').innerText.includes('4 nodes. Pick')")
            assert _chips(page, "Tenant") == [("Zulu", "2"), ("Zulu", "2")]

            # A picked state is kept when its nodes move on: its chip stays (count 0) to
            # clear it, and the Tenant row goes, as no tenant has a node to list.
            _pick(page, "State", "pending")
            for n in data["nodes"]:
                n.update(count=0, packages=[])
            page.click('button:has-text("Check for updates")')
            page.wait_for_function("document.getElementById('osu-body').innerText.includes('No nodes are in this state right now.')")
            assert _chips(page, "State") == [("Updates pending", "0"), ("Up to date", "4")]
            assert page.locator('#osu-body [data-action="pickTenant"]').count() == 0
            assert "Tenant" not in body.inner_text()

            # With no node reported there is no bar to clear a pick from, so the
            # state pick goes too: nodes that report again ask for a pick.
            reporting = data["nodes"]
            data["nodes"] = []
            page.click('button:has-text("Check for updates")')
            page.wait_for_function("document.getElementById('osu-body').innerText.includes('No nodes reporting.')")
            data["nodes"] = reporting
            page.click('button:has-text("Check for updates")')
            page.wait_for_function("document.getElementById('osu-body').innerText.includes('4 nodes. Pick')")
            assert body.locator("details").count() == 0
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_failure_summary_names_only_nodes_the_pick_covers(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    data = {
        "totals": {"with_updates": 1, "packages": 5}, "checked_at": 1700000000,
        "nodes": [_node("a-01", "Acme", 1), _node("a-02", "Acme", 1), _node("z-01", "Zulu", 1), _node("z-02", "Zulu", 2)],
        "run": {"status": "finished", "done": 5, "total": 5, "items": [
            {"key": "agent:a-01", "label": "a-01", "status": "failed", "message": "boom", "cause": "boom"},
            {"key": "agent:a-02", "label": "a-02", "status": "failed", "message": "boom", "cause": "boom"},
            {"key": "agent:z-01", "label": "z-01", "status": "failed", "message": "boom", "cause": "boom"},
            # Spoke s-01 went offline: the hub no longer lists it or its agent, so
            # this summary is the only place their failure shows.
            {"key": "spoke:s-01", "label": "s-01", "status": "failed", "cause": "spoke s-01 is offline"},
            {"key": "agent:s-02", "label": "s-02", "status": "failed", "cause": "spoke s-01 is offline"},
            # One node alone behind another offline spoke: no row shows it either.
            {"key": "agent:t-01", "label": "t-01", "status": "failed", "cause": "spoke s-03 is offline"}]},
    }
    offline = ("2 nodes not patched — spoke s-01 is offline", "S-01, S-02")
    lone = ("1 node not patched — spoke s-03 is offline", "T-01")
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            nodes = lambda r: r.fulfill(content_type="application/json", body=json.dumps(data))  # noqa: E731
            page.route("**/api/os-updates", nodes)
            page.route("**/api/os-updates/check", nodes)
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            page.locator('#osu-body [data-action="pickTenant"]').first.wait_for()

            # Before a pick no listed node is named, only the nodes no pick can list,
            # even a cause that took down a single one of them.
            assert _failures(page) == [offline, lone]
            # A tenant pick names only its own nodes; the unlisted ones have no tenant.
            _pick(page, "Tenant", "tenant-acme")
            assert _failures(page) == [("2 nodes not patched — boom", "A-01, A-02")]
            # A cause only one listed node has shows in that node's row instead.
            _pick(page, "Tenant", "tenant-zulu")
            assert _failures(page) == []
            _pick(page, "Tenant", "tenant-zulu")
            # Failed nodes need attention, in every tenant.
            _pick(page, "State", "attention")
            assert _failures(page) == [("3 nodes not patched — boom", "A-01, A-02, Z-01"), offline, lone]
            _pick(page, "State", "pending")
            assert _failures(page) == []

            # No node reports at all: there is no bar to clear the pick, so every failure shows.
            data["nodes"] = []
            page.click('button:has-text("Check for updates")')
            page.wait_for_function("document.getElementById('osu-body').innerText.includes('No nodes reporting.')")
            assert _failures(page) == [("3 nodes not patched — boom", "A-01, A-02, Z-01"), offline, lone]
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_ticks_and_cve_fixes_stay_on_listed_nodes(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    php = [{"package": "php8.2", "current": "1", "candidate": "2", "security": True}]
    data = {
        "totals": {"with_updates": 4, "packages": 4}, "checked_at": 1700000000,
        # z-03 runs an LM that cannot pick packages: no package box, so no fix is ticked on it.
        "nodes": [_node("a-01", "Acme", 1, packages=php), _node("z-01", "Zulu", 1, packages=php),
                  _node("z-02", "Zulu", 1), _node("z-03", "Zulu", 1, packages=php, features=[])],
    }
    # Two CVEs in the same package: each node's fix is one package update, not two.
    cves = {
        "feeds": {"bookworm": {"fetched_at": 1700000000}}, "query": "php", "kind": "package",
        "affected_nodes": 3, "checked_nodes": 4,
        "results": [{"cve": cve, "affected": [
            {"node": f"agent:{n}", "label": n, "release": "bookworm", "package": "php8.2",
             "version": "1", "binaries": ["php8.2"], "update_pending": True} for n in ("a-01", "z-01", "z-03")]}
            for cve in ("CVE-2026-1", "CVE-2026-2")],
    }
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            nodes = lambda r: r.fulfill(content_type="application/json", body=json.dumps(data))  # noqa: E731
            page.route("**/api/os-updates", nodes)
            page.route("**/api/os-updates/check", nodes)
            page.route("**/api/os-updates/cves?*", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(cves)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            page.locator('#osu-body [data-action="pickTenant"]').first.wait_for()
            cve = page.locator("#osu-cve-body")
            selected = page.locator("#osu-apply-selected")

            # Nothing is listed yet, so no fix can be ticked: the card says where they are.
            page.fill("#osu-cve-q", "php")
            page.click("text=Look up")
            page.wait_for_selector("#osu-cve-body >> text=3 of 4 checked node(s) affected")
            assert cve.locator("button").count() == 0
            assert "2 fix(es) on nodes not listed above" in cve.inner_text()

            # The count follows the pick without a new lookup, and only listed nodes are ticked.
            _pick(page, "Tenant", "tenant-zulu")
            assert cve.locator("button").inner_text() == "Select fixes (1)"
            assert "1 fix(es) on nodes not listed above" in cve.inner_text()
            cve.locator("button").click()
            assert page.locator('#osu-body input[data-action="togglePkg"][data-node="agent:z-01"][data-pkg="php8.2"]').is_checked()
            assert selected.inner_text() == "Deploy selected (1)"

            # A re-check that moves a ticked node to another tenant drops its tick.
            page.locator('#osu-body input[data-action="toggleNode"][data-node="agent:z-02"]').check()
            assert selected.inner_text() == "Deploy selected (2)"
            data["nodes"][2].update(tenant="Acme", tenant_key="acme")
            page.click('button:has-text("Check for updates")')
            page.wait_for_function("!document.getElementById('osu-node-agent:z-02')")
            assert selected.inner_text() == "Deploy selected (1)"
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_run_results_are_not_mistaken_for_up_to_date(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    data = {
        "totals": {"with_updates": 5, "packages": 12}, "checked_at": 1700000000,
        "nodes": [_node("a-01", "Acme", 1), _node("b-01", "Acme", 3), _node("c-01", "Acme", 2),
                  _node("d-01", "Acme", 1), _node("e-01", "Beta", 5),
                  _node("f-01", "Beta", 4), _node("g-01", "Beta", 3), _node("h-01", "Beta", 6)],
        "run": {"status": "running", "done": 6, "total": 7, "current": "", "items": [
            {"key": "agent:a-01", "status": "done", "remaining": 0},
            {"key": "agent:b-01", "status": "done", "remaining": 2, "mode": "packages"},
            {"key": "agent:c-01", "status": "skipped"},
            # The cached node is stale mid-run: the item alone says d-01 now needs a reboot.
            {"key": "agent:d-01", "status": "done", "remaining": 0, "reboot_required": True},
            # apt exited part-way: it installed some and re-listed what is left, so the item is the truth.
            {"key": "agent:f-01", "status": "failed", "remaining": 1, "reboot_required": True, "message": "dist-upgrade exited 100"},
            # The apply never reached apt: no count, so the cached 3 packages still stand.
            {"key": "agent:g-01", "status": "failed", "message": "no privilege"},
            # Patched and now rebooting through maintenance mode: patching, nothing left, no reboot still due.
            {"key": "agent:h-01", "status": "rebooting", "remaining": 0, "reboot_required": True}]},
    }
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            _pick(page, "Tenant", "tenant-acme")

            # Fully updated is up to date; a deploy that left packages pending is not; a skipped node was never patched.
            assert "A-01" in page.locator("#osu-s-tenant-acme-current").text_content()
            pending = page.locator("#osu-s-tenant-acme-pending").text_content()
            assert "B-01" in pending and "updated, 2 left" in pending
            attention = page.locator("#osu-s-tenant-acme-attention").text_content()
            assert "C-01" in attention and "skipped" in attention
            # d-01 finished but the run item says it needs a reboot: attention, badge and tenant count.
            assert "D-01" in attention and "reboot required" in attention
            assert "D-01" not in page.locator("#osu-s-tenant-acme-current").text_content()
            assert "1 need reboot" in page.locator("#osu-t-tenant-acme > summary").text_content()
            assert "B-01" not in page.locator("#osu-s-tenant-acme-current").text_content()

            # The finished nodes' pre-deploy packages are gone from the rows, the tenant total
            # (b-01's 2 + c-01's 2 left, not the cached 7) and the "most updates" order.
            assert "package(s)" not in page.locator("#osu-s-tenant-acme-current").text_content()
            assert "3 package(s)" not in pending
            assert "4 package(s) pending" in page.locator("#osu-t-tenant-acme > summary").text_content()
            # Both tenants have nodes that need attention. The header counts the whole tenant,
            # so the tie on attention goes to the tenant with more packages left.
            _pick(page, "Tenant", "tenant-acme")
            _pick(page, "State", "attention")
            tenants = page.locator("#osu-body > details > summary > span:first-child")
            assert tenants.all_inner_texts() == ["Beta", "Acme"]
            page.select_option("#osu-sort", "name")
            assert tenants.all_inner_texts() == ["Acme", "Beta"]
            page.select_option("#osu-sort", "updates")
            assert tenants.all_inner_texts() == ["Beta", "Acme"]

            # A failed apply that re-listed shows what is left and its reboot need; one that never
            # reached apt keeps its cached count. Both stay failed, under Needs attention.
            _pick(page, "State", "attention")
            _pick(page, "Tenant", "tenant-beta")
            beta = page.locator("#osu-t-tenant-beta > summary").text_content()
            assert "9 package(s) pending" in beta and "1 need reboot" in beta
            failed = page.locator("#osu-s-tenant-beta-attention").text_content()
            assert "F-01" in failed and "G-01" in failed and failed.count("failed") >= 2
            assert "1 package(s)" in page.locator("#osu-node-agent\\:f-01").text_content()
            assert "4 package(s)" not in failed and "3 package(s)" in failed
            patching = page.locator("#osu-s-tenant-beta-patching").text_content()
            assert "H-01" in patching and "rebooting…" in patching
            assert "package(s)" not in patching and "reboot required" not in patching
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_a_run_that_is_over_leaves_no_node_patching(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    # The hub restarted mid-run: the saved run is interrupted but its items kept in-flight statuses.
    data = {
        "totals": {"with_updates": 4, "packages": 4}, "checked_at": 1700000000,
        "nodes": [_node("a-01", "Acme", 1), _node("b-01", "Acme", 1), _node("c-01", "Acme", 1),
                  _node("d-01", "Acme", 1)],
        "run": {"status": "interrupted", "done": 0, "total": 4, "current": "", "items": [
            {"key": "agent:a-01", "status": "applying"}, {"key": "agent:b-01", "status": "rebooting"},
            {"key": "agent:c-01", "status": "queued"}, {"key": "agent:d-01", "status": "snapshotting"}]},
    }
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            page.locator("#osu-s-tenant-acme-attention").wait_for()

            # Cut-off applies are interrupted and never-started nodes skipped, all under Needs attention.
            assert page.locator("#osu-s-tenant-acme-patching").count() == 0
            attention = page.locator("#osu-s-tenant-acme-attention").text_content()
            assert all(f"{x}-01" in attention for x in "ABCD")
            assert attention.count("interrupted") == 2 and attention.count("skipped") == 2
            assert "…" not in attention
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_a_node_whose_reboot_did_not_finish_cleanly_needs_attention(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    # The patch worked on the first four, which need different follow-up: m-01 rebooted but was
    # left drained in HA maintenance mode, n-01's reboot failed, q-01's reboot command got no
    # answer, p-01 was never rebooted at all (a manual Reboot item that failed). Only the clean one
    # is up to date.
    data = {
        "totals": {"with_updates": 0, "packages": 0}, "checked_at": 1700000000,
        "nodes": [_node("m-01", "Acme"), _node("n-01", "Acme"), _node("o-01", "Acme"),
                  _node("p-01", "Acme"), _node("q-01", "Acme")],
        "run": {"status": "finished", "done": 5, "total": 5, "current": "", "items": [
            {"key": "agent:m-01", "status": "done", "remaining": 0, "reboot_state": "drained",
             "auto_reboot": "rebooted, but maintenance mode NOT cleared: pmxcfs busy"},
            {"key": "agent:n-01", "status": "done", "remaining": 0, "reboot_state": "failed",
             "auto_reboot": "failed: unexpected error: boom — check whether n-01 is still in maintenance mode"},
            {"key": "agent:q-01", "status": "done", "remaining": 0, "reboot_state": "unconfirmed",
             "auto_reboot": "failed: Timed out waiting for spoke response — maintenance mode cleared"},
            {"key": "agent:o-01", "status": "done", "remaining": 0, "reboot_state": "ok",
             "auto_reboot": "rebooted (cluster maintenance mode)"},
            {"key": "agent:p-01", "status": "failed", "mode": "reboot", "reboot_state": "not_started",
             "auto_reboot": "failed: maintenance mode: pmxcfs not quorate"}]},
    }
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            _pick(page, "State", "attention")

            attention = page.locator("#osu-s-tenant-acme-attention").text_content()
            assert "O-01" not in attention
            # Each outcome has its own badge, on its own node.
            for node, badge in (("m-01", "maintenance unverified"), ("n-01", "reboot failed"),
                                ("q-01", "reboot not confirmed"), ("p-01", "not rebooted")):
                row = page.locator(f"#osu-node-agent\\:{node}").text_content()
                assert badge in row, (node, row)
            # The drained badge says the last run could not confirm, and that it needs verifying.
            assert "needs verification" in page.locator("#osu-node-agent\\:m-01 [title*='needs verification']").first.get_attribute("title")
            assert attention.count("maintenance unverified") == 1
            assert attention.count("reboot failed") == 1 and attention.count("not rebooted") == 1
            assert attention.count("reboot not confirmed") == 1
            assert "maintenance mode NOT cleared: pmxcfs busy" in attention
            # The clean node is still simply up to date.
            _pick(page, "State", "current")
            assert "O-01" in page.locator("#osu-s-tenant-acme-current").text_content()
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_a_reconciled_warning_shows_the_last_failure_as_escaped_text(hub_url_and_session):  # noqa: F811
    """Keep escaped failure history without presenting maintenance clearance as reboot proof."""
    base, token = hub_url_and_session
    # A reconciled item keeps the failure text it replaced. That text comes from the hub, so if it
    # carries markup it must show as text and never run.
    hostile = '<img src=x onerror="window.__osu_xss = 1">rebooted, but maintenance mode NOT cleared'
    data = {
        "totals": {"with_updates": 0, "packages": 0}, "checked_at": 1700000000,
        "nodes": [_node("m-01", "Acme"), _node("q-01", "Acme"), _node("o-01", "Acme")],
        "run": {"status": "finished", "done": 3, "total": 3, "current": "", "items": [
            {"key": "agent:m-01", "status": "done", "remaining": 0, "reboot_state": "not_started",
             "auto_reboot": "maintenance verified clear; reboot still required",
             "previous_auto_reboot": hostile},
            {"key": "agent:q-01", "status": "done", "remaining": 0, "reboot_state": "maintenance_cleared",
             "auto_reboot": "maintenance verified clear; no reboot currently required",
             "previous_auto_reboot": hostile},
            {"key": "agent:o-01", "status": "done", "remaining": 0, "reboot_state": "ok",
             "auto_reboot": "rebooted (cluster maintenance mode)"}]},
    }
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            _pick(page, "State", "attention")
            row = page.locator("#osu-node-agent\\:m-01")
            assert "last run: " + hostile in row.text_content()
            assert row.locator("img").count() == 0
            # A node with no reboot due is shown as maintenance verified off, with no reboot claimed.
            _pick(page, "State", "current")
            no_reboot = page.locator("#osu-node-agent\\:q-01").text_content()
            assert "maintenance verified clear; no reboot currently required" in no_reboot
            assert "last run: " + hostile in no_reboot
            assert "rebooted (cluster maintenance mode)" not in no_reboot and "scheduled" not in no_reboot
            _pick(page, "State", "attention")
            assert page.evaluate("window.__osu_xss === undefined") is True
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_a_node_rebooted_by_hand_stops_counting_as_needing_a_reboot(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    # The one-node Reboot button runs an item with no package count: while it reboots, the node is
    # patching, keeps its cached package count and is no longer "need reboot"; another node still is.
    data = {
        "totals": {"with_updates": 2, "packages": 3}, "checked_at": 1700000000,
        "nodes": [_node("r-01", "Acme", 2, reboot_required=True),
                  _node("s-01", "Acme", 1, reboot_required=True)],
        "run": {"status": "running", "done": 0, "total": 1, "current": "", "items": [
            {"key": "agent:r-01", "status": "rebooting", "mode": "reboot"}]},
    }
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            _pick(page, "State", "patching")

            patching = page.locator("#osu-s-tenant-acme-patching").text_content()
            assert "R-01" in patching and "rebooting…" in patching
            assert "reboot required" not in patching
            # The header counts the whole tenant, not only the nodes listed.
            assert "1 need reboot" in page.locator("#osu-t-tenant-acme > summary").text_content()
            _pick(page, "State", "attention")
            assert "S-01" in page.locator("#osu-s-tenant-acme-attention").text_content()
            assert not errors, errors
        finally:
            browser.close()


# Tenant ids are free text: real tenants whose ids equal the old Hub / "no tenant"
# sentinel keys, or end in a state name, must stay separate groups with unique DOM ids.
COLLIDING = {
    "totals": {"with_updates": 4, "packages": 4},
    "checked_at": 1700000000,
    "nodes": [_node("hub", "", kind="hub", tenant_key=""), _node("loose-01", "", tenant_key=""),
              _node("hub-01", "Hubco", 1, tenant_key="__hub"), _node("none-01", "Nonesuch", 1, tenant_key="__none"),
              _node("alpha-01", "Alpha", 1), _node("alpha-02", "Alpha Pending", 1, tenant_key="alpha-pending")],
}


def test_os_updates_tenant_ids_never_merge_into_hub_unassigned_or_each_other(hub_url_and_session):  # noqa: F811
    base, token = hub_url_and_session
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(COLLIDING)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            page.locator('#osu-body [data-action="pickTenant"]').first.wait_for()
            chips = page.locator('#osu-body [data-action="pickTenant"]')
            # Real tenants A–Z, then the hub, then nodes with no tenant: six chips, six keys.
            assert [c[0] for c in _chips(page, "Tenant")] == [
                "Alpha", "Alpha Pending", "Hubco", "Nonesuch", "Hub", "Unassigned"]
            assert chips.evaluate_all("els => els.map(e => e.dataset.pick)") == [
                "tenant-alpha", "tenant-alpha-pending", "tenant-__hub", "tenant-__none", "hub", "none"]
            tenants = page.locator("#osu-body > details > summary > span:first-child")
            text = lambda sel: page.locator(sel).inner_text()  # noqa: E731
            unique_ids = """() => {
                const ids = [...document.querySelectorAll('[id]')].map(e => e.id);
                return ids.length === new Set(ids).size;
            }"""

            _pick(page, "State", "pending")
            assert sorted(tenants.all_inner_texts()) == ["Alpha", "Alpha Pending", "Hubco", "Nonesuch"]
            assert "HUB-01" in text("#osu-t-tenant-__hub") and "NONE-01" in text("#osu-t-tenant-__none")
            # Tenant "alpha-pending" must not take the id of tenant "alpha"'s pending group.
            assert "ALPHA-01" in text("#osu-s-tenant-alpha-pending")
            assert "ALPHA-02" in text("#osu-s-tenant-alpha-pending-pending")
            assert page.evaluate(unique_ids)

            _pick(page, "State", "current")
            assert sorted(tenants.all_inner_texts()) == ["Hub", "Unassigned"]
            assert "HUB-01" not in text("#osu-t-hub")
            assert "NONE-01" not in text("#osu-t-none") and "LOOSE-01" in text("#osu-t-none")
            assert page.evaluate(unique_ids)

            # The Hub chip and tenant "__hub"'s chip each list only their own nodes.
            _pick(page, "State", "current")
            _pick(page, "Tenant", "hub")
            assert tenants.all_inner_texts() == ["Hub"]
            _pick(page, "Tenant", "tenant-__hub")
            assert tenants.all_inner_texts() == ["Hubco"]
            assert "HUB-01" in text("#osu-t-tenant-__hub")
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_deploy_listed_covers_only_the_listed_nodes(hub_url_and_session):  # noqa: F811
    """Fleet rule 7.5: "Approve & deploy listed" deploys only the listed nodes
    that have pending updates and can be deployed. It is disabled until a pick
    lists one, and posts exactly their keys, never an empty body (the hub reads
    that as every node in scope, the nodes the list hides included)."""
    base, token = hub_url_and_session
    data = {
        "totals": {"with_updates": 3, "packages": 4}, "checked_at": 1700000000,
        # z-02 has nothing pending and z-03 is blocked: neither can be deployed.
        "nodes": [_node("a-01", "Acme", 1), _node("z-01", "Zulu", 2), _node("z-02", "Zulu"),
                  _node("z-03", "Zulu", 1, apply_blocker="disk full"),
                  _node("z-04", "Zulu", 0, apply_blocker="dpkg has unfinished work")],
    }
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("dialog", lambda d: d.accept())
            nodes = lambda r: r.fulfill(content_type="application/json", body=json.dumps(data))  # noqa: E731
            page.route("**/api/os-updates", nodes)
            page.route("**/api/os-updates/check", nodes)
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.route("**/api/os-updates/apply", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps({"queued": 1})))
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            page.locator('#osu-body [data-action="pickTenant"]').first.wait_for()
            deploy = page.locator("#osu-apply")

            # Nothing is listed yet, so there is nothing to deploy.
            assert deploy.is_disabled()
            assert deploy.inner_text() == "Approve & deploy listed (0)"

            def posted():
                """Click the button and return the JSON body it posts."""
                with page.expect_request(lambda req: req.url.endswith("/api/os-updates/apply")) as req:
                    deploy.click()
                return json.loads(req.value.post_data)

            # One tenant picked: only its node with updates and no blocker is sent.
            _pick(page, "Tenant", "tenant-zulu")
            assert "dpkg has unfinished work" in page.locator("#osu-s-tenant-zulu-attention").text_content()
            assert deploy.inner_text() == "Approve & deploy listed (1)"
            assert posted() == {"nodes": ["agent:z-01"], "security_only": False}

            # A state picked on its own lists, and sends, every tenant's nodes in it.
            _pick(page, "Tenant", "tenant-zulu")
            _pick(page, "State", "pending")
            assert deploy.inner_text() == "Approve & deploy listed (2)"
            assert posted() == {"nodes": ["agent:a-01", "agent:z-01"], "security_only": False}
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_deploy_listed_redraws_the_list_before_it_deploys(hub_url_and_session):  # noqa: F811
    """Time alone can move a node between states: 15 minutes after a reboot was scheduled
    it stops counting, so a node still reporting reboot_required moves from Updates pending
    to Needs attention with no new data, and the page does not poll while no run is going.
    A click on "Approve & deploy listed" redraws the list first. When that changes the nodes
    it counts, it asks nothing and says so, because Chrome and Edge do not paint the redraw
    until a confirm() closes. The next click asks about, and deploys, what the list shows."""
    base, token = hub_url_and_session
    t0 = 1700000000
    data = {
        "totals": {"with_updates": 4, "packages": 4}, "checked_at": t0,
        # b-01 needs a reboot nobody scheduled; r-01's and r-02's reboots were scheduled
        # 800 s and 600 s ago, so each leaves Updates pending once its 900 s are up.
        "nodes": [_node("a-01", "Acme", 1), _node("b-01", "Acme", 1, reboot_required=True),
                  _node("r-01", "Acme", 1, reboot_required=True, reboot_scheduled_at=t0 - 800),
                  _node("r-02", "Acme", 1, reboot_required=True, reboot_scheduled_at=t0 - 600)],
    }
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.route("**/api/os-updates/apply", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps({"queued": 3})))
            # Date.now() reads only what the test sets; the page's timers keep running.
            page.clock.set_fixed_time(t0)
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            page.locator('#osu-body [data-action="pickState"]').first.wait_for()
            deploy = page.locator("#osu-apply")
            text = lambda sel: page.locator(sel).text_content()  # noqa: E731

            def declined():
                """Click the button, decline its approval prompt and return the prompt's text."""
                prompts = []
                page.once("dialog", lambda d: (prompts.append(d.message), d.dismiss()))
                deploy.click()
                assert prompts, "no approval prompt"
                return prompts[0]

            def changed():
                """Click the button and check it redraws and says so, without a prompt."""
                prompts = []
                on_dialog = lambda d: (prompts.append(d.message), d.dismiss())  # noqa: E731
                page.evaluate("document.querySelectorAll('#lm-toast-region .lm-toast').forEach(t => t.remove())")
                page.on("dialog", on_dialog)
                deploy.click()
                page.remove_listener("dialog", on_dialog)
                assert not prompts, prompts
                page.locator("#lm-toast-region .lm-toast", has_text="The list changed").wait_for()

            # r-01 leaves Updates pending after the list was drawn: the click redraws the
            # list without it and asks nothing; the next click asks about the 2 shown.
            _pick(page, "State", "pending")
            assert deploy.inner_text() == "Approve & deploy listed (3)"
            page.clock.set_fixed_time(t0 + 200)
            changed()
            assert deploy.inner_text() == "Approve & deploy listed (2)"
            assert "R-01" not in text("#osu-s-tenant-acme-pending")
            assert "All 2 listed node(s)" in declined()

            # r-02 joins Needs attention after the list was drawn: it is drawn before the
            # click that asks about it.
            _pick(page, "State", "attention")
            assert deploy.inner_text() == "Approve & deploy listed (2)"
            page.clock.set_fixed_time(t0 + 400)
            changed()
            assert deploy.inner_text() == "Approve & deploy listed (3)"
            assert "R-02" in text("#osu-s-tenant-acme-attention")

            # Approved, it posts exactly the nodes the list now shows.
            page.once("dialog", lambda d: d.accept())
            with page.expect_request(lambda req: req.url.endswith("/api/os-updates/apply")) as req:
                deploy.click()
            assert json.loads(req.value.post_data) == {
                "nodes": ["agent:b-01", "agent:r-01", "agent:r-02"], "security_only": False}
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_a_redraw_classifies_every_node_at_one_time(hub_url_and_session):  # noqa: F811
    """Each drawing of the list reads the clock once, and the ticks it keeps, the nodes
    "Approve & deploy listed" counts and the list it draws all use that time. A sort redraws
    only the list, at the same time: after a node's 15 minutes run out it still lists that
    node, ticked, and the next click redraws without it and says so. When a node's 15 minutes
    run out during a click's own redraw (after the button is counted, before the list is
    drawn), the prompt and the POST still name only the nodes the list shows."""
    base, token = hub_url_and_session
    t0 = 1700000000
    data = {
        "totals": {"with_updates": 4, "packages": 4}, "checked_at": t0,
        # b-01 needs a reboot nobody scheduled. r-01's and r-02's reboots were scheduled
        # 880 s and 895 s ago, so they leave Updates pending at t0 + 20 and t0 + 5.
        "nodes": [_node("a-01", "Acme", 1), _node("b-01", "Acme", 1, reboot_required=True),
                  _node("r-01", "Acme", 1, reboot_required=True, reboot_scheduled_at=t0 - 880),
                  _node("r-02", "Acme", 1, reboot_required=True, reboot_scheduled_at=t0 - 895)],
    }
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            page.route("**/api/os-updates/apply", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps({"queued": 2})))
            # Date.now() reads window.__now (ms), which only the test moves.
            page.add_init_script(f"window.__now = {t0 * 1000}; Date.now = () => window.__now;")
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            page.locator('#osu-body [data-action="pickState"]').first.wait_for()
            page.evaluate("""() => {
                // confirm() accepts, and keeps each prompt with the rows listed and the
                // button's label when it opens, so as the click's own redraw left them.
                window.__prompts = [];
                window.confirm = message => {
                    const rows = [...document.querySelectorAll('#osu-body [id^="osu-node-"]')];
                    window.__prompts.push({ message, rows: rows.map(e => e.id.replace('osu-node-', '')),
                                            button: document.getElementById('osu-apply').innerText });
                    return true;
                };
                // Once window.__jump is set, the next label set on the button moves the clock
                // there: inside _osuRender, after it counted the button's nodes and before it
                // draws the list.
                const btn = document.getElementById('osu-apply');
                const text = Object.getOwnPropertyDescriptor(Node.prototype, 'textContent');
                Object.defineProperty(btn, 'textContent', {
                    get() { return text.get.call(this); },
                    set(v) {
                        text.set.call(this, v);
                        if (window.__jump) { window.__now = window.__jump; window.__jump = 0; }
                    },
                });
            }""")
            deploy = page.locator("#osu-apply")
            selected = page.locator("#osu-apply-selected")

            def listed():
                """The node keys the list shows, in its order."""
                return page.locator('#osu-body [id^="osu-node-"]').evaluate_all(
                    "els => els.map(e => e.id.replace('osu-node-', ''))")

            def ticked():
                """The node keys whose box is ticked in the list."""
                return page.locator('#osu-body [data-action="toggleNode"]:checked').evaluate_all(
                    "els => els.map(e => e.dataset.node)")

            # r-02 is ticked, then its 15 minutes run out with no redraw. A sort only reorders
            # the list as it was drawn: it does not drop r-02 while r-02 stays ticked.
            _pick(page, "State", "pending")
            page.check('#osu-body [data-action="toggleNode"][data-node="agent:r-02"]')
            page.evaluate("t => { window.__now = t * 1000; }", t0 + 10)
            page.select_option("#osu-sort", "name")
            assert listed() == ["agent:a-01", "agent:r-01", "agent:r-02"]
            assert ticked() == ["agent:r-02"]
            assert deploy.inner_text() == "Approve & deploy listed (3)"
            assert selected.inner_text() == "Deploy selected (1)"

            # The next click redraws without r-02, unticks it and asks nothing.
            deploy.click()
            page.locator("#lm-toast-region .lm-toast", has_text="The list changed").wait_for()
            assert page.evaluate("window.__prompts") == []
            assert listed() == ["agent:a-01", "agent:r-01"]
            assert deploy.inner_text() == "Approve & deploy listed (2)"
            assert selected.inner_text() == "Deploy selected (0)"

            # r-01's 15 minutes run out during the next click's own redraw. That redraw still
            # lists r-01, so the list, the button, the prompt and the POST name the same nodes.
            page.evaluate("t => { window.__jump = t * 1000; }", t0 + 30)
            with page.expect_request(lambda req: req.url.endswith("/api/os-updates/apply")) as req:
                deploy.click()
            assert page.evaluate("window.__now") == (t0 + 30) * 1000, "the clock did not move mid-click"
            [prompt] = page.evaluate("window.__prompts")
            assert prompt["rows"] == ["agent:a-01", "agent:r-01"]
            assert prompt["button"] == "Approve & deploy listed (2)"
            assert "All 2 listed node(s)" in prompt["message"]
            assert json.loads(req.value.post_data) == {"nodes": prompt["rows"], "security_only": False}
            assert not errors, errors
        finally:
            browser.close()


def test_os_updates_select_fixes_counts_the_list_as_drawn(hub_url_and_session):  # noqa: F811
    """The CVE card counts "Select fixes" on the list as it was last drawn, even when a
    node's 15 minutes run out before the lookup. The click's redraw drops that node and its
    tick, and the toast counts only the fixes still ticked."""
    base, token = hub_url_and_session
    t0 = 1700000000
    php = [{"package": "php8.2", "current": "1", "candidate": "2", "security": True}]
    data = {
        "totals": {"with_updates": 3, "packages": 3}, "checked_at": t0,
        # b-01 needs a reboot nobody scheduled, so there is a state to pick. r-01's reboot
        # was scheduled 895 s ago: it leaves Updates pending at t0 + 5.
        "nodes": [_node("a-01", "Acme", 1, packages=php), _node("b-01", "Acme", 1, reboot_required=True),
                  _node("r-01", "Acme", 1, packages=php, reboot_required=True, reboot_scheduled_at=t0 - 895)],
    }
    cves = {
        "feeds": {"bookworm": {"fetched_at": t0}}, "query": "php", "kind": "package",
        "affected_nodes": 2, "checked_nodes": 3,
        "results": [{"cve": "CVE-2026-1", "affected": [
            {"node": f"agent:{n}", "label": n, "release": "bookworm", "package": "php8.2",
             "version": "1", "binaries": ["php8.2"], "update_pending": True} for n in ("a-01", "r-01")]}],
    }
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            context.add_cookies([{"name": "lm_session", "value": token, "url": base}])
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/api/os-updates", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(data)))
            page.route("**/api/os-updates/cves?*", lambda r: r.fulfill(
                content_type="application/json", body=json.dumps(cves)))
            page.route("**/api/os-updates/cves/fleet", lambda r: r.fulfill(
                content_type="application/json", body="[]"))
            # Date.now() reads window.__now (ms), which only the test moves.
            page.add_init_script(f"window.__now = {t0 * 1000}; Date.now = () => window.__now;")
            page.goto(base + "/")
            page.wait_for_function(APP_READY)
            page.evaluate("setView('osupdates')")
            page.locator('#osu-body [data-action="pickState"]').first.wait_for()
            cve = page.locator("#osu-cve-body")
            rows = page.locator('#osu-body [id^="osu-node-"]')
            _pick(page, "State", "pending")
            assert rows.count() == 2

            # r-01's 15 minutes run out before the lookup, with no redraw: the card counts
            # the fixes on both nodes the list shows.
            page.evaluate("t => { window.__now = t * 1000; }", t0 + 10)
            page.fill("#osu-cve-q", "php")
            page.click("text=Look up")
            page.wait_for_selector("#osu-cve-body >> text=2 of 3 checked node(s) affected")
            assert cve.locator("button").inner_text() == "Select fixes (2)"
            assert "not listed above" not in cve.inner_text()

            # The click's redraw moves r-01 to Needs attention and unticks it: the toast counts
            # the one fix still ticked, and the card counts r-01's fix as not listed.
            cve.locator("button").click()
            toast = page.locator("#lm-toast-region .lm-toast", has_text="package update(s) selected")
            toast.wait_for()
            assert "1 package update(s) selected" in toast.inner_text()
            assert rows.evaluate_all("els => els.map(e => e.id)") == ["osu-node-agent:a-01"]
            assert page.locator('#osu-body input[data-action="togglePkg"][data-node="agent:a-01"][data-pkg="php8.2"]').is_checked()
            assert page.locator("#osu-apply-selected").inner_text() == "Deploy selected (1)"
            assert cve.locator("button").inner_text() == "Select fixes (1)"
            assert "1 fix(es) on nodes not listed above" in cve.inner_text()
            assert not errors, errors
        finally:
            browser.close()
