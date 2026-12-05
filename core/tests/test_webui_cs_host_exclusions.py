"""Browser tests for the T1/T3 exclusion host pickers in sim-views.js.

The real hub-config card is rendered by the real sim-views.js in headless
Chromium (Playwright), through both callers that mount it: Setup -> Proxmox
(csRenderSetupProxmox) and Config (csRenderConfigSimulation). The same tests run
against the LM WebUI file and the CS static twin (CS_SIM_VIEWS_JS, default: the
sibling cs worktree; skipped when absent). /sim/api/* is answered by fake
handlers, so no hub is needed.

Covers: bounded results and reaching the last host, select/remove with saved
duplicates, saved entries missing from inventory (kept and annotated), node
hostname vs spoke id, duplicate-free options, the empty-array payload, ordered
autosaves that keep the other card keys, and an inventory error that stays
visible while removal still works.

Needs `pip install playwright && python -m playwright install chromium`.
Skipped locally when that is missing; in CI (CI=true) it must run.
"""
import json
import os
import time
from pathlib import Path

import pytest

if os.environ.get("CI"):
    from playwright import sync_api
else:
    sync_api = pytest.importorskip("playwright.sync_api")


LM_JS = Path(__file__).resolve().parents[2] / "WebUI" / "sim-views.js"
# Default: the CS repo checked out beside this LM repo (…/vscode/cs). Override with CS_SIM_VIEWS_JS.
CS_JS = Path(os.environ.get(
    "CS_SIM_VIEWS_JS",
    Path(__file__).resolve().parents[3] / "cs" / "lm-spoke" / "static" / "sim-views.js"))
DASHBOARD = CS_JS.parent / "dashboard.html"

# Minimal host page: the containers sim-views.js renders into, plus the hub globals
# it reads. sim-views.js is served from the same origin so its fetches hit the fakes.
PAGE = """<!doctype html><html><body>
<div id="cs-add-toolbar"></div><div id="cs-content"></div>
<script>
window.currentTenant = 'tenant-a';
window.helpIcon = () => '';
window.showToast = (msg, kind) => { (window.__toasts = window.__toasts || []).push([msg, kind]); };
window.handleSessionExpired = () => {};
</script>
<script src="/sim-views.js"></script>
</body></html>"""

CALLERS = {
    "setup": "window.CS_CHILD_RENDERERS['Setup::Proxmox']()",
    "config": "window.csRenderConfigSimulation()",
}

# Each test runs against both files and both callers.
VARIANTS = [
    pytest.param(LM_JS, "setup", id="lm-setup"),
    pytest.param(LM_JS, "config", id="lm-config"),
    pytest.param(CS_JS, "setup", id="cs-setup",
                 marks=pytest.mark.skipif(not CS_JS.exists(), reason="CS sim-views.js not found")),
    pytest.param(CS_JS, "config", id="cs-config",
                 marks=pytest.mark.skipif(not CS_JS.exists(), reason="CS sim-views.js not found")),
]


def _hosts(n):
    """n inventory hosts named sim-svr-0001..n, shaped like /aggregate/proxmox entries."""
    return [{"spoke_id": f"sp-{i}", "proxmox": {"node": {"hostname": f"sim-svr-{i:04d}"}}}
            for i in range(1, n + 1)]


def _state(hosts=None, t1=(), t3=(), inventory_error=False, vmid_start=90000, extra=None):
    """Fake hub state: inventory, the stored hub_config, every PUT body seen, and fault toggles.

    t1/t3 may be an already-serialized raw value (string) to simulate legacy stored text.
    """
    def lst(v):
        return v if isinstance(v, str) else list(v)
    hub_config = {"vmid_start": vmid_start, "t1_exclude_hosts": lst(t1), "t3_exclude_hosts": lst(t3)}
    hub_config.update(extra or {})
    return {
        "hosts": _hosts(3) if hosts is None else hosts,
        "hub_config": hub_config,
        "puts": [],
        "inventory_error": inventory_error,
        "put_delay": 0.0,
        "enabled": True,
    }


def _json(route, body, status=200):
    route.fulfill(status=status, body=json.dumps(body), content_type="application/json")


def _api(route, req, path, state):
    """Answer /sim/api/*: inventory, hub-config GET/PUT, anything else with an empty object.

    Fault hooks: hold_inventory keeps the inventory route open (the test answers it later);
    fail_puts makes the next N hub-config PUTs fail with 500 and store nothing.
    """
    if path.endswith("/aggregate/proxmox"):
        if state.get("hold_inventory"):
            state["held"] = route
            return
        if state["inventory_error"]:
            return _json(route, {"detail": "inventory unavailable"}, status=500)
        return _json(route, {"hosts": state["hosts"]})
    if path.endswith("/usb-provisioning-status"):
        if state.get("status_fail"):
            return _json(route, {"detail": "status backend down"}, status=state.get("status_fail_code", 500))
        if state.get("hold_status"):
            state["held_status"] = route
            return
        return _json(route, {})
    if path.endswith("/hub-config"):
        if req.method == "PUT":
            if state.get("fail_puts"):
                state["fail_puts"] -= 1
                return _json(route, {"detail": "store offline"}, status=500)
            body = json.loads(req.post_data)
            if state.get("reject_saves"):
                # The standalone route answers HTTP 200 with saved:false when the command fails.
                state["rejected"] = state.get("rejected", 0) + 1
                return _json(route, {"saved": False, "error": "store rejected the write"})
            # hold_puts keeps the first PUT open until the test releases it (deterministic ordering).
            if state.get("hold_puts") and "held_put" not in state:
                state["held_put"] = (route, body)
                return
            if state["put_delay"]:
                time.sleep(state["put_delay"])
            _apply_put(state, body)
            return _json(route, state.get("save_reply", SAVED_OK))
        if state.get("hub_get_status"):
            # Hub busy/protecting: a read answers with this status (503 exercises the last-good fallback).
            state["hub_get_503"] = state.get("hub_get_503", 0) + 1
            return _json(route, {"detail": "protecting"}, status=state["hub_get_status"])
        return _json(route, {"hub_config_enabled": state.get("enabled", True),
                             "hub_config": dict(state["hub_config"])})
    return _json(route, {})


# A successful config write: the hub's real reply shape (saved:true plus the fan-out count).
SAVED_OK = {"saved": True, "pushed_to_spokes": 1}


def _apply_put(state, body):
    """Store one hub-config PUT the way the hub does: replace hub_config, keep enable flag if sent.

    omitted_flag_disables=True models the standalone CS setter (handlers_config.py::
    _cmd_set_hub_config), which treats a missing hub_config_enabled as False.
    """
    state["puts"].append(body)
    state["hub_config"] = dict(body["hub_config"])
    if "hub_config_enabled" in body:
        state["enabled"] = body["hub_config_enabled"]
    elif state.get("omitted_flag_disables"):
        state["enabled"] = False


def _release_held_put(state):
    """Complete the PUT the harness held open, then let later requests through."""
    route, body = state.pop("held_put")
    state["hold_puts"] = False
    _apply_put(state, body)
    route.fulfill(status=200, body=json.dumps(SAVED_OK), content_type="application/json")


def _release_held_status(state):
    """Complete the auto-provision status response the harness held open."""
    route = state.pop("held_status")
    state["hold_status"] = False
    route.fulfill(status=200, body=json.dumps({}), content_type="application/json")


def _route(route, state, js_path):
    """Serve the host page, sim-views.js itself, and the fake API; 404 everything else.

    Every /sim/api request is logged in state["requests"] so tests can check the tenant
    each GET/PUT actually carried.
    """
    req = route.request
    path = req.url.split("cs.test", 1)[1].split("?", 1)[0]
    if path == "/":
        return route.fulfill(status=200, body=PAGE, content_type="text/html")
    if path == "/sim-views.js":
        return route.fulfill(status=200, body=js_path.read_text(encoding="utf-8"),
                             content_type="application/javascript")
    if path.startswith("/sim/api/"):
        state.setdefault("requests", []).append((req.method, req.url))
        return _api(route, req, path, state)
    return _json(route, {}, status=404)


@pytest.fixture
def open_ui():
    """Yield open(js_path, state) -> page. The page loads sim-views.js with fake APIs."""
    pw = sync_api.sync_playwright().start()
    browser = pw.chromium.launch()
    pages = []

    def open_page(js_path, state):
        page = browser.new_page()
        pages.append(page)
        page.route("**/*", lambda route: _route(route, state, js_path))
        page.goto("http://cs.test/")
        page.wait_for_function("() => !!window.CS_CHILD_RENDERERS")
        return page

    yield open_page
    for page in pages:
        page.close()
    browser.close()
    pw.stop()


def _mount(page, caller):
    """Mount the hub-config card through the given caller and wait for both pickers to load."""
    page.evaluate(f"async () => {{ await {CALLERS[caller]}; }}")
    page.wait_for_function("() => !document.body.innerText.includes('Loading host inventory')")


def _options(page, key):
    """Hostnames the dropdown offers for one picker (placeholder excluded)."""
    return page.eval_on_selector_all(f"#cs-hc-{key}-select option",
                                     "els => els.map(e => e.value).filter(v => v)")


def _chip_texts(page, key):
    """Text of every saved chip for one picker."""
    return page.eval_on_selector_all(f"[data-cs-hostpick='{key}'] span.rounded-full",
                                     "els => els.map(e => e.textContent)")


def _wait_puts(page, state, n, timeout=8.0):
    """Wait until n autosaves have reached the fake hub."""
    end = time.time() + timeout
    while len(state["puts"]) < n:
        if time.time() > end:
            raise AssertionError(f"expected {n} saves, got {len(state['puts'])}")
        page.wait_for_timeout(50)


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_picker_bounds_results_and_reaches_last_host(open_ui, js_path, caller):
    state = _state(hosts=_hosts(320))
    page = open_ui(js_path, state)
    _mount(page, caller)
    opts = _options(page, "t1_exclude_hosts")
    assert len(opts) == 50, "dropdown renders at most 50 matches"
    assert "sim-svr-0320" not in opts
    status = page.locator("#cs-hc-t1_exclude_hosts-select").locator("xpath=following-sibling::p[1]")
    assert "Showing first 50 of 320" in status.inner_text()
    page.fill("#cs-hc-t1_exclude_hosts-search", "svr-0320")
    assert _options(page, "t1_exclude_hosts") == ["sim-svr-0320"]
    assert "1 matching host." in status.inner_text()


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_select_adds_chip_saves_then_remove_clears_list(open_ui, js_path, caller):
    state = _state()
    page = open_ui(js_path, state)
    _mount(page, caller)
    page.fill("#cs-hc-t1_exclude_hosts-search", "0002")
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0002")
    assert _chip_texts(page, "t1_exclude_hosts")[0].startswith("sim-svr-0002")
    assert page.input_value("#cs-hc-t1_exclude_hosts-search") == ""
    assert "sim-svr-0002" not in _options(page, "t1_exclude_hosts")
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0002"]
    page.click("button[title='Remove sim-svr-0002 from T1 exclusions']")
    _wait_puts(page, state, 2)
    assert state["puts"][-1]["hub_config"]["t1_exclude_hosts"] == []
    assert "sim-svr-0002" in _options(page, "t1_exclude_hosts")


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_saved_entries_missing_from_inventory_are_kept_and_annotated(open_ui, js_path, caller):
    state = _state(t1=["sim-svr-0002", "OFFLINE-RACK-9", "sim-"])
    page = open_ui(js_path, state)
    _mount(page, caller)
    chips = " | ".join(_chip_texts(page, "t1_exclude_hosts"))
    assert "OFFLINE-RACK-9 (not in inventory)" in chips
    assert "sim-  (not in inventory)" in chips or "sim- (not in inventory)" in chips
    assert "sim-svr-0002 (not in inventory)" not in chips
    assert "sim-svr-0002" not in _options(page, "t1_exclude_hosts")
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config"]["t1_exclude_hosts"] == [
        "sim-svr-0002", "OFFLINE-RACK-9", "sim-", "sim-svr-0001"]


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_saved_duplicates_are_not_offered_case_insensitively(open_ui, js_path, caller):
    state = _state(t3=["SIM-SVR-0002"])
    page = open_ui(js_path, state)
    _mount(page, caller)
    offered = [h.lower() for h in _options(page, "t3_exclude_hosts")]
    assert "sim-svr-0002" not in offered
    assert len(offered) == 2


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_offers_node_hostname_not_spoke_id(open_ui, js_path, caller):
    hosts = [
        {"spoke_id": "sp-1", "spoke_name": "CS-SPOKE-A", "hostname": "top-a",
         "proxmox": {"node": {"hostname": "node-a"}}},
        {"spoke_id": "sp-2", "hostname": "top-only-b", "proxmox": {"node": {}}},
        {"spoke_id": "sp-3", "proxmox": {"node": {"hostname": "   "}}},
    ]
    page = open_ui(js_path, _state(hosts=hosts))
    _mount(page, caller)
    assert _options(page, "t1_exclude_hosts") == ["node-a", "top-only-b"]


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_empty_array_payload_clears_list(open_ui, js_path, caller):
    state = _state(t3=["sim-svr-0001"])
    page = open_ui(js_path, state)
    _mount(page, caller)
    page.click("button[title='Remove sim-svr-0001 from T3 exclusions']")
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config"]["t3_exclude_hosts"] == []
    assert isinstance(state["puts"][-1]["hub_config"]["t3_exclude_hosts"], list)


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_rapid_saves_are_ordered_and_keep_other_card_keys(open_ui, js_path, caller):
    state = _state(vmid_start="91000",   # the hub stores scalars as strings
                   extra={"usb_auto_provision": "on", "vm_image_1_template_id": "9000"})
    state["put_delay"] = 0.2
    page = open_ui(js_path, state)
    _mount(page, caller)
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0002")
    _wait_puts(page, state, 2, timeout=15.0)
    # Each save snapshots the selection when it is made, so the later PUT carries both.
    assert state["puts"][0]["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0001"]
    assert state["puts"][-1]["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0001", "sim-svr-0002"]
    assert state["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0001", "sim-svr-0002"]
    assert state["hub_config"]["vmid_start"] == "91000"   # scalars are sent as strings (existing behaviour)
    # Keys owned by the VM Auto-Provisioning card survive every GET-merge-PUT.
    assert state["hub_config"]["usb_auto_provision"] == "on"
    assert state["hub_config"]["vm_image_1_template_id"] == "9000"
    assert state["puts"][-1]["hub_config"]["usb_auto_provision"] == "on"
    assert state["puts"][-1]["hub_config"]["vm_image_1_template_id"] == "9000"


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_inventory_error_is_visible_and_removal_still_works(open_ui, js_path, caller):
    state = _state(t1=["sim-svr-0001"], inventory_error=True)
    page = open_ui(js_path, state)
    _mount(page, caller)
    alert = page.locator("[data-cs-hostpick='t1_exclude_hosts'] [role=alert]")
    assert "Could not load host inventory" in alert.inner_text()
    assert page.is_disabled("#cs-hc-t1_exclude_hosts-search")
    assert page.is_disabled("#cs-hc-t1_exclude_hosts-select")
    assert _chip_texts(page, "t1_exclude_hosts")[0].startswith("sim-svr-0001")
    page.click("button[title='Remove sim-svr-0001 from T1 exclusions']")
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config"]["t1_exclude_hosts"] == []


def _wait_for(pred, page, timeout=8.0):
    """Poll a Python-side condition while the browser runs."""
    end = time.time() + timeout
    while not pred():
        if time.time() > end:
            raise AssertionError("condition not reached in time")
        page.wait_for_timeout(50)


def _tenants_seen(state, prefix):
    """Set of tenant_id query values on every logged /sim/api request whose path contains prefix."""
    from urllib.parse import parse_qs, urlparse
    seen = set()
    for _method, url in state.get("requests", []):
        if prefix in url:
            seen.update(parse_qs(urlparse(url).query).get("tenant_id", []))
    return seen


@pytest.mark.parametrize("raw", [
    "sim-svr-0002, OFFLINE-RACK-9",              # legacy delimited text
    '["sim-svr-0002", "OFFLINE-RACK-9"]',        # JSON-array text
], ids=["legacy-comma-text", "json-array-text"])
@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_legacy_raw_saved_values_render_and_save_back_as_list(open_ui, js_path, caller, raw):
    state = _state(t1=raw)
    page = open_ui(js_path, state)
    _mount(page, caller)
    chips = " | ".join(_chip_texts(page, "t1_exclude_hosts"))
    assert "sim-svr-0002" in chips and "OFFLINE-RACK-9 (not in inventory)" in chips
    assert "sim-svr-0002" not in _options(page, "t1_exclude_hosts")
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config"]["t1_exclude_hosts"] == [
        "sim-svr-0002", "OFFLINE-RACK-9", "sim-svr-0001"]


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_save_failure_then_retry_succeeds_and_clears_list(open_ui, js_path, caller):
    state = _state(t1=["sim-svr-0001"])
    state["fail_puts"] = 1
    page = open_ui(js_path, state)
    _mount(page, caller)
    page.click("button[title='Remove sim-svr-0001 from T1 exclusions']")
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'error')")
    assert state["puts"] == [], "a failed save must not reach the stored config"
    assert state["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0001"]
    # The chip is gone locally after the failure; retry by adding the host and removing it again.
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    _wait_puts(page, state, 1)
    page.click("button[title='Remove sim-svr-0001 from T1 exclusions']")
    _wait_puts(page, state, 2)
    assert state["puts"][0]["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0001"]
    assert state["puts"][-1]["hub_config"]["t1_exclude_hosts"] == []
    assert state["hub_config"]["t1_exclude_hosts"] == []


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_inventory_response_after_tenant_switch_is_ignored(open_ui, js_path, caller):
    state = _state()
    state["hold_inventory"] = True
    page = open_ui(js_path, state)
    page.evaluate(f"async () => {{ await {CALLERS[caller]}; }}")
    _wait_for(lambda: "held" in state, page)
    page.evaluate("() => { window.currentTenant = 'tenant-b'; }")
    # The inventory for tenant-a arrives only now, after the switch.
    state["held"].fulfill(status=200, body=json.dumps({"hosts": _hosts(3)}),
                          content_type="application/json")
    page.wait_for_timeout(300)
    assert page.locator("#cs-hc-t1_exclude_hosts-select").count() == 0
    assert "Loading host inventory" in page.inner_text("body")


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_queued_saves_keep_tenant_captured_at_call_time(open_ui, js_path, caller):
    state = _state()
    state["put_delay"] = 0.5   # the first PUT is still running when the second save is queued
    page = open_ui(js_path, state)
    _mount(page, caller)
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0002")
    page.evaluate("() => { window.currentTenant = 'tenant-b'; }")
    _wait_puts(page, state, 2, timeout=15.0)
    assert _tenants_seen(state, "/hub-config") == {"tenant-a"}


def _dashboard_auto_provisioning_source():
    """The real standalone dashboard's renderAutoProvisioning, cut from dashboard.html itself."""
    text = DASHBOARD.read_text(encoding="utf-8")
    start = text.index("async function renderAutoProvisioning")
    end = text.index("// 'Config' bypasses", start)
    return text[start:end]


@pytest.mark.skipif(not (CS_JS.exists() and DASHBOARD.exists()), reason="CS dashboard not found")
def test_standalone_dashboard_auto_provisioning_initializes_pickers(open_ui):
    state = _state(t1=["sim-svr-0002"])
    page = open_ui(CS_JS, state)
    page.add_script_tag(content=_dashboard_auto_provisioning_source())
    page.evaluate("async () => { await renderAutoProvisioning(); }")
    page.wait_for_function("() => !document.body.innerText.includes('Loading host inventory')")
    assert "sim-svr-0001" in _options(page, "t1_exclude_hosts")
    assert "sim-svr-0002" in _chip_texts(page, "t1_exclude_hosts")[0]


# ── cross-card autosave: Hub Config picker vs VM Auto-Provisioning ────────────
# Both cards save through GET-merge-PUT on /tenant/{t}/hub-config, so they must share
# one queue. The harness holds the first PUT open until the test releases it: the second
# card's GET must not start before that PUT completes. No time.sleep ordering here.

SETUP_VARIANTS = [
    pytest.param(LM_JS, id="lm-setup"),
    pytest.param(CS_JS, id="cs-setup",
                 marks=pytest.mark.skipif(not CS_JS.exists(), reason="CS sim-views.js not found")),
]


def _ap_state(**kw):
    """State whose hub_config also carries auto-provision card keys (on/off, slots, one VM image)."""
    s = _state(**kw)
    s["hub_config"].update({"usb_auto_provision": "off", "usb_max_slots": "4",
                            "vm_image_count": "1", "vm_image_1_template_id": "9000"})
    return s


def _hub_gets(state):
    """Number of hub-config GETs the page has made."""
    return sum(1 for m, u in state.get("requests", []) if m == "GET" and "/hub-config" in u)


def _set_field_and_blur(page, sel, value):
    """Type into an auto-provision field and blur it, which is what fires that card's autosave."""
    page.fill(sel, value)
    page.press(sel, "Tab")


def _set_value_silently(page, sel, value):
    """Change a field's value without focus or blur, so no autosave fires."""
    page.evaluate("([s, v]) => { document.querySelector(s).value = v; }", [sel, value])


@pytest.mark.parametrize("order", ["hub-first", "ap-first"])
@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_cross_card_saves_share_one_queue_and_capture_at_enqueue(open_ui, js_path, order):
    state = _ap_state()
    state["hold_puts"] = True
    page = open_ui(js_path, state)
    _mount(page, "setup")

    def trigger_hub():
        page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")

    def trigger_ap():
        _set_value_silently(page, "#cs-ap-vm_image_1_template_id", "9001")   # no focus/blur, no save yet
        _set_field_and_blur(page, "#cs-ap-usb_max_slots", "7")               # one blur saves only the slots value

    first, second = (trigger_hub, trigger_ap) if order == "hub-first" else (trigger_ap, trigger_hub)
    first()
    _wait_for(lambda: "held_put" in state, page)
    gets_before = _hub_gets(state)
    second()
    # Captured at enqueue: these later edits must not reach the hub (set silently, so no blur save).
    _set_value_silently(page, "#cs-ap-usb_max_slots", "9")
    _set_value_silently(page, "#cs-ap-vm_image_1_template_id", "9999")
    # Tenant switch while both saves are still queued: every request keeps the tenant captured at enqueue.
    page.evaluate("() => { window.currentTenant = 'tenant-b'; }")
    page.wait_for_timeout(400)
    assert _hub_gets(state) == gets_before, "second card's GET started before the first PUT was released"
    _release_held_put(state)
    _wait_puts(page, state, 2, timeout=15.0)
    assert state["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0001"]
    assert state["hub_config"]["usb_max_slots"] == "7"
    # The silently changed template was never a save source, so it must not be sent.
    assert state["hub_config"]["vm_image_1_template_id"] == "9000"
    assert all(p["hub_config"]["vm_image_1_template_id"] == "9000" for p in state["puts"])
    assert _tenants_seen(state, "/hub-config") == {"tenant-a"}


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_ap_on_enables_hub_push_and_off_keeps_stored_enable(open_ui, js_path):
    state = _ap_state()
    state["enabled"] = False
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.select_option("#cs-ap-usb_auto_provision", "on")
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config_enabled"] is True
    assert state["enabled"] is True
    page.select_option("#cs-ap-usb_auto_provision", "off")
    _wait_puts(page, state, 2)
    assert state["puts"][-1]["hub_config_enabled"] is True, "Off must preserve the fetched flag, not omit it"
    assert state["enabled"] is True
    assert state["hub_config"]["usb_auto_provision"] == "off"


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_failed_ap_save_does_not_poison_next_cross_card_save(open_ui, js_path):
    state = _ap_state()
    state["fail_puts"] = 1
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.select_option("#cs-ap-usb_auto_provision", "on")
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'error')")
    assert state["puts"] == [], "a failed auto-provision save must not reach the stored config"
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0001"]
    assert state["puts"][-1]["hub_config"]["usb_auto_provision"] == "off"


# ── save reply shape and status-refresh outcome ──────────────────────────────
# A config write succeeds only when the reply says saved:true. HTTP 200 alone is not
# success: the standalone route answers saved:false with 200 when the command fails.
# The auto-provision status refresh runs after a successful write and is reported on
# its own: a refresh failure is never a failed save.

def _toasts(page):
    return page.evaluate("() => window.__toasts || []")


def _saved_toasts(page):
    """Success toasts for a write ("Saved…"). A refresh failure or rejected write must not produce one."""
    return [t for t in _toasts(page) if t[1] == "success" and t[0].startswith("Saved")]


def _refresh_error_toasts(page):
    return [t for t in _toasts(page)
            if t[1] == "error" and t[0].startswith("Config saved, but the auto-provision status did not refresh")]


def _status_calls(state):
    """Number of auto-provision status GETs the page has made."""
    return sum(1 for m, u in state.get("requests", []) if m == "GET" and "/usb-provisioning-status" in u)


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_rejected_save_is_failure_for_both_cards(open_ui, js_path):
    # PUT answers HTTP 200 with saved:false: nothing is stored, no success toast, both cards return false.
    state = _ap_state()
    state["reject_saves"] = True
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'error')")
    assert _saved_toasts(page) == []
    assert state["hub_config"]["t1_exclude_hosts"] == []
    assert page.evaluate("async () => await csSaveHubConfig(document.getElementById('cs-hc-vmid_start'))") is False
    page.select_option("#cs-ap-usb_auto_provision", "on")
    page.wait_for_function("() => (window.__toasts || []).filter(t => t[1] === 'error').length >= 2")
    assert _saved_toasts(page) == []
    assert state["hub_config"]["usb_auto_provision"] == "off"
    assert _status_calls(state) == 0, "a rejected write must not refresh auto-provision status"
    assert page.evaluate("async () => await csSaveAutoProvConfig(document.getElementById('cs-ap-usb_max_slots'))") is False
    assert state.get("rejected", 0) >= 3


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_later_card_still_saves_after_rejected_save(open_ui, js_path):
    state = _ap_state()
    state["reject_saves"] = True
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'error')")
    state["reject_saves"] = False
    page.select_option("#cs-ap-usb_auto_provision", "on")
    _wait_puts(page, state, 1)
    assert state["hub_config"]["usb_auto_provision"] == "on"
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'success')")


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_queued_delivery_is_saved_with_info_toast(open_ui, js_path):
    # saved:true with queued:true: the write is stored and reported as queued (info), never as a failure.
    state = _ap_state()
    state["save_reply"] = {"saved": True, "queued": True}
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    _wait_puts(page, state, 1)
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'info')")
    assert state["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0001"]
    assert _saved_toasts(page) == []


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_status_refresh_success_is_silent(open_ui, js_path):
    state = _ap_state()
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.select_option("#cs-ap-usb_auto_provision", "on")
    _wait_puts(page, state, 1)
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'success')")
    _wait_for(lambda: _status_calls(state) >= 1, page)
    page.wait_for_timeout(200)
    assert _refresh_error_toasts(page) == []


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_status_refresh_http_failure_is_a_refresh_error_not_a_failed_save(open_ui, js_path):
    # Write succeeded (saved:true) and was reported as saved; only the status refresh (HTTP 500) failed.
    state = _ap_state()
    state["status_fail"] = True
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.select_option("#cs-ap-usb_auto_provision", "on")
    _wait_puts(page, state, 1)
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'error')")
    assert state["hub_config"]["usb_auto_provision"] == "on"
    assert len(_saved_toasts(page)) == 1
    assert len(_refresh_error_toasts(page)) == 1
    assert all(t[0].startswith("Config saved") for t in _toasts(page) if t[1] == "error")


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_pending_status_refresh_does_not_block_next_write(open_ui, js_path):
    state = _ap_state()
    state["hold_status"] = True
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.select_option("#cs-ap-usb_auto_provision", "on")
    _wait_puts(page, state, 1)
    _wait_for(lambda: "held_status" in state, page)
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    _wait_puts(page, state, 2)   # the next write completes while the status refresh is still pending
    assert "held_status" in state
    assert state["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0001"]
    _release_held_status(state)
    page.wait_for_timeout(200)
    assert _refresh_error_toasts(page) == []


# ── enable flag under a backend that treats an omitted flag as False ─────────
# The standalone CS setter defaults an omitted hub_config_enabled to False. A save that
# does not own the flag must therefore send the flag it just read. Only these change it:
# AP On (sets True), the hub enable checkbox (sends its own value).

@pytest.mark.parametrize("prior", [True, False], ids=["prior-on", "prior-off"])
@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_ap_on_sets_enable_flag_regardless_of_prior(open_ui, js_path, prior):
    state = _ap_state()
    state["enabled"] = prior
    state["omitted_flag_disables"] = True
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.select_option("#cs-ap-usb_auto_provision", "on")
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config_enabled"] is True
    assert state["enabled"] is True


@pytest.mark.parametrize("prior", [True, False], ids=["prior-on", "prior-off"])
@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_ap_off_save_preserves_fetched_enable_flag_under_omitting_backend(open_ui, js_path, prior):
    state = _ap_state()
    state["enabled"] = prior
    state["omitted_flag_disables"] = True
    page = open_ui(js_path, state)
    _mount(page, "setup")
    _set_field_and_blur(page, "#cs-ap-usb_max_slots", "7")   # an AP field save while Auto-Provision is Off
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config_enabled"] is prior
    assert state["enabled"] is prior
    assert state["hub_config"]["usb_max_slots"] == "7"


@pytest.mark.parametrize("prior", [True, False], ids=["prior-on", "prior-off"])
@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_hub_save_without_enable_checkbox_preserves_fetched_flag(open_ui, js_path, prior):
    state = _ap_state(t1=[])
    state["enabled"] = prior
    state["omitted_flag_disables"] = True
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.evaluate("() => document.getElementById('cs-hc-enabled').remove()")
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config_enabled"] is prior
    assert state["enabled"] is prior
    assert state["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0001"]


@pytest.mark.parametrize("prior", [True, False], ids=["prior-on", "prior-off"])
@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_hub_checkbox_sets_enable_flag_under_omitting_backend(open_ui, js_path, prior):
    state = _ap_state()
    state["enabled"] = prior
    state["omitted_flag_disables"] = True
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.click("#cs-hc-enabled")    # flips the checkbox; the hub card saves the explicit value
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config_enabled"] is (not prior)
    assert state["enabled"] is (not prior)


# ── status refresh vs. last-good fallback ────────────────────────────────────
# A 503 on the auto-provision status refresh must not be served from the last-good cache:
# the refresh failed, so it must be reported. Default config reads keep the last-good fallback.

@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_status_refresh_503_is_reported_not_served_from_cache(open_ui, js_path):
    state = _ap_state()
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.select_option("#cs-ap-usb_auto_provision", "on")
    _wait_puts(page, state, 1)
    _wait_for(lambda: _status_calls(state) >= 1, page)   # a good status answer warms the cache
    page.wait_for_timeout(200)
    state["status_fail"] = True
    state["status_fail_code"] = 503
    page.select_option("#cs-ap-usb_auto_provision", "off")
    _wait_puts(page, state, 2)
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'error')")
    page.wait_for_timeout(300)
    assert len(_refresh_error_toasts(page)) == 1
    assert len(_saved_toasts(page)) == 2, "both writes were stored and must each report success"
    assert [p["hub_config"]["usb_auto_provision"] for p in state["puts"]] == ["on", "off"]


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_default_config_reads_serve_last_good_on_503(open_ui, js_path):
    state = _ap_state(t1=[])
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    _wait_puts(page, state, 1)
    _mount(page, "setup")                                # a good read after the save refreshes the cache
    state["hub_get_status"] = 503
    page.evaluate("async () => { await window.CS_CHILD_RENDERERS['Setup::Proxmox'](); }")
    page.wait_for_function("() => !document.body.innerText.includes('Loading host inventory')")
    assert state.get("hub_get_503", 0) > 0, "the 503 read must actually have been requested"
    assert "Could not load Proxmox config" not in page.inner_text("#cs-content")
    assert any("sim-svr-0001" in c for c in _chip_texts(page, "t1_exclude_hosts"))


# ── saves merge a fresh read, never a cached snapshot ────────────────────────
# A save's GET-merge-PUT must read the backend now. Writing from a last-good snapshot
# would overwrite keys the backend changed since the card last rendered.

@pytest.mark.parametrize("card", ["hub", "ap"])
@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_save_does_not_write_from_a_stale_snapshot(open_ui, js_path, card):
    state = _ap_state(t1=[])
    page = open_ui(js_path, state)
    _mount(page, "setup")                                    # warms the hub-config cache
    state["hub_config"]["server_only_key"] = "new-value"     # backend change after the warm read
    state["hub_get_status"] = 503
    if card == "hub":
        page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    else:
        _set_field_and_blur(page, "#cs-ap-usb_max_slots", "7")
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'error')")
    assert state["puts"] == [], "a save must not write from a stale read"
    assert state["hub_config"]["server_only_key"] == "new-value"
    assert _saved_toasts(page) == []
    state["hub_get_status"] = None                           # the backend recovers
    if card == "hub":
        page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0002")
    else:
        _set_field_and_blur(page, "#cs-ap-usb_max_slots", "6")
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config"]["server_only_key"] == "new-value"
    assert state["hub_config"]["server_only_key"] == "new-value"
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'success')")


# ── ordinary status refreshes keep the last-good fallback ────────────────────
# Only the post-save refresh requires a fresh answer. The VM render and the Enable
# button refresh with no argument, so a 503 there must still show the last-good status.

@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_ordinary_status_refresh_serves_last_good_on_503(open_ui, js_path):
    state = _ap_state()
    page = open_ui(js_path, state)
    _mount(page, "setup")
    _set_field_and_blur(page, "#cs-ap-usb_max_slots", "5")   # a good post-save refresh warms the status cache
    _wait_puts(page, state, 1)
    _wait_for(lambda: _status_calls(state) >= 1, page)
    page.wait_for_timeout(200)
    # Status and Enable controls, appended only if the page does not already have them.
    page.evaluate("""() => {
        if (!document.getElementById('cs-autoprov-status')) {
            const d = document.createElement('div'); d.id = 'cs-autoprov-status'; d.textContent = 'pending';
            document.body.appendChild(d);
        }
        if (!document.getElementById('cs-autoprov-enable-btn')) {
            const b = document.createElement('button'); b.id = 'cs-autoprov-enable-btn'; b.textContent = 'pending';
            document.body.appendChild(b);
        }
    }""")
    state["status_fail"] = True
    state["status_fail_code"] = 503
    page.evaluate("() => window.csToggleAutoProvision(true)")   # ends with an ordinary no-argument refresh
    page.wait_for_function("() => document.getElementById('cs-autoprov-enable-btn').textContent === 'Disabled'",
                           timeout=5000)   # the cached off status settles the button
    assert page.evaluate("() => document.getElementById('cs-autoprov-status').textContent") != "Status: unavailable"
    assert page.evaluate("() => window.__csServingStale === true"), "the 503 must have been served from last-good"


# ── per-field autosave: only the changed field is sent ───────────────────────
# A save sends only the field the user changed. Values the card rendered earlier must not be
# written back over another editor's change, so remote edits to other keys survive.

@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_hub_save_preserves_remote_changes_to_unrelated_keys(open_ui, js_path, caller):
    state = _state(t1=[])
    page = open_ui(js_path, state)
    _mount(page, caller)
    state["hub_config"]["vmid_start"] = 95000                 # remote edits after render
    state["hub_config"]["t3_exclude_hosts"] = ["sim-svr-0002"]
    state["enabled"] = False                                  # master turned off elsewhere
    page.select_option("#cs-hc-t1_exclude_hosts-select", "sim-svr-0001")
    _wait_puts(page, state, 1)
    body = state["puts"][-1]
    assert body["hub_config"]["vmid_start"] == 95000
    assert body["hub_config"]["t3_exclude_hosts"] == ["sim-svr-0002"]
    assert body["hub_config_enabled"] is False
    assert state["hub_config"]["t1_exclude_hosts"] == ["sim-svr-0001"]


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_hub_focus_and_blur_without_edit_makes_no_put(open_ui, js_path, caller):
    state = _state(t1=[])
    page = open_ui(js_path, state)
    _mount(page, caller)
    page.focus("#cs-hc-vmid_start")
    page.press("#cs-hc-vmid_start", "Tab")
    page.wait_for_timeout(400)
    assert state["puts"] == []


@pytest.mark.parametrize("js_path, caller", VARIANTS)
def test_blank_hub_field_is_not_saved_and_says_so(open_ui, js_path, caller):
    state = _state(t1=[])
    page = open_ui(js_path, state)
    _mount(page, caller)
    _set_field_and_blur(page, "#cs-hc-vmid_start", "")
    page.wait_for_function("() => (window.__toasts || []).some(t => t[0] === "
                           "'Blank value was not saved; edit this field to retry')")
    page.wait_for_timeout(300)
    assert state["puts"] == []


@pytest.mark.parametrize("remote_mode", ["on", "off"])
@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_ap_save_preserves_remote_changes_to_unrelated_keys(open_ui, js_path, remote_mode):
    state = _ap_state()
    page = open_ui(js_path, state)
    _mount(page, "setup")
    state["hub_config"]["cpu_provision_threshold"] = "70"     # remote edits after render
    state["hub_config"]["usb_auto_provision"] = remote_mode
    state["enabled"] = remote_mode == "on"
    _set_field_and_blur(page, "#cs-ap-usb_max_slots", "7")
    _wait_puts(page, state, 1)
    body = state["puts"][-1]
    assert body["hub_config"]["cpu_provision_threshold"] == "70"
    assert body["hub_config"]["usb_auto_provision"] == remote_mode
    assert body["hub_config_enabled"] is (remote_mode == "on")
    assert state["hub_config"]["usb_max_slots"] == "7"


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_ap_field_save_does_not_reenable_remotely_disabled_hub(open_ui, js_path):
    state = _ap_state()
    state["hub_config"]["usb_auto_provision"] = "on"
    state["enabled"] = False                                  # hub push disabled elsewhere
    page = open_ui(js_path, state)
    _mount(page, "setup")
    _set_field_and_blur(page, "#cs-ap-usb_max_slots", "7")
    _wait_puts(page, state, 1)
    assert state["puts"][-1]["hub_config_enabled"] is False
    assert state["enabled"] is False


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_ap_focus_and_blur_without_edit_makes_no_put(open_ui, js_path):
    state = _ap_state()
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.focus("#cs-ap-usb_max_slots")
    page.press("#cs-ap-usb_max_slots", "Tab")
    page.wait_for_timeout(400)
    assert state["puts"] == []


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_image_count_edit_saves_count_only(open_ui, js_path):
    state = _ap_state()
    state["hub_config"].update({"vm_image_count": "2", "vm_image_2_template_id": "9002", "vm_image_2_pct": "50"})
    page = open_ui(js_path, state)
    _mount(page, "setup")
    state["hub_config"]["vm_image_1_template_id"] = "9100"    # remote edit after render
    _set_field_and_blur(page, "#cs-ap-vm_image_count", "3")
    _wait_puts(page, state, 1)
    page.wait_for_timeout(300)
    assert len(state["puts"]) == 1
    body = state["puts"][-1]["hub_config"]
    assert body["vm_image_count"] == "3"
    assert body["vm_image_1_template_id"] == "9100"
    assert state["hub_config"]["vm_image_1_template_id"] == "9100"
    assert page.input_value("#cs-ap-vm_image_count") == "3"


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_image_row_edit_patches_only_that_key(open_ui, js_path):
    state = _ap_state()
    state["hub_config"].update({"vm_image_count": "2", "vm_image_1_pct": "50",
                                "vm_image_2_template_id": "9002", "vm_image_2_pct": "50"})
    page = open_ui(js_path, state)
    _mount(page, "setup")
    state["hub_config"]["vm_image_count"] = "4"               # remote count and row edits after render
    state["hub_config"]["vm_image_2_pct"] = "30"
    _set_field_and_blur(page, "#cs-ap-vm_image_1_pct", "60")
    _wait_puts(page, state, 1)
    body = state["puts"][-1]["hub_config"]
    assert body["vm_image_count"] == "4"
    assert body["vm_image_2_pct"] == "30"
    assert body["vm_image_1_pct"] == "60"


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_pool_clear_preserves_other_fields(open_ui, js_path):
    state = _ap_state()
    state["hub_config"]["sim_pool"] = "poolA"
    page = open_ui(js_path, state)
    _mount(page, "setup")
    page.wait_for_function("() => document.getElementById('cs-ap-pool-note').textContent !== 'loading pools…'")
    state["hub_config"]["usb_max_slots"] = "12"               # remote edit after render
    page.select_option("#cs-ap-sim_pool", "")
    _wait_puts(page, state, 1)
    body = state["puts"][-1]["hub_config"]
    assert body["sim_pool"] == ""
    assert body["usb_max_slots"] == "12"
    assert state["hub_config"]["sim_pool"] == ""


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_failed_save_is_not_replayed_by_next_unrelated_save(open_ui, js_path):
    state = _ap_state()
    page = open_ui(js_path, state)
    _mount(page, "setup")
    state["fail_puts"] = 1
    _set_field_and_blur(page, "#cs-ap-usb_max_slots", "7")
    page.wait_for_function("() => (window.__toasts || []).some(t => t[1] === 'error' && t[0].includes('to retry'))")
    _set_field_and_blur(page, "#cs-ap-cpu_provision_threshold", "75")
    _wait_puts(page, state, 1)
    body = state["puts"][-1]["hub_config"]
    assert body["cpu_provision_threshold"] == "75"
    assert body["usb_max_slots"] == "4", "the failed typed value must not ride along on an unrelated save"


@pytest.mark.parametrize("js_path", SETUP_VARIANTS)
def test_unknown_or_missing_save_source_is_refused_without_get_or_put(open_ui, js_path):
    state = _ap_state()
    page = open_ui(js_path, state)
    _mount(page, "setup")
    gets_before = _hub_gets(state)
    result = page.evaluate("""async () => {
        const mk = id => { const el = document.createElement('input'); el.id = id; el.value = '5'; return el; };
        return [
            await window.csSaveAutoProvConfig(mk('cs-ap-vm_image_21_pct')),
            await window.csSaveAutoProvConfig(mk('cs-ap-vm_image_0_template_id')),
            await window.csSaveAutoProvConfig(mk('cs-ap-not_a_key')),
            await window.csSaveAutoProvConfig(),
            await window.csSaveHubConfig(mk('cs-hc-not_a_key')),
            await window.csSaveHubConfig(),
        ];
    }""")
    assert result == [False] * 6
    assert state["puts"] == []
    assert _hub_gets(state) == gets_before
