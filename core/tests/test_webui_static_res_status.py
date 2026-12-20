"""The static-reservation status line (staticResStatusView in
WebUI/js/sync-sources.js) in headless Chromium: every state the card can be
in says what it is, including the ones that used to show nothing."""
import json
import os
from urllib.parse import urlparse

import pytest

from webui_src import WEBUI

if os.environ.get("CI"):
    from playwright import sync_api
else:
    sync_api = pytest.importorskip("playwright.sync_api")

ON = {"enabled": True}
ROWS = {"reserved": [{"ip": "192.0.2.50"}], "conflicts": [], "errors": []}

# (config fetch, status fetch) → (tone, text fragment). undefined = loading.
CASES = [
    ("undefined", "undefined", "muted", "Loading…"),
    ("'failed'", "undefined", "error", "Could not load the settings"),
    ("{}", "undefined", "muted", "Off."),
    (ON, "undefined", "muted", "Loading the last pass"),
    (ON, "'failed'", "error", "Could not load the last pass"),
    (ON, {"status": "x"}, "error", "Unexpected status reply"),
    (ON, {"status": {"static_reservations": "x"}}, "error", "Unexpected status reply"),
    (ON, {"status": {}}, "warn", "reports no pass status"),
    (ON, {"status": {"static_reservations": {"visibility_reason": "no_permission"}}},
     "muted", "need the DHCP right"),
    (ON, {"status": {"static_reservations": {"visibility_reason": "tenant"}}},
     "muted", "No pass has run yet"),
    (ON, {"status": {"static_reservations": {"status": "ok", "visibility_reason": "no_tenant"}}},
     "ok", "Switch into a tenant"),
    (ON, {"status": {"static_reservations": {"status": "error", "visibility_reason": "no_tenant"}}},
     "error", "Last pass: error"),
    (ON, {"status": {"static_reservations": {"status": "disabled", "visibility_reason": "no_tenant"}}},
     "muted", "Last pass: disabled"),
    (ON, {"status": {"static_reservations": {"status": "disabled", "reason": "dns/dhcp sync is off"}}},
     "muted", "Off (dns/dhcp sync is off)"),
    (ON, {"status": {"static_reservations": {"status": "unsupported"}}}, "warn", "too old"),
    (ON, {"status": {"static_reservations": dict(ROWS, status="conflicts")}}, "warn", "conflicts"),
    (ON, {"status": {"static_reservations": dict(
        ROWS, status="error", errors=[{"error": "no strict kea read"}])}}, "error", "no strict kea read"),
    (ON, {"status": {"static_reservations": dict(ROWS, status="ok")}}, "ok", "reserved 1"),
    (ON, {"status": {"static_reservations": {"status": "skipped"}}}, "muted", "nothing to check"),
    (ON, {"status": {"static_reservations": {"status": "ok", "visibility_reason": "tenant",
                                             "skipped_reasons": {"outside any dhcp scope": 12,
                                                                 "no netbox ip": 30}}}},
     "ok", "Skipped: no netbox ip × 30, outside any dhcp scope × 12"),
    (ON, {"status": {"static_reservations": {"status": "degraded"}}}, "error", "Unexpected status reply"),
]


def _js(value):
    """A case argument as JavaScript: strings are already JS, dicts become JSON."""
    return value if isinstance(value, str) else json.dumps(value)


def test_every_status_card_state_has_its_own_text_and_tone():
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()

        def serve(route):
            path = urlparse(route.request.url).path.lstrip("/")
            if path:
                route.fulfill(path=str(WEBUI / path))
            else:
                route.fulfill(content_type="text/html", body="<meta charset=\"utf-8\"><div></div>")

        page.route("http://lm.test/**", serve)
        page.goto("http://lm.test/")
        page.add_script_tag(url="/js/sync-sources.js")
        got = [page.evaluate(f"staticResStatusView({_js(c)}, {_js(s)})")
               for c, s, _tone, _text in CASES]
        browser.close()
    for (c, s, tone, text), view in zip(CASES, got):
        assert view["tone"] == tone and text in view["text"], (c, s, view)


# ── the rows below the status line and the "Use new MAC" button ─────────────

OLD, NEW = "02:00:00:00:00:0a", "02:00:00:00:00:0b"
CONFLICT = {"ip": "192.0.2.50", "mac": NEW, "old_mac": OLD, "reason": "reserved for another mac",
            "replace": "waiting before replacing"}


def _page(p, routes=None, tenant_qs=""):
    """A blank page with sync-sources.js loaded; ``routes`` maps a path to a
    JSON reply (status, body), recording each request it answers as (path,
    method, body, query). ``tenant_qs`` is what the tenant picker's
    _tenantQS() returns."""
    seen = []

    def serve(route):
        path = urlparse(route.request.url).path
        if routes and path in routes:
            seen.append((path, route.request.method, route.request.post_data,
                         urlparse(route.request.url).query))
            status, body = routes[path]
            route.fulfill(status=status, content_type="application/json", body=json.dumps(body))
        elif path.lstrip("/"):
            route.fulfill(path=str(WEBUI / path.lstrip("/")))
        else:
            route.fulfill(content_type="text/html", body=(
                "<meta charset=\"utf-8\"><input type=\"checkbox\" id=\"static-res-enabled\">"
                "<input id=\"static-res-interval\"><input type=\"checkbox\" id=\"static-res-auto-replace\">"
                "<div id=\"static-res-status\"></div><div id=\"static-res-action-msg\"></div>"
                "<div id=\"static-res-rows\"></div>"))

    browser = p.chromium.launch()
    page = browser.new_page()
    page.route("http://lm.test/**", serve)
    page.goto("http://lm.test/")
    page.add_script_tag(content=(
        "window.setupFetch = (u, o) => fetch(u, o);"
        "window._spokeFetch = async (u) => { const r = await fetch(u);"
        " return { ok: r.ok, data: await r.json() }; };"
        "window.showToast = () => {};"
        + (f"window._tenantQS = () => {json.dumps(tenant_qs)};" if tenant_qs else "")))
    page.add_script_tag(url="/js/sync-sources.js")
    return browser, page, seen


def _sync(**p):
    """A sync-status body whose static_reservations is ``p`` for a tenant view."""
    return {"status": {"static_reservations": dict(p, visibility_reason="tenant")}}


def test_rows_offer_the_button_only_for_a_different_mac_conflict():
    cases = [
        (_sync(conflicts=[CONFLICT, {"ip": "192.0.2.51", "mac": NEW, "reason": "leased to another mac"},
                          {"ip": "192.0.2.54", "mac": NEW, "old_mac": OLD, "reason": "netbox mac differs"}],
               pending_replace=[{"ip": "192.0.2.52", "old_mac": OLD, "new_mac": NEW, "first_seen_age": 900},
                                {"ip": "192.0.2.55", "old_mac": OLD, "new_mac": NEW, "first_seen_age": 900,
                                 "old_mac_unconfirmed": True}],
               replaced=[{"ip": "192.0.2.53", "old_mac": OLD, "new_mac": NEW, "interface": {"id": 1, "after": {"mac_address": NEW}}}]),
         [("conflict", True, ""), ("conflict", False, None), ("conflict", False, None),
          ("pending", False, None), ("pending", False, None), ("replaced", False, None)]),
        # An older netbox spoke: the button is there but disabled, with the reason.
        (_sync(replace_supported=False, conflicts=[{"ip": "192.0.2.50", "mac": NEW,
                                                     "reason": "reserved for another mac"}]),
         [("conflict", True, "The netbox spoke is too old for this; update it.")]),
        # No tenant view, or no reply: no rows at all.
        ({"status": {"static_reservations": {"status": "conflicts", "visibility_reason": "no_tenant"}}}, []),
        (None, []),
    ]
    with sync_api.sync_playwright() as p:
        browser, page, _ = _page(p)
        got = [page.evaluate(f"staticResRowsView({json.dumps(s)})") for s, _ in cases]
        browser.close()
    for (s, want), rows in zip(cases, got):
        assert [(r["kind"], bool(r["action"]), (r["action"] or {}).get("disabled"))
                for r in rows] == want, s
    assert "first seen 15 min ago" in got[0][3]["text"]
    assert "no sweep or agent can confirm the old MAC is gone" in got[0][4]["text"]
    assert "with its interface" in got[0][5]["text"]


def test_use_new_mac_confirms_posts_shows_the_result_and_refreshes():
    routes = {
        "/setup/config": (200, {"global_config": {"static_ip_reservations": {"enabled": True}}}),
        "/api/dns-dhcp/sync-status": (200, _sync(status="conflicts", conflicts=[CONFLICT])),
        "/setup/static-reservations/use-new-mac": (409, {"detail": "cannot replace: old mac holds a lease"}),
    }
    with sync_api.sync_playwright() as p:
        browser, page, seen = _page(p, routes, tenant_qs="?tenant=t-a")
        page.evaluate("loadStaticResConfig()")
        page.wait_for_selector("#static-res-rows button")
        assert page.is_checked("#static-res-auto-replace")
        # Cancelled: nothing is sent.
        page.once("dialog", lambda d: d.dismiss())
        page.click("#static-res-rows button")
        assert not [s for s in seen if s[1] == "POST"]
        # Confirmed: the hub's refusal is shown and the card reloads.
        page.once("dialog", lambda d: d.accept())
        before = len([s for s in seen if s[0] == "/api/dns-dhcp/sync-status"])
        page.click("#static-res-rows button")
        page.wait_for_function(
            "document.getElementById('static-res-action-msg').textContent.includes('old mac holds')")
        posts = [s for s in seen if s[1] == "POST"]
        page.wait_for_timeout(200)
        reloads = len([s for s in seen if s[0] == "/api/dns-dhcp/sync-status"]) - before
        msg_class = page.get_attribute("#static-res-action-msg", "class")
        browser.close()
    assert json.loads(posts[0][2]) == {"ip": "192.0.2.50", "old_mac": OLD, "new_mac": NEW}
    assert "text-red-600" in msg_class and reloads >= 1
    # The rows and the button act in the tenant the admin switched into.
    assert {q for path, _m, _b, q in seen if path != "/setup/config"} == {"tenant=t-a"}


def test_the_auto_replace_box_follows_the_setting_and_is_saved():
    # null is off, as the hub reads it (only a missing value means on).
    routes = {"/setup/config": (200, {"global_config": {"static_ip_reservations": {
        "enabled": False, "auto_replace": None}}})}
    with sync_api.sync_playwright() as p:
        browser, page, seen = _page(p, routes)
        page.evaluate("loadStaticResConfig()")
        page.evaluate("document.getElementById('static-res-auto-replace').checked = true")
        page.evaluate("loadStaticResConfig()")
        page.wait_for_function("!document.getElementById('static-res-auto-replace').checked")
        page.check("#static-res-auto-replace")
        page.evaluate("saveStaticResConfig()")
        page.wait_for_timeout(200)
        posts = [s for s in seen if s[1] == "POST"]
        browser.close()
    assert json.loads(posts[0][2])["config"]["static_ip_reservations"]["auto_replace"] is True


# ── the repo-sync card: spoke names, status dots and the hub update message ──

NAMED = "11111111-1111-4111-8111-111111111111"      # named by its hostname
ESCAPED = "22222222-2222-4222-8222-222222222222"    # display name holds markup
UNNAMED = "33333333-3333-4333-8333-333333333333"    # roster name is the id itself
UUID_NAME = "44444444-4444-4444-8444-444444444444"  # its only name is a UUID
HEALTHY = "66666666-6666-4666-8666-666666666666"    # not in the roster; header knows it
ESC_NAME = '<img src=x onerror="window.x()">&'
PENDING = {"spokes": [
    {"spoke_id": NAMED, "display_name": NAMED, "hostname": "pXmX-01"},
    {"spoke_id": ESCAPED, "display_name": ESC_NAME, "hostname": "physical-host"},
    {"spoke_id": UNNAMED, "display_name": UNNAMED, "hostname": ""},
    {"spoke_id": UUID_NAME, "display_name": "55555555-5555-4555-8555-555555555555", "hostname": ""},
    {"spoke_id": "ab", "display_name": "ab", "hostname": ""},
]}
SPOKES = [f"{NAMED}: triggered (pxmx)", f"{ESCAPED}: failed (pxmx)", f"{UNNAMED}: up-to-date",
          f"{UUID_NAME}: cooldown", f"{HEALTHY}: offline", "ab: deferred"]
# (status dot, label, hover title) for each row in SPOKES, in order.
EXPECT_ROWS = [("bg-green-500", "pXmX-01".upper(), "pXmX-01".upper()),
               ("bg-red-500", ESC_NAME.upper(), ESC_NAME.upper()),
               ("bg-slate-400", "UNKNOWN DEVICE", "UNKNOWN DEVICE"),
               ("bg-amber-400", "UNKNOWN DEVICE", "UNKNOWN DEVICE"),
               ("bg-amber-400", "HEALTH NAME", "HEALTH NAME"), ("bg-amber-400", "AB", "AB")]
ROWS_JS = ("Array.from(document.querySelectorAll('#repo-sync-status .space-y-1')[0].children)"
           ".map(d => [d.children[0].className, d.children[1].textContent, d.children[1].title])")
# The page has no escapeHtml or fmtDate (they live in other WebUI files): a copy of the escaper.
ESCAPE_JS = """
window.escapeHtml = s => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
window.fmtDate = () => 'date';
"""
# (hub.message from the hub, what the card shows). The first four are the legacy
# update_pipeline.py messages; the last two must pass through unchanged.
MESSAGES = [
    ("Updated Hub to 2.9.1. No restart needed — only static assets changed, already live. Spoke updates triggered.",
     "Updated Hub. No restart needed — only static assets changed, already live. Spoke updates triggered."),
    ("Updated Hub to 2.9.1 and triggered spoke updates. Server is restarting (rolled back automatically if it fails to boot)...",
     "Updated Hub and triggered spoke updates. Server is restarting (rolled back automatically if it fails to boot)..."),
    ("Hub update FAILED — still at 2.9.0, target was 2.9.1. Check hub logs (update_pipeline). 2 spoke update(s) attempted.",
     "Hub update FAILED. Check hub logs (update_pipeline). 2 spoke update(s) attempted."),
    ("Update successful. Hub is current at 2.9.1. 3 spoke(s) updating to latest.",
     "Update successful. Hub is current. 3 spoke(s) updating to latest."),
    ("Hub update FAILED: disk full at /opt/lm (errno 28).", "Hub update FAILED: disk full at /opt/lm (errno 28)."),
    ("Updated Hub to 2.9.1 in dry-run mode. Nothing changed.", "Updated Hub to 2.9.1 in dry-run mode. Nothing changed."),
]


def _repo_sync(hub_message=None, spokes=()):
    """A repo-sync status body with one successful hub pass and ``spokes`` lines."""
    return {"last_sync_ts": 1700000000, "hub": {"status": "success", "message": hub_message},
            "spokes": list(spokes), "provisioning_repos": []}


def _repo_page(p, routes):
    """_page with the repo-sync card's element, the escaper and a header spokeHealth map."""
    browser, page, _seen = _page(p, routes)
    page.evaluate("document.body.insertAdjacentHTML('beforeend', '<div id=\"repo-sync-status\"></div>')")
    page.add_script_tag(content=ESCAPE_JS)
    page.evaluate(f"window.spokeHealth = {json.dumps({HEALTHY: {'name': 'Health Name'}})}")
    return browser, page


def test_repo_sync_names_spokes_and_never_shows_a_uuid():
    """Display name, then hostname, then header name; escape names and hide UUIDs."""
    routes = {"/setup/repo-sync/status": (200, _repo_sync(spokes=SPOKES)),
              "/setup/pending_spokes": (200, PENDING)}
    with sync_api.sync_playwright() as p:
        browser, page = _repo_page(p, routes)
        page.evaluate("loadRepoSyncStatus()")
        rows = page.evaluate(ROWS_JS)
        html = page.inner_html("#repo-sync-status")
        has_img = page.query_selector("#repo-sync-status img") is not None
        browser.close()
    got = [(next(c for c in cls.split() if c.startswith("bg-")), text, title) for cls, text, title in rows]
    assert got == EXPECT_ROWS
    assert not has_img
    assert all(sid not in html for sid in (NAMED, ESCAPED, UNNAMED, UUID_NAME, HEALTHY, "55555555"))


def test_repo_sync_names_fall_back_when_the_roster_fails():
    """A failed name fetch is logged, and the rows still show health names or 'Unknown device'."""
    routes = {"/setup/repo-sync/status": (200, _repo_sync(spokes=SPOKES)),
              "/setup/pending_spokes": (500, {"detail": "boom"})}
    with sync_api.sync_playwright() as p:
        browser, page = _repo_page(p, routes)
        logs = []
        page.on("console", lambda m: logs.append((m.type, m.text)))
        page.evaluate("loadRepoSyncStatus()")
        rows = page.evaluate(ROWS_JS)
        browser.close()
    assert [label for _cls, label, _title in rows] == ["UNKNOWN DEVICE"] * 4 + ["HEALTH NAME", "AB"]
    assert any(t == "error" and "spoke names unavailable" in txt for t, txt in logs)


def test_repo_sync_hub_message_drops_only_the_legacy_version_numbers():
    """The four legacy update messages lose their version numbers; anything else is unchanged."""
    routes = {"/setup/repo-sync/status": (200, _repo_sync()), "/setup/pending_spokes": (200, PENDING)}
    with sync_api.sync_playwright() as p:
        browser, page = _repo_page(p, routes)
        got = []
        for msg, _want in MESSAGES:
            routes["/setup/repo-sync/status"] = (200, _repo_sync(msg))
            page.evaluate("loadRepoSyncStatus()")
            got.append(page.evaluate("document.querySelector('#repo-sync-status p.mt-1').textContent"))
        browser.close()
    assert got == [want for _msg, want in MESSAGES]


def test_monitoring_sync_error_reply_is_not_toasted_as_success():
    """An ERROR inside the relayed reply must not produce the success toast."""
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.set_content('<button id="mon-sync-run-btn">Sync now</button>')
        page.add_script_tag(path=str(WEBUI / "js/sync-sources.js"))
        page.evaluate("""() => {
            window.apiJson = async () => ({payload: {data: {
                status: 'ERROR', errors: ['host refresh failed']
            }}});
            window.showToast = (message, tone) => { window.toast = [message, tone]; };
            window.loadMonitoringSync = async () => {};
        }""")
        page.evaluate("runMonitoringSyncNow()")
        toast = page.evaluate("window.toast")
        browser.close()
    assert toast == ["Sync failed: host refresh failed", "error"]


# ── System → Sync: out-of-contact alerts and the VM sync agent dropdown ─────

ALERT_ID = "77777777-7777-4777-8777-777777777777"
AGENT_A, AGENT_B = "Agent-A", "agent-B"
ALERTS = {"active_alerts": [{"spoke_id": ALERT_ID, "display_name": "pXmX-02", "tier": "error",
                             "duration_s": 600, "since_ts": 1700000000, "detail": "no heartbeat"}]}
VM_SOURCES = {"sources": [{"name": "pxmx", "label": "Proxmox", "connected": True}],
              "agents": [{"agent_id": AGENT_A, "hostname": "hOsT-a", "nodes": [], "vm_count": 0},
                         {"agent_id": AGENT_B, "cluster": "cLusTer-b", "nodes": ["nOde1", "nOde2"],
                          "vm_count": 3}]}
# loadSpokeAlerts and loadVmSyncSources call apiJson, which lives in another WebUI file.
API_JSON_JS = "window.apiJson = async (u) => { const r = await fetch(u); return r.json(); };"


def test_alert_names_and_vm_agents_show_uppercase_with_raw_values_kept():
    """Alert and VM dropdown names show uppercase; the alert title, option value and saved pick stay raw."""
    routes = {"/setup/spoke-alerts": (200, ALERTS), "/setup/vm-sync/sources": (200, VM_SOURCES)}
    with sync_api.sync_playwright() as p:
        browser, page, _ = _page(p, routes)
        page.add_script_tag(content=ESCAPE_JS + API_JSON_JS)
        page.evaluate("""document.body.insertAdjacentHTML('beforeend',
            '<div id="spoke-alerts-status"></div><select id="vm-sync-source"></select>'
            + '<select id="vm-sync-agent"></select>')""")
        page.evaluate("loadSpokeAlerts()")
        name = page.inner_text("#spoke-alerts-status span.font-mono")
        title = page.get_attribute("#spoke-alerts-status span.font-mono", "title")
        prose = page.inner_text("#spoke-alerts-status p.text-xs")
        tier = page.inner_text("#spoke-alerts-status span.rounded-full")
        page.evaluate("loadVmSyncSources()")
        opts = page.evaluate("Array.from(document.getElementById('vm-sync-agent').options)"
                             ".map(o => [o.value, o.textContent])")
        page.select_option("#vm-sync-agent", AGENT_B)
        page.evaluate("loadVmSyncSources()")  # re-run: the pinned pick must survive
        kept = page.eval_on_selector("#vm-sync-agent", "s => s.value")
        browser.close()
    assert (name, title, tier) == ("PXMX-02", ALERT_ID, "error")
    assert prose.startswith("out of contact 10m") and "since" in prose
    assert opts == [["", "All connected servers"],
                    [AGENT_A, "HOST-A · 0 VMs"],
                    [AGENT_B, "CLUSTER-B [NODE1, NODE2] · 3 VMs"]]
    assert kept == AGENT_B


@pytest.mark.parametrize("names", ["missing", "uuid", "mixed"])
def test_alert_and_vm_fallbacks_hide_uuid_names_but_keep_diagnostic_identities(names):
    """Both actual browser consumers skip UUID-valued names and retain raw request identities."""
    value = ALERT_ID if names != "missing" else ""
    fallback = "Host-Fallback" if names == "mixed" else value
    alerts = {"active_alerts": [{"spoke_id": ALERT_ID, "display_name": value,
                                 "name": fallback, "tier": "error"}]}
    sources = {"sources": [], "agents": [{"agent_id": ALERT_ID, "cluster": value,
                                         "hostname": fallback, "vm_count": 0}]}
    routes = {"/setup/spoke-alerts": (200, alerts), "/setup/vm-sync/sources": (200, sources)}
    with sync_api.sync_playwright() as p:
        browser, page, _ = _page(p, routes)
        page.add_script_tag(content=ESCAPE_JS + API_JSON_JS)
        page.evaluate("""document.body.insertAdjacentHTML('beforeend',
            '<div id="spoke-alerts-status"></div><select id="vm-sync-source"></select>'
            + '<select id="vm-sync-agent"></select>')""")
        page.evaluate("loadSpokeAlerts()")
        label = page.inner_text("#spoke-alerts-status span.font-mono")
        title = page.get_attribute("#spoke-alerts-status span.font-mono", "title")
        page.evaluate("loadVmSyncSources()")
        option = page.evaluate("document.getElementById('vm-sync-agent').options[1].textContent")
        identifier = page.evaluate("document.getElementById('vm-sync-agent').options[1].value")
        browser.close()
    expected = "HOST-FALLBACK" if names == "mixed" else "UNKNOWN DEVICE"
    assert label == expected and option == expected + " · 0 VMs"
    assert title == identifier == ALERT_ID
