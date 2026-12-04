"""WebUI access and placement invariants for System diagnostics."""

import ast
import json
import os
import re
import subprocess
from webui_src import main_js_source


MAIN_JS = os.path.abspath(os.path.join(
    os.path.dirname(__file__), "..", "..", "WebUI", "main.js"))
INDEX_HTML = os.path.abspath(os.path.join(
    os.path.dirname(__file__), "..", "..", "WebUI", "index.html"))


def _src():
    return main_js_source()


def _function(name):
    src = _src()
    start = src.index(name)
    depth = 0
    for i in range(src.index("{", start), len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    raise AssertionError(f"unbalanced {name}")


def test_diagnostics_is_the_final_system_tab():
    match = re.search(r"^\s*settings:\s*(\[[^\n]+\]),$", _src(), re.MULTILINE)
    assert match
    assert ast.literal_eval(match.group(1))[-1] == "Diagnostics"


def test_diagnostics_navigation_requires_global_admin():
    set_subview = _function("async function setSubView(")
    assert "subMenu === 'Diagnostics' && !isAdmin()" in set_subview

    render_top_nav = _function("function renderTopNav(")
    assert "m === 'Diagnostics' && !isAdmin()" in render_top_nav


def test_only_syslog_diagnostics_is_open_to_tenant_admins():
    # Syslog collector diagnostics are tenant-scoped; System stays global-only.
    assert "TENANT_ADMIN_DIAGNOSTICS = new Set(['syslog'])" in _src()
    assert "!tenantDiagnosticsAllowed(currentView)" in _function("async function setSubView(")
    assert "!tenantDiagnosticsAllowed(viewId)" in _function("function renderTopNav(")


def test_diagnostics_status_shortcut_requires_global_admin():
    indicators = _function("function renderSpokeIndicators(")
    assert "_hubWrap.classList.toggle('hidden', !isAdmin())" in indicators
    assert "setSubView('Hub Status')" in indicators
    assert "_mdWrap.classList.toggle('cursor-pointer', isAdmin())" in indicators
    assert "if (!isAdmin()) return;" in indicators
    assert "setSubView('Diagnostics')" in indicators
    update_status = _function("async function updateStatus(")
    assert "fetch('/status' + _footerStatusQuery())" in update_status
    assert "tenantAtRequest !== currentTenant || userAtRequest !== currentUser" in update_status
    assert update_status.rfind("tenantAtRequest !== currentTenant") > update_status.index(
        "const diagData =")
    assert "_applyHubHealth(diagData, statusData.spoke_health)" in update_status
    assert "_clearFooterModuleStatus();" in _function("async function setTenant(")


def test_footer_hub_status_is_hidden_for_tenants_and_opens_system_hub_status():
    """Run footer handlers for both roles and verify the Hub Status destination."""
    source = _function("function renderSpokeIndicators(")
    test_js = "\n".join((
        _function("function _statusCols("),
        _function("function _statusGrid("),
        source,
        """
const nav = [];
function render(admin) {
    const ids = [
        'hub-status-dot', 'module-status-dot', 'hub-status-container',
        'module-status-container', 'system-status-tooltip', 'system-status-group'
    ];
    const elements = Object.fromEntries(ids.map(id => [id, {
        className: '', style: {}, innerHTML: '', hidden: false, listeners: {},
        classList: { toggle(name, value) { if (name === 'hidden') this.hidden = value; } },
        addEventListener(name, callback) { this.listeners[name] = callback; },
        getBoundingClientRect() { return { right: 1200 }; }
    }]));
    globalThis.document = { getElementById: id => elements[id] || null };
    globalThis.window = { hubOnline: true, innerWidth: 1200, spokeHealth: {}, activeAlerts: [] };
    globalThis.isAdmin = () => admin;
    globalThis.setView = value => nav.push(['view', value]);
    globalThis.setSubView = value => nav.push(['subview', value]);
    renderSpokeIndicators();
    return elements;
}
const adminElements = render(true);
adminElements['hub-status-container'].listeners.click({ stopPropagation() {} });
const tenantElements = render(false);
tenantElements['hub-status-container'].listeners.click({ stopPropagation() {} });
console.log(JSON.stringify({
    adminHidden: adminElements['hub-status-container'].classList.hidden,
    tenantHidden: tenantElements['hub-status-container'].classList.hidden,
    nav
}));
""",
    ))
    result = subprocess.run(["node", "-e", test_js], capture_output=True, text=True, check=True)
    rendered = json.loads(result.stdout)
    assert rendered["adminHidden"] is False
    assert rendered["tenantHidden"] is True
    assert rendered["nav"] == [["view", "settings"], ["subview", "Hub Status"]]
    with open(INDEX_HTML, encoding="utf-8") as index:
        footer = index.read()
    assert 'id="hub-status-container" class="hidden' in footer
    assert 'id="system-status-group" class="flex items-center gap-4 group relative" onclick=' not in footer


def test_module_status_tooltip_lists_only_unhealthy_spokes():
    """Verify healthy spokes are omitted from the footer tooltip."""
    indicators = _function("function renderSpokeIndicators(")
    assert "if (!isPerfectGreen)" in indicators
    assert "problemCount++;" in indicators
    assert "No errors or warnings" in indicators


def test_module_status_tooltip_and_dot_show_active_alert_states():
    """Exercise footer rendering across realtime and active-alert states."""
    source = "\n".join((
        _function("function _statusCols("),
        _function("function _statusGrid("),
        _function("function renderSpokeIndicators("),
        """
const ids = [
    'hub-status-dot', 'module-status-dot', 'module-status-container',
    'system-status-tooltip', 'system-status-group'
];
function render(spokeHealth, activeAlerts) {
    const elements = Object.fromEntries(ids.map(id => [id, {
        className: '',
        style: {},
        innerHTML: '',
        classList: { toggle() {} },
        addEventListener() {},
        getBoundingClientRect() { return { right: 1200 }; }
    }]));
    globalThis.document = { getElementById: id => elements[id] || null };
    globalThis.window = { hubOnline: true, innerWidth: 1200, spokeHealth, activeAlerts };
    renderSpokeIndicators();
    return {
        tooltip: elements['system-status-tooltip'].innerHTML,
        moduleDot: elements['module-status-dot'].className
    };
}
globalThis.isAdmin = () => false;
globalThis.escapeHtml = value => String(value);
const warning = [{
    source: 'spoke_out_of_contact', tier: 'warning',
    spoke_id: 's1', name: 'Spoke 1'
}];
const error = [{
    source: 'spoke_out_of_contact', tier: 'error',
    spoke_id: 's1', name: 'Spoke 1'
}];
const fleetAvailability = [{
    source: 'fleet_availability', tier: 'warning',
    spoke_id: 'fleet:t1', name: 'Fleet availability'
}];
console.log(JSON.stringify({
    healthyWithAlert: render(
        { s1: { online: true, error: false, name: 'Spoke 1' } }, warning
    ),
    noRealtimeSpokes: render({}, warning),
    healthyWithError: render(
        { s1: { online: true, error: false, name: 'Spoke 1' } }, error
    ),
    noRealtimeSpokesWithFleetAlert: render({}, fleetAvailability),
    healthyWithFleetAlert: render(
        { s1: { online: true, error: false, name: 'Spoke 1' } }, fleetAvailability
    )
}));
""",
    ))
    result = subprocess.run(["node", "-e", source], capture_output=True, text=True, check=True)
    tooltips = json.loads(result.stdout)
    assert "Out-of-contact alerts" in tooltips["healthyWithAlert"]["tooltip"]
    assert "No errors or warnings" not in tooltips["healthyWithAlert"]["tooltip"]
    assert "bg-yellow-500" in tooltips["healthyWithAlert"]["moduleDot"]
    assert "Out-of-contact alerts" in tooltips["noRealtimeSpokes"]["tooltip"]
    assert "No spokes connected" not in tooltips["noRealtimeSpokes"]["tooltip"]
    assert "bg-yellow-500" in tooltips["noRealtimeSpokes"]["moduleDot"]
    assert "bg-red-500" in tooltips["healthyWithError"]["moduleDot"]
    assert "Fleet availability" in tooltips["noRealtimeSpokesWithFleetAlert"]["tooltip"]
    assert "bg-slate-500" in tooltips["noRealtimeSpokesWithFleetAlert"]["moduleDot"]
    assert "bg-green-500" in tooltips["healthyWithFleetAlert"]["moduleDot"]
