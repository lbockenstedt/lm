"""Exercise the Compliance view's real actions and stale-tenant guards."""
import json

import pytest
from test_webui_safe_html import _run
from webui_src import WEBUI


def test_compliance_navigation_and_inventory_are_wired():
    """The new view is reached through navigation and tenant-switch loaders."""
    main = (WEBUI / "main.js").read_text()
    shell = (WEBUI / "index.html").read_text()
    loader = (WEBUI / "js/reports-alerts-security.js").read_text()
    assert "button.id = 'nav-compliance'" in main
    assert "compliance: ['Overview', 'Accounts', 'API Credentials']" in main
    assert "lmViews.compliance(document.getElementById('compliance-content'))" in main
    assert "case 'compliance':" in loader and "VIEW_LOADERS.compliance();" in loader
    assert 'js/views/compliance.js?v=__WEBUI_VERSION__' in shell
    assert "['pfsense','pfSense Firewall']" in (WEBUI / "js/module-management.js").read_text()
    assert "case 'pfsense':" in (WEBUI / "js/nw.js").read_text()


@pytest.mark.parametrize("uuid", ["ABCDEFAB-1234-4123-8123-123456789ABC", "ABCDEFAB123441238123123456789ABC"])
def test_credential_view_hides_uuid_names_and_escapes_public_metadata_without_vendor_actions(uuid):
    """The actual credential table, choices and history hide UUID names and read only the hub cache."""
    module = (WEBUI / "js/views/compliance-credentials.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'compliance';
        globalThis.currentSubView = 'API Credentials';
        globalThis.currentTenant = 't1';
        globalThis.lmViews = {{}};
        globalThis.isTenantAdmin = () => true;
        globalThis.isAdmin = () => false;
        globalThis.showToast = () => {{}};
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const uuid = {json.dumps(uuid)};
        const report = {{instances: [{{id: 'connection-1', name: '<connection>', vault_name: '<vault>',
            protected: [], credentials: [
                {{id: 'key-1', name: uuid, status: 'available', can_delete: true}},
                {{id: 'key-2', name: '<integration>', status: 'protected', can_delete: false}}],
            history: [{{name: uuid, at: 100000, outcome: 'deleted', actor: '<admin>'}}]}}]}};
        const calls = [];
        globalThis.fetch = async (url, options) => {{
            calls.push([url, options.method]);
            return {{ok: true, json: async () => report}};
        }};
        await import({json.dumps(module)});
        lmViews.complianceCredentials(root);
        await new Promise(setImmediate);
        root._lmActions.chooseCredential({{value: 'key-1'}});
        console.log(JSON.stringify({{hidden: !root.innerHTML.includes(uuid),
            unnamed: root.innerHTML.includes('Unnamed API credential'),
            escaped: ['connection', 'vault', 'integration', 'admin'].every(
                text => root.innerHTML.includes('&lt;' + text + '&gt;')), calls}}));
    """)
    assert all(result[key] for key in ("hidden", "unnamed", "escaped"))
    assert result["calls"] == [["/tenant/compliance/credentials?tenant=t1", "GET"]]


@pytest.mark.parametrize("role,read_only,allowed", [
    ("tenant", False, True), ("global", False, True),
    ("tenant", True, False), ("global", True, False),
])
def test_credential_inventory_actions_follow_admin_and_read_only_role(role, read_only, allowed):
    """Global and tenant admins see the same controls unless read-only."""
    module = (WEBUI / "js/views/compliance-credentials.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'compliance'; globalThis.currentSubView = 'API Credentials';
        globalThis.currentTenant = 't1'; globalThis.lmViews = {{}};
        globalThis.isTenantAdmin = () => {json.dumps(role)} === 'tenant';
        globalThis.isAdmin = () => {json.dumps(role)} === 'global';
        globalThis.currentUser = {{permissions: {{read_only: {json.dumps(read_only)}}}}};
        globalThis.showToast = () => {{}};
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const report = {{instances: [{{id: 'i', name: 'Workspace', vault_name: 'key',
            protected: [], credentials: [], history: []}}]}};
        const calls = [];
        globalThis.fetch = async (url, options) => {{
            calls.push([url, options.method]);
            return {{ok: true, json: async () => report}};
        }};
        await import({json.dumps(module)});
        const view = lmViews.complianceCredentials(root);
        await new Promise(setImmediate);
        const visible = root.innerHTML.includes('Inventory now');
        await root._lmActions.audit({{dataset: {{id: 'i'}}}});
        console.log(JSON.stringify({{visible, editable: view.state.canEdit, calls}}));
    """)
    assert result["visible"] is allowed
    assert result["editable"] is allowed
    assert len(result["calls"]) == (2 if allowed else 1)


def test_protection_toggle_revert_restores_controls_and_clears_deletion_consent():
    """The actual action compares saved selections instead of treating every toggle as dirty."""
    module = (WEBUI / "js/views/compliance-credentials.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'compliance'; globalThis.currentSubView = 'API Credentials';
        globalThis.currentTenant = 't1'; globalThis.lmViews = {{}};
        globalThis.isTenantAdmin = () => true; globalThis.isAdmin = () => false;
        globalThis.showToast = () => {{}};
        let disabled = 0;
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}},
            querySelectorAll() {{ return [{{setAttribute() {{ disabled++; }}}}]; }} }};
        const report = {{instances: [{{id: 'connection', name: 'Workspace', vault_name: 'Vault',
            protected: [{{id: 'critical', name: 'Critical'}}], credentials: [
                {{id: 'critical', name: 'Critical', status: 'protected', can_delete: false}},
                {{id: 'retired', name: 'Retired', status: 'available', can_delete: true}}],
            history: []}}]}};
        globalThis.fetch = async () => ({{ok: true, json: async () => report}});
        await import({json.dumps(module)});
        const view = lmViews.complianceCredentials(root);
        await new Promise(setImmediate);
        root._lmActions.chooseCredential({{value: 'retired'}});
        root._lmActions.confirm({{checked: true}});
        let selected = [];
        const save = {{disabled: true}};
        const form = {{dataset: {{id: 'connection'}}, querySelector() {{return save;}},
            querySelectorAll() {{return selected.map(value => ({{value}}));}}}};
        const input = {{closest() {{return form;}}}};
        root._lmActions.protectionInput(input);
        const changed = !save.disabled && disabled === 1;
        selected = ['critical'];
        root._lmActions.protectionInput(input);
        console.log(JSON.stringify({{changed, reverted: save.disabled,
            consentCleared: view.state.confirmed === false,
            selected: view.state.credential,
            usableChoice: root.innerHTML.includes('value="retired"')}}));
    """)
    assert all(result[k] for k in ("changed", "reverted", "consentCleared", "usableChoice"))
    assert result["selected"] == "retired"


@pytest.mark.parametrize("tenant_tab", [False, True])
def test_both_nw_scan_actions_render_partial_discovery_without_success_toasts(tenant_tab):
    """The actual caller functions retain scan data and show an explicit warning in both screens."""
    path = WEBUI / ("js/nw.js" if tenant_tab else "js/settings.js")
    function = "runNwTenantScan" if tenant_tab else "runNwScan"
    marker = "// Tenant-tab variant" if tenant_tab else "// Shared scan-result markup"
    result = _run(f"""
        import fs from 'node:fs'; import vm from 'node:vm';
        const source = fs.readFileSync({json.dumps(str(path))}, 'utf8');
        const start = source.indexOf('async function {function}(');
        vm.runInThisContext(source.slice(start, source.indexOf({json.dumps(marker)}, start)));
        const element = {{value: '', checked: false, innerHTML: ''}};
        globalThis.document = {{getElementById: () => element}};
        globalThis.currentTenant = 't1';
        globalThis.lmViews = {{}};
        globalThis._nwtSelectedCreds = globalThis._nwtSources = globalThis._nwtParseList =
            globalThis._nwScanSources = globalThis._nwScanParseList = () => [];
        globalThis._nwActiveTenant = () => 't1';
        globalThis.loadAllDevices = () => {{}};
        const data = {{status: 'partial', warnings: ['Evidence saved as Unknown'],
            identified: [{{hostname: 'SWITCH'}}], added: [{{id: 'device'}}], moved: []}};
        globalThis.setupFetch = async () => ({{ok: true, json: async () => data}});
        let rendered;
        globalThis._renderNwScanResults = d => {{rendered = d;}};
        globalThis._renderNwScanResults2 = (_, d) => {{rendered = d;}};
        const toasts = []; globalThis.showToast = (message, type) => toasts.push([message, type]);
        await globalThis.{function}(null, false);
        console.log(JSON.stringify({{rendered: rendered === data, toasts}}));
    """)
    assert result["rendered"]
    assert result["toasts"] == [["Evidence saved as Unknown", "warning"]]


@pytest.mark.parametrize("role", ["tenant", "global"])
def test_real_compliance_actions_escape_evidence_and_save_key_dates(role):
    """Rendering performs only a cache read; audits and date saves are explicit."""
    module = (WEBUI / "js/views/compliance.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'compliance';
        globalThis.currentTenant = 't1';
        globalThis.lmViews = {{}};
        globalThis.isTenantAdmin = () => {json.dumps(role)} === 'tenant';
        globalThis.isAdmin = () => {json.dumps(role)} === 'global';
        globalThis.showToast = () => {{}};
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const report = {{
            tenant_name: '<tenant>', coverage: {{collected: 1, partial: 0, unknown: 0}},
            firewalls: [{{id: 'f1', name: '<firewall>', address: '192.0.2.1',
                status: 'collected', evidence: {{rules: [{{order: 1, description: '<policy>',
                    interface: 'WAN', direction: 'in', action: 'pass', protocol: 'tcp',
                    source: {{address: 'any', port: 'any'}},
                    destination: {{address: '192.0.2.10', port: '443'}}}}],
                    nat: [], limitations: []}}}}],
            credentials: {{targets: []}}, api_keys: [], key_providers: ['Mist'], vault_names: ['mist'],
        }};
        const calls = [];
        globalThis.fetch = async (url, options) => {{
            calls.push([url, options.body && JSON.parse(options.body)]);
            return {{ok: true, json: async () => report}};
        }};
        await import({json.dumps(module)});
        lmViews.compliance(root);
        await new Promise(setImmediate);
        const initialReadsOnly = calls.length === 1 && !calls[0][1];
        root._lmActions.select({{dataset: {{id: 'f1'}}}});
        const escaped = root.innerHTML.includes('&lt;policy&gt;')
            && root.innerHTML.includes('&lt;firewall&gt;') && !root.innerHTML.includes('<policy>');
        const ports = root.innerHTML.includes('443');
        await root._lmActions.audit({{dataset: {{id: 'f1'}}}});
        await root._lmActions.trackKey({{elements: {{
            provider: {{value: 'Mist'}}, name: {{value: 'Mist production'}},
            vault_name: {{value: 'mist'}}, issued_at: {{value: '2026-01-01'}},
            expires_at: {{value: ''}},
        }}}});
        console.log(JSON.stringify({{initialReadsOnly, escaped, ports, calls}}));
    """)
    assert result["initialReadsOnly"] and result["escaped"] and result["ports"]
    writes = [body for _, body in result["calls"] if body]
    assert writes == [{"tenant": "t1", "device_id": "f1"},
                      {"tenant": "t1", "provider": "Mist", "name": "Mist production",
                       "vault_name": "mist", "issued_at": 1767225600, "expires_at": None}]


def test_compliance_discards_a_slow_previous_tenant():
    """A tenant switch cannot render another tenant's delayed report."""
    module = (WEBUI / "js/views/compliance.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'compliance';
        globalThis.currentTenant = 't1';
        globalThis.lmViews = {{}};
        globalThis.isTenantAdmin = () => true;
        globalThis.isAdmin = () => false;
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const pending = [];
        globalThis.fetch = () => new Promise(resolve => pending.push(resolve));
        await import({json.dumps(module)});
        lmViews.compliance(root);
        globalThis.currentTenant = 't2';
        lmViews.compliance(root);
        pending[0]({{ok: true, json: async () => ({{tenant_name: 'OLD TENANT'}})}});
        await new Promise(setImmediate);
        console.log(JSON.stringify({{hidden: !root.innerHTML.includes('OLD TENANT')}}));
    """)
    assert result["hidden"]


def test_partial_firewall_audit_never_toasts_complete_success():
    """Parsed configuration without runtime evidence is visibly incomplete."""
    module = (WEBUI / "js/views/compliance.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'compliance';
        globalThis.currentTenant = 't1';
        globalThis.lmViews = {{}};
        globalThis.isTenantAdmin = () => true;
        globalThis.isAdmin = () => false;
        const toasts = [];
        globalThis.showToast = (...args) => toasts.push(args);
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const report = {{
            tenant_name: 'One', coverage: {{}},
            firewalls: [{{id: 'f1', name: 'Firewall', status: 'partial',
                evidence: {{rules: [], nat: [], limitations: []}}}}],
            credentials: {{targets: []}}, api_keys: [],
        }};
        globalThis.fetch = async () => ({{ok: true, json: async () => report}});
        await import({json.dumps(module)});
        lmViews.compliance(root);
        await new Promise(setImmediate);
        await root._lmActions.audit({{dataset: {{id: 'f1'}}}});
        console.log(JSON.stringify({{toasts}}));
    """)
    assert result["toasts"][-1][1] == "info"
    assert "partial" in result["toasts"][-1][0].lower()


def test_compliance_discards_an_older_same_tenant_refresh():
    """Older reads cannot overwrite the newest evidence on the same tenant."""
    module = (WEBUI / "js/views/compliance.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'compliance';
        globalThis.currentTenant = 't1';
        globalThis.lmViews = {{}};
        globalThis.isTenantAdmin = () => true;
        globalThis.isAdmin = () => false;
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const pending = [];
        globalThis.fetch = () => new Promise(resolve => pending.push(resolve));
        await import({json.dumps(module)});
        lmViews.compliance(root);
        root._lmActions.refresh();
        const report = name => ({{tenant_name: name, coverage: {{}}, firewalls: [],
            credentials: {{targets: []}}, api_keys: []}});
        pending[1]({{ok: true, json: async () => report('NEW EVIDENCE')}});
        await new Promise(setImmediate);
        pending[0]({{ok: true, json: async () => report('OLD EVIDENCE')}});
        await new Promise(setImmediate);
        console.log(JSON.stringify({{fresh: root.innerHTML.includes('NEW EVIDENCE')
            && !root.innerHTML.includes('OLD EVIDENCE')}}));
    """)
    assert result["fresh"]
