"""Exercise tenant rotation controls under the existing Node UI harness."""
import json

import pytest

from test_webui_safe_html import _run
from webui_src import WEBUI


def test_console_source_change_event_allows_leaving_unavailable_current_mode():
    """Real delegated change events enable named mode, reject unavailable current and ignore stale scope."""
    module = (WEBUI / "js/views/credential-rotation.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.lmViews = {{}};
        const module = await import({json.dumps(module)});
        const html = String(module.consoleSourceMarkup({{selected: true, available: false}}, 't1'));
        // Derive the event attributes from rendered markup, not the handler itself.
        const tag = html.match(/<select\\b[^>]*>/)[0];
        const attrs = Object.fromEntries([...tag.matchAll(/(data-[\\w-]+)="([^"]*)"/g)]
            .map(match => [match[1], match[2]]));
        const button = {{disabled: /<button\\b[^>]*\\bdisabled\\b/.test(html)}};
        const select = {{tagName: 'SELECT', value: 'named', selectedOptions: [{{disabled: false}}],
            getAttribute: attr => attrs[attr],
            closest: selector => attrs[selector.slice(1, -1)] ? select : null}};
        const listeners = {{}};
        const root = {{isConnected: true, contains: el => el === select,
            addEventListener: (type, handler) => listeners[type] = handler,
            querySelector: () => button}};
        let active = true;
        module.bindConsoleSource(root, () => active);
        const initiallyDisabled = button.disabled;
        listeners.change({{target: select}});
        const namedEnabled = !button.disabled;
        select.value = 'current_password';
        select.selectedOptions = [{{disabled: true}}];
        listeners.change({{target: select}});
        const currentDisabled = button.disabled;
        active = false;
        select.value = 'named';
        select.selectedOptions = [{{disabled: false}}];
        listeners.change({{target: select}});
        console.log(JSON.stringify({{initiallyDisabled, namedEnabled, currentDisabled,
            staleUnchanged: button.disabled}}));
    """)
    assert all(result.values())


def test_console_named_controls_explain_current_password_switch():
    """The actual modal warns only when its named controls change the active source."""
    path = WEBUI / "js/pxmx-console.js"
    result = _run(f"""
        import {{readFileSync}} from 'node:fs';
        const source = readFileSync({json.dumps(str(path))}, 'utf8');
        const start = source.indexOf('async function openConsoleCredentialsModal()');
        const end = source.indexOf('\\n}}\\n\\n// Persist which vault accounts', start) + 2;
        const open = new Function('return (' + source.slice(start, end) + ')')();
        globalThis.document = {{createElement: () => ({{}})}};
        globalThis._consoleTenantQuery = () => '?tenant=t1';
        globalThis.escapeHtml = value => String(value);
        globalThis.escJsAttr = value => String(value);
        globalThis.lmViews = {{}};
        let mounted, selected;
        globalThis._mountModal = modal => mounted = modal.innerHTML;
        globalThis.fetch = async url => ({{ok: true, json: async () => url.includes('/candidates')
            ? {{candidates: [{{name: 'account', username: 'operator'}}],
                current_password: {{selected}}}}
            : {{read_only: true, tenant: 't1', source: selected ? 'current_password' : 'cred_vault'}}}});
        selected = true;
        await open();
        const current = mounted;
        selected = false;
        await open();
        console.log(JSON.stringify({{current, named: mounted}}));
    """)
    assert "switches from Current Password to named accounts" in result["current"]
    assert "Current Password is active." in result["current"]
    assert "switches from Current Password" not in result["named"]
    assert "Every account is tried" in result["named"]


def test_current_password_picker_explains_tenant_eligibility():
    """The actual picker labels current sources with their owning-tenant restriction."""
    path = WEBUI / "js/external-dns-dhcp.js"
    result = _run(f"""
        import {{readFileSync}} from 'node:fs';
        const source = readFileSync({json.dumps(str(path))}, 'utf8');
        const start = source.indexOf('async function _instanceVaultCredOptions(');
        const end = source.indexOf('\\n}}\\n\\n// The <select> markup', start) + 2;
        const options = new Function('return (' + source.slice(start, end) + ')')();
        globalThis.apiJson = async () => ({{secrets: [], current_passwords: [
            {{bucket: 't1', label: 'Tenant One', available: true}},
            {{bucket: 't2', label: 'Tenant Two', available: false}}]}});
        console.log(JSON.stringify(await options(true)));
    """)
    assert all("device/scan tenant only" in row["label"] for row in result)
    assert result[1]["disabled"]


@pytest.mark.parametrize(("reason", "message"), [
    ("no_connected_target", "no matching connected Console agent"),
    ("delivery_incomplete", "Console credential refresh is pending"),
])
def test_console_current_source_is_write_only_and_reports_pending(reason, message):
    """Saving a source sends no secret and distinguishes pending delivery."""
    module = (WEBUI / "js/views/credential-rotation.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.lmViews = {{}};
        const toasts = [], calls = [];
        globalThis.showToast = (...args) => toasts.push(args);
        globalThis.openConsoleCredentialsModal = () => {{}};
        globalThis.fetch = async (url, options) => {{
            calls.push([url, JSON.parse(options.body)]);
            return {{ok: true, json: async () => ({{module_refresh: {{status: 'pending',
                modules: {{console: {{reason_code: {json.dumps(reason)}}}}}}}}})}};
        }};
        const root = {{isConnected: true, addEventListener() {{}},
            querySelector: () => ({{value: 'current_password'}}),
            querySelectorAll: () => [{{checked: true, dataset: {{name: 'old-account'}}}}],
            remove() {{this.isConnected = false;}}}};
        const module = await import({json.dumps(module)});
        module.bindConsoleSource(root, () => true);
        await root._lmActions.saveConsoleSource({{dataset: {{tenant: 't1'}}}});
        console.log(JSON.stringify({{calls, toasts, removed: !root.isConnected}}));
    """)
    assert result["calls"] == [["/api/console/credentials/selection",
                               {"tenant": "t1", "source": "current_password", "selected": None}]]
    assert result["toasts"][0][1] == "warning"
    assert message in result["toasts"][0][0]
    assert result["removed"]


def test_named_source_save_without_candidate_boxes_preserves_selection():
    """Omit selection when the modal cannot display named-account checkboxes."""
    module = (WEBUI / "js/views/credential-rotation.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.lmViews = {{}};
        globalThis.showToast = () => {{}};
        globalThis.openConsoleCredentialsModal = () => {{}};
        let body;
        globalThis.fetch = async (_url, options) => {{
            body = JSON.parse(options.body);
            return {{ok: true, json: async () => ({{}})}};
        }};
        const root = {{isConnected: true, addEventListener() {{}},
            querySelector: () => ({{value: 'named'}}), querySelectorAll: () => [],
            remove() {{this.isConnected = false;}}}};
        const module = await import({json.dumps(module)});
        module.bindConsoleSource(root, () => true);
        await root._lmActions.saveConsoleSource({{dataset: {{tenant: 't1'}}}});
        console.log(JSON.stringify(body));
    """)
    assert result == {"tenant": "t1", "source": "named"}


def test_console_source_escapes_unavailable_reason_and_keeps_selection():
    """Unavailable current mode remains identifiable without injecting provider text."""
    module = (WEBUI / "js/views/credential-rotation.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.lmViews = {{}};
        const module = await import({json.dumps(module)});
        const html = module.consoleSourceMarkup({{
            selected: true, available: false, reason: '<script>provider</script>',
        }}, 't1');
        console.log(JSON.stringify({{html: String(html)}}));
    """)
    assert "&lt;script&gt;provider&lt;/script&gt;" in result["html"]
    assert "<script>" not in result["html"]
    assert 'value="current_password" selected' in result["html"]
    assert "disabled" in result["html"]


def test_console_source_ignores_changed_or_detached_scope():
    """A stale modal cannot write or reopen another tenant's modal."""
    module = (WEBUI / "js/views/credential-rotation.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.lmViews = {{}};
        let calls = 0, toasts = 0, reopened = 0, resolve;
        globalThis.showToast = () => toasts++;
        globalThis.openConsoleCredentialsModal = () => reopened++;
        globalThis.fetch = () => {{calls++; return new Promise(done => resolve = done);}};
        const root = {{isConnected: true, addEventListener() {{}},
            querySelector: () => ({{value: 'current_password'}}), querySelectorAll: () => [],
            remove() {{throw Error('stale modal removed');}}}};
        let active = false;
        const module = await import({json.dumps(module)});
        module.bindConsoleSource(root, () => active);
        await root._lmActions.saveConsoleSource({{dataset: {{tenant: 't1'}}}});
        active = true;
        const pending = root._lmActions.saveConsoleSource({{dataset: {{tenant: 't1'}}}});
        root.isConnected = false;
        resolve({{ok: true, json: async () => ({{}})}});
        await pending;
        console.log(JSON.stringify({{calls, toasts, reopened}}));
    """)
    assert result == {"calls": 1, "toasts": 0, "reopened": 0}


def test_rotation_controls_stage_write_only_values_and_escape_report():
    """Policy, staging and checks use the tenant API without rendering secrets."""
    module = (WEBUI / "js/views/credential-rotation.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'credvault';
        globalThis.lmViews = {{}};
        globalThis.showToast = () => {{}};
        const root = {{ isConnected: true, innerHTML: '', addEventListener() {{}} }};
        const report = {{
            policy: {{ period_days: 30, enabled: true }},
            groups: [{{name: '<network>'}}],
            counts: {{current: 0, unknown: 1}},
            targets: [{{ id: 'd1', target: '<switch>', credential: '<network>',
                status: 'unknown', desired_version: 2, check_supported: true, reset_supported: true }}],
        }};
        const calls = [];
        globalThis.fetch = async (url, options) => {{
            calls.push([url, options.body && JSON.parse(options.body)]);
            return {{ok: true, json: async () => options.method === 'GET' ? report : {{status: 'ok'}}}};
        }};
        await import({json.dumps(module)});
        lmViews.credentialRotation(root, 't1', [{{fields: ['password']}}]);
        await new Promise(setImmediate);
        const escaped = root.innerHTML.includes('&lt;switch&gt;');
        const checked = root.innerHTML.includes('checked');
        const warning = root.innerHTML.includes('NW polling may fail until devices accept the new Current Password');
        const password = {{value: 'new-synthetic-password'}};
        const psk = {{value: 'synthetic-passphrase'}};
        const form = {{
            elements: {{name: {{value: '<network>'}}, field: {{value: 'password'}},
                value: password, psk}},
            querySelectorAll: () => [password, psk],
        }};
        root._lmActions.stage(form);
        await new Promise(setImmediate);
        const cleared = password.value === '' && psk.value === '';
        const hidden = !root.innerHTML.includes('new-synthetic-password')
            && !root.innerHTML.includes('synthetic-passphrase');
        root._lmActions.policy({{elements: {{period: {{value: '60'}}, enabled: {{checked: true}}}},
            querySelectorAll: () => []}});
        await new Promise(setImmediate);
        root._lmActions.check({{dataset: {{name: '<network>', device: 'd1'}}}});
        await new Promise(setImmediate);
        root._lmActions.apply({{dataset: {{name: '<network>', device: 'd1'}}}});
        await new Promise(setImmediate);
        console.log(JSON.stringify({{escaped, checked, warning, cleared, hidden, calls}}));
    """)
    assert all(result[k] for k in ("escaped", "checked", "warning", "cleared", "hidden"))
    writes = [body for _, body in result["calls"] if body]
    assert writes == [
        {"bucket": "t1", "name": "<network>", "value": {"password": "new-synthetic-password"},
         "psk": "synthetic-passphrase"},
        {"bucket": "t1", "period_days": 60, "enabled": True},
        {"bucket": "t1", "name": "<network>", "device_id": "d1"},
        {"bucket": "t1", "name": "<network>", "device_id": "d1"},
    ]


def test_rotation_reports_no_target_without_obscuring_other_module_delivery():
    """A missing target for one module does not imply all agents are offline."""
    module = (WEBUI / "js/views/credential-rotation.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'credvault';
        globalThis.lmViews = {{}};
        const toasts = [];
        globalThis.showToast = (...args) => toasts.push(args);
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        globalThis.fetch = async (_url, options) => ({{ok: true, json: async () =>
            options.method === 'GET'
                ? {{policy: {{}}, groups: [], counts: {{}}, targets: []}}
                : {{module_refresh: {{status: 'pending', modules: {{
                    nw: {{status: 'pending', reason_code: 'no_connected_target'}},
                    console: {{status: 'queued'}}
                }}}}}}}});
        await import({json.dumps(module)});
        lmViews.credentialRotation(root, 't1', []);
        await new Promise(setImmediate);
        root._lmActions.policy({{elements: {{period: {{value: '60'}}, enabled: {{checked: true}}}},
            querySelectorAll: () => []}});
        await new Promise(setImmediate);
        console.log(JSON.stringify(toasts));
    """)
    assert result == [["Saved; at least one module has no matching connected agent. "
                       "Device passwords are unchanged.", "warning"]]


def test_rotation_ignores_stale_bucket_reply():
    """Switching buckets discards a slow prior response."""
    module = (WEBUI / "js/views/credential-rotation.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'credvault';
        globalThis.lmViews = {{}};
        globalThis.showToast = () => {{}};
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const pending = [];
        globalThis.fetch = (url, options) => new Promise(resolve => pending.push(resolve));
        await import({json.dumps(module)});
        lmViews.credentialRotation(root, 't1', []);
        lmViews.credentialRotation(root, 't2', []);
        pending[0]({{ok: true, json: async () => ({{
            policy: {{period_days: 7}}, groups: [], counts: {{}},
            targets: [{{target: 'OLD TENANT', status: 'unknown'}}],
        }})}});
        await new Promise(setImmediate);
        console.log(JSON.stringify({{hidden: !root.innerHTML.includes('OLD TENANT')}}));
    """)
    assert result["hidden"]


def test_current_password_selector_and_shared_scan_report_are_write_only():
    """The control selects a vault entry; evidence and names are safely escaped."""
    module = (WEBUI / "js/views/credential-rotation.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'credvault';
        globalThis.lmViews = {{}};
        globalThis.showToast = () => {{}};
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const report = {{policy: {{period_days: 30}}, groups: [{{name: '<network>'}}],
            counts: {{}}, targets: [], current_password: '<network>',
            scan_credentials: [{{target: '<switch>', credential: '<login>',
                status: 'non_compliant', reason: '<reason>', last_checked_at: 100000}}]}};
        const calls = [];
        globalThis.fetch = async (url, options) => {{
            if (options.body) calls.push([url, JSON.parse(options.body)]);
            return {{ok: true, json: async () => report}};
        }};
        const module = await import({json.dumps(module)});
        lmViews.credentialRotation(root, 't1', []);
        await new Promise(setImmediate);
        const psk = {{value: ''}}, button = {{}};
        const form = {{elements: {{name: {{value: '<network>'}}, psk}},
            querySelector: () => button, querySelectorAll: () => [psk]}};
        root._lmActions.currentInput({{form}});
        const requiresPsk = button.disabled === true;
        psk.value = 'synthetic-passphrase';
        root._lmActions.currentInput({{form}});
        const enabled = button.disabled === false;
        form.elements.name.value = ''; psk.value = '';
        root._lmActions.currentInput({{form}});
        const clearingAllowed = button.disabled === false;
        form.elements.name.value = '<network>'; psk.value = 'synthetic-passphrase';
        root._lmActions.current(form);
        await new Promise(setImmediate);
        console.log(JSON.stringify({{calls, requiresPsk, enabled, clearingAllowed, cleared: psk.value === '',
            hidden: !root.innerHTML.includes('synthetic-passphrase'),
            escaped: root.innerHTML.includes('&lt;switch&gt;') && root.innerHTML.includes('&lt;login&gt;'),
            evidence: root.innerHTML.includes('Non-compliant'),
            shared: String(module.scanPasswordMarkup(report)).includes('NW scan password evidence')}}));
    """)
    assert all(result[key] for key in ("requiresPsk", "enabled", "clearingAllowed", "cleared", "hidden", "escaped", "evidence", "shared"))
    assert result["calls"] == [[
        "/tenant/cred-vault/rotation/current",
        {"bucket": "t1", "name": "<network>", "psk": "synthetic-passphrase"}]]


def test_global_admin_selector_hides_rotation_and_rejects_stale_tenant_actions():
    """The limited selector shows no device controls and cannot submit after a tenant switch."""
    module = (WEBUI / "js/views/credential-rotation.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'credvault';
        globalThis.currentTenant = 't1';
        globalThis.lmViews = {{}};
        const toasts = [], calls = [], selections = [];
        globalThis.showToast = (...args) => toasts.push(args);
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        let current = null;
        globalThis.fetch = async (url, options) => {{
            calls.push([url, options.body && JSON.parse(options.body)]);
            if (options.body) current = JSON.parse(options.body).name;
            return {{ok: true, json: async () => options.method === 'GET'
                ? {{groups: [{{name: '<tenant-password>'}}], current_password: current}}
                : {{name: current, module_refresh: {{status: 'pending', modules: {{
                    console: {{status: 'pending', reason_code: 'tenant_admin_required'}}
                }}}}}}}};
        }};
        await import({json.dumps(module)});
        lmViews.credentialRotation(root, 't1', [], true, name => selections.push(name));
        await new Promise(setImmediate);
        const html = root.innerHTML;
        const psk = {{value: 'synthetic-passphrase'}};
        const form = {{elements: {{name: {{value: '<tenant-password>'}}, psk}},
            querySelectorAll: () => [psk]}};
        root._lmActions.current(form);
        await new Promise(setImmediate);
        const cleared = psk.value === '';
        currentTenant = 't2';
        psk.value = 'synthetic-passphrase';
        root._lmActions.current(form);
        await new Promise(setImmediate);
        console.log(JSON.stringify({{html, calls, toasts, selections, cleared}}));
    """)
    assert "&lt;tenant-password&gt;" in result["html"]
    assert all(text not in result["html"] for text in
               ("Stage credential", "Save policy", "Check SSH", "Reset password"))
    assert result["cleared"]
    assert [url for url, body in result["calls"] if body] == ["/tenant/cred-vault/rotation/current"]
    assert result["selections"] == [None, "<tenant-password>", "<tenant-password>"]
    assert any("tenant administrator" in toast[0] and toast[1] == "warning"
               for toast in result["toasts"])


def test_vault_entry_defaults_to_active_tenant_but_reload_preserves_bucket():
    """Refreshing after a vault write does not redirect an administrator's bucket."""
    path = WEBUI / "js/reports-alerts-security.js"
    result = _run(f"""
        import {{readFileSync}} from 'node:fs';
        const source = readFileSync({json.dumps(str(path))}, 'utf8');
        const start = source.indexOf('async function loadCredVault(');
        const end = source.indexOf('\\n}}\\n\\nfunction _cvBucketLabel', start) + 2;
        const load = new Function('return (' + source.slice(start, end) + ')')();
        globalThis.document = {{getElementById: () => ({{}})}};
        let buckets = [{{bucket: 't1'}}, {{bucket: 't2'}}];
        globalThis.apiJson = async () => ({{is_global_admin: true, buckets}});
        globalThis.currentTenant = 't1';
        globalThis._cvCurrentBucket = '';
        globalThis._cvRenderShell = () => {{}};
        await load(true);
        const entered = _cvCurrentBucket;
        _cvCurrentBucket = 't2';
        await load();
        const refreshed = _cvCurrentBucket;
        buckets = [{{bucket: 't1'}}];
        await load();
        console.log(JSON.stringify({{entered, refreshed, deleted: _cvCurrentBucket}}));
    """)
    assert result == {"entered": "t1", "refreshed": "t2", "deleted": "t1"}


def test_vault_mounts_global_selector_only_for_current_tenant():
    """Bucket and active tenant must agree even if an old capability remains cached."""
    path = WEBUI / "js/reports-alerts-security.js"
    result = _run(f"""
        import {{readFileSync}} from 'node:fs';
        const source = readFileSync({json.dumps(str(path))}, 'utf8');
        const start = source.indexOf('async function _cvRenderBucketBody()');
        const end = source.indexOf('\\n}}\\n\\n// Filter the loaded bucket', start) + 2;
        const render = new Function('return (' + source.slice(start, end) + ')')();
        const secrets = {{isConnected: true, innerHTML: ''}}, rotation = {{innerHTML: ''}};
        globalThis.document = {{getElementById: id => id === 'cv-secrets' ? secrets : rotation}};
        globalThis.apiJson = async () => ({{secrets: [], has_psk: true}});
        globalThis._cvSecrets = [];
        globalThis._cvIsGlobalAdmin = true;
        globalThis.currentTenant = 't1';
        globalThis._cvCurrentBucket = 't1';
        globalThis._cvBuckets = [{{bucket: 't1', can_select_current: true}},
            {{bucket: 't2', can_select_current: true}}];
        const calls = [];
        globalThis.lmViews = {{credentialRotation: (...args) => calls.push(args.slice(1, 4))}};
        await render();
        _cvCurrentBucket = 't2';
        await render();
        _cvCurrentBucket = 't1';
        _cvBuckets[0].can_select_current = false;
        await render();
        _cvBuckets[0].can_rotate = true;
        await render();
        console.log(JSON.stringify(calls));
    """)
    assert result == [["t1", [], True], ["t1", [], False]]


def test_vault_current_password_badge_follows_selected_bucket():
    """Only the selected credential gets a badge, and stale callbacks cannot mark another bucket."""
    path = WEBUI / "js/reports-alerts-security.js"
    result = _run(f"""
        import {{readFileSync}} from 'node:fs';
        const source = readFileSync({json.dumps(str(path))}, 'utf8');
        const bodyStart = source.indexOf('async function _cvRenderBucketBody()');
        const bodyEnd = source.indexOf('\\n}}\\n\\n// Filter the loaded bucket', bodyStart) + 2;
        const rowStart = source.indexOf('function _cvRenderSecretRow(s)');
        const rowEnd = source.indexOf('\\n}}\\n\\nconst _CV_INP', rowStart) + 2;
        const render = new Function('return (' + source.slice(bodyStart, bodyEnd) + ')')();
        const row = new Function('return (' + source.slice(rowStart, rowEnd) + ')')();
        const secrets = {{isConnected: true, innerHTML: ''}}, rotation = {{innerHTML: ''}};
        globalThis.document = {{getElementById: id => id === 'cv-secrets' ? secrets : rotation}};
        globalThis.apiJson = async () => ({{secrets: [], has_psk: true}});
        globalThis._cvSecrets = [];
        globalThis._cvIsGlobalAdmin = true;
        globalThis.currentTenant = 't1';
        globalThis._cvCurrentBucket = 't1';
        globalThis._cvCurrentPassword = null;
        globalThis._cvBuckets = [{{bucket: 't1', can_select_current: true}}];
        globalThis._cvTypeLabel = value => value;
        globalThis.escapeHtml = value => String(value).replaceAll('<', '&lt;').replaceAll('>', '&gt;');
        let mark, updates = 0;
        globalThis._cvRenderSecretsTable = () => updates++;
        globalThis.lmViews = {{credentialRotation: (_root, _bucket, _secrets, _only, cb) => mark = cb}};
        await render();
        mark('<selected>');
        const selected = row({{name: '<selected>', mode: 'hub'}});
        const other = row({{name: 'other', mode: 'hub'}});
        _cvCurrentBucket = 't2';
        mark('other');
        console.log(JSON.stringify({{selected, other, current: _cvCurrentPassword, updates}}));
    """)
    assert "&lt;selected&gt;" in result["selected"]
    assert "Current Password</span>" in result["selected"]
    assert "Current Password</span>" not in result["other"]
    assert result["current"] == "<selected>" and result["updates"] == 1
