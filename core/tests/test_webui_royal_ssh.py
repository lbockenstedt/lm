"""Exercise the embedded Royal SSH approval and configuration controls."""

import json

import pytest
from test_webui_safe_html import _run
from webui_src import WEBUI


def test_approval_displays_target_before_sending_approval():
    """The operator inspects an escaped target and approves the same challenge."""
    module = (WEBUI / "js/views/royal-ssh.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'nw';
        globalThis.currentTenant = 'acme';
        globalThis.lmViews = {{}};
        globalThis.showToast = () => {{}};
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const calls = [];
        globalThis.fetch = async (url, opts) => {{
            calls.push([url, JSON.parse(opts.body)]);
            return {{ok: true, json: async () => url.endsWith('/pending')
                ? {{device: '<switch>', tenant: 'Acme', proxy: 'Proxy', expires_in: 80}}
                : {{approved: true}}}};
        }};
        await import({json.dumps(module)});
        lmViews.royalSSH(root, 'acme', false);
        const before = !root.innerHTML.includes('Approve connection');
        root._lmActions.inspect({{elements: {{challenge: {{value: 'code-1'}}}}}});
        await new Promise(setImmediate);
        const inspected = root.innerHTML.includes('&lt;switch&gt;')
            && root.innerHTML.includes('Approve connection');
        root._lmActions.approve();
        await new Promise(setImmediate);
        const cleared = !root.innerHTML.includes('Approve connection');
        console.log(JSON.stringify({{before, inspected, cleared, calls}}));
    """)
    assert result["before"] and result["inspected"] and result["cleared"]
    assert result["calls"] == [
        ["/api/royal/pending", {"challenge": "code-1"}],
        ["/api/royal/approve", {"challenge": "code-1"}],
    ]


def test_changed_tenant_ignores_pending_lookup():
    """A slow lookup cannot render or authorize a request after switching tenants."""
    module = (WEBUI / "js/views/royal-ssh.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'nw';
        globalThis.currentTenant = 'acme';
        globalThis.lmViews = {{}};
        globalThis.showToast = () => {{}};
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        let resolve;
        globalThis.fetch = () => new Promise(r => resolve = r);
        await import({json.dumps(module)});
        lmViews.royalSSH(root, 'acme', false);
        root._lmActions.inspect({{elements: {{challenge: {{value: 'code-1'}}}}}});
        currentTenant = 'other';
        resolve({{ok: true, json: async () => ({{device: 'OLD DEVICE', tenant: 'Acme', proxy: 'Proxy'}})}});
        await new Promise(setImmediate);
        console.log(JSON.stringify({{hidden: !root.innerHTML.includes('OLD DEVICE')}}));
    """)
    assert result["hidden"]


def test_admin_saves_inventory_opt_in_independently():
    """The inventory toggle never enables or saves the SSH proxy."""
    module = (WEBUI / "js/views/royal-ssh.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'nw';
        globalThis.currentTenant = 'acme';
        globalThis.lmViews = {{}};
        globalThis.showToast = () => {{}};
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const calls = [];
        globalThis.fetch = async (url, opts) => {{
            calls.push([url, opts.body && JSON.parse(opts.body)]);
            const data = opts.method === 'GET' ? {{config: {{enabled: false}}, inventory_enabled: false}}
                : {{inventory_enabled: true}};
            return {{ok: true, json: async () => data}};
        }};
        await import({json.dumps(module)});
        lmViews.royalSSH(root, 'acme', true);
        await new Promise(setImmediate);
        root._lmActions.saveInventory({{elements: {{inventory_enabled: {{checked: true}}}}}});
        await new Promise(setImmediate);
        console.log(JSON.stringify({{calls, checked: root.innerHTML.includes('checked')}}));
    """)
    assert result["calls"][1] == [
        "/api/royal/inventory-settings?tenant=acme", {"enabled": True},
    ]
    assert result["checked"]


def test_admin_settings_save_reports_failed_delivery():
    """A settings save carries the selected tenant and reports failed fan-out."""
    module = (WEBUI / "js/views/royal-ssh.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'nw';
        globalThis.currentTenant = 'acme';
        globalThis.lmViews = {{}};
        const toasts = [];
        globalThis.showToast = (...args) => toasts.push(args);
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const calls = [];
        globalThis.fetch = async (url, opts) => {{
            calls.push([url, opts.body && JSON.parse(opts.body)]);
            const config = {{enabled: false, port: 2222, bind_host: '127.0.0.1',
                proxy_host: '', gateway_cidrs: [], known_hosts: ''}};
            return {{ok: true, json: async () => opts.method === 'GET'
                ? {{config}} : url.includes('inspect-bindings')
                ? {{inspection: 'token', devices: [], clients: []}}
                : {{config, pushed: 0, queued: 1, failed: 1}}}};
        }};
        await import({json.dumps(module)});
        lmViews.royalSSH(root, 'acme', true);
        await new Promise(setImmediate);
        const form = {{elements: {{
            enabled: {{checked: true}}, proxy_host: {{value: 'proxy.example'}},
            bind_host: {{value: '127.0.0.1'}}, port: {{value: '2222'}},
            gateway_cidrs: {{value: '192.0.2.0/24\\n'}}, known_hosts: {{value: 'host ssh-ed25519 key'}},
            gateway_ca: {{value: 'ca'}}, gateway_certificates: {{value: 'gateway'}},
            device_bindings: {{value: '[]'}},
            authorized_clients: {{value: '[]'}},
            confirmed_devices: {{value: '["switch-1"]'}},
            confirmed_clients: {{value: '["SHA256:client"]'}},
        }}}};
        root._lmActions.inspectBindings({{form}});
        await new Promise(setImmediate);
        root._lmActions.save(form);
        await new Promise(setImmediate);
        root._lmActions.save({{elements: {{
            enabled: {{checked: false}}, proxy_host: {{value: 'proxy.example'}},
            bind_host: {{value: '127.0.0.1'}}, port: {{value: '2222'}},
            gateway_cidrs: {{value: '192.0.2.0/24'}}, known_hosts: {{value: 'host ssh-ed25519 key'}},
            gateway_ca: {{value: 'ca'}}, gateway_certificates: {{value: 'gateway'}},
            device_bindings: {{value: '[]'}}, authorized_clients: {{value: '[]'}},
            confirmed_devices: {{value: '['}}, confirmed_clients: {{value: '['}},
        }}}});
        await new Promise(setImmediate);
        console.log(JSON.stringify({{calls, toasts}}));
    """)
    assert result["calls"][1][0] == "/api/royal/inspect-bindings?tenant=acme"
    assert result["calls"][2][0] == "/api/royal/settings?tenant=acme"
    assert result["calls"][2][1]["inspection"] == "token"
    assert result["calls"][2][1]["config"]["gateway_cidrs"] == ["192.0.2.0/24"]
    assert result["calls"][2][1]["confirmed_devices"] == ["switch-1"]
    assert result["calls"][2][1]["confirmed_clients"] == ["SHA256:client"]
    assert result["calls"][3][1]["config"]["enabled"] is False
    assert result["calls"][3][1]["confirmed_devices"] == []
    assert result["toasts"][-1][1] == "error"
    assert "1 failed" in result["toasts"][-1][0]


def test_inspection_and_disable_capture_the_draft_before_real_morph():
    """Idiomorph cannot replace typed settings before the action reads them."""
    sync_api = pytest.importorskip("playwright.sync_api")
    from test_webui_view import _open

    with sync_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = _open(browser, '<div id="root"></div>')
        page.evaluate("""async () => {
            window.currentView = 'nw'; window.currentTenant = 'acme';
            window.lmViews = {}; window.showToast = () => {}; window.calls = [];
            window.fetch = async (url, opts) => {
                calls.push([url, opts.body ? JSON.parse(opts.body) : null]);
                const config = {enabled: true, port: 2222, bind_host: '127.0.0.1',
                    proxy_host: 'old.example', gateway_cidrs: [], known_hosts: '',
                    device_bindings: [], authorized_clients: []};
                const data = opts.method === 'GET' ? {config}
                    : url.includes('inspect-bindings') ? {inspection: 'token', devices: [], clients: []}
                    : {config, pushed: 0, queued: 0, failed: 0};
                return {ok: true, json: async () => data};
            };
            await import('/js/views/royal-ssh.js');
            lmViews.royalSSH(document.getElementById('root'), 'acme', true);
        }""")
        page.locator("summary").click()
        page.locator('[name="proxy_host"]').fill("edited.example")
        page.get_by_role("button", name="Inspect bindings").click()
        page.wait_for_function("calls.length === 2")
        assert page.evaluate("calls[1][1].config.proxy_host") == "edited.example"
        page.locator('[name="enabled"]').uncheck()
        page.locator('[name="confirmed_clients"]').fill("[")
        page.get_by_role("button", name="Save", exact=True).click()
        page.wait_for_function("calls.length === 3")
        assert page.evaluate("calls[2][1].config.enabled") is False
        assert page.evaluate("calls[2][1].confirmed_clients") == []
        browser.close()
