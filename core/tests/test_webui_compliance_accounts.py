"""Run actual account-view actions and stale tenant/tab guards in Node."""
import json
from urllib.parse import urlparse

import pytest
from test_webui_safe_html import _run
from webui_src import WEBUI


def test_account_actions_escape_names_and_submit_named_protected_batches():
    """Only explicit actions post; protection IDs and named batches never become wildcard removal."""
    module = (WEBUI / "js/views/compliance-accounts.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.currentView = 'compliance';
        globalThis.currentSubView = 'Accounts';
        globalThis.currentTenant = 't1';
        globalThis.lmViews = {{}};
        globalThis.isTenantAdmin = () => true;
        globalThis.isAdmin = () => false;
        const toasts = [];
        globalThis.showToast = (...args) => toasts.push(args);
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        const data = {{vault_names: ['identity'], instances: [{{
            id: 'instance', name: '<workspace>', vault_name: 'identity', protected: [{{id:'admin', username:'admin'}}],
            period_days:90, auto_purge:true, approval_current:true, error:'', counts:{{}}, history:[],
            users:[{{id:'old', username:'<old-account>', status:'inactive'}},
                {{id:'admin',username:'admin',status:'protected'}}]
        }}]}};
        const calls = [];
        globalThis.fetch = async (url, options) => {{
            calls.push([url, options.body && JSON.parse(options.body)]);
            return {{ok:true,json:async()=>data}};
        }};
        await import({json.dumps(module)});
        lmViews.complianceAccounts(root);
        await new Promise(setImmediate);
        const escaped = root.innerHTML.includes('&lt;old-account&gt;')
            && root.innerHTML.includes('&lt;workspace&gt;') && !root.innerHTML.includes('<old-account>');
        const readOnly = calls.length===1 && !calls[0][1];
        await root._lmActions.policy({{dataset:{{id:'instance'}},
            elements:{{period_days:{{value:'90'}},auto_purge:{{checked:true}},
                confirm_workspace_removal:{{checked:true}}}},
            querySelectorAll:()=>[{{value:'admin'}}]}});
        await root._lmActions.purge({{dataset:{{id:'instance'}}}});
        await root._lmActions.audit({{dataset:{{id:'instance'}}}});
        console.log(JSON.stringify({{escaped,readOnly,calls,toasts}}));
    """)
    assert result["escaped"] and result["readOnly"]
    assert [body for _, body in result["calls"] if body] == [
        {"tenant": "t1", "instance_id": "instance", "period_days": 90, "protected_ids": ["admin"],
         "auto_purge": True, "confirm_workspace_removal": True},
        {"tenant": "t1", "instance_id": "instance", "user_ids": ["old"]},
        {"tenant": "t1", "instance_id": "instance"},
    ]
    assert any("individual outcomes" in message and kind == "info" for message, kind in result["toasts"])


def test_accounts_discard_delayed_tenant_and_tab_responses():
    """A late account report cannot overwrite a new tenant or the Overview tab."""
    module = (WEBUI / "js/views/compliance-accounts.js").as_uri()
    result = _run(f"""
        globalThis.window={{}};
        globalThis.currentView='compliance';
        globalThis.currentSubView='Accounts';
        globalThis.currentTenant='t1';
        globalThis.lmViews={{}};
        globalThis.isTenantAdmin=()=>true;
        globalThis.isAdmin=()=>false;
        const pending=[];
        globalThis.fetch=()=>new Promise(resolve=>pending.push(resolve));
        const root={{isConnected:true,innerHTML:'',addEventListener(){{}}}};
        await import({json.dumps(module)});
        lmViews.complianceAccounts(root);
        currentTenant='t2';
        pending[0]({{ok:true,json:async()=>({{instances:[],vault_names:['OLD TENANT']}})}});
        await new Promise(setImmediate);
        const tenantHidden=!root.innerHTML.includes('OLD TENANT');
        lmViews.complianceAccounts(root);
        currentSubView='Overview';
        root.innerHTML='OVERVIEW';
        pending[1]({{ok:true,json:async()=>({{instances:[],vault_names:[]}})}});
        await new Promise(setImmediate);
        console.log(JSON.stringify({{tenantHidden,tabPreserved:root.innerHTML==='OVERVIEW'}}));
    """)
    assert result == {"tenantHidden": True, "tabPreserved": True}


def test_account_view_registration_is_reachable():
    """The standard router and versioned module tag load the actual account renderer."""
    assert "lmViews.complianceAccounts" in (WEBUI / "main.js").read_text()
    assert "js/views/compliance-accounts.js?v=__WEBUI_VERSION__" in (WEBUI / "index.html").read_text()


def test_failed_policy_save_restores_reachable_audit_and_refresh_controls():
    """A normal fresh-audit rejection must not leave invisible dirty guards on saved-state controls."""
    module = (WEBUI / "js/views/compliance-accounts.js").as_uri()
    result = _run(f"""
        globalThis.window={{}};
        globalThis.currentView='compliance';
        globalThis.currentSubView='Accounts';
        globalThis.currentTenant='t1';
        globalThis.lmViews={{}};
        globalThis.isTenantAdmin=()=>true;
        globalThis.isAdmin=()=>false;
        globalThis.showToast=()=>{{}};
        const root={{isConnected:true,innerHTML:'',addEventListener(){{}},querySelectorAll:()=>[]}};
        const data={{vault_names:['identity'],instances:[{{
            id:'instance',name:'Workspace',vault_name:'identity',period_days:90,auto_purge:false,
            approval_current:false,protected:[{{id:'admin',username:'admin'}}],
            users:[{{id:'admin',username:'admin',status:'protected'}}],counts:{{}},history:[],error:''
        }}]}};
        const calls=[];
        globalThis.fetch=async (url,options)=>{{
            const body=options.body && JSON.parse(options.body);
            calls.push([url,body]);
            return url.endsWith('/policy') ? {{ok:false,json:async()=>({{detail:'Run a fresh complete audit'}})}}
                : {{ok:true,json:async()=>data}};
        }};
        await import({json.dumps(module)});
        lmViews.complianceAccounts(root);
        await new Promise(setImmediate);
        const form={{dataset:{{id:'instance'}},elements:{{period_days:{{value:'90'}},
            auto_purge:{{checked:true}},confirm_workspace_removal:{{checked:true}}}},
            querySelectorAll:()=>[{{value:'admin'}}],querySelector:()=>({{disabled:false}})}};
        root._lmActions.policyInput({{closest:()=>form}});
        await root._lmActions.policy(form);
        const visibleError=root.innerHTML.includes('Run a fresh complete audit');
        await root._lmActions.audit({{dataset:{{id:'instance'}}}});
        root._lmActions.refresh();
        await new Promise(setImmediate);
        console.log(JSON.stringify({{visibleError,calls}}));
    """)
    assert result["visibleError"]
    assert any(url.endswith("/audit") for url, _ in result["calls"])
    assert len([url for url, body in result["calls"] if not body]) == 3


@pytest.mark.parametrize("role", ["tenant", "global_admin", "read_only"])
def test_account_row_protections_save_existing_policy(role):
    """Row selections save with absent protections, without editing inherited protections."""
    sync_api = pytest.importorskip("playwright.sync_api")
    instance = {
        "id": "instance", "name": "Workspace", "vault_name": "identity", "period_days": 90,
        "auto_purge": True, "approval_current": True, "error": "", "counts": {}, "history": [],
        "protected": [{"id": "own", "username": "own"}, {"id": "missing", "username": "missing"}],
        "users": [{"id": "new", "username": "new", "status": "inactive"},
                  {"id": "own", "username": "own", "status": "protected"},
                  {"id": "inherited", "username": "inherited", "status": "protected"}],
    }
    calls = []
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        def serve(route):
            """Serve local modules and a fake tenant-scoped hub."""
            path = urlparse(route.request.url).path
            if path.startswith("/tenant/"):
                if route.request.method == "POST":
                    calls.append(route.request.post_data_json)
                route.fulfill(json={"vault_names": ["identity"], "instances": [instance]})
            elif path == "/":
                route.fulfill(content_type="text/html", body='<div id="root"></div>')
            else:
                route.fulfill(path=str(WEBUI / path.lstrip("/")))
        page.route("http://lm.test/**", serve)
        page.goto("http://lm.test/")
        page.evaluate("""role => {
            window.currentView='compliance'; window.currentSubView='Accounts'; window.currentTenant='t1';
            window.lmViews={}; window.isTenantAdmin=()=>role!=='global_admin'; window.isAdmin=()=>role==='global_admin';
            window.currentUser={permissions:{read_only:role==='read_only'}}; window.showToast=()=>{};
        }""", role)
        page.evaluate("""async () => {
            await import('/js/views/compliance-accounts.js');
            lmViews.complianceAccounts(document.getElementById('root'));
        }""")
        page.get_by_role("heading", name="Workspace", exact=True).wait_for()
        new = page.get_by_role("checkbox", name="Protect new")
        if role == "read_only":
            assert new.count() == 0
            assert calls == []
            browser.close()
            return
        assert not new.is_checked()
        assert page.get_by_role("checkbox", name="Protect own").is_checked()
        inherited = page.get_by_role("checkbox", name="Protect inherited")
        assert inherited.is_checked() and inherited.is_disabled()
        assert page.get_by_label("missing").is_checked()
        new.check()
        assert page.get_by_role("button", name="Purge named batch now").is_disabled()
        page.locator('input[name="confirm_workspace_removal"]').check()
        with page.expect_response("**/tenant/compliance/accounts/policy"):
            page.get_by_role("button", name="Save policy").click()
        assert calls == [{
            "tenant": "t1", "instance_id": "instance", "period_days": 90,
            "protected_ids": ["new", "own", "missing"], "auto_purge": True,
            "confirm_workspace_removal": True,
        }]
        browser.close()


@pytest.mark.parametrize("role", ["tenant", "global_admin", "read_only"])
def test_remove_instance_browser_confirmation_scope_and_unsaved_policy(role):
    """Real delegated DOM events bind consent to the selected instance and enforce read-only UI."""
    sync_api = pytest.importorskip("playwright.sync_api")
    instances = [{
        "id": identifier, "name": name, "vault_name": "identity", "period_days": 90,
        "auto_purge": False, "approval_current": False, "protected": [], "users": [],
        "counts": {}, "history": [], "error": "",
    } for identifier, name in (("first", "<Workspace &>"), ("second", "Other"))]
    calls = []
    with sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        def serve(route):
            """Serve only local modules and a fake hub; never contact GreenLake."""
            path = urlparse(route.request.url).path
            if path.startswith("/tenant/"):
                if route.request.method == "POST":
                    calls.append(route.request.post_data_json)
                    instances[:] = [i for i in instances if i["id"] != calls[-1]["instance_id"]]
                route.fulfill(json={"vault_names": ["identity"], "instances": instances})
            elif path == "/":
                route.fulfill(content_type="text/html", body='<div id="root"></div>')
            else:
                route.fulfill(path=str(WEBUI / path.lstrip("/")))
        page.route("http://lm.test/**", serve)
        page.goto("http://lm.test/")
        page.evaluate("""role => {
            window.currentView='compliance'; window.currentSubView='Accounts'; window.currentTenant='t1';
            window.lmViews={}; window.isTenantAdmin=()=>role!=='global_admin'; window.isAdmin=()=>role==='global_admin';
            window.currentUser={permissions:{read_only:role==='read_only'}}; window.showToast=()=>{};
        }""", role)
        page.evaluate("""async () => {
            await import('/js/views/compliance-accounts.js');
            lmViews.complianceAccounts(document.getElementById('root'));
        }""")
        page.get_by_role("heading", name="<Workspace &>", exact=True).wait_for()
        button = page.get_by_role("button", name="Remove instance", exact=True)
        if role == "read_only":
            assert button.count() == 0
            assert calls == []
            browser.close()
            return
        assert button.is_disabled()
        consent = page.locator('form[data-submit="removeInstance"] input')
        consent.check()
        assert button.is_enabled()
        assert page.get_by_role("button", name="<Workspace &> - Audit only", exact=True).get_attribute("aria-pressed") == "true"
        page.get_by_role("button", name="Other - Audit only", exact=True).click()
        assert page.get_by_role("button", name="Other - Audit only", exact=True).get_attribute("aria-pressed") == "true"
        assert not consent.is_checked() and button.is_disabled()
        page.locator('input[name="period_days"]').fill("91")
        consent.check()
        assert button.is_disabled() and calls == []
        page.get_by_role("button", name="<Workspace &> - Audit only", exact=True).click()
        assert not consent.is_checked() and button.is_disabled()
        consent.check()
        button.click()
        page.get_by_role("heading", name="Other", exact=True).wait_for()
        assert calls == [{
            "tenant": "t1", "instance_id": "first", "instance_name": "<Workspace &>", "confirm_remove": True,
        }]
        assert page.get_by_role("heading", name="<Workspace &>", exact=True).count() == 0
        browser.close()
