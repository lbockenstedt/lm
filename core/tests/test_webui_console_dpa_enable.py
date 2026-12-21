"""The role loader directs DPA setup through the vault-backed Console page."""

import os
import re
import subprocess
from webui_src import main_js_source


MAIN_JS = os.path.abspath(os.path.join(
    os.path.dirname(__file__), "..", "..", "WebUI", "main.js"))


def _fn(name):
    """Brace-balanced body of an `(async) function <name>(` in main.js."""
    src = main_js_source()
    start = src.index(f"function {name}(")
    depth = 0
    for i in range(src.index("{", start), len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    raise AssertionError(f"unbalanced function {name}")


def test_modal_directs_console_dpa_to_console_page():
    body = _fn("showLoadRoleModal")
    assert 'id="console-dpa-cfg"' in body
    assert "Credential Vault password" in body
    assert 'id="crole-dpa-enabled"' not in body


def test_dpa_panel_is_shown_only_for_the_console_role():
    body = _fn("syncNetboxCreds")
    assert "document.querySelector('.role-check[value=\"console\"]')" in body
    assert "document.getElementById('console-dpa-cfg')" in body
def test_loadrole_does_not_enable_dpa():
    body = _fn("loadRole")
    assert "console_dpa_enabled" not in body


def test_dpa_vault_picker_tracks_enabled_state():
    body = _fn("_consoleDpaSyncVault")
    js = f"""
    const enabled = {{checked: false}}, picker = {{disabled: false}};
    const document = {{getElementById: id => id === 'dpa-enabled' ? enabled : picker}};
    {body}
    _consoleDpaSyncVault();
    if (!picker.disabled) throw Error('picker must be disabled');
    enabled.checked = true;
    _consoleDpaSyncVault();
    if (picker.disabled) throw Error('picker must be enabled');
    """
    subprocess.run(["node", "-e", js], check=True)
    assert "addEventListener('change', _consoleDpaSyncVault)" in _fn("openConsoleDpaModal")
    assert "_consoleDpaSyncVault()" in _fn("_consoleDpaLoad")


def test_shared_dpa_sends_selected_port_vault_and_generation():
    """A shared binding uses the selected Vault reference and current generation."""
    js = """
    const els = {
      '#dpa-scoped-port': {value: 'p1'},
      '#dpa-scoped-bind': {disabled: false},
      '#dpa-spoke': {value: 'console-1'},
      '#dpa-ssh-bind': {value: '127.0.0.1'},
      '#dpa-advertise-host': {value: ''},
      '#dpa-allow': {value: ''},
      '#dpa-ssh-base': {value: '3001'},
    };
    const modal = {_dpaGeneration: 7, querySelector: id => els[id]};
    const document = {getElementById: () => modal};
    const _vaultCredMissing = () => false;
    const _collectVaultCred = () => ({bucket: 'tenant-a', name: 'dpa'});
    const showToast = () => {};
    const loadConsoleData = () => {};
    const _consoleDpaLoad = async () => {};
    const _consoleDpaScopedSelection = () => {};
    let sent;
    const fetch = async (url, init) => {
      sent = {url, body: JSON.parse(init.body)};
      return {ok: true, json: async () => ({})};
    };
    async """ + _fn("_consoleDpaBindScoped") + """
    (async () => {
      await _consoleDpaBindScoped();
      if (sent.url !== '/api/console/dpa-scoped' || sent.body.port_id !== 'p1' ||
          sent.body.generation !== 7 || sent.body.vault_credential.bucket !== 'tenant-a' ||
          'password' in sent.body) throw Error('incorrect scoped DPA request');
    })().catch(e => { console.error(e); process.exitCode = 1; });
    """
    subprocess.run(["node", "-e", js], check=True)


def test_shared_pool_actions_send_only_vault_references():
    """Pool changes use the displayed generation and never send a plaintext password."""
    path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..",
                                        "WebUI", "js", "views", "console-dpa-pool.js"))
    js = """
    const fs = require('fs');
    const source = fs.readFileSync(process.argv[1], 'utf8').replace(/^import .*;\\n/gm, '');
    const lmViews = {};
    let actions, sent, reloads = 0, confirmed = 0;
    const root = {innerHTML: '', querySelectorAll: () => [{}, {}]};
    const modal = {_dpaReady: true, _dpaScoped: true, _dpaGeneration: 7,
      querySelector: () => ({value: 'console-1'})};
    const document = {getElementById: () => modal};
    const fetch = async (url, init) => {
      sent = {url, body: JSON.parse(init.body)};
      return {ok: true, json: async () => ({})};
    };
    const hooks = {credential: () => ({bucket: '__admin__', name: 'pool'}),
      confirm: async () => {confirmed++; return true;}, updateSelection: () => {},
      toast: () => {}, refreshPorts: () => {}, reload: async () => {reloads++;}};
    new Function('lmViews', 'safeHtml', 'delegate', 'document', 'fetch', source)(
      lmViews, strings => strings.join(''), (_root, a) => {actions = a;}, document, fetch);
    lmViews.consoleDpaPool(root, modal, hooks);
    (async () => {
      await actions.savePool();
      if (sent.url !== '/api/console/dpa-scoped/pool' || sent.body.generation !== 7 ||
          sent.body.vault_credential.bucket !== '__admin__' || 'password' in sent.body ||
          reloads !== 1) throw Error('incorrect pool request');
      modal._dpaReady = true;
      await actions.clearPool();
      if (sent.url !== '/api/console/dpa-scoped/pool/clear' ||
          'vault_credential' in sent.body || confirmed !== 1 || reloads !== 2)
        throw Error('incorrect pool clear request');
    })().catch(e => {console.error(e); process.exitCode = 1;});
    """
    subprocess.run(["node", "-e", js, path], check=True)


def test_shared_dpa_selection_is_available_to_modal_and_recovery():
    """Port and tenant actions remain disabled until a valid selection exists."""
    assert "addEventListener('change', _consoleDpaScopedSelection)" in _fn("openConsoleDpaModal")
    js = """
    const els = {
      '#dpa-scoped-port': {value: '', selectedOptions: []},
      '#dpa-scoped-tenant': {value: ''},
      '#dpa-scoped-bind': {}, '#dpa-scoped-unbind': {}, '#dpa-scoped-revoke': {},
    };
    const modal = {_dpaReady: true, _dpaBindings: {p1: {}}, querySelector: id => els[id]};
    const document = {getElementById: () => modal};
    """ + _fn("_consoleDpaScopedSelection") + """
    _consoleDpaScopedSelection();
    if (!els['#dpa-scoped-bind'].disabled || !els['#dpa-scoped-unbind'].disabled ||
        !els['#dpa-scoped-revoke'].disabled) throw Error('empty selections must be disabled');
    els['#dpa-scoped-port'] = {value: 'p1', selectedOptions: [{dataset: {}}]};
    els['#dpa-scoped-tenant'].value = 'tenant-a';
    _consoleDpaScopedSelection();
    if (els['#dpa-scoped-bind'].disabled || els['#dpa-scoped-unbind'].disabled ||
        els['#dpa-scoped-revoke'].disabled) throw Error('valid selections must be enabled');
    modal._dpaReady = false;
    _consoleDpaScopedSelection();
    if (!els['#dpa-scoped-bind'].disabled || !els['#dpa-scoped-unbind'].disabled ||
        !els['#dpa-scoped-revoke'].disabled) throw Error('loading actions must be disabled');
    """
    subprocess.run(["node", "-e", js], check=True)


def test_shared_dpa_revoke_sends_selected_tenant_and_reloads():
    """Recovery requests fence the selected tenant and refresh after the result."""
    js = """
    const els = {
      '#dpa-scoped-tenant': {value: 'tenant-a'}, '#dpa-scoped-revoke': {},
      '#dpa-spoke': {value: 'console-1'},
    };
    const modal = {querySelector: id => els[id]};
    const document = {getElementById: () => modal};
    const showToast = () => {}, loadConsoleData = () => {};
    const _consoleDpaScopedSelection = () => {};
    let sent, reloaded;
    const _consoleDpaLoad = async id => { reloaded = id; };
    const fetch = async (url, init) => {
      sent = {url, body: JSON.parse(init.body)};
      return {ok: true, json: async () => ({})};
    };
    async """ + _fn("_consoleDpaRevokeScoped") + """
    (async () => {
      await _consoleDpaRevokeScoped();
      if (sent.url !== '/api/console/dpa-scoped/revoke' ||
          sent.body.spoke_id !== 'console-1' || sent.body.tenant_id !== 'tenant-a' ||
          reloaded !== 'console-1') throw Error('incorrect recovery request');
    })().catch(e => { console.error(e); process.exitCode = 1; });
    """
    subprocess.run(["node", "-e", js], check=True)
