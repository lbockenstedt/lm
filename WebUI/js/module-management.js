// module-management.js — Network device modals, multi-instance Setup tabs, unified Add Device (incl. TrueNAS), module management.
// Split out of main.js (docs/webui-react-lite-plan.md). A classic script:
// it shares globals with main.js and the other js/*.js files and is loaded
// in order by index.html, so code that runs at load time may only use what
// earlier files define. Functions may call anything once the page is up.

// ─── Network Devices: add/edit modal (mirrors the firewall modal) ───────────
// Fields: name, object_type (AOS/CX/EX/Gateway), transport (ssh/rest/snmp/auto),
// address, port, username, password, enable_secret, api_token, snmp_community,
// spoke (filtered to nw spokes). Creds are stored in runtime system.json only.
function showAddNwDeviceModal(prefillDevice) {
    const modal = document.createElement('div');
    modal.id = 'nw-device-modal';
    modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50 backdrop-blur-sm';
    modal.innerHTML = `
        <div class="bg-white rounded-xl shadow-2xl w-full max-w-md max-h-[90vh] overflow-y-auto">
            <div class="px-6 py-4 border-b border-slate-200 flex justify-between items-center bg-slate-50 sticky top-0">
                <h3 class="text-lg font-bold text-navy" id="nw-modal-title">Add Network Device</h3>
                <button onclick="closeNwDeviceModal()" class="text-slate-500 hover:text-slate-600 transition-colors"><svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg></button>
            </div>
            <div class="p-6 space-y-4">
                <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Device Name</label><input type="text" id="nw-name" placeholder="e.g. Core Switch" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"></div>
                <div class="grid grid-cols-2 gap-4">
                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Object Type</label><select id="nw-object-type" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"><option value="aos_switch">AOS Switch</option><option value="cx_switch">CX Switch</option><option value="ex_switch">EX Switch</option><option value="l1_switch">L1 Switch</option><option value="gateway">Gateway</option><option value="ipmi">IPMI / BMC</option><option value="pfsense">pfSense Firewall</option></select></div>
                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Transport</label><select id="nw-transport" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"><option value="auto">Auto</option><option value="ssh">SSH/CLI</option><option value="rest">REST API</option><option value="snmp">SNMP</option></select></div>
                </div>
                <div class="grid grid-cols-2 gap-4">
                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Associated Spoke</label><select id="nw-spoke" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"><option value="">Loading spokes...</option></select></div>
                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Port</label><input type="text" id="nw-port" placeholder="22 / 443" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"></div>
                </div>
                <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Address / Host IP <span class="text-red-500">*</span></label><input type="text" id="nw-address" placeholder="10.0.0.1" required class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"></div>
                <div class="grid grid-cols-2 gap-4">
                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Username</label><input type="text" id="nw-username" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"></div>
                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Password</label><input type="password" id="nw-password" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"></div>
                </div>
                <div class="grid grid-cols-2 gap-4">
                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Enable Secret</label><input type="password" id="nw-enable-secret" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"></div>
                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">API Token</label><input type="password" id="nw-api-token" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"></div>
                </div>
                <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">SNMP Community</label><input type="text" id="nw-snmp-community" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"></div>
                ${_vaultCredSelectHtml('nw-vaultcred')}
                <div class="space-y-2">
                    <label class="text-xs text-slate-500 font-bold">Auto-Poll Interval</label>
                    <select id="nw-poll-interval" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">
                        <option value="inherit" selected>Inherit module default</option>
                        <option value="0">Off (manual Poll Now only)</option>
                        <option value="60">Every 1 minute</option>
                        <option value="300">Every 5 minutes</option>
                        <option value="900">Every 15 minutes</option>
                        <option value="1800">Every 30 minutes</option>
                        <option value="3600">Every hour</option>
                        <option value="21600">Every 6 hours</option>
                        <option value="86400">Every day</option>
                    </select>
                    <p class="text-xs text-slate-500">The nw spoke polls this device on its own cycle (probe + info + ARP/MAC/interfaces), warms the hub cache so sub-views load instantly, and syncs the device + interfaces into NetBox. <b>This device setting overrides the module default</b> (set under Setup → Module Management). Inherit uses the module default (6 hours if unset).</p>
                </div>
            </div>
            <div class="px-6 py-4 bg-slate-50 border-t border-slate-200 flex justify-end gap-3 sticky bottom-0">
                <button onclick="closeNwDeviceModal()" class="px-4 py-2 text-sm font-medium text-slate-600 hover:text-slate-800 transition-colors">Cancel</button>
                <button onclick="saveNwDevice()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-6 py-2 rounded-full text-sm font-bold transition-all shadow-sm">Save Device</button>
            </div>
        </div>
    `;
    document.body.appendChild(modal);

    loadApprovedSpokes().then(spokes => {
        const selector = document.getElementById('nw-spoke');
        if (selector) {
            const nwSpokes = spokes.filter(s =>
                s.module_type === 'nw' || /^(nw|network)/.test(s.spoke_id)
            );
            selector.innerHTML = nwSpokes.length > 0
                ? '<option value="">— select spoke —</option>' + nwSpokes.map(s => `<option value="${s.spoke_id}" title="${escapeHtml(s.spoke_id)}">${escapeHtml(_spokeName(s))}</option>`).join('')
                : '<option value="">No network spokes found</option>';
        }
    });
    _fillVaultCredSelect('nw-vaultcred', prefillDevice && prefillDevice.vault_credential,
        { currentPassword: true });
}

async function editNwDevice(id) {
    const devices = _nwDevicesCache.length ? _nwDevicesCache : await loadNwDevices();
    const d = devices.find(x => x.id === id);
    if (!d) return;

    showAddNwDeviceModal(d);
    document.getElementById('nw-modal-title').textContent = 'Edit Network Device';
    document.getElementById('nw-name').value = d.name || '';
    document.getElementById('nw-object-type').value = d.object_type || 'aos_switch';
    document.getElementById('nw-transport').value = d.transport || 'auto';
    document.getElementById('nw-address').value = d.address || '';
    document.getElementById('nw-port').value = d.port || '';
    document.getElementById('nw-username').value = d.username || '';
    document.getElementById('nw-password').value = d.password || '';
    document.getElementById('nw-enable-secret').value = d.enable_secret || '';
    document.getElementById('nw-api-token').value = d.api_token || '';
    document.getElementById('nw-snmp-community').value = d.snmp_community || '';
    // Unset → "Inherit" (uses module default); a stored number (incl 0=Off) wins.
    document.getElementById('nw-poll-interval').value =
        (d.poll_interval === undefined || d.poll_interval === null || d.poll_interval === '')
            ? 'inherit' : String(d.poll_interval);

    setTimeout(() => {
        const selector = document.getElementById('nw-spoke');
        if (selector) selector.value = d.spoke_id || '';
    }, 100);

    document.getElementById('nw-device-modal').dataset.deviceId = id;
}

// Strict IPv4 validation for a network device's management address: exactly
// four dot-separated 0-255 octets, no leading-zero octets. Mirrors the backend
// validate_nw_address (ipaddress.IPv4Address) so the client and server agree.
function isValidIPv4(s) {
    const parts = String(s == null ? '' : s).trim().split('.');
    if (parts.length !== 4) return false;
    return parts.every(p => /^\d{1,3}$/.test(p) &&
                            !(p.length > 1 && p[0] === '0') &&
                            parseInt(p, 10) <= 255);
}

async function saveNwDevice() {
    const modal = document.getElementById('nw-device-modal');
    const id = modal.dataset.deviceId;
    const config = {
        name: document.getElementById('nw-name').value.trim(),
        object_type: document.getElementById('nw-object-type').value,
        transport: document.getElementById('nw-transport').value,
        spoke_id: document.getElementById('nw-spoke').value,
        address: document.getElementById('nw-address').value.trim(),
        port: parseInt(document.getElementById('nw-port').value, 10) || null,
        username: document.getElementById('nw-username').value,
        password: document.getElementById('nw-password').value,
        enable_secret: document.getElementById('nw-enable-secret').value,
        api_token: document.getElementById('nw-api-token').value,
        snmp_community: document.getElementById('nw-snmp-community').value,
        // 'inherit' → null (use the module default); a number (incl 0=Off) overrides.
        poll_interval: (() => {
            const pv = document.getElementById('nw-poll-interval').value;
            return (pv === 'inherit' || pv === '') ? null : (parseInt(pv, 10) || 0);
        })(),
    };
    const _vc = _collectVaultCred('nw-vaultcred');
    if (_vc !== undefined) config.vault_credential = _vc;
    if (!config.name || !config.object_type) {
        showToast('Device name and object type are required.', 'error');
        return;
    }
    if (!config.address) {
        showToast('Management IP address is required.', 'error');
        return;
    }
    if (!isValidIPv4(config.address)) {
        showToast(`'${config.address}' is not a valid IPv4 address.`, 'error');
        return;
    }

    try {
        const method = id ? 'PUT' : 'POST';
        const url = id ? `/setup/nw-devices/${id}` : '/setup/nw-devices';
        const payload = id ? { config } : { device: config };
        const response = await setupFetch(url, {
            method,
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        if (response.ok) {
            showToast(`Network device ${id ? 'updated' : 'added'} successfully!`, 'success');
            closeNwDeviceModal();
            loadNwDevicesList();
        } else {
            const err = await response.json().catch(() => ({}));
            showToast('Failed to save network device: ' + (err.detail || response.status), 'error');
        }
    } catch (err) {
        showToast('Error saving network device: ' + err.message, 'error');
    }
}

function closeNwDeviceModal() {
    const modal = document.getElementById('nw-device-modal');
    if (modal) modal.remove();
}

// ─── TrueNAS: module-wide auto-poll default ─────────────────────────────────
// Appliances themselves are added/edited through the unified Add Device modal
// (DEVICE_TYPES.truenas). Backing route: /setup/truenas-poll-config (GET/POST).
async function loadTruenasPollConfig() {
    const sel = document.getElementById('truenas-module-poll-default');
    if (!sel) return;
    try {
        const r = await setupFetch('/setup/truenas-poll-config');
        if (!r.ok) return;
        const d = await r.json();
        sel.value = (d.default_poll_interval === null || d.default_poll_interval === undefined)
            ? '' : String(d.default_poll_interval);
    } catch (e) { /* leave built-in default selected */ }
}
async function saveTruenasPollConfig(btn) {
    const sel = document.getElementById('truenas-module-poll-default');
    if (!sel) return;
    const raw = sel.value;
    const body = { default_poll_interval: raw === '' ? null : (parseInt(raw, 10) || 0) };
    if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
    try {
        const r = await setupFetch('/setup/truenas-poll-config', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
        const d = await r.json().catch(() => ({}));
        if (r.ok) showToast(`Module poll default saved${d.pushed ? ` (pushed to ${d.pushed} spoke${d.pushed === 1 ? '' : 's'})` : ''}.`, 'success');
        else showToast('Failed to save: ' + (d.detail || r.status), 'error');
    } catch (e) {
        showToast('Error saving: ' + e.message, 'error');
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Save'; }
    }
}

// ─── Multi-instance Setup tabs (NAC / IPAM / LDAP / DNS / DHCP) ───────────────
// Mirrors the Firewalls Setup pattern: each product renders a list of bound
// connection instances with per-row Edit/Delete and an "+ Add Instance" modal.
// One shared, config-driven implementation backs all five products.

const INSTANCE_PRODUCTS = {
    nac: {
        title: 'NAC / ClearPass Instance',
        endpoint: '/setup/nac-instances',
        listId: 'nac-instances-list',
        moduleType: 'nac',
        // A bare base agent (module_type 'agent') may join the failover pool —
        // failover loads the role onto it (see routes/role_pool.py). The
        // Associated Spoke dropdown only offers spokes already running the
        // role (_productSpokes).
        alsoBareAgent: true,
        // LOAD_ROLE/UNLOAD_ROLE role name (routes/role_pool.py's PRODUCT_ROLE) —
        // used to derive a sub-spoke's base agent id for the failover pool
        // checkboxes (spokeX-cppm -> spokeX).
        roleName: 'cppm',
        vaultPicker: true,
        rowSummary: inst => `${inst.host || '—'}`,
        fields: [
            { id: 'host', label: 'CPPM Host', placeholder: 'https://clearpass.example.com' },
            { id: 'client_id', label: 'OAuth2 Client ID', placeholder: 'API client ID' },
            { id: 'client_secret', label: 'OAuth2 Client Secret', type: 'password', placeholder: 'Client secret', vaultSecret: true },
            { id: 'user', label: 'Fallback Username', placeholder: 'admin', vaultSecret: true },
            { id: 'password', label: 'Fallback Password', type: 'password', placeholder: 'Password', vaultSecret: true },
            { id: 'verify_ssl', label: 'TLS Certificate', type: 'select', options: [['true', 'Verify cert (secure)'], ['false', 'Allow untrusted / self-signed cert']] },
        ],
    },
    ipam: {
        title: 'IPAM / NetBox Instance',
        endpoint: '/setup/ipam-instances',
        listId: 'ipam-instances-list',
        moduleType: 'ipam',
        alsoBareAgent: true,
        roleName: 'netbox',
        vaultPicker: true,
        rowSummary: inst => `${inst.url || '—'}`,
        fields: [
            { id: 'url', label: 'NetBox URL', placeholder: 'http://netbox.example.com' },
            { id: 'api_token', label: 'API Token', type: 'password', placeholder: 'API token', vaultSecret: true },
            { id: 'verify_ssl', label: 'TLS Certificate', type: 'select', options: [['1', 'Verify cert (secure)'], ['0', 'Ignore cert (self-signed / internal CA)']] },
        ],
    },
    ldap: {
        title: 'Directory / LDAP Instance',
        endpoint: '/setup/ldap-instances',
        listId: 'ldap-instances-list',
        moduleType: 'directory',
        alsoBareAgent: true,
        roleName: 'ldap',
        rowSummary: inst => `${inst.server_url || '—'}`,
        fields: [
            { id: 'server_url', label: 'Server URL', placeholder: 'ldap://localhost:389' },
            { id: 'base_dn', label: 'Base DN', placeholder: 'dc=example,dc=org' },
            { id: 'admin_dn', label: 'Admin DN', placeholder: 'cn=admin,dc=example,dc=org' },
            { id: 'admin_pw', label: 'Admin Password', type: 'password', placeholder: 'Password' },
        ],
    },
    dns: {
        title: 'DNS Server Worker (external/manual)',
        endpoint: '/setup/dns-instances',
        listId: 'dns-instances-list',
        moduleType: 'dns',
        rowSummary: inst => `${inst.host || '—'}`,
        fields: [
            { id: 'member_id', label: 'Worker ID (advanced)', placeholder: 'dns-a' },
            { id: 'host', label: 'DNS Server Host / IP', placeholder: '10.0.0.1' },
            { id: 'worker_secret', label: 'Worker Secret (external workers only)', type: 'password', placeholder: 'Not needed for DNS Server roles installed by LM' },
        ],
    },
    dhcp: {
        title: 'DHCP / Kea Instance',
        endpoint: '/setup/dhcp-instances',
        listId: 'dhcp-instances-list',
        moduleType: 'dhcp',
        rowSummary: inst => `${inst.host || '—'}`,
        fields: [
            { id: 'host', label: 'DHCP Server Host / IP', placeholder: '10.0.0.1' },
        ],
    },
    nwscan: {
        title: 'Network Scan Credential',
        endpoint: '/setup/nw-scan-credentials',
        listId: 'nwscan-instances-list',
        moduleType: 'nw',
        vaultPicker: true,
        rowSummary: inst => `${inst.name || '—'}${inst.username ? ' · ' + inst.username : ''}`,
        fields: [
            { id: 'username', label: 'SSH Username', placeholder: 'admin' },
            { id: 'password', label: 'SSH Password', type: 'password', placeholder: 'Password', vaultSecret: true },
            { id: 'enable_secret', label: 'Enable Secret', type: 'password', placeholder: 'Optional (AOS-S enable)', vaultSecret: true },
            { id: 'snmp_community', label: 'SNMP Community', placeholder: 'public', vaultSecret: true },
        ],
    },
};

// DEVICE_TYPES — the unified registry backing Setup → Module Management. It
// extends INSTANCE_PRODUCTS with the two bespoke device families (firewalls
// and network devices) so every managed module shares one declarative shape:
//   endpoint     — REST collection (GET lists, POST creates, DELETE/{id}).
//   responseKey   — the list key in the GET response (firewalls / nw_devices /
//                   instances).
//   moduleType   — the spoke module_type the device attaches to (used to
//                   filter the Associated Spoke dropdown).
//   spokeFilter   — fallback predicate for spokes whose module_type is absent.
//   payloadKey   — the POST body key ({payloadKey: config}); PUT is uniformly
//                   {config} for every family.
//   badgeLabel   — short label shown in the unified device table.
//   rowSummary   — one-line host/endpoint summary for the table row.
//   fields        — ordered form fields; type 'text'|'password'|'select'
//                   (selects carry options as [value,label] pairs). 'port' is
//                   coerced to an int on save (per-family default via `default`).
// The five instance families reuse INSTANCE_PRODUCTS verbatim (same fields /
// endpoints) so the per-module Add Instance modal and the unified page stay in
// sync; only the device-type-specific keys are added here.
const DEVICE_TYPES = {
    firewall: {
        title: 'Firewall',
        endpoint: '/setup/firewalls',
        responseKey: 'firewalls',
        moduleType: 'firewall',
        spokeFilter: s => s.module_type === 'firewall' || /^(opn|fw|firewall|pfsense|fortigate|juniper)/.test(s.spoke_id),
        payloadKey: 'firewall',
        badgeLabel: 'Firewall',
        vaultPicker: true,
        vaultRequired: true,  // with the vault on, the API key + secret must come from it
        rowSummary: d => `${d.host || '—'}${d.port ? ':' + d.port : ''}`,
        fields: [
            { id: 'model', label: 'Model', type: 'select', options: [['opnsense','OPNsense'],['juniper','Juniper SRX (SNMPv3)'],['fortigate','Fortigate'],['pfsense','pfSense (SNMPv3)']] },
            { id: 'tenant_id', label: 'Tenant', type: 'tenant' },
            { id: 'snmp_agent_id', label: 'Local LM Agent', type: 'select', options: [] },
            { id: 'snmp_user', label: 'Read-only SNMPv3 user (SHA-256 / AES-128)' },
            { id: 'host', label: 'Host / IP', placeholder: '172.16.1.1' },
            { id: 'port', label: 'Port', placeholder: '8443', coerce: 'int', default: 8443 },
            { id: 'api_key', label: 'API Key', vaultSecret: true },
            { id: 'api_secret', label: 'API Secret', type: 'password', vaultSecret: true },
        ],
    },
    nw: {
        title: 'Network Device',
        endpoint: '/setup/nw-devices',
        responseKey: 'nw_devices',
        moduleType: 'nw',
        spokeFilter: s => s.module_type === 'nw' || /^(nw|network)/.test(s.spoke_id),
        payloadKey: 'device',
        badgeLabel: 'Network',
        vaultPicker: true,
        rowSummary: d => `${d.address || '—'}${d.port ? ':' + d.port : ''}`
            + ((d.alt_addresses || []).length ? ` (+${d.alt_addresses.length} more: ${d.alt_addresses.join(', ')})` : ''),
        fields: [
            { id: 'object_type', label: 'Object Type', type: 'select', options: [['aos_switch','AOS Switch'],['cx_switch','CX Switch'],['ex_switch','EX Switch'],['l1_switch','L1 Switch'],['gateway','Gateway'],['ipmi','IPMI / BMC'],['pfsense','pfSense Firewall']] },
            { id: 'transport', label: 'Transport', type: 'select', options: [['auto','Auto'],['ssh','SSH/CLI'],['rest','REST API'],['snmp','SNMP']] },
            { id: 'address', label: 'Address / Host IP', placeholder: '10.0.0.1' },
            { id: 'port', label: 'Port', placeholder: '22 / 443', coerce: 'int' },
            { id: 'username', label: 'Username' },
            { id: 'password', label: 'Password', type: 'password', vaultSecret: true },
            { id: 'enable_secret', label: 'Enable Secret', type: 'password', vaultSecret: true },
            { id: 'api_token', label: 'API Token', type: 'password', vaultSecret: true },
            { id: 'snmp_community', label: 'SNMP Community', vaultSecret: true },
            { id: 'poll_interval', label: 'Auto-Poll Interval', type: 'select', coerce: 'nullableInt',
              options: [['','Inherit module default'],['0','Off (manual Poll Now only)'],['60','Every 1 minute'],['300','Every 5 minutes'],['900','Every 15 minutes'],['1800','Every 30 minutes'],['3600','Every hour'],['21600','Every 6 hours'],['86400','Every day']] },
        ],
    },
    // nac/ipam/ldap: the spoke dropdown lists only spokes running the role
    // (_productSpokes); load the role on an agent first to bind to it.
    nac:   Object.assign({}, INSTANCE_PRODUCTS.nac,   { badgeLabel: 'NAC',  payloadKey: 'instance', responseKey: 'instances' }),
    ipam:  Object.assign({}, INSTANCE_PRODUCTS.ipam,  { badgeLabel: 'IPAM', payloadKey: 'instance', responseKey: 'instances' }),
    ldap:  Object.assign({}, INSTANCE_PRODUCTS.ldap,  { badgeLabel: 'LDAP', payloadKey: 'instance', responseKey: 'instances' }),
    dns:   Object.assign({}, INSTANCE_PRODUCTS.dns,   { badgeLabel: 'DNS',  payloadKey: 'instance', responseKey: 'instances', spokeFilter: s => s.module_type === 'dns' }),
    dhcp:  Object.assign({}, INSTANCE_PRODUCTS.dhcp,  { badgeLabel: 'DHCP', payloadKey: 'instance', responseKey: 'instances', spokeFilter: s => s.module_type === 'dhcp' }),
    // Storage appliances, polled by a storage spoke. No /tenant/devices route,
    // so Global Admins only. A blank API key on edit keeps the stored one.
    truenas: {
        title: 'TrueNAS Appliance',
        endpoint: '/setup/truenas-appliances',
        responseKey: 'truenas_appliances',
        moduleType: 'storage',
        payloadKey: 'appliance',
        badgeLabel: 'Storage',
        adminOnly: true,
        vaultPicker: true,
        vaultRequired: true,  // with the vault on, the API key must come from it
        rowSummary: d => `${d.host || '—'} · ${d.api_key_set ? 'key set' : 'no key'}`,
        fields: [
            { id: 'host', label: 'Host / IP', placeholder: '10.0.0.50' },
            { id: 'username', label: 'API Key User', placeholder: 'truenas_admin (owner of the API key)' },
            { id: 'api_key', label: 'API Key', type: 'password', vaultSecret: true, placeholder: 'TrueNAS → Settings → API Keys (blank = keep)' },
            { id: 'verify_ssl', label: 'Verify SSL', type: 'select', coerce: 'bool', options: [['false','Off (self-signed)'],['true','On (trusted CA)']] },
            { id: 'auth_mechanism', label: 'Auth Mechanism', type: 'select', options: [['auto','Auto (SCRAM→PLAIN)'],['PLAIN','PLAIN (Core / 24.x)'],['SCRAM','SCRAM-SHA-512 (26+)']] },
            { id: 'poll_interval', label: 'Auto-Poll Interval', type: 'select', coerce: 'nullableInt',
              options: [['','Inherit module default'],['0','Off (manual Poll Now only)'],['60','Every 1 minute'],['300','Every 5 minutes'],['900','Every 15 minutes'],['1800','Every 30 minutes'],['3600','Every hour'],['21600','Every 6 hours'],['86400','Every day']] },
        ],
    },
    // A tenant's read-only Active Directory source for the Directory page.
    // Not bound to a spoke: the hub sends it, with the vault password, to the
    // tenant's directory spoke in each AD command (routes/directory_ad.py).
    ad: {
        title: 'Active Directory Connection',
        endpoint: '/setup/ad-connections',
        responseKey: 'instances',
        moduleType: 'directory',
        payloadKey: 'instance',
        badgeLabel: 'AD',
        adminOnly: true,
        noSpoke: true,
        vaultPicker: true,
        vaultOnly: true,  // the bind password only ever comes from the vault (hub: VAULT_ONLY), so no inline box
        checks: [['test', 'Test connection'], ['discover', 'Find domain controllers']],
        rowSummary: d => `${d.domain || '—'}${d.primary_server ? ' · ' + d.primary_server : ''}`,
        fields: [
            { id: 'tenant_id', label: 'Tenant', type: 'tenant', required: true },
            { id: 'domain', label: 'AD Domain', placeholder: 'corp.example.com', required: true },
            { id: 'primary_server', label: 'Primary Server', placeholder: 'dc1.corp.example.com (optional with discovery)' },
            { id: 'backup_server', label: 'Backup Server', placeholder: 'dc2.corp.example.com' },
            { id: 'discover', label: 'Find DCs in DNS', type: 'select', coerce: 'bool', options: [['true', 'On (global catalogs, own site first)'], ['false', 'Off (configured servers only)']] },
            { id: 'use_global_catalog', label: 'Query', type: 'select', coerce: 'bool', options: [['true', 'Global catalog (whole forest)'], ['false', 'Domain controller (this domain)']] },
            { id: 'use_ssl', label: 'Encryption', type: 'select', coerce: 'bool', options: [['true', 'LDAPS'], ['false', 'StartTLS']] },
            { id: 'site', label: 'AD Site', placeholder: 'Optional: prefer this site' },
            { id: 'forest', label: 'Forest Root', placeholder: 'Optional: defaults to the domain' },
            { id: 'dns_servers', label: 'DNS Servers', placeholder: 'Optional: 10.0.0.1, 10.0.0.2' },
            { id: 'base_dn', label: 'Search Base', placeholder: 'Optional: DC=corp,DC=example,DC=com' },
            { id: 'bind_user', label: 'Bind User', placeholder: 'svc-lm@corp.example.com (or the vault secret\'s username)' },
        ],
    },
};

// Device types the current user may manage (adminOnly types need a Global Admin).
function _deviceTypeKeys() {
    return Object.keys(DEVICE_TYPES).filter(k => !DEVICE_TYPES[k].adminOnly || isAdmin());
}

// Owning-tenant badge for the Setup instance lists. These lists are the ADMIN's
// global view, so they mix every tenant's entries — without this the only clue
// to ownership is whatever someone typed into the name, which is exactly how a
// pair of LRB-owned scan credentials called "Admin - …" got mistaken for the
// Admin tenant's own. Unassigned (no tenant_id) is admin-only, not global.
function _instanceTenantBadge(inst) {
    const tid = (inst && inst.tenant_id) ? String(inst.tenant_id) : '';
    if (!tid) return `<span class="ml-2 text-xs text-slate-500" title="Not bound to a tenant — visible to admins only, and not usable by a tenant-scoped scan">unassigned</span>`;
    return `<span class="ml-2 text-xs text-indigo-600" title="Owning tenant: ${escapeHtml(tid)}">tenant: ${escapeHtml(tid)}</span>`;
}

async function loadInstances(productKey) {
    const p = INSTANCE_PRODUCTS[productKey];
    if (!p) return;
    const listEl = document.getElementById(p.listId);
    if (!listEl) return;
    try {
        const instances = (await apiJson(p.endpoint)).instances || [];
        window._instances = window._instances || {};
        window._instances[productKey] = instances;
        if (instances.length === 0) {
            listEl.innerHTML = '<p class="text-xs text-slate-500 italic">No instances configured.</p>';
            return;
        }
        listEl.innerHTML = instances.map(inst => `
            <div class="flex items-center justify-between p-3 rounded-md bg-slate-50 border border-slate-200">
                <div><span class="text-sm font-medium text-slate-700">${inst.name || inst.id}</span><span class="ml-2 text-xs text-slate-500">${p.rowSummary(inst)}${inst.spoke_id ? ' · ' + escapeHtml(_spokeLabelFor(inst.spoke_id)) : ''}</span>${_instanceTenantBadge(inst)}${(inst.vault_credential && (inst.vault_credential.name || inst.vault_credential.source === 'current_password')) ? `<span class="ml-2 text-xs text-emerald-600" title="Secret supplied from Credential Vault: ${escapeHtml(inst.vault_credential.bucket)} › ${escapeHtml(inst.vault_credential.name || 'Current Password')}">🔐 ${inst.vault_credential.source === 'current_password' ? 'Current Password' : 'vault'}</span>` : ''}</div>
                <div class="flex gap-2">
                    <button onclick="editInstance('${productKey}','${inst.id}')" class="text-xs text-blue-500 hover:text-blue-700 font-medium">Edit</button>
                    <button onclick="deleteInstance('${productKey}','${inst.id}')" class="text-xs text-red-400 hover:text-red-600 font-medium">Delete</button>
                </div>
            </div>`).join('');
    } catch (e) {
        listEl.innerHTML = `<p class="text-xs text-red-500">Error loading instances: ${e.message}</p>`;
    }
}

// Derive the failover-pool checkbox candidates from the same `matched` spoke
// rows the Associated Spoke dropdown uses — deduped to one entry per PHYSICAL
// box (a bare base agent and its own already-loaded role sub-spoke, e.g.
// 'spokeA' and 'spokeA-cppm', are the same candidate; store/display by the
// base agent id, matching what instance_relocate.py expects in spoke_pool).
// Spokes the "Associated Spoke" dropdown offers for a product: only spokes
// already running its code (module_type === moduleType), never a bare agent
// that hasn't loaded the role. The currently bound spoke always stays listed
// so an edit can't silently unbind it.
function _productSpokes(p, spokes, currentId) {
    return spokes.filter(s => (currentId && s.spoke_id === currentId)
        || ((!p.moduleType || s.module_type === p.moduleType)
            && (!p.spokeFilter || p.spokeFilter(s))
            && _spokeBindable(s)));
}

function _instancePoolCandidates(p, matched) {
    const byBase = new Map();
    matched.forEach(s => {
        const suffix = '-' + p.roleName;
        const baseId = s.module_type === 'agent' ? s.spoke_id
            : (s.spoke_id.endsWith(suffix) ? s.spoke_id.slice(0, -suffix.length) : s.spoke_id);
        // Prefer a bare agent row's label (it's the base identity); an
        // already-loaded sub-spoke row only fills in if the base agent
        // itself isn't separately listed.
        if (!byBase.has(baseId) || s.module_type === 'agent') {
            byBase.set(baseId, _spokeName(s));
        }
    });
    return Array.from(byBase, ([baseId, label]) => ({ baseId, label }))
        .sort((a, b) => a.label.localeCompare(b.label));
}

function showAddInstanceModal(productKey, editItem) {
    const p = INSTANCE_PRODUCTS[productKey];
    if (!p) return;
    const modal = document.createElement('div');
    modal.id = 'instance-modal';
    modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50 backdrop-blur-sm';
    const fieldHtml = p.fields.map(f => {
        const type = f.type || 'text';
        const cls = 'w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500';
        const inner = type === 'select'
            ? `<select id="inst-${f.id}" class="${cls}">${(f.options || []).map(([v, lbl]) => `<option value="${v}">${lbl}</option>`).join('')}</select>`
            : `<input type="${type}" id="inst-${f.id}" placeholder="${f.placeholder || ''}" class="${cls}">`;
        return `                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">${f.label}</label>${inner}</div>`;
    }).join('\n');
    // IPAM-only: an "Apply schema changes" button that provisions the Lab
    // Manager custom fields (Proxmox / OPNsense / ClearPass sync) on the
    // connected NetBox via POST /setup/ipam/apply-schema. Idempotent + safe to
    // re-run — the engine get-or-creates + verifies every attachment, so it
    // never errors when the fields already exist (existing installs pick up
    // newly-added fields without a reinstall). Hidden for non-IPAM products.
    const schemaBtnHtml = productKey === 'ipam'
        ? `<div class="pt-3 mt-2 border-t border-slate-100 space-y-1">
                <button onclick="applyIpamSchema()" class="w-full px-4 py-2 rounded-md text-sm font-semibold text-primary-text border border-brand hover:bg-primary hover:text-white transition-all">Apply schema changes</button>
                <p class="text-xs text-slate-500 leading-snug">Provisions the Lab Manager custom fields used by the Proxmox, OPNsense, and ClearPass syncs on the connected NetBox. Idempotent — safe to run as many times as needed; existing fields are left in place.</p>
            </div>`
        : '';
    // Optional Credential Vault picker (products that carry a connection secret,
    // e.g. NAC/ClearPass). Backs the secret field(s) with a Vault entry so the
    // plaintext never persists on the hub — see instance_vault.py.
    const vaultHtml = p.vaultPicker ? _vaultCredSelectHtml('inst-vaultcred') : '';
    // Failover pool (PR2, coordinator roles only): an unordered, checkbox-
    // selected set of candidate spokes. When the currently active spoke goes
    // out of contact, the hub cold-switches to another checked candidate —
    // no ordering/priority, and deliberately no auto-failback (see
    // instance_relocate.py). Empty/unchecked = plain single-spoke behavior.
    const failoverPoolHtml = p.roleName ? `
                <div class="space-y-2 pt-2 border-t border-slate-100">
                    <label class="text-xs text-slate-500 font-bold">Failover Pool (optional)</label>
                    <p class="text-xs text-slate-500 leading-snug">Spokes that can take over this instance if the active one goes out of contact, or if load gets unbalanced across the pool. No priority order — the hub picks any available checked spoke that is not already serving another instance of this product. Once relocated, it stays there (no automatic fail-back).</p>
                    <div id="inst-spoke-pool" class="max-h-32 overflow-y-auto space-y-1 border border-slate-200 rounded-md p-2">
                        <p class="text-xs text-slate-500 italic">Loading spokes…</p>
                    </div>
                    <p id="inst-active-spoke" class="text-xs text-slate-500"></p>
                </div>` : '';
    modal.innerHTML = `
        <div class="bg-white rounded-xl shadow-2xl w-full max-w-md overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-200 flex justify-between items-center bg-slate-50">
                <h3 class="text-lg font-bold text-navy">${editItem ? 'Edit' : 'Add'} ${p.title}</h3>
                <button onclick="closeInstanceModal()" class="text-slate-500 hover:text-slate-600 transition-colors"><svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg></button>
            </div>
            <div class="p-6 space-y-4">
                <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Instance Name</label><input type="text" id="inst-name" placeholder="e.g. Primary ${p.title.replace(' Instance', '')}" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"></div>
                <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Associated Spoke</label><select id="inst-spoke" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"><option value="">Loading spokes...</option></select></div>
${fieldHtml}
${vaultHtml}
${failoverPoolHtml}
${schemaBtnHtml}
            </div>
            <div class="px-6 py-4 bg-slate-50 border-t border-slate-200 flex justify-end gap-3">
                <button onclick="closeInstanceModal()" class="px-4 py-2 text-sm font-medium text-slate-600 hover:text-slate-800 transition-colors">Cancel</button>
                <button onclick="saveInstance('${productKey}')" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-6 py-2 rounded-full text-sm font-bold transition-all shadow-sm">Save</button>
            </div>
        </div>`;
    document.body.appendChild(modal);
    modal.dataset.product = productKey;
    if (editItem) modal.dataset.instanceId = editItem.id;
    if (p.vaultPicker) _fillVaultCredSelect('inst-vaultcred', editItem && editItem.vault_credential, {
        currentPassword: productKey === 'nwscan',
        inputIds: p.fields.filter(f => f.vaultSecret).map(f => 'inst-' + f.id), required: !!p.vaultRequired });

    loadApprovedSpokes().then(spokes => {
        const selector = document.getElementById('inst-spoke');
        if (!selector) return;
        const matched = _productSpokes(p, spokes, editItem && editItem.spoke_id);
        selector.innerHTML = matched.length > 0
            ? '<option value="">— select spoke —</option>' + matched.map(s => `<option value="${s.spoke_id}" title="${escapeHtml(s.spoke_id)}">${escapeHtml(_spokeName(s))}</option>`).join('')
            : `<option value="">No ${p.moduleType} spokes found</option>`;
        if (editItem) selector.value = editItem.spoke_id || '';

        if (p.roleName) {
            const poolEl = document.getElementById('inst-spoke-pool');
            const activeEl = document.getElementById('inst-active-spoke');
            if (poolEl) {
                const poolSpokes = spokes.filter(s => (s.module_type === p.moduleType
                                                       || (p.alsoBareAgent && s.module_type === 'agent'))
                                                      && _spokeBindable(s));
                const candidates = _instancePoolCandidates(p, poolSpokes);
                const checked = new Set((editItem && editItem.spoke_pool) || []);
                poolEl.innerHTML = candidates.length > 0
                    ? candidates.map(c => `<label class="flex items-center gap-2 text-sm text-slate-600">
                            <input type="checkbox" class="inst-pool-cb" value="${escapeHtml(c.baseId)}"${checked.has(c.baseId) ? ' checked' : ''}>
                            ${escapeHtml(c.label)}
                        </label>`).join('')
                    : '<p class="text-xs text-slate-500 italic">No eligible spokes found.</p>';
            }
            if (activeEl) {
                const activeSpoke = editItem && editItem.spoke_id
                    ? spokes.find(s => s.spoke_id === editItem.spoke_id) : null;
                activeEl.textContent = activeSpoke
                    ? `Currently active on: ${_spokeName(activeSpoke)}`
                    : (editItem && editItem.spoke_id ? `Currently active on: ${_spokeLabelFor(editItem.spoke_id)}` : '');
            }
        }
    });

    if (editItem) {
        document.getElementById('inst-name').value = editItem.name || '';
        p.fields.forEach(f => {
            const el = document.getElementById('inst-' + f.id);
            if (!el) return;
            // For a <select>, only override the default (first option) when the
            // instance has a stored value — an old instance with no verify_ssl
            // then keeps the secure "Verify" default instead of going blank.
            // Checked against undefined/null/'' rather than plain truthiness so
            // a real boolean `false` (e.g. verify_ssl disabled) still counts as
            // "has a stored value" instead of falling back to the default.
            const has = editItem[f.id] !== undefined && editItem[f.id] !== null && editItem[f.id] !== '';
            if (el.tagName === 'SELECT') { if (has) el.value = String(editItem[f.id]); }
            else el.value = has ? editItem[f.id] : '';
            // A stored secret is never sent back; blank keeps it.
            if (editItem[f.id + '_set']) el.placeholder = 'Stored; leave blank to keep';
        });
    }
}

async function editInstance(productKey, id) {
    const instances = (window._instances || {})[productKey] || [];
    const inst = instances.find(x => x.id === id);
    if (!inst) return;
    showAddInstanceModal(productKey, inst);
}

async function saveInstance(productKey) {
    const p = INSTANCE_PRODUCTS[productKey];
    if (!p) return;
    const modal = document.getElementById('instance-modal');
    if (!modal) return;
    const id = modal.dataset.instanceId;
    const config = {
        name: document.getElementById('inst-name').value,
        spoke_id: document.getElementById('inst-spoke').value,
    };
    if (p.roleName) {
        config.spoke_pool = Array.from(document.querySelectorAll('#inst-spoke-pool .inst-pool-cb:checked'))
            .map(cb => cb.value);
    }
    if (p.vaultPicker && _vaultCredMissing('inst-vaultcred')) return;
    p.fields.forEach(f => {
        const input = document.getElementById('inst-' + f.id);
        if (input.dataset.vaultHidden) return;  // secret comes from the vault
        let v = input.value;
        // A select whose options are literally true/false (e.g. verify_ssl)
        // saves as a real boolean, not the string 'false' — which Python
        // treats as truthy and would silently invert the setting.
        if (f.type === 'select' && (v === 'true' || v === 'false')) v = (v === 'true');
        config[f.id] = v;
    });
    if (p.vaultPicker) {
        const vc = _collectVaultCred('inst-vaultcred');
        if (vc !== undefined) config.vault_credential = vc;
    }
    try {
        const method = id ? 'PUT' : 'POST';
        const url = id ? `${p.endpoint}/${id}` : p.endpoint;
        const payload = id ? { config: config } : { instance: config };
        const r = await setupFetch(url, {
            method,
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        if (r.ok) {
            showToast(`Instance ${id ? 'updated' : 'added'} successfully!`, 'success');
            closeInstanceModal();
            loadInstances(productKey);
        } else {
            const err = await r.json().catch(() => ({}));
            showToast('Failed to save instance: ' + (err.detail || r.status), 'error');
        }
    } catch (e) {
        showToast('Error saving instance: ' + e.message, 'error');
    }
}

async function deleteInstance(productKey, id) {
    const p = INSTANCE_PRODUCTS[productKey];
    if (!p) return;
    if (!await showConfirmToast(`Delete this ${p.title.toLowerCase()}?`)) return;
    try {
        await apiJson(`${p.endpoint}/${id}`, { method: 'DELETE' });
        loadInstances(productKey);
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

// "Apply schema changes" button on the IPAM/NetBox instance modal →
// POST /setup/ipam/apply-schema → the connected NetBox spoke runs its
// idempotent _ensure_custom_fields(force=True) over the shared
// CUSTOM_FIELDS_SPEC (the same spec install.sh provisions on a fresh
// install). Fire-and-forget: no confirm() dialog — a "started" toast fires on
// click, and a "completed"/"failed" toast fires when the spoke finishes (the
// hub holds the request open up to 120s for the heavy provisioning run).
// Never errors if the schema is already up to date.
async function applyIpamSchema() {
    showToast('Applying Lab Manager schema to NetBox…', 'info');
    try {
        const r = await setupFetch('/setup/ipam/apply-schema', { method: 'POST' });
        const body = await r.json().catch(() => ({}));
        if (!r.ok) {
            showToast('Apply schema failed: ' + (body.detail || r.status), 'error');
            return;
        }
        const total = body.total ?? '?';
        const created = body.created ?? 0;
        const attached = body.attached ?? 0;
        const already = body.already_attached ?? 0;
        const warns = Array.isArray(body.warnings) ? body.warnings : [];
        const ok = body.status === 'SUCCESS';
        showToast(`Schema apply ${ok ? 'complete' : 'partial'}: ${total} fields · ${created} created · ${attached} attached · ${already} already${warns.length ? ' · ' + warns.length + ' warning(s)' : ''}`,
                  ok ? 'success' : 'info');
        if (warns.length) {
            // Surface the first warning so a partial result isn't silent.
            showToast('Warning: ' + warns[0], 'info');
        }
    } catch (e) {
        showToast('Error applying schema: ' + e.message, 'error');
    }
}

function closeInstanceModal() {
    const modal = document.getElementById('instance-modal');
    if (modal) modal.remove();
}

// ─── Module Management: unified device list + Add/Edit/Delete ──────────────
// One page (Setup → Module Management) lists every managed module device and
// lets an admin add any of them through a single modal: pick the module type
// first, then fill in that type's specifics. DEVICE_TYPES drives the schema.

// Device-CRUD base path per role. A Global Admin uses the admin /setup/* CRUD;
// a tenant-admin uses the session-scoped /tenant/devices/* mirror (same route
// shapes, so only the base swaps). Every DEVICE_TYPES.endpoint starts '/setup'.
// The unified device driver (loadAllDevices/saveDevice/deleteDevice) routes
// through here so one code path serves the admin Setup tile and the tenant-admin
// "My Devices" view.
function _devEndpoint(t) {
    if (isAdmin()) return t.endpoint;
    return '/tenant/devices' + t.endpoint.slice('/setup'.length);
}

// Managed Devices drill-down picks. Nothing is listed until the user picks a
// tenant or a device type (owner request: never open on every device and then
// filter). null = not picked; a tenant pick is a tenant key (see
// loadAllDevices), and '' means "Unassigned".
// A page visit (loadAllDevices({ fresh: true })) clears the picks; a refresh
// after an add, edit or delete keeps them, unless it leaves no device at all.
// `keep` is set by _mdFollowTenant() for the one re-render a tenant switch
// triggers.
const _mdPick = { type: null, tenant: null, keep: false };

// The lists the last loadAllDevices could not read (device type labels, and
// 'Spokes'). What a failed list holds is unknown, not empty, so the page says
// it could not load them and no pick is dropped for a device it may still hold.
let _mdFailed = [];

// Tenant names by tenant key, from the tenant records (admin only); refilled
// on every load. A chip for a kept pick with no device listed is named from it.
const _mdTenantNames = new Map();

// Fetch every managed device, decorate each with its spoke name and tenant,
// then draw the drill-down bar and the list. `fresh` marks a page visit.
async function loadAllDevices({ fresh = false } = {}) {
    const listEl = document.getElementById('all-devices-list');
    if (!listEl) return;
    if (fresh) {
        if (!_mdPick.keep) { _mdPick.type = null; _mdPick.tenant = null; }
        _mdPick.keep = false;
    }
    listEl.innerHTML = '<p class="text-xs text-slate-500 italic animate-pulse">Loading…</p>';
    // Each type's list, or null when it could not be read: an HTTP error, a
    // reply that is not JSON or has no list (every list route always sends
    // one), or no network.
    const keys = _deviceTypeKeys();
    const results = await Promise.all(keys.map(async typeKey => {
        const t = DEVICE_TYPES[typeKey];
        try {
            const r = await setupFetch(_devEndpoint(t));
            if (!r.ok) return null;
            const data = await r.json();
            const items = data && data[t.responseKey];
            if (!Array.isArray(items)) return null;
            return items.map(d => ({ _typeKey: typeKey, _id: d.id, ...d }));
        } catch (e) {
            console.error(`loadAllDevices: ${typeKey} fetch failed:`, e);
            return null;
        }
    }));
    _mdFailed = keys.filter((k, i) => results[i] === null)
        .map(k => DEVICE_TYPES[k].badgeLabel || DEVICE_TYPES[k].title);
    const all = results.filter(Boolean).flat();
    window._allDevices = all;
    if (all.length === 0) {
        const tabsEl = document.getElementById('all-devices-tabs');
        if (tabsEl) tabsEl.innerHTML = '';
        // Nothing listed because a list failed: keep the picks for when it
        // loads again, and say what failed rather than "no devices".
        if (_mdFailed.length) { listEl.innerHTML = _mdFailNote(); return; }
        // No device, no chips: the picks go too, so devices added later are
        // not listed under picks the page no longer shows.
        _mdPick.type = null;
        _mdPick.tenant = null;
        listEl.innerHTML = '<p class="text-xs text-slate-500 italic">No managed devices yet. Click <strong>Add Device</strong> to attach one.</p>';
        return;
    }
    // The approved spokes by id, so each row shows the spoke NAME (not the
    // GUID) and devices can be grouped by their spoke's tenant.
    // loadApprovedSpokes() is tenant-safe; ensureTenants() gives tenant display
    // names (admin only: /setup/* is admin-gated, so a tenant-admin's tenant
    // chips and badges show the tenant ids, as their header picker does).
    // Maps, not plain objects, for anything keyed by an id: a tenant id is free
    // text, and {}["constructor"] is not undefined.
    const spokes = new Map();
    try {
        (await loadApprovedSpokes({ strict: true })).forEach(s => spokes.set(s.spoke_id, s));
    } catch (e) {
        // Without the spokes a device that names no tenant cannot be given its
        // spoke's, so it would show as Unassigned: say so, and keep the picks.
        _mdFailed.push('Spokes');
    }
    if (isAdmin()) { try { await ensureTenants(); } catch (_e) { /* names optional */ } }
    // Tenant names by tenant key, so a binding written in another case than
    // the tenant record ("ACME" for "acme") still shows the record's name.
    _mdTenantNames.clear();
    (window._allTenants || []).forEach(t => {
        const key = _mdTenantKey(t.tenant_key, t.id);
        if (!_mdTenantNames.has(key)) _mdTenantNames.set(key, t.name || t.id);
    });
    // Decorate each device with its resolved spoke name + tenant so both the
    // tab bar and the row renderer can read them without re-deriving.
    all.forEach(d => {
        const spoke = d.spoke_id ? spokes.get(d.spoke_id) : null;
        d._spokeName = d.spoke_id ? (spoke ? _spokeName(spoke) : d.spoke_id) : '';
        // Where the device's tenant is read from: the tenant its own record
        // names, for every role. That is how the hub decides a device's owner
        // (access.firewall_owner_tenant takes the record's tenant first, and
        // /setup/nw-devices scopes by the record's tenant_id) and how a Tenant
        // Admin's My Devices files it (their list holds only records whose own
        // tenant_id is one of theirs, the server's _owns check). So a Global
        // Admin who picks a tenant sees the devices that tenant sees (fleet
        // rule 6.2), including one on a shared spoke or on a role sub-spoke
        // with no tenant of its own. Only a record that names no tenant takes
        // its spoke's, and with neither it is Unassigned. "Names no tenant" is
        // judged by the hub's key, so it follows the hub's strip rules.
        const src = _mdTenantKey(d.tenant_key, d.tenant_id) || !spoke ? d : spoke;
        // _tenant is the key every pick, chip and count compares: the hub's
        // tenant_key for that tenant id (access._norm_tenant_id), not one
        // derived here, because JS and Python fold case differently ("Straße"
        // and "STRASSE" are one tenant to the hub). Only an older hub that
        // sends no tenant_key gets a derived one (_mdTenantKey). _tenantRaw is
        // the id as stored; the label is the tenant's name, or that id.
        d._tenantRaw = String(src.tenant_id ?? '');
        d._tenant = _mdTenantKey(src.tenant_key, src.tenant_id);
        d._tenantLabel = d._tenant ? (_mdTenantNames.get(d._tenant) || d._tenantRaw.trim()) : '';
    });
    // A pick whose tenant or type no longer owns a device (after a delete, or
    // a tenant switch to a tenant with none) falls back to "not picked". Only
    // a load in which every list answered can say that: a failed list may
    // still hold the picked devices.
    if (!_mdFailed.length) {
        if (_mdPick.type !== null && !all.some(d => d._typeKey === _mdPick.type)) _mdPick.type = null;
        if (_mdPick.tenant !== null && !all.some(d => (d._tenant || '') === _mdPick.tenant)) _mdPick.tenant = null;
    }
    _renderManagedDeviceTabs();
    _renderManagedDeviceList();
}

// setTenant() calls this just before it re-renders the page for a tenant
// switch. That re-render is not a new visit, so the picks are kept, and a
// tenant pick moves to the tenant just switched to. The device fetch is not
// scoped to the header tenant (a Global Admin gets every tenant's devices, a
// tenant-admin every assigned tenant's), so a pick left on the old tenant kept
// listing its devices under the new tenant's name (lm#486).
// `keep` cannot outlive that re-render: setTenant calls setSubView/setView
// right after this, and neither awaits before the page's loadAllDevices({
// fresh: true }), which consumes `keep` before its own first await.
function _mdFollowTenant(tenant) {
    if (!document.getElementById('all-devices-list')) return;
    _mdPick.keep = true;
    if (_mdPick.tenant !== null) _mdPick.tenant = _mdKeyOf(tenant);
}

// The tenant key (see loadAllDevices) of a header tenant id, or null when
// nothing listed has that tenant, which clears the pick rather than guess.
// An admin's header tenant is a tenant record's id (/setup/tenants carries
// its tenant_key). A tenant-admin's is one of their own tenant ids, exactly as
// stored (canAccessTenant), and so is each of their devices' tenant_id (the
// server's _owns check), so their devices' stored ids are matched exactly.
function _mdKeyOf(raw) {
    const id = String(raw ?? '');
    const rec = (window._allTenants || []).find(t => t.id === id);
    if (rec) return _mdTenantKey(rec.tenant_key, rec.id);
    const dev = (window._allDevices || []).find(d => d._tenantRaw === id);
    return dev ? dev._tenant : null;
}

// A record's tenant key: the tenant_key the hub sends, else its raw tenant id
// folded as the hub folds it (access._norm_tenant_id: strip, then casefold).
// The fallback is for an older hub process: WebUI files go live the moment a
// pull lands, the hub process only at its next (gated) restart, so this page
// can meet routes that send no tenant_key yet, and without it every device
// fell under Unassigned. JS has no casefold; toLowerCase() differs from it
// only for a few non-ASCII letters ("ß"), and only in that window.
function _mdTenantKey(key, rawId) {
    return key ?? String(rawId ?? '').trim().toLowerCase();
}

// The devices the current picks select. A row that is not picked does not filter.
function _mdFilteredDevices() {
    return (window._allDevices || []).filter(d =>
        (_mdPick.type === null || d._typeKey === _mdPick.type) &&
        (_mdPick.tenant === null || (d._tenant || '') === _mdPick.tenant));
}

// Which drill-down rows offer a real choice: Tenant when the devices span 2+
// tenants (Unassigned counts as one), Type when they span 2+ device types.
// The Tenant row is not admin-only: a tenant-admin assigned to several tenants
// gets every one of them from /tenant/devices/*, so they pick one too (their
// list only ever holds their own tenants).
function _mdOffered() {
    const all = window._allDevices || [];
    return {
        tenant: new Set(all.map(d => d._tenant || '')).size > 1,
        type: new Set(all.map(d => d._typeKey)).size > 1,
    };
}

// Draw the drill-down bar: a Tenant row and a Type row, each when it offers a
// real choice or holds a pick. A row's chips are the tenants or types that own
// a device under the other row's pick, plus its own active chip so a pick
// never hides itself; counts say what a click would list. Clicking the active
// chip again clears it. Mirrors the Setup → Simulations sub-tab idiom
// (.sub-nav-item.active = HPE-green underline).
function _renderManagedDeviceTabs() {
    const wrap = document.getElementById('all-devices-tabs');
    if (!wrap) return;
    const all = window._allDevices || [];
    const offered = _mdOffered();
    const chip = (active, onclick, label, count) =>
        `<div onclick="${onclick}" title="${active ? 'Click again to clear this pick' : 'List only these devices'}" class="sub-nav-item ${active ? 'active ' : ''}px-2 py-1 text-xs tracking-normal cursor-pointer select-none">${escapeHtml(label)}<span class="ml-1 text-xs text-slate-500 normal-case">${count}</span></div>`;
    const row = (label, chips, cls) =>
        `<div class="flex flex-wrap items-center gap-x-1 gap-y-1 ${cls}"><span class="text-xs font-bold text-slate-500 mr-1">${label}</span>${chips}</div>`;

    let tenantRow = '';
    if (offered.tenant || _mdPick.tenant !== null) {
        // Devices per tenant key under the type pick; '' is Unassigned.
        const counts = new Map();
        all.filter(d => _mdPick.type === null || d._typeKey === _mdPick.type)
            .forEach(d => counts.set(d._tenant || '', (counts.get(d._tenant || '') || 0) + 1));
        if (_mdPick.tenant !== null) counts.set(_mdPick.tenant, counts.get(_mdPick.tenant) || 0);
        // Each tenant's label (its name, or its id as stored), from its devices.
        const labels = new Map();
        all.forEach(d => { if (d._tenant && !labels.has(d._tenant)) labels.set(d._tenant, d._tenantLabel); });
        const label = tid => tid ? (labels.get(tid) || _mdTenantNames.get(tid) || tid) : 'Unassigned';
        // Tenants A–Z by name, Unassigned last.
        const ids = [...counts.keys()].sort((a, b) =>
            a === '' ? 1 : b === '' ? -1 : label(a).localeCompare(label(b)));
        tenantRow = row('Tenant', ids.map(tid => chip(_mdPick.tenant === tid,
            `_mdSelectTenant('${escJsAttr(tid)}')`, label(tid), counts.get(tid))).join(''),
            'border-b border-slate-100 pb-1 mb-1');
    }

    let typeRow = '';
    if (offered.type || _mdPick.type !== null) {
        // Devices per type under the tenant pick, in DEVICE_TYPES order.
        const counts = {};
        all.filter(d => _mdPick.tenant === null || (d._tenant || '') === _mdPick.tenant)
            .forEach(d => { counts[d._typeKey] = (counts[d._typeKey] || 0) + 1; });
        if (_mdPick.type !== null) counts[_mdPick.type] = counts[_mdPick.type] || 0;
        typeRow = row('Type', Object.keys(DEVICE_TYPES).filter(k => k in counts).map(k =>
            chip(_mdPick.type === k, `_mdSelectType('${k}')`,
                DEVICE_TYPES[k].badgeLabel || DEVICE_TYPES[k].title, counts[k])).join(''), '');
    }

    wrap.innerHTML = tenantRow + typeRow;
}

// Type chip click: pick that device type, or clear it when it is already picked.
function _mdSelectType(key) {
    _mdPick.type = (_mdPick.type === key) ? null : key;
    _renderManagedDeviceTabs();
    _renderManagedDeviceList();
}

// Tenant chip click ('' = Unassigned): pick it, or clear it when already picked.
function _mdSelectTenant(tid) {
    _mdPick.tenant = (_mdPick.tenant === tid) ? null : tid;
    _renderManagedDeviceTabs();
    _renderManagedDeviceList();
}

// The red "Could not load" line for the lists the last load could not read,
// or '' when every list loaded. The labels are code constants, not user text.
function _mdFailNote() {
    if (!_mdFailed.length) return '';
    return `<p class="text-xs text-red-500 mb-2">Could not load: ${_mdFailed.join(', ')}. What is shown may be incomplete.</p>`;
}

// Render the picked device rows into #all-devices-list. Reads the decorated
// window._allDevices; the spoke name + tenant were resolved in loadAllDevices.
function _renderManagedDeviceList() {
    const listEl = document.getElementById('all-devices-list');
    if (!listEl) return;
    const note = _mdFailNote();
    // Select-first: while a row offers a choice and nothing is picked, ask for
    // a pick instead of listing every device.
    const offered = _mdOffered();
    if (_mdPick.type === null && _mdPick.tenant === null && (offered.tenant || offered.type)) {
        const what = [offered.tenant && 'a tenant', offered.type && 'a device type'].filter(Boolean).join(' or ');
        listEl.innerHTML = note + `<p class="text-xs text-slate-500 italic">${(window._allDevices || []).length} devices. Pick ${what} above to list them.</p>`;
        return;
    }
    const rows = _mdFilteredDevices();
    if (rows.length === 0) {
        listEl.innerHTML = note || '<p class="text-xs text-slate-500 italic">No devices match this filter.</p>';
        return;
    }
    listEl.innerHTML = note + rows.map(d => {
        const t = DEVICE_TYPES[d._typeKey];
        const name = d.name || d.id;
        const summary = t.rowSummary(d);
        const spoke = d.spoke_id
            ? ` · <span title="${escapeHtml(d.spoke_id)}">${escapeHtml(d._spokeName || d.spoke_id)}</span>`
            : '';
        // The tenant badge shows for a Global Admin, and for a tenant-admin
        // whose devices span several tenants.
        const tenant = ((isAdmin() || offered.tenant) && d._tenantLabel)
            ? `<span class="ml-2 px-2 py-0.5 rounded-full text-xs font-bold bg-emerald-50 text-emerald-700" title="Tenant: ${escapeHtml(d._tenantRaw.trim())}">${escapeHtml(d._tenantLabel)}</span>`
            : '';
        const eId = String(d._id).replace(/'/g, "\\'");
        return `<div class="flex items-center justify-between p-3 rounded-md bg-slate-50 border border-slate-200">
            <div><span class="text-sm font-medium text-slate-700">${escapeHtml(name)}</span><span class="ml-2 px-2 py-0.5 rounded-full text-xs font-bold bg-blue-100 text-blue-700">${t.badgeLabel}</span>${tenant}<span class="ml-2 text-xs text-slate-500">${escapeHtml(summary)}${spoke}</span>${(d.vault_credential && (d.vault_credential.name || d.vault_credential.source === 'current_password')) ? `<span class="ml-2 text-xs text-emerald-600" title="Secret supplied from Credential Vault: ${d.vault_credential.bucket ? escapeHtml(d.vault_credential.bucket) + ' › ' : ''}${escapeHtml(d.vault_credential.name || 'Current Password')}">🔐 ${d.vault_credential.source === 'current_password' ? 'Current Password' : 'vault'}</span>` : ''}</div>
            <div class="flex gap-2">
                <button onclick="editDevice('${d._typeKey}','${eId}')" class="text-xs text-blue-500 hover:text-blue-700 font-medium">Edit</button>
                <button onclick="deleteDevice('${d._typeKey}','${eId}')" class="text-xs text-red-400 hover:text-red-600 font-medium">Delete</button>
            </div>
        </div>`;
    }).join('');
}

// Render the type-specific field section for the unified Add/Edit Device modal.
// Selects render their options; everything else is a text/password input.
function _deviceFieldHtml(t, field, values) {
    const id = `dev-${field.id}`;
    const val = values ? (values[field.id] ?? '') : '';
    const cls = 'w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500';
    if (field.type === 'select') {
        const opts = (field.options || []).map(([v, lbl]) => `<option value="${v}"${String(v) === String(val) ? ' selected' : ''}>${lbl}</option>`).join('');
        return `                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">${field.label}</label><select id="${id}" class="${cls}">${opts}</select></div>`;
    }
    // Tenant picker: filled from the tenant list once the modal is open.
    if (field.type === 'tenant') {
        return `                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">${field.label}</label><select id="${id}" data-tenant-picker="1" class="${cls}"><option value="">Loading tenants…</option></select></div>`;
    }
    const type = field.type || 'text';
    const ph = field.placeholder ? ` placeholder="${field.placeholder}"` : '';
    return `                    <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">${field.label}</label><input type="${type}" id="${id}" value="${escapeHtml(String(val))}"${ph} class="${cls}"></div>`;
}

function showAddDeviceModal(editTypeKey, editItem) {
    const typeKeys = _deviceTypeKeys();
    const modal = document.createElement('div');
    modal.id = 'device-modal';
    modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50 backdrop-blur-sm';
    modal.innerHTML = `
        <div class="bg-white rounded-xl shadow-2xl w-full max-w-2xl max-h-[90vh] overflow-y-auto">
            <div class="px-6 py-4 border-b border-slate-200 flex justify-between items-center bg-slate-50 sticky top-0">
                <h3 class="text-lg font-bold text-navy">${editItem ? 'Edit' : 'Add'} Managed Device</h3>
                <button onclick="closeDeviceModal()" class="text-slate-500 hover:text-slate-600 transition-colors"><svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg></button>
            </div>
            <div class="p-6 grid grid-cols-1 md:grid-cols-2 gap-4">
                <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Device Name</label><input type="text" id="dev-name" placeholder="e.g. Core Firewall" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"></div>
                <div class="space-y-2"><label class="text-xs text-slate-500 font-bold">Module Type</label><select id="dev-type" ${editItem ? 'disabled' : ''} onchange="_onDeviceTypeChange()" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">${typeKeys.map(k => `<option value="${k}"${k === editTypeKey ? ' selected' : ''}>${DEVICE_TYPES[k].title}</option>`).join('')}</select></div>
                <div id="dev-spoke-row" class="space-y-2 md:col-span-2"><label class="text-xs text-slate-500 font-bold">Associated Spoke</label><select id="dev-spoke" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"><option value="">Loading spokes...</option></select></div>
                <div id="dev-fields" class="md:col-span-2 grid grid-cols-1 md:grid-cols-2 gap-4"></div>
            </div>
            <div class="px-6 py-4 bg-slate-50 border-t border-slate-200 flex justify-end gap-3 sticky bottom-0">
                <button onclick="closeDeviceModal()" class="px-4 py-2 text-sm font-medium text-slate-600 hover:text-slate-800 transition-colors">Cancel</button>
                <button id="dev-save" onclick="saveDevice()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-6 py-2 rounded-full text-sm font-bold transition-all shadow-sm">Save</button>
            </div>
        </div>`;
    document.body.appendChild(modal);
    if (editItem) {
        modal.dataset.editType = editTypeKey;
        modal.dataset.editId = editItem.id;
    }
    _renderDeviceModalFields(editTypeKey || typeKeys[0], editItem);
}

// Agent monitoring never uses an OPNsense binding or inline credentials.
function isSnmpFirewall(fw) {
    return ['juniper', 'pfsense'].includes(fw.model);
}

// Keep model-specific fields out of both the visible form and saved payload.
function _wireFirewallFields(wrap, values, spokeRow, roster) {
    const model = wrap.querySelector('#dev-model');
    const port = wrap.querySelector('#dev-port');
    const picker = wrap.querySelector('#dev-vaultcred');
    const save = document.getElementById('dev-save');
    const hint = document.createElement('p');
    hint.className = 'md:col-span-2 text-xs text-slate-600';
    hint.textContent = 'Choose a local LM Agent that can reach the firewall management IPv4 address. Select a tenant vault API pair: key = authentication passphrase, secret = privacy passphrase.';
    wrap.appendChild(hint);
    const tenant = wrap.querySelector('#dev-tenant_id');
    const agent = wrap.querySelector('#dev-snmp_agent_id');
    agent.title = 'Only this tenant’s approved LM Agents can query the firewall.';
    let agents = [];
    const fillAgents = () => {
        const key = _mdKeyOf(tenant.value) ?? _mdTenantKey(null, tenant.value);
        const eligible = agents.filter(s => s.module_type === 'agent' && !s.revoked && !s.decommissioned
            && tenant.value && _mdTenantKey(s.tenant_key, s.tenant_id) === key);
        agent.replaceChildren(new Option(eligible.length ? 'Select local LM Agent' : 'No matching LM Agents', ''),
            ...eligible.map(s => new Option(_spokeName(s), s.spoke_id)));
        if (eligible.some(s => s.spoke_id === values?.snmp_agent_id)) agent.value = values.snmp_agent_id;
    };
    const sync = () => {
        const direct = isSnmpFirewall({ model: model.value });
        hint.hidden = !direct;
        spokeRow.classList.toggle('hidden', direct);
        for (const id of ['tenant_id', 'snmp_agent_id', 'snmp_user', 'api_key', 'api_secret']) {
            const field = wrap.querySelector('#dev-' + id);
            field.disabled = id.startsWith('api_') ? direct : !direct;
            field.parentElement.hidden = field.disabled;
        }
        port.placeholder = direct ? '161' : '8443';
        picker.title = direct ? hint.textContent : '';
        save.disabled = direct && (!picker.value || !tenant.value || !agent.value
            || !wrap.querySelector('#dev-snmp_user').value.trim());
    };
    model.addEventListener('change', () => { port.value = ''; picker.value = ''; sync(); });
    if (values && isSnmpFirewall(values) && !values.snmp_revision) port.value = '';
    tenant.addEventListener('change', fillAgents);
    roster.then(rows => {
        if (!agent.isConnected) return;
        agents = rows;
        fillAgents();
        sync();
    });
    for (const field of [picker, tenant, agent, wrap.querySelector('#dev-snmp_user')]) {
        field.addEventListener('input', sync);
        field.addEventListener('change', sync);
    }
    sync();
}

// Re-render the type-specific fields and filter the associated spokes for this product.
function _renderDeviceModalFields(typeKey, values) {
    const t = DEVICE_TYPES[typeKey];
    if (!t) return;
    const wrap = document.getElementById('dev-fields');
    if (wrap) {
        document.getElementById('dev-save').disabled = false;
        wrap.innerHTML = t.fields.map(f => _deviceFieldHtml(t, f, values)).join('\n');
    }
    // Optional Credential Vault picker for products with a connection secret
    // (NAC / network device) — spans both grid columns; filled + preselected
    // async from the record's existing {bucket,name} reference.
    if (wrap && t.vaultPicker) {
        wrap.innerHTML += `<div class="md:col-span-2">${_vaultCredSelectHtml('dev-vaultcred')}</div>`;
        // A list that returns the credential by name only (AD) keeps it in
        // the record's own tenant bucket, so rebuild the full reference.
        const vc = values && values.vault_credential;
        const curRef = vc && vc.name && !vc.bucket ? { bucket: values.tenant_id, name: vc.name } : vc;
        _fillVaultCredSelect('dev-vaultcred', curRef, {
            currentPassword: typeKey === 'nw',
            inputIds: t.fields.filter(f => f.vaultSecret).map(f => 'dev-' + f.id),
            required: !!(t.vaultRequired || t.vaultOnly), always: !!t.vaultOnly })
            .then(() => wrap.querySelector('#dev-vaultcred')?.dispatchEvent(new Event('change')));
    }
    // Types the hub routes itself (no Associated Spoke) hide that picker.
    const spokeRow = document.getElementById('dev-spoke-row');
    if (spokeRow) spokeRow.classList.toggle('hidden', !!t.noSpoke);
    const roster = loadApprovedSpokes();
    if (typeKey === 'firewall') _wireFirewallFields(wrap, values, spokeRow, roster);
    if (t.fields.some(f => f.type === 'tenant')) {
        _fillTenantSelects(wrap, values).then(() => wrap.querySelector('#dev-tenant_id')?.dispatchEvent(new Event('change')));
    }
    if (wrap && t.checks && values && values.id) _addDeviceChecks(wrap, t, values.id);
    // Name is only auto-filled from the edit item (top-level field), not fields.
    if (values && values.name) {
        const nameEl = document.getElementById('dev-name');
        if (nameEl) nameEl.value = values.name;
    }
    roster.then(spokes => {
        const selector = document.getElementById('dev-spoke');
        if (!selector) return;
        const current = values ? values.spoke_id : '';
        const matched = _productSpokes(t, spokes, current);
        selector.innerHTML = matched.length > 0
            ? '<option value="">— select spoke —</option>' + matched.map(s => `<option value="${s.spoke_id}"${s.spoke_id === current ? ' selected' : ''} title="${escapeHtml(s.spoke_id)}">${escapeHtml(_spokeName(s))}</option>`).join('')
            : `<option value="">No ${t.moduleType || ''} spokes found</option>`;
    });
}

// Fill every tenant picker in the modal with the tenant names, keeping the
// stored choice. Built with DOM nodes, so names need no escaping.
async function _fillTenantSelects(wrap, values) {
    const selects = wrap ? wrap.querySelectorAll('select[data-tenant-picker]') : [];
    if (!selects.length) return;
    const tenants = await ensureTenants(true);
    selects.forEach(sel => {
        if (!tenants.length) { sel.replaceChildren(new Option('No tenants available', '')); return; }
        sel.replaceChildren(new Option('— select tenant —', ''),
            ...tenants.filter(t => !t.is_group).map(t => new Option(t.name || t.id, t.id)));
        sel.value = (values && values[sel.id.slice('dev-'.length)]) || '';
    });
}

// Check buttons for a saved record (e.g. AD: test the bind, list the DCs).
// The result shows in a toast; the hub reports the reason when it fails.
function _addDeviceChecks(wrap, t, id) {
    const row = document.createElement('div');
    row.className = 'md:col-span-2 flex gap-2';
    t.checks.forEach(([check, label]) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'px-4 py-2 rounded-md text-sm font-semibold text-primary-text border border-brand hover:bg-primary hover:text-white transition-all';
        btn.textContent = label;
        btn.addEventListener('click', () => _runDeviceCheck(t, id, check, btn));
        row.appendChild(btn);
    });
    wrap.appendChild(row);
}

// Run one check and toast the outcome (the saved record is checked, so save first).
async function _runDeviceCheck(t, id, check, btn) {
    btn.disabled = true;
    try {
        const res = await apiJson(`${t.endpoint}/${encodeURIComponent(id)}/${check}`, { method: 'POST' });
        if (check === 'test') {
            showToast(`Connected to ${res.server || 'AD'}`, 'success');
        } else {
            const names = (res.servers || []).map(s => `${s.host}:${s.port}`);
            const errs = (res.errors || []).length ? ` (DNS: ${res.errors.join('; ')})` : '';
            showToast(names.length ? `Servers, in order: ${names.join(', ')}${errs}` : `No servers found${errs}`,
                      names.length ? 'success' : 'error');
        }
    } catch (e) {
        showToast(`${check === 'test' ? 'Test' : 'Discovery'} failed: ${e.message}`, 'error');
    } finally {
        btn.disabled = false;
    }
}

function _onDeviceTypeChange() {
    const typeKey = document.getElementById('dev-type').value;
    _renderDeviceModalFields(typeKey, null);
}

async function editDevice(typeKey, id) {
    const all = window._allDevices || [];
    const d = all.find(x => x._typeKey === typeKey && x._id === id);
    if (!d) return;
    showAddDeviceModal(typeKey, d);
}

async function saveDevice() {
    const modal = document.getElementById('device-modal');
    if (!modal) return;
    const typeKey = document.getElementById('dev-type').value;
    const t = DEVICE_TYPES[typeKey];
    if (!t) return;
    const id = modal.dataset.editId;
    const config = {
        name: (document.getElementById('dev-name').value || '').trim(),
        spoke_id: t.noSpoke ? '' : document.getElementById('dev-spoke').value,
    };
    if (!config.name) { showToast('Device name is required.', 'error'); return; }
    const missing = t.fields.find(f => f.required && !(document.getElementById('dev-' + f.id) || {}).value);
    if (missing) { showToast(`${missing.label} is required.`, 'error'); return; }
    if (t.vaultPicker && _vaultCredMissing('dev-vaultcred')) return;
    if (t.vaultOnly && !_collectVaultCred('dev-vaultcred')) {
        showToast('Select a Credential Vault credential for the password.', 'error'); return;
    }
    t.fields.forEach(f => {
        const el = document.getElementById('dev-' + f.id);
        if (el && (el.disabled || el.dataset.vaultHidden)) return;
        let v = el ? el.value : '';
        if (f.coerce === 'int') v = parseInt(v, 10) || (f.default != null ? f.default : null);
        // Nullable-int (e.g. nw Auto-Poll Interval): blank = inherit (null);
        // an explicit 0 (Off) must survive, so don't collapse it to null.
        else if (f.coerce === 'nullableInt') v = (v === '' ? null : (parseInt(v, 10) || 0));
        else if (f.coerce === 'bool') v = (v === 'true');
        config[f.id] = v;
    });
    if (t.vaultPicker) {
        const vc = _collectVaultCred('dev-vaultcred');
        if (vc !== undefined) config.vault_credential = vc;
    }
    if (typeKey === 'firewall' && isSnmpFirewall(config)) {
        delete config.spoke_id;
        config.port = document.getElementById('dev-port').value.trim() || 161;
    }
    // IPAM Apply-schema is product-specific; keep it on the IPAM instance modal.
    // The unified modal handles the common add/edit path only.
    try {
        const method = id ? 'PUT' : 'POST';
        const ep = _devEndpoint(t);
        const url = id ? `${ep}/${encodeURIComponent(id)}` : ep;
        const payload = id ? { config } : { [t.payloadKey]: config };
        const r = await setupFetch(url, {
            method,
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        if (r.ok) {
            showToast(`Device ${id ? 'updated' : 'added'} successfully`, 'success');
            closeDeviceModal();
            loadAllDevices();
            if (typeof loadFirewallsList === 'function') loadFirewallsList();
        } else {
            const err = await r.json().catch(() => ({}));
            showToast('Failed to save device: ' + (err.detail || r.status), 'error');
        }
    } catch (e) {
        showToast('Error saving device: ' + e.message, 'error');
    }
}

async function deleteDevice(typeKey, id) {
    const t = DEVICE_TYPES[typeKey];
    if (!t) return;
    if (!await showConfirmToast(`Delete this ${t.title.toLowerCase()} (${id})?`)) return;
    try {
        await apiJson(`${_devEndpoint(t)}/${encodeURIComponent(id)}`, { method: 'DELETE' });
        loadAllDevices();
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

// Fold network-device rows that are one physical box (a switch found at each
// of its SVI addresses) into the row NetBox and Zabbix use. Dry run first.
async function mergeDuplicateDevices() {
    const ep = DEVICE_TYPES.nw.endpoint + '/dedupe';
    try {
        const dry = await apiJson(ep, { method: 'POST', body: JSON.stringify({ apply: false }),
                                        headers: { 'Content-Type': 'application/json' } });
        const groups = (dry.groups || []).filter(g => g.merged.length);
        const unconfirmed = (dry.groups || []).reduce((n, g) => n + g.unconfirmed.length, 0);
        const note = unconfirmed ? ` ${unconfirmed} same-name entr${unconfirmed === 1 ? 'y is' : 'ies are'} kept until a poll confirms the serial.` : '';
        if (!groups.length) { showToast('No confirmed duplicates.' + note, 'info'); return; }
        const list = groups.map(g => `${g.primary.name}: ${g.merged.length + 1} → 1`).join(', ');
        if (!await showConfirmToast(`Merge ${dry.removed} duplicate entr${dry.removed === 1 ? 'y' : 'ies'} (${list})? `
            + `The extra addresses are kept on the remaining entry.${note}`)) return;
        const res = await apiJson(ep, { method: 'POST', body: JSON.stringify({ apply: true }),
                                        headers: { 'Content-Type': 'application/json' } });
        showToast(`Merged ${res.removed} duplicate entr${res.removed === 1 ? 'y' : 'ies'}.`, 'success');
        loadAllDevices();
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

function closeDeviceModal() {
    const modal = document.getElementById('device-modal');
    if (modal) modal.remove();
}

// Toast duration (Setup → General → Notifications). window.TOAST_DURATION_MS
// is read by showToast(); loaded once at startup (loadToastConfig, below,
// public GET so it works pre-auth on the login screen too) and again whenever
// the General settings tile renders its form. Falls back to 10s if the fetch
// fails or hasn't completed yet — matches the server-side default.
window.TOAST_DURATION_MS = 10000;

async function loadToastConfig() {
    try {
        const r = await fetch('/setup/toast-config', { credentials: 'same-origin' });
        if (!r.ok) return;
        const d = await r.json();
        if (d.toast_duration_s) window.TOAST_DURATION_MS = Number(d.toast_duration_s) * 1000;
    } catch (e) { console.error('loadToastConfig', e); }
}

async function loadToastConfigForm() {
    await loadToastConfig();
    const el = document.getElementById('toast-duration-input');
    if (el) el.value = window.TOAST_DURATION_MS / 1000;
}

// Agent relay timeouts (Setup → General) — global_config.agent_relay_timeout_*_s,
// pushed to cs spokes via CS_CONFIG_UPDATE and read by their SPOKE_RELAY forward.
async function loadRelayTimeoutsForm() {
    try {
        const r = await setupFetch('/setup/config');
        if (!r.ok) return;
        const gc = ((await r.json()) || {}).global_config || {};
        const lo = document.getElementById('relay-timeout-long');
        const fa = document.getElementById('relay-timeout-fast');
        if (lo && gc.agent_relay_timeout_long_s != null) lo.value = gc.agent_relay_timeout_long_s;
        if (fa && gc.agent_relay_timeout_fast_s != null) fa.value = gc.agent_relay_timeout_fast_s;
    } catch (e) { console.error('loadRelayTimeoutsForm', e); }
}

async function saveRelayTimeouts() {
    const lo = Number(document.getElementById('relay-timeout-long')?.value);
    const fa = Number(document.getElementById('relay-timeout-fast')?.value);
    const status = document.getElementById('relay-timeout-status');
    if (!(lo >= 1) || !(fa >= 1)) {
        if (status) status.textContent = 'Enter values ≥ 1s.';
        return;
    }
    try {
        const r = await setupFetch('/setup/config', {
            method: 'POST',
            body: JSON.stringify({ config: { agent_relay_timeout_long_s: lo, agent_relay_timeout_fast_s: fa } }),
        });
        if (r.ok) {
            if (status) status.textContent = 'Saved.';
            if (typeof showToast === 'function') showToast(`Relay timeouts saved (long ${lo}s, fast ${fa}s). Applies as cs spokes reconnect.`, 'success');
        } else if (status) { status.textContent = 'Failed to save.'; }
    } catch (e) { if (status) status.textContent = 'Failed to save.'; console.error('saveRelayTimeouts', e); }
}

async function saveToastConfig() {
    const el = document.getElementById('toast-duration-input');
    const status = document.getElementById('toast-duration-status');
    const seconds = Math.max(1, Math.min(300, Number(el?.value) || 10));
    try {
        const r = await setupFetch('/setup/toast-config', {
            method: 'POST', body: JSON.stringify({ toast_duration_s: seconds }),
        });
        if (r.ok) {
            window.TOAST_DURATION_MS = seconds * 1000;
            if (status) status.textContent = 'Saved.';
            showToast(`Toasts now stay on screen for ${seconds}s`, 'success');
        } else if (status) {
            status.textContent = 'Failed to save.';
        }
    } catch (e) {
        if (status) status.textContent = 'Failed to save.';
        console.error('saveToastConfig', e);
    }
}

async function loadAppearance() {
    try {
        const response = await setupFetch('/setup/appearance');
        if (!response.ok) return;
        const data = await response.json();
        const config = data.config;
        applyAppearance(config);
    } catch (err) {
        console.error('Failed to load appearance', err);
    }
}

function applyAppearance(config) {
    if (!config) return;
    const primary = config.primary_color || '#01A982';
    const navy = config.navy_color || '#263040';
    try {
        document.documentElement.style.setProperty('--hpe-green', primary);
        document.documentElement.style.setProperty('--hpe-navy', navy);
    } catch (e) {
        console.error('Failed to set CSS variables:', e);
    }
    // The header logo is ALWAYS the built-in HPE mark, byte-identical to the
    // login-screen logo (green #01A982 bar + white wordmark on the dark top
    // bar). We deliberately ignore appearance.logo_url and show_logo_left here:
    // a saved custom logo_url was rendering a foreign <img> (e.g. a black-on-white
    // HPE logo) in the header, which didn't match the login page's static
    // green+white SVG. Matching the login page means always showing the brand mark.
    const target = document.getElementById('logo-left');
    if (target) {
        target.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 180 504 144" width="74" height="21" role="img" aria-label="HPE" style="height:21px;width:auto;color:#fff;display:block;"><path fill="#01A982" d="M391.2 261.27v35.46H504V324H362.4v-90H504v27.27H391.2Z"/><path fill="currentColor" d="M276.67 180h-89.25v144h28.8v-36.6h60c37.92 0 59.7-21.6 59.7-53.4 0-32.01-21.78-54-59.25-54Zm-1.88 79.8h-58.57v-52.54h58.57c22.68 0 31.28 10.48 31.28 26.73 0 16.08-8.6 25.8-31.28 25.8Zm116.41-39.18h-28.8V180H504v27.27H391.2v13.36ZM151.2 180v144h-28.8v-59.02H28.8V324H0V180h28.8v57.38h93.6V180h28.8Z"/></svg>`;
    }
}

// Populate the Appearance settings form from the saved config.
async function loadAppearanceForm() {
    try {
        const r = await setupFetch('/setup/appearance');
        if (!r.ok) return;
        const data = await r.json();
        const c = data.config || {};
        const urlEl = document.getElementById('appearance-logo-url');
        const showEl = document.getElementById('appearance-show-logo');
        if (urlEl) urlEl.value = c.logo_url ?? 'hpe-svg';
        if (showEl) showEl.checked = c.show_logo_left !== false;
    } catch (e) {
        console.error('loadAppearanceForm', e);
    }
}

// Persist the Appearance settings and re-apply the header logo immediately.
async function saveAppearance() {
    const urlEl = document.getElementById('appearance-logo-url');
    const showEl = document.getElementById('appearance-show-logo');
    const status = document.getElementById('appearance-status');
    const config = {
        logo_url: (urlEl?.value || '').trim() || 'hpe-svg',
        show_logo_left: showEl ? showEl.checked : true,
    };
    try {
        const r = await setupFetch('/setup/appearance', { method: 'POST', body: JSON.stringify({ config }) });
        if (r.ok) {
            if (status) status.textContent = 'Saved.';
            await loadAppearance();   // re-apply to the header right away
        } else if (status) {
            status.textContent = 'Failed to save.';
        }
    } catch (e) {
        if (status) status.textContent = 'Failed to save.';
        console.error('saveAppearance', e);
    }
}

// Periodic session re-validation. A 200 means still authenticated; a 401 is
// caught by the global fetch override (handleSessionExpired) and this throws,
// which we swallow here. Only fires while logged in.
async function _pingSession() {
    if (!currentUser) return;
    try {
        const r = await fetch('/auth/me', { credentials: 'same-origin' });
        if (r && r.ok) {
            // Re-read the live user record so a promotion/demotion (or an
            // admin-flag reconciliation) made AFTER login takes effect without a
            // manual page refresh. Without this, currentUser.permissions is
            // frozen at login and the admin navs (Setup/Logs/System) never
            // appear/disappear until the user reloads. /auth/me re-reads the
            // live record server-side (api.py:auth_me); a 401 is caught by the
            // global fetch override (handleSessionExpired) and throws, skipping
            // this branch entirely.
            const fresh = await r.json();
            if (fresh && typeof fresh === 'object') {
                const wasAdmin = isAdmin();
                currentUser = {
                    ...currentUser,
                    permissions: fresh.permissions ?? currentUser.permissions,
                    tenants:      fresh.tenants      ?? currentUser.tenants,
                    tenant_id:    fresh.tenant_id    ?? currentUser.tenant_id,
                    protected:    fresh.protected    ?? currentUser.protected,
                    default_tenant: fresh.default_tenant,
                };
                if (wasAdmin !== isAdmin()) {
                    // Admin status changed mid-session — re-render the sidebar so
                    // the admin-only nav items appear/disappear without a reload.
                    updateStatus();
                }
            }
        }
    } catch (e) { /* 401 already routed to login by the fetch override */ }
}

async function _initApp() {
    // Admin-only eye + copy on every API-credential field. Idempotent + covers
    // all login paths (session restore + fresh login); observes dynamic forms.
    try { startApiFieldObserver(); } catch (e) { /* noop */ }
    try {
        // Pick the active tenant: user's first assigned tenant > localStorage > default.
        // Non-admin users with assigned tenants cannot switch outside their list.
        // Protected admins (no tenant assignments) always start on 'default' so a
        // stale localStorage value from a previous session doesn't scope their view.
        const allowed = userAllowedTenants();
        let resolved;
        // The user's chosen default tenant wins (the hub only returns it while
        // the tenant exists and the user may still view it).
        const preferred = currentUser?.default_tenant;
        if (preferred && canAccessTenant(preferred)) {
            resolved = preferred;
        } else if (currentUser?.protected && !allowed.length) {
            resolved = 'default';
            localStorage.removeItem('lm_tenant');
        } else {
            const saved = localStorage.getItem('lm_tenant') || 'default';
            resolved = currentUser?.tenant_id || saved;
            if (!canAccessTenant(resolved) && allowed.length > 0) resolved = allowed[0];
        }
        currentTenant = resolved;
        setTenant(currentTenant);

        // Reveal the admin-only nav items (Setup/Logs/System) immediately now
        // that the session is confirmed, instead of waiting for the first
        // updateStatus() poll to rebuild the sidebar. That poll awaits /status
        // plus the admin-only /setup/pending_spokes + /setup/diagnostics; if it
        // is slow or fails the items stay hidden until a manual refresh — the
        // "sometimes I have to refresh to get the admin menus" race.
        // _rebuildMainNav re-affirms visibility on every poll; this just makes
        // the first paint correct. Non-admins keep the static `hidden`.
        if (isAdmin()) {
            ['nav-setup', 'nav-logs', 'nav-settings'].forEach(id => {
                document.getElementById(id)?.classList.remove('hidden');
            });
        }

        // Admins (protected, no tenant assignments) get a picker listing EVERY
        // tenant so they can view any tenant's systems in Simulations (and
        // elsewhere). Non-admins are limited to their assigned tenants (allowed).
        // Both fetch /setup/tenants so entries carry their display name and the
        // is_group flag — a NetBox tenant GROUP is selectable like a tenant and
        // shows the union of its member tenants, so it must not render as the
        // raw "group:<slug>" id.
        let pickerTenants = allowed.map(id => ({ id, name: id, isGroup: false, members: [] }));
        try {
            const r = await fetch('/setup/tenants', { credentials: 'same-origin' });
            if (r.ok) {
                const td = await r.json();
                let rows = (td.tenants || []).map(t => ({
                    id: t.id,
                    name: t.name || t.id,
                    isGroup: !!t.is_group,
                    members: t.members || [],
                }));
                if (!isAdmin()) rows = rows.filter(t => allowed.includes(t.id));
                if (rows.length) pickerTenants = rows;
            }
        } catch (e) { console.error('_initApp: tenant picker fetch failed — falling back to allowed tenants', e); }
        // Groups first, then tenants, each alphabetically — a group is a wider
        // scope, so it reads as the parent of the tenants listed under it.
        pickerTenants.sort((a, b) =>
            (b.isGroup - a.isGroup) || a.name.localeCompare(b.name));
        const tenantNameMap = {};
        pickerTenants.forEach(t => { tenantNameMap[t.id] = t.name; });
        window._lmTenantPicker = pickerTenants;

        // Build the user chip in the header
        const chip = document.getElementById('user-chip');
        const nameEl = document.getElementById('user-chip-name');
        const wrap = document.getElementById('user-chip-tenant-wrap');
        if (chip && currentUser) {
            // For Entra users user_id is the oid GUID — show the friendly name/
            // email instead. Local users have no name, so this falls back to the
            // user_id (which is their username).
            if (nameEl) nameEl.textContent = currentUser.display_name || currentUser.name || currentUser.email || currentUser.user_id;
            if (wrap) {
                const chipLabel = tenantNameMap[currentTenant] || currentTenant;
                if (pickerTenants.length > 1) {
                    // Multi-tenant picker: admins see every tenant; non-admins see
                    // only their assigned tenants. Click-toggled (not hover) so the
                    // menu stays open while the user moves to / clicks an item.
                    wrap.innerHTML = `
                        <div class="relative" id="tenant-picker-wrap">
                            <button onclick="toggleTenantPicker(event)" class="px-2 py-0.5 rounded-full bg-primary text-white text-xs font-bold flex items-center gap-1">
                                <span id="user-chip-tenant">${escapeHtml(chipLabel)}</span>
                                <svg class="w-2.5 h-2.5 opacity-70" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="3" d="M19 9l-7 7-7-7"/></svg>
                            </button>
                            <div id="tenant-picker-menu" class="hidden absolute top-full left-1/2 -translate-x-1/2 mt-1 bg-slate-800 border border-slate-600 rounded-lg shadow-xl z-50 min-w-[200px] max-h-[60vh] overflow-y-auto py-1">
                                ${pickerTenants.map(t => `
                                    <div class="flex items-center hover:bg-primary group">
                                    <button data-tid="${escapeHtml(t.id)}" onclick="viewAsTenant('${escapeHtml(t.id)}')" title="${t.isGroup ? escapeHtml('Tenant group — shows: ' + (t.members.join(', ') || 'no members')) : ''}" class="flex-1 text-left pl-3 pr-1 py-1.5 text-xs text-slate-200 group-hover:text-white transition-colors flex items-center justify-between gap-2 ${t.id===currentTenant?'font-bold text-primary-text':''}">
                                        <span>${escapeHtml(t.name)}</span>
                                        ${t.isGroup ? `<span class="px-1 rounded bg-slate-600 text-slate-200 text-xs font-bold shrink-0">Group</span>` : ''}
                                    </button>
                                    ${_tenantDefaultStar(t.id)}
                                    </div>
                                `).join('')}
                            </div>
                        </div>`;
                    _bindTenantPickerListeners();
                    _appendImpersonationToPicker();
                } else if (currentTenant && currentTenant !== 'default') {
                    wrap.innerHTML = `<span id="user-chip-tenant" class="px-2 py-0.5 rounded-full bg-primary text-white text-xs font-bold">${escapeHtml(chipLabel)}</span>`;
                } else {
                    wrap.innerHTML = '';
                }
            }
            chip.classList.remove('hidden');
            chip.classList.add('flex');
        }

        _renderImpersonationBanner();

        const savedTheme = localStorage.getItem('lm_theme') || 'default';
        setTheme(savedTheme);

        loadAppearance();
        loadToastConfig();
        loadTenantPrefixes();  // background — prefixes used for filtering, not dashboard render
        installClickFeedback();  // immediate "Loading …" ack on every button click
        setView('dashboard');
        _startCacheStatusPolling();
        pollManager.register(updateStatus, 10000);
        // Re-validate the session periodically. /status (above) is public and
        // stays 200 even after auth expires, so it can't signal expiry on its
        // own. A 401 here is caught by the global fetch override, which sends
        // the user back to login instead of leaving a cached view rendering.
        pollManager.register(_pingSession, 60000);
        console.log("Lab Manager UI: Initialization complete.");
    } catch (err) {
        console.error("Lab Manager UI: Critical initialization error:", err);
        showToast("UI Initialization failed: " + err.message, 'error');
    }
}

// Entra ID (OIDC) SSO button — shown only when the hub reports OIDC enabled.
// The button is a plain navigation to /auth/oidc/login, which mints PKCE+state
// and 302s to Entra; on callback the hub sets the lm_session cookie and
// redirects back to the app root, so DOMContentLoaded re-checks /auth/me and
// continues into _initApp. No fetch/JSON here — it's a top-level browser
// redirect, so the SSO cookie + cross-origin hop work as the OIDC backend expects.
async function refreshOidcButton() {
    const wrap = document.getElementById('login-oidc-wrap');
    if (!wrap) return;
    try {
        const r = await fetch('/auth/oidc/enabled', { credentials: 'same-origin' });
        if (!r.ok) { wrap.classList.add('hidden'); return; }
        const body = await r.json().catch(() => ({}));
        wrap.classList.toggle('hidden', !body.enabled);
    } catch (_e) {
        // Hub unreachable / older build without the endpoint → hide the button.
        wrap.classList.add('hidden');
    }
}

// ── Impersonation (Global Admin acts as another user) ──
function _renderImpersonationBanner() {
    document.getElementById('impersonation-banner')?.remove();
    const imp = currentUser?.impersonator;
    if (!imp) return;
    const who = currentUser.display_name || currentUser.user_id;
    const bar = document.createElement('div');
    bar.id = 'impersonation-banner';
    bar.className = 'fixed top-0 left-1/2 -translate-x-1/2 z-[100] mt-1 flex items-center gap-3 px-4 py-1.5 rounded-b-lg bg-amber-500 text-white text-xs font-bold shadow-lg';
    const label = document.createElement('span');
    label.textContent = `Impersonating ${who} (signed in as ${imp.display_name || imp.user_id})`;
    const stop = document.createElement('button');
    stop.className = 'px-2 py-0.5 rounded bg-white text-amber-700 hover:bg-amber-50 text-xs';
    stop.textContent = 'Stop impersonating';
    stop.addEventListener('click', stopImpersonation);
    bar.append(label, stop);
    document.body.appendChild(bar);
}

// Tenant picker: Global Admins get a small "i" (impersonate) button beside each
// tenant's star that lists the tenant's users to impersonate. While
// impersonating, a "Stop impersonating" item is shown instead.
function _appendImpersonationToPicker() {
    const menu = document.getElementById('tenant-picker-menu');
    if (!menu) return;
    if (currentUser?.impersonator) {
        const stop = document.createElement('button');
        stop.className = 'w-full text-left border-t border-slate-600 mt-1 px-3 py-1.5 text-xs text-amber-300 hover:bg-amber-500 hover:text-white';
        stop.textContent = `Stop impersonating ${currentUser.display_name || currentUser.user_id}`;
        stop.addEventListener('click', stopImpersonation);
        menu.appendChild(stop);
        return;
    }
    if (!isAdmin()) return;

    let usersPromise = null;
    const loadUsers = () => (usersPromise ||= fetch('/setup/users', { credentials: 'same-origin' })
        .then(r => r.json())
        .then(d => Object.entries(d.users || {})
            .filter(([id]) => id !== currentUser?.user_id)
            .map(([id, u]) => ({ id, label: u.name || u.email || id, tenants: u.tenants || [] }))
            .sort((x, y) => x.label.localeCompare(y.label)))
        .catch((e) => { console.error('impersonation user list failed', e); usersPromise = null; return []; }));

    const note = (text) => {
        const el = document.createElement('div');
        el.className = 'px-4 py-1 text-xs italic text-slate-500';
        el.textContent = text;
        return el;
    };

    menu.querySelectorAll('button[data-tid]').forEach((tb) => {
        const row = tb.parentElement;
        const tid = tb.dataset.tid;
        const pick = (window._lmTenantPicker || []).find(t => t.id === tid);
        const scope = pick?.isGroup ? (pick.members || []) : [tid];
        const info = document.createElement('button');
        info.className = 'px-1.5 py-1.5 text-xs leading-none font-serif italic font-bold text-slate-500 hover:text-amber-300';
        info.textContent = 'i';
        info.title = 'Impersonate a user of this tenant';
        info.setAttribute('aria-label', info.title);
        const panel = document.createElement('div');
        panel.className = 'hidden bg-slate-900/60 py-1';
        row.after(panel);
        info.addEventListener('click', async (ev) => {
            ev.stopPropagation();  // must not switch tenant or close the menu
            if (!panel.classList.toggle('hidden')) {
                panel.replaceChildren(note('Loading users…'));
                const users = (await loadUsers()).filter(u => u.tenants.some(t => scope.includes(t)));
                panel.replaceChildren();
                if (!users.length) { panel.appendChild(note('No users in this tenant')); return; }
                users.forEach((u) => {
                    const b = document.createElement('button');
                    b.className = 'w-full text-left pl-5 pr-3 py-1 text-xs text-slate-500 hover:bg-amber-500 hover:text-white';
                    b.textContent = u.label === u.id ? u.id : `${u.label} (${u.id})`;
                    b.title = `Impersonate ${u.id}`;
                    b.addEventListener('click', (e) => { e.stopPropagation(); closeTenantPicker(); startImpersonation(u.id); });
                    panel.appendChild(b);
                });
            }
        });
        row.appendChild(info);
    });
}

async function _switchIdentity(url, body) {
    const r = await fetch(url, {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body || {}),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.detail || `HTTP ${r.status}`);
    // The tenant view belongs to the previous identity; start fresh.
    localStorage.removeItem('lm_tenant');
    window.location.reload();
}

// Users table "Impersonate" buttons carry data-impersonate (URI-encoded id).
document.addEventListener('click', (ev) => {
    const btn = ev.target.closest?.('[data-impersonate]');
    if (btn) startImpersonation(decodeURIComponent(btn.dataset.impersonate));
});

async function startImpersonation(userId) {
    if (!userId) return;
    const ok = await showConfirmToast(`Impersonate ${userId}? You will see LabManager with their permissions and tenants until you click Stop impersonating.`,
        { confirmLabel: 'Impersonate', danger: false });
    if (!ok) return;
    try { await _switchIdentity('/auth/impersonate', { user_id: userId }); }
    catch (e) { showToast(`Impersonation failed: ${e.message}`, 'error'); }
}

async function stopImpersonation() {
    try { await _switchIdentity('/auth/impersonate/stop'); }
    catch (e) { showToast(`Could not stop impersonating: ${e.message}`, 'error'); }
}

function doOidcLogin() {
    window.location.href = '/auth/oidc/login';
}

// The password is RSA-OAEP encrypted with a one-time hub key so it never shows
// in clear text in the browser's network log. Returns the request body, or a
// plain body when WebCrypto is unavailable (non-secure context).
async function _loginBody(username, password) {
    if (!window.crypto?.subtle) return { username, password };
    const kr = await fetch('/auth/login/key', { credentials: 'same-origin', cache: 'no-store' });
    if (!kr.ok) throw new Error('login key unavailable');
    const k = await kr.json();
    const spki = Uint8Array.from(atob(k.spki), (ch) => ch.charCodeAt(0));
    const pub = await crypto.subtle.importKey('spki', spki, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    const plain = new TextEncoder().encode(JSON.stringify({ p: password, n: k.nonce }));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pub, plain));
    let bin = '';
    ct.forEach((b) => { bin += String.fromCharCode(b); });
    return { username, key_id: k.key_id, password_enc: btoa(bin) };
}

async function doLogin() {
    const username = (document.getElementById('login-username')?.value || '').trim();
    const password = document.getElementById('login-password')?.value || '';
    const errEl = document.getElementById('login-error');
    if (errEl) errEl.classList.add('hidden');

    if (!username || !password) {
        if (errEl) { errEl.textContent = 'Username and password are required.'; errEl.classList.remove('hidden'); }
        return;
    }

    try {
        const r = await fetch('/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(await _loginBody(username, password)),
            credentials: 'same-origin',
        });
        if (!r.ok) {
            const err = await r.json().catch(() => ({}));
            if (errEl) { errEl.textContent = err.detail || 'Invalid credentials.'; errEl.classList.remove('hidden'); }
            return;
        }
        currentUser = await r.json();
        const pwEl = document.getElementById('login-password');
        if (pwEl) pwEl.value = '';
        document.getElementById('login-overlay')?.classList.add('hidden');
        _initApp();
    } catch (e) {
        if (errEl) { errEl.textContent = 'Connection error — is the hub running?'; errEl.classList.remove('hidden'); }
    }
}

async function doLogout() {
    await fetch('/auth/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
    // Signing out does not reload the page: take a shown one-time password
    // off the screen (it stays only for the user who made it).
    lmViews.directoryHideEntra?.();
    currentUser = null;
    // Always return to login panel (not setup) on logout
    document.getElementById('setup-panel')?.classList.add('hidden');
    document.getElementById('login-panel')?.classList.remove('hidden');
    document.getElementById('login-overlay')?.classList.remove('hidden');
    document.getElementById('user-chip')?.classList.add('hidden');
    document.getElementById('user-chip')?.classList.remove('flex');
    document.getElementById('login-username')?.focus();
    refreshOidcButton();
}

async function doSetup() {
    const username = (document.getElementById('setup-username')?.value || '').trim();
    const password = document.getElementById('setup-password')?.value || '';
    const password2 = document.getElementById('setup-password2')?.value || '';
    const setupToken = document.getElementById('setup-token')?.value || '';
    const errEl = document.getElementById('setup-error');
    if (errEl) errEl.classList.add('hidden');

    if (!username || !password) {
        if (errEl) { errEl.textContent = 'Username and password are required.'; errEl.classList.remove('hidden'); }
        return;
    }
    if (password.length < 8) {
        if (errEl) { errEl.textContent = 'Password must be at least 8 characters.'; errEl.classList.remove('hidden'); }
        return;
    }
    if (password !== password2) {
        if (errEl) { errEl.textContent = 'Passwords do not match.'; errEl.classList.remove('hidden'); }
        return;
    }

    try {
        const headers = { 'Content-Type': 'application/json' };
        if (setupToken) headers['X-Setup-Token'] = setupToken;
        const r = await fetch('/auth/setup', {
            method: 'POST',
            headers,
            body: JSON.stringify({ username, password }),
            credentials: 'same-origin',
        });
        if (!r.ok) {
            const err = await r.json().catch(() => ({}));
            if (errEl) { errEl.textContent = err.detail || 'Setup failed.'; errEl.classList.remove('hidden'); }
            return;
        }
        currentUser = await r.json();
        document.getElementById('login-overlay')?.classList.add('hidden');
        _initApp();
    } catch (e) {
        if (errEl) { errEl.textContent = 'Connection error — is the hub running?'; errEl.classList.remove('hidden'); }
    }
}

document.addEventListener('DOMContentLoaded', async () => {
    console.log("Lab Manager UI: Checking session...");
    try {
        const r = await fetch('/auth/me', { credentials: 'same-origin' });
        if (r.ok) {
            currentUser = await r.json();
            document.getElementById('login-overlay')?.classList.add('hidden');
            _initApp();
        } else {
            const body = await r.json().catch(() => ({}));
            if (body.first_run) {
                document.getElementById('login-panel')?.classList.add('hidden');
                document.getElementById('setup-panel')?.classList.remove('hidden');
                document.getElementById('setup-username')?.focus();
            } else {
                document.getElementById('login-username')?.focus();
            }
            // Reveal the "Sign in with Microsoft" button when OIDC is configured.
            refreshOidcButton();
        }
    } catch (e) {
        console.warn("Session check failed:", e);
        document.getElementById('login-username')?.focus();
        refreshOidcButton();
    }
});
