// Royal SSH configuration and explicit tenant-side session approval.
import { safeHtml } from '../core/safe-html.js';
import { createView, delegate } from '../core/view.js';

// Make a same-origin request and surface the actual server error.
async function request(path, body, signal) {
    const response = await fetch(path, {
        method: body === undefined ? 'GET' : 'POST',
        credentials: 'same-origin', cache: 'no-store', signal,
        headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await response.json().catch(() => ({ detail: 'Unexpected server response' }));
    if (!response.ok) throw new Error(data.detail || 'Royal request failed');
    return data;
}

// Render only public settings and the pending request the operator inspected.
function markup(state) {
    const { admin, config, pending, busy, error, tenant, proxies, inspection, inventoryEnabled } = state;
    if (!tenant) return safeHtml`<p class="text-sm text-slate-500">Select a tenant to use Royal SSH.</p>`;
    return safeHtml`<details class="border border-slate-200 rounded-lg bg-white p-4">
        <summary class="font-semibold text-slate-700">Royal SSH</summary>
        <p class="text-xs text-slate-500 my-2">Use a direct HTTPS connection to Lab Manager, not an edge proxy.
            Connections require an approved gateway certificate, source network and pinned device host key.</p>
        ${admin && config ? safeHtml`<form data-submit="saveInventory" class="border rounded p-2 mb-3">
            <label class="text-sm"><input name="inventory_enabled" type="checkbox"
                ${inventoryEnabled ? safeHtml`checked` : ''}>
                Allow this tenant's Royal document inventory</label>
            <p class="text-xs text-slate-500">Allows authorized Network Devices readers to retrieve device metadata;
                it does not enable the SSH broker or export credentials.</p>
            <div class="text-right"><button type="submit" title="Save the tenant's document inventory setting"
                ${busy ? safeHtml`disabled` : ''} class="bg-primary text-white rounded px-3 py-1">Save inventory setting</button></div>
        </form>` : ''}
        ${admin ? config ? safeHtml`<form data-submit="save" class="space-y-2">
            <label class="block text-sm"><input name="enabled" type="checkbox"
                ${config.enabled ? safeHtml`checked` : ''}> Enable Royal SSH for this tenant</label>
            <div class="flex flex-wrap gap-3">
                <label class="text-sm">Gateway adapter hostname or IP
                    <input name="proxy_host" value="${config.proxy_host || ''}" class="border rounded px-2 py-1"></label>
                <label class="text-sm">Listen IP
                    <input name="bind_host" value="${config.bind_host || '0.0.0.0'}" class="border rounded px-2 py-1"></label>
                <label class="text-sm">Port
                    <input name="port" type="number" min="1" max="65535" value="${config.port || 2222}"
                        class="border rounded px-2 py-1 w-24"></label>
            </div>
            <label class="block text-sm">Gateway source networks, one CIDR per line
                <textarea name="gateway_cidrs" rows="2" class="border rounded p-2 w-full">${(config.gateway_cidrs || []).join('\n')}</textarea></label>
            <label class="block text-sm">Gateway client certificate authority (PEM)
                <textarea name="gateway_ca" rows="3" class="border rounded p-2 w-full">${config.gateway_ca || ''}</textarea></label>
            <label class="block text-sm">Approved gateway client certificates (PEM)
                <textarea name="gateway_certificates" rows="3" class="border rounded p-2 w-full">${config.gateway_certificates || ''}</textarea></label>
            <label class="block text-sm">Trusted device host keys, OpenSSH known_hosts format
                <textarea name="known_hosts" rows="4" class="border rounded p-2 w-full">${config.known_hosts || ''}</textarea></label>
            <label class="block text-sm">Approved device, destination and vault bindings (JSON)
                <textarea name="device_bindings" rows="5" class="border rounded p-2 w-full">${JSON.stringify(config.device_bindings || [], null, 2)}</textarea></label>
            <label class="block text-sm">Approved client key fingerprints and LM users (JSON)
                <textarea name="authorized_clients" rows="4" class="border rounded p-2 w-full">${JSON.stringify(config.authorized_clients || [], null, 2)}</textarea></label>
            <button type="button" data-action="inspectBindings" title="Inspect the current device and user records before approving them"
                ${busy ? safeHtml`disabled` : ''} class="border rounded px-3 py-1">Inspect bindings</button>
            ${inspection ? safeHtml`<div class="border rounded p-2 text-sm">
                <p>Verify each current record before confirming. The inspection expires after two minutes.</p>
                ${inspection.devices.map(d => safeHtml`<p>Device ${d.id}: ${d.name} — ${d.address};
                    vault ${d.vault_credential.bucket} / ${d.vault_credential.name}</p>`)}
                ${inspection.clients.map(c => safeHtml`<p>User ${c.user_id}: ${c.name} — ${c.fingerprint}</p>`)}
            </div>` : ''}
            <label class="block text-sm">Confirm each device ID after verifying its current record (JSON array)
                <textarea name="confirmed_devices" rows="2" placeholder='["device-id"]' class="border rounded p-2 w-full"></textarea></label>
            <label class="block text-sm">Confirm each client fingerprint after verifying its current user (JSON array)
                <textarea name="confirmed_clients" rows="2" placeholder='["SHA256:..."]' class="border rounded p-2 w-full"></textarea></label>
            <div class="text-right"><button type="submit" title="Save this tenant's Royal SSH settings and refresh its proxies"
                ${busy ? safeHtml`disabled` : ''} class="bg-primary text-white rounded px-3 py-1">Save</button></div>
            <button type="button" data-action="status" title="Check connected proxy status and show its SSH host fingerprint"
                ${busy ? safeHtml`disabled` : ''} class="border rounded px-3 py-1">Check proxy status</button>
            ${proxies ? proxies.length ? proxies.map(p => safeHtml`<p class="text-xs">
                ${p.name}: ${p.running ? 'running' : 'not running'}
                ${p.fingerprint ? safeHtml` — SSH host fingerprint: <code>${p.fingerprint}</code>` : ''}
                ${p.error ? safeHtml` — ${p.error}` : ''}</p>`)
                : safeHtml`<p class="text-xs">No tenant proxy is assigned.</p>` : ''}
            <p class="text-xs text-slate-500">Verify the proxy fingerprint through a trusted channel before accepting it in Royal.</p>
        </form>` : safeHtml`<p class="text-sm text-slate-500">Loading settings...</p>`
        : safeHtml`<form data-submit="inspect" class="flex flex-wrap gap-2 items-end">
            <label class="text-sm">Approval code from your SSH connection
                <input name="challenge" required autocomplete="off" spellcheck="false"
                    class="border rounded px-2 py-1 w-80"></label>
            <button type="submit" title="Look up the device and proxy before approving this connection"
                ${busy ? safeHtml`disabled` : ''} class="border rounded px-3 py-1">Inspect request</button>
        </form>
        ${pending ? safeHtml`<div class="my-3 border rounded p-3">
            <p class="text-sm">Connect to <strong>${pending.device}</strong> in <strong>${pending.tenant}</strong>
                through <strong>${pending.proxy}</strong>.</p>
            <p class="text-xs text-slate-500">Approve only the code shown in your own SSH client.
                Expires in at most ${pending.expires_in} seconds.</p>
            <button data-action="approve" title="Approve this one SSH connection to the displayed device"
                ${busy ? safeHtml`disabled` : ''} class="bg-primary text-white rounded px-3 py-1 mt-2">Approve connection</button>
            <button data-action="cancel" title="Discard this approval without connecting"
                ${busy ? safeHtml`disabled` : ''} class="border rounded px-3 py-1 mt-2">Cancel</button>
        </div>` : ''}
        <p class="text-xs mt-3"><a href="${'/api/royal/rjson?tenant=' + encodeURIComponent(tenant)}"
            title="Download password-free Royal connection entries" class="text-primary-text underline">Download Royal rJSON</a></p>`}
        <p class="text-sm text-red-600" role="status">${error || ''}</p>
    </details>`;
}

// Embed the control in the existing Network Devices page and ignore stale results.
function renderRoyal(root, tenant, admin) {
    if (!root) return;
    root._royalAbort?.abort();
    const controller = new AbortController();
    root._royalAbort = controller;
    const view = createView({ el: root, state: {
        tenant, admin, config: null, pending: null, challenge: '', busy: false, error: '', proxies: null,
        inspection: null, inventoryEnabled: false,
    }, render: markup });
    const active = () => root.isConnected && root._royalAbort === controller
        && typeof currentView !== 'undefined' && currentView === 'nw'
        && currentTenant === tenant;
    const settingsUrl = '/api/royal/settings?tenant=' + encodeURIComponent(tenant || '');

    // Load only the selected tenant's administrative settings.
    async function load() {
        try {
            const data = await request(settingsUrl, undefined, controller.signal);
            if (active()) view.setState({ config: data.config, inventoryEnabled: data.inventory_enabled === true, error: '' });
        } catch (error) {
            if (active() && error.name !== 'AbortError') view.setState({ error: error.message });
        }
    }

    // Keep approval and settings failures visible without reporting success.
    async function run(action, prepare) {
        if (view.state.busy) return;
        try {
            const input = prepare ? prepare() : undefined;
            view.setState({ busy: true, error: '' });
            await action(input);
        } catch (error) {
            if (active() && error.name !== 'AbortError') {
                view.setState({ error: error.message });
                showToast(error.message, 'error');
            }
        } finally {
            if (active()) view.setState({ busy: false });
        }
    }

    // Read a complete settings draft before an inspection or save.
    function settingsDraft(form) {
        return {
            enabled: form.elements.enabled.checked,
            proxy_host: form.elements.proxy_host.value.trim(),
            bind_host: form.elements.bind_host.value.trim(),
            port: Number(form.elements.port.value),
            gateway_cidrs: form.elements.gateway_cidrs.value.split('\n').map(s => s.trim()).filter(Boolean),
            gateway_ca: form.elements.gateway_ca.value,
            gateway_certificates: form.elements.gateway_certificates.value,
            known_hosts: form.elements.known_hosts.value,
            device_bindings: JSON.parse(form.elements.device_bindings.value),
            authorized_clients: JSON.parse(form.elements.authorized_clients.value),
        };
    }

    delegate(root, {
        // Save document export opt-in independently of the SSH proxy.
        saveInventory(form) {
            run(async enabled => {
                const data = await request('/api/royal/inventory-settings?tenant=' + encodeURIComponent(tenant),
                    { enabled }, controller.signal);
                if (active()) {
                    view.setState({ inventoryEnabled: data.inventory_enabled });
                    showToast('Document inventory setting saved.', 'success');
                }
            }, () => form.elements.inventory_enabled.checked);
        },
        // Inspect the exact challenge before enabling approval.
        inspect(form) {
            const challenge = form.elements.challenge.value.trim();
            view.setState({ pending: null, challenge: '' });
            run(async () => {
                const pending = await request('/api/royal/pending', { challenge }, controller.signal);
                if (active()) view.setState({ pending, challenge });
            });
        },
        // Approve only the challenge whose device and proxy are displayed.
        approve() {
            const challenge = view.state.challenge;
            run(async () => {
                await request('/api/royal/approve', { challenge }, controller.signal);
                if (active()) {
                    view.setState({ pending: null, challenge: '' });
                    showToast('Proxy accepted the approval; the SSH connection is still being established.', 'success');
                }
            });
        },
        // Discard the displayed request without approving it.
        cancel() { view.setState({ pending: null, challenge: '' }); },
        // Fetch live proxy status only when the administrator asks.
        status() {
            run(async () => {
                const data = await request('/api/royal/proxy-status?tenant=' + encodeURIComponent(tenant),
                    {}, controller.signal);
                if (active()) view.setState({ proxies: data.proxies });
            });
        },
        // Inspect the server's current records before an administrator approves them.
        inspectBindings(button) {
            run(async config => {
                view.setState({ config, inspection: null });
                const data = await request('/api/royal/inspect-bindings?tenant=' + encodeURIComponent(tenant),
                    { config }, controller.signal);
                if (active()) view.setState({ inspection: data });
            }, () => settingsDraft(button.form));
        },
        // Save explicit gateway networks and device public host keys.
        save(form) {
            run(async ({ config, confirmedDevices, confirmedClients, inspection }) => {
                const data = await request(settingsUrl, { config,
                    inspection: config.enabled ? inspection?.inspection : undefined,
                    confirmed_devices: config.enabled ? JSON.parse(confirmedDevices || '[]') : [],
                    confirmed_clients: config.enabled ? JSON.parse(confirmedClients || '[]') : [] }, controller.signal);
                if (active()) {
                    view.setState({ config: data.config, inspection: null });
                    const message = `Settings saved: ${data.pushed} pushed, ${data.queued} queued, ${data.failed} failed.`
                        + (data.failed ? ' Check proxy status for AsyncSSH or configuration errors.' : '');
                    showToast(message, data.failed ? 'error' : 'success');
                }
            }, () => ({ config: settingsDraft(form), inspection: view.state.inspection,
                confirmedDevices: form.elements.confirmed_devices.value,
                confirmedClients: form.elements.confirmed_clients.value }));
        },
    });
    view.refresh();
    if (admin && tenant) load();
}

lmViews.royalSSH = renderRoyal;
