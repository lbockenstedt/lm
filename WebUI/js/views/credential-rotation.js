// Tenant credential policy and evidence report embedded in the existing vault.
// This is the vault editor: choose existing vault_credential records, then send
// new values only to the encrypted vault staging API, never device inventory.
import { safeHtml } from '../core/safe-html.js';
import { createView, delegate } from '../core/view.js';
import { passwordGeneratorMarkup, passwordGeneratorAction } from '../core/password-generator.js';

const secretFields = new Set(['password', 'enable_secret', 'api_token', 'apikey',
    'api_key', 'api_secret', 'token', 'client_secret', 'snmp_community']);
const labels = { current: 'Current', non_compliant: 'Non-compliant',
    overdue: 'Overdue', unknown: 'Unknown', policy_disabled: 'Policy disabled' };

// Read/write only the tenant API; failed responses never look like success.
async function request(path, body, signal) {
    const response = await fetch('/tenant/cred-vault/rotation' + path, {
        method: body ? 'POST' : 'GET', credentials: 'same-origin', cache: 'no-store',
        headers: body ? { 'Content-Type': 'application/json' } : {},
        body: body ? JSON.stringify(body) : undefined, signal,
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || 'Rotation request failed');
    return data;
}

// Unknown timestamps are never inferred from a vault metadata edit.
function date(value) {
    return value ? new Date(value * 1000).toLocaleString() : 'Unknown';
}

// Build original tenant-vault choices; immutable snapshots are never selectable.
function vaultSelect(groups, selected) {
    return groups.map(group => safeHtml`<option value="${group.name}"
        ${group.name === selected ? safeHtml`selected` : ''}>${group.name}</option>`);
}

// Share secret-free normal-scan evidence between Compliance and the vault.
export function scanPasswordMarkup(data) {
    const rows = data?.scan_credentials || [];
    return safeHtml`<h3 class="font-semibold mt-4">NW scan password evidence</h3>
        <p class="text-xs text-slate-500 my-2">Selected current password: ${data?.current_password || 'Not set'}.
            Normal NW scans require pinned password-only SSH evidence; SNMP, key logins and old agents remain Unknown.
            This report does not establish a rotation date or change device passwords.</p>
        <div class="overflow-x-auto"><table class="w-full text-sm whitespace-nowrap">
            <thead><tr class="text-left border-b"><th>Device</th><th>Password status</th>
                <th>Authenticated credential</th><th>Last scan evidence</th></tr></thead>
            <tbody>${rows.map(row => safeHtml`<tr class="border-b">
                <td class="py-2 pr-3">${row.target}</td>
                <td class="pr-3" title="${row.reason}">${labels[row.status] || 'Unknown'}</td>
                <td class="pr-3">${row.credential || 'Unknown'}</td>
                <td>${date(row.last_checked_at)}</td></tr>`)}</tbody>
        </table></div>`;
}

// Render secret-free metadata and blank, write-only credential inputs.
function markup(state) {
    const { data, secrets, busy } = state;
    if (!data) return safeHtml`<p class="text-sm text-slate-500">${state.error || 'Loading rotation report...'}</p>`;
    const fields = [...new Set(secrets.flatMap(s => s.fields || []))]
        .filter(f => secretFields.has(f));
    return safeHtml`<details class="border border-slate-200 rounded-lg p-4">
        <summary class="font-semibold text-slate-700">Credential rotation</summary>
        <p class="text-xs text-slate-500 my-3">Tenant policy and verified target history.
            Staging preserves previous credentials and does not change devices.
            SSH operations require a pinned host key. Explicit resets support AOS-CX accounts and named AOS-S managers
            (AOS-S requires existing include-credentials). Central-managed configuration is not supported;
            API-key rotation and automatic scheduled changes are not supported.</p>
        <form data-submit="policy" class="flex items-center justify-between gap-3">
            <label class="text-sm">Rotation period (days)
                <input name="period" type="number" min="1" max="3650" required
                    value="${data.policy.period_days}" class="border rounded px-2 py-1 w-24"></label>
            <label class="text-sm"><input name="enabled" type="checkbox"
                ${data.policy.enabled ? safeHtml`checked` : ''}> Enable compliance policy</label>
            <button type="submit" title="Save this tenant's reporting policy; no device changes"
                ${busy ? safeHtml`disabled` : ''} class="bg-primary text-white rounded px-3 py-1">Save policy</button>
        </form>
        <form data-submit="current" class="flex flex-wrap items-center justify-end gap-2 my-4">
            <label class="text-sm">Current tenant password
                <select name="name" data-action="currentInput" title="Select a vault password for normal NW scan reporting; not a device reset"
                    class="border rounded px-2 py-1">
                    <option value="">Not set</option>
                    ${vaultSelect(data.groups, data.current_password)}
                </select></label>
            <input name="psk" data-input="currentInput" type="password" autocomplete="off" placeholder="Bucket pass-phrase to select"
                class="border rounded px-2 py-1">
            <button type="submit" title="Snapshot the selected vault password for reporting; never change a device"
                ${busy || data.current_password ? safeHtml`disabled` : ''} class="bg-primary text-white rounded px-3 py-1">Save current password</button>
        </form>
        <form data-submit="stage" class="space-y-2 my-4">
            <div class="flex flex-wrap gap-2">
                <select name="name" required title="Credential in this tenant's vault" class="border rounded px-2 py-1">
                    <option value="">Select credential</option>
                    ${vaultSelect(data.groups)}
                </select>
                <select name="field" required title="Existing credential field to rotate" class="border rounded px-2 py-1">
                    ${fields.map(f => safeHtml`<option value="${f}">${f}</option>`)}
                </select>
                <input name="value" type="password" required autocomplete="new-password"
                    placeholder="New password / API credential" class="border rounded px-2 py-1">
                <input name="psk" type="password" required autocomplete="off"
                    placeholder="Bucket pass-phrase" class="border rounded px-2 py-1">
            </div>
            ${passwordGeneratorMarkup()}
            <div class="text-right"><button type="submit" title="Store a distinct new version; retain old credentials"
                ${busy || !data.groups.length ? safeHtml`disabled` : ''}
                class="bg-primary text-white rounded px-3 py-1">Stage credential</button></div>
        </form>
        <div class="flex justify-between items-center my-3">
            <span class="text-xs text-slate-500">${Object.entries(data.counts).map(
                ([key, count]) => `${labels[key]}: ${count}`).join(' | ')}</span>
            <button data-action="refresh" title="Reload cached rotation evidence without device logins"
                ${busy ? safeHtml`disabled` : ''} class="border rounded px-3 py-1 text-sm">Refresh report</button>
        </div>
        <div class="overflow-x-auto"><table class="w-full text-sm whitespace-nowrap">
            <thead><tr class="text-left border-b"><th>Target</th><th>Credential</th><th>Status</th>
                <th>Verified / desired</th><th>Last verified change</th><th>Next due</th><th>Check</th></tr></thead>
            <tbody>${data.targets.map(row => safeHtml`<tr class="border-b">
                <td class="py-2 pr-3">${row.target}</td><td class="pr-3">${row.credential}</td>
                <td class="pr-3" title="${row.reason}">${labels[row.status] || row.status}</td>
                <td class="pr-3">${row.verified_version || 'Unknown'} / ${row.desired_version}</td>
                <td class="pr-3">${date(row.last_verified_rotation_at)}</td><td class="pr-3">${date(row.next_due_at)}</td>
                <td>${row.check_supported ? safeHtml`<button data-action="check"
                    data-device="${row.id}" data-name="${row.credential}"
                    title="Try newest then previous password, at most twice; no configuration writes"
                    ${busy ? safeHtml`disabled` : ''} class="border rounded px-2 py-1">Check SSH</button>`
                    : 'Adapter unavailable'}
                    ${row.reset_supported ? safeHtml`<button data-action="apply"
                        data-device="${row.id}" data-name="${row.credential}"
                        title="Reset the existing supported Aruba account to its staged vault password; verify login and saved configuration"
                        ${busy ? safeHtml`disabled` : ''} class="border rounded px-2 py-1">Reset password</button>` : ''}</td></tr>`)}</tbody>
        </table></div>
        ${!data.targets.length ? safeHtml`<p class="text-sm text-slate-500">No tenant-owned targets reference these vault credentials.</p>` : ''}
        ${scanPasswordMarkup(data)}
        <p class="text-sm text-red-600" role="status">${state.error || ''}</p>
    </details>`;
}

// Abort old bucket requests and clear sensitive form values on every outcome.
function renderRotation(root, bucket, secrets) {
    root._rotationAbort?.abort();
    const controller = new AbortController();
    root._rotationAbort = controller;
    const view = createView({ el: root, state: { data: null, secrets, busy: false, error: '' }, render: markup });
    // Ignore a result after navigation or a bucket switch.
    const active = () => root.isConnected && root._rotationAbort === controller
        && typeof currentView !== 'undefined' && currentView === 'credvault';
    // Report reads never poll a device and never refresh credential forms automatically.
    async function load() {
        try {
            const data = await request('?bucket=' + encodeURIComponent(bucket), null, controller.signal);
            if (active()) view.setState({ data, error: '' });
        } catch (error) {
            if (active() && error.name !== 'AbortError') view.setState({ error: error.message });
        }
    }
    // Run one action, report its real outcome and refresh only after a write.
    async function action(path, body, form) {
        if (view.state.busy) return;
        view.setState({ busy: true, error: '' });
        try {
            await request(path, { bucket, ...body }, controller.signal);
            if (active()) {
                showToast('Rotation action completed', 'success');
                await load();
            }
        } catch (error) {
            if (active() && error.name !== 'AbortError') {
                await load();
                if (active()) {
                    view.setState({ error: error.message });
                    showToast(error.message, 'error');
                }
            }
        } finally {
            form?.querySelectorAll('input[type="password"]').forEach(input => { input.value = ''; });
            if (active()) view.setState({ busy: false });
        }
    }
    delegate(root, {
        // Generated values remain masked in the existing password-only stage input.
        generatePassword: passwordGeneratorAction(bucket, button => {
            const form = button.closest('form');
            return ['password', 'enable_secret'].includes(form.elements.field.value)
                ? form.elements.value : null;
        }, active),
        // Save only the tenant interval and reporting flag.
        policy(form) {
            action('/policy', { period_days: Number(form.elements.period.value),
                enabled: form.elements.enabled.checked }, form);
        },
        // Require a pass-phrase for selection, but allow clearing without one.
        currentInput(el) {
            const form = el.form;
            form.querySelector('button[type="submit"]').disabled = view.state.busy
                || (!!form.elements.name.value && !form.elements.psk.value);
        },
        // Snapshot a tenant-owned password for reporting only; clear inputs after the action.
        current(form) {
            showToast('Saving current password selection', 'info');
            action('/current', { name: form.elements.name.value, psk: form.elements.psk.value }, form);
        },
        // Never reveal the prior value or store new plaintext in view state.
        stage(form) {
            action('/stage', { name: form.elements.name.value,
                value: { [form.elements.field.value]: form.elements.value.value },
                psk: form.elements.psk.value }, form);
        },
        // Explicitly requested, bounded SSH check on the owning tenant spoke.
        check(button) { action('/check', { name: button.dataset.name, device_id: button.dataset.device }); },
        // Explicit tenant-admin reset, never an automatic side effect of a report.
        apply(button) { action('/apply', { name: button.dataset.name, device_id: button.dataset.device }); },
        // Refresh the evidence table, not live credentials.
        refresh() { load(); },
    });
    view.refresh();
    load();
}

lmViews.credentialRotation = renderRotation;
