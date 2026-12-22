// Compliance -> Accounts: tenant-scoped cached GreenLake users and explicit purge policies.
import { safeHtml } from '../core/safe-html.js';
import { createView, delegate } from '../core/view.js';

// Invalid or missing last-login evidence is never displayed as inactivity.
function date(value) {
    const stamp = value ? new Date(typeof value === 'number' ? value * 1000 : value) : null;
    return stamp && Number.isFinite(stamp.getTime()) ? stamp.toLocaleString() : 'Unknown';
}

// Render only names and audit metadata; credentials and vendor IDs stay out of visible text.
function markup(state) {
    const { data, busy, canEdit } = state;
    if (!data) return safeHtml`<p role="status">${state.error || 'Loading cached account report...'}</p>`;
    const selected = data.instances.find(i => i.id === state.selected) || data.instances[0];
    const own = selected?.protected || [];
    const users = selected?.users || [];
    const absent = own.filter(e => !users.some(
        u => u.id === e.id || u.username.toLowerCase() === e.username.toLowerCase()));
    const candidates = users.filter(u => u.status === 'inactive').slice(0, 100);
    return safeHtml`<div class="space-y-4">
        <h2 class="text-lg font-bold text-navy">Compliance - Accounts</h2>
        <p class="text-sm text-slate-500">GreenLake last-login audits, not API-usage measurements.
            Removing an account removes its membership from the selected workspace and all its applications.
            It does not delete the global HPE identity. Removed users must request access again; LM never re-invites them.
            Protected accounts are never removed through any instance in this tenant. Unknown dates never trigger removal.</p>
        ${canEdit ? safeHtml`<form data-submit="add" class="hpe-card rounded-lg shadow-sm p-5 flex flex-wrap gap-3 items-center">
            <fieldset ${busy ? safeHtml`disabled` : ''} class="flex flex-wrap gap-3 items-center">
            <input name="name" required maxlength="120" placeholder="Central / GreenLake instance name"
                title="Human-readable name for this workspace connection" class="border rounded px-2 py-1">
            <select name="vault_name" required title="Automation-readable credential in this tenant's vault"
                class="border rounded px-2 py-1"><option value="">Select vault credential</option>
                ${data.vault_names.map(name => safeHtml`<option value="${name}">${name}</option>`)}</select>
            <button type="submit" title="Add a vault-linked instance with automatic purge disabled"
                ${busy || !data.vault_names.length ? safeHtml`disabled` : ''}
                class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand rounded-full px-3 py-1.5 text-xs font-bold">Add instance</button>
            </fieldset></form>` : ''}
        <div class="flex flex-wrap justify-between gap-3">
            <div class="flex flex-wrap gap-2">${data.instances.map(i => safeHtml`
                <button data-action="select" data-id="${i.id}" title="Show this instance's cached account report"
                    aria-pressed="${i.id === selected?.id}"
                    class="${i.id === selected?.id ? 'bg-primary text-white' : 'bg-slate-100 hover:bg-slate-200 text-slate-700'} rounded-full px-3 py-1.5 text-xs font-bold">${i.name} - ${i.auto_purge ? 'Automatic purge on' : 'Audit only'}</button>`)}</div>
            <button data-action="refresh" title="Reload cached evidence without contacting GreenLake"
                ${busy ? safeHtml`disabled` : ''} class="bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-full px-3 py-1.5 text-xs font-bold">Refresh report</button>
        </div>
        ${selected ? safeHtml`<section class="hpe-card rounded-lg shadow-sm p-5 space-y-3">
            <h3 class="text-lg font-bold text-navy">${selected.name}</h3>
            <p class="text-sm">Vault: ${selected.vault_name} | Audited: ${date(selected.fetched_at)}
                ${selected.cached ? '(cached)' : ''} | Active: ${selected.counts.active} |
                Inactive: ${selected.counts.inactive} | Protected: ${selected.counts.protected} |
                Unknown: ${selected.counts.unknown}</p>
            ${selected.error ? safeHtml`<p role="status" class="text-sm text-amber-700">${selected.error}</p>` : ''}
            ${selected.auto_purge && !selected.approval_current ? safeHtml`
                <p class="text-sm text-amber-700">Vault credentials changed: automatic removal is blocked until a fresh audit and policy approval.</p>` : ''}
            ${canEdit ? safeHtml`<button data-action="audit" data-id="${selected.id}"
                title="Read all account pages and last-login evidence; never remove a user"
                ${busy ? safeHtml`disabled` : ''} class="bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-full px-3 py-1.5 text-xs font-bold">Audit now</button>` : ''}
            ${canEdit ? safeHtml`<form data-submit="policy" data-id="${selected.id}" class="space-y-3">` : ''}
            <div class="overflow-x-auto"><table class="w-full text-sm whitespace-nowrap">
                <thead class="bg-slate-50 text-xs text-slate-500"><tr class="text-left border-b border-slate-100"><th class="px-4 py-2 font-medium">Account</th>${canEdit ? safeHtml`<th class="px-4 py-2 font-medium">Protected</th>` : ''}
                    <th class="px-4 py-2 font-medium">Last login</th><th class="px-4 py-2 font-medium">Status</th></tr></thead>
                <tbody>${users.map(u => {
                    const checked = own.some(e => e.id === u.id || e.username.toLowerCase() === u.username.toLowerCase());
                    const inherited = u.status === 'protected' && !checked;
                    return safeHtml`<tr class="border-b border-slate-100 hover:bg-slate-50"><td class="px-4 py-2">${u.username}</td>
                        ${canEdit ? safeHtml`<td class="px-4 py-2"><input type="checkbox" name="protected" value="${u.id}"
                            data-input="policyInput" aria-label="Protect ${u.username}"
                            title="${inherited ? 'Protected by another instance' : 'Save policy to protect this account from removal'}"
                            ${checked || inherited ? safeHtml`checked` : ''} ${busy || inherited ? safeHtml`disabled` : ''}></td>` : ''}
                        <td class="px-4 py-2">${date(u.lastLogin)}</td><td class="px-4 py-2">${u.status}</td></tr>`;
                })}</tbody></table></div>
            ${canEdit ? safeHtml`
                <fieldset ${busy ? safeHtml`disabled` : ''} class="space-y-3">
                <h4 class="text-sm font-bold text-slate-500">Protected accounts and removal policy</h4>
                <p class="text-xs text-slate-500">Select essential administrators, break-glass accounts, automation accounts and the API credential owner.
                    Save protections before purging. Previously selected accounts remain protected even when absent from the current list.</p>
                ${absent.length ? safeHtml`<p class="text-xs">Protected accounts absent from this audit:</p>
                    <div class="flex flex-wrap gap-3">${absent.map(u => safeHtml`
                        <label class="text-sm"><input type="checkbox" name="protected" value="${u.id}"
                            data-input="policyInput" checked title="Save policy to retain or remove this protection"> ${u.username}</label>`)}</div>` : ''}
                <label class="text-sm">Inactivity period (days) <input type="number" name="period_days"
                    data-input="policyInput" min="1" max="3650" required value="${selected.period_days}"
                    class="border rounded px-2 py-1 w-24"></label>
                <label class="block text-sm"><input type="checkbox" name="auto_purge" data-input="policyInput"
                    ${selected.auto_purge ? safeHtml`checked` : ''}> Enable automatic purge</label>
                <p class="text-xs text-slate-500">Enabling automatic purge requires a complete audit less than five minutes old, a protected account and explicit approval.</p>
                <label class="block text-sm"><input type="checkbox" name="confirm_workspace_removal" data-input="policyInput"
                    ${selected.auto_purge && selected.approval_current ? safeHtml`checked` : ''}>
                    I approve workspace removal for inactive, unprotected accounts, including future scheduled batches.</label>
                <div class="text-right"><button type="submit" title="Save exclusions and the explicitly approved tenant policy"
                    ${busy || selected.auto_purge ? safeHtml`disabled` : ''}
                    class="bg-primary hover:bg-primary-hover text-white rounded-full px-4 py-2 text-sm font-bold">Save policy</button></div>
                </fieldset></form>` : ''}
            ${canEdit ? safeHtml`<div class="space-y-2">
                <p class="text-sm">Next eligible batch (up to 100): ${candidates.map(u => u.username).join(', ') || 'None'}</p>
                <button data-action="purge" data-id="${selected.id}"
                    title="Remove only the named eligible batch above; recheck every login and saved protection before removal"
                    ${busy || !selected.auto_purge || !selected.approval_current || selected.error || !candidates.length
                        ? safeHtml`disabled` : ''}
                    class="bg-red-50 text-red-700 rounded-full px-3 py-1.5 text-xs font-bold">Purge named batch now</button>
            </div>` : ''}
            <h4 class="text-sm font-bold text-slate-500">Removal history</h4>
            <div class="overflow-x-auto"><table class="w-full text-sm whitespace-nowrap">
                <thead class="bg-slate-50 text-xs text-slate-500"><tr class="text-left border-b border-slate-100"><th class="px-4 py-2 font-medium">Account</th><th class="px-4 py-2 font-medium">Time</th><th class="px-4 py-2 font-medium">Outcome</th><th class="px-4 py-2 font-medium">Initiated by</th></tr></thead>
                <tbody>${selected.history.slice().reverse().map(h => safeHtml`<tr class="border-b border-slate-100 hover:bg-slate-50">
                    <td class="px-4 py-2">${h.username}</td><td class="px-4 py-2">${date(h.at)}</td>
                    <td class="px-4 py-2">${h.outcome}</td><td class="px-4 py-2">${h.actor}</td></tr>`)}</tbody></table></div>
            ${canEdit ? safeHtml`<form data-submit="removeInstance" data-id="${selected.id}"
                class="space-y-2 border border-red-200 rounded p-3">
                <fieldset ${busy ? safeHtml`disabled` : ''} class="space-y-2">
                <label class="block text-sm"><input type="checkbox" name="confirm_remove" data-input="removeInput">
                    Remove ${selected.name} from LM, including its policy, report and local removal history.
                    The vault secret, GreenLake users and API keys are not deleted.</label>
                <div class="text-right"><button type="submit" disabled
                    title="Remove this LM audit connection only; pending removals and lost sibling protections block removal"
                    class="bg-red-50 text-red-700 rounded-full px-3 py-1.5 text-xs font-bold">
                    Remove instance</button></div></fieldset></form>` : ''}
        </section>` : safeHtml`<p class="text-sm">No account-audit instances configured for this tenant.</p>`}
        <p class="text-sm text-red-700" role="status">${state.error}</p>
    </div>`;
}

// Abort old tenant/tab requests and never overwrite an unsaved protection form automatically.
function renderAccounts(root) {
    root._complianceAbort?.abort();
    const controller = new AbortController();
    root._complianceAbort = controller;
    const tenant = currentTenant;
    const view = createView({ el: root, state: { data: null, selected: '', busy: false, error: '',
        canEdit: (isTenantAdmin() || isAdmin())
            && !(typeof currentUser !== 'undefined' && currentUser?.permissions?.read_only) }, render: markup });
    let sequence = 0;
    let dirty = false;
    // A departed or superseded account view cannot render or display a toast.
    const active = () => root.isConnected && root._complianceAbort === controller
        && currentView === 'compliance' && currentSubView === 'Accounts' && currentTenant === tenant;
    // Only the hub API receives requests; no token or vendor endpoint is sent to the browser.
    async function request(path, body) {
        const response = await fetch('/tenant/compliance/accounts' + path, {
            method: body ? 'POST' : 'GET', credentials: 'same-origin', cache: 'no-store',
            headers: body ? { 'Content-Type': 'application/json' } : {},
            body: body ? JSON.stringify(body) : undefined, signal: controller.signal,
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || 'Account-compliance request failed');
        return data;
    }
    // Initial and manual refreshes read the cache only, never the vendor API.
    async function load() {
        const version = ++sequence;
        try {
            const data = await request('?tenant=' + encodeURIComponent(tenant));
            if (active() && version === sequence && !dirty) view.setState({ data });
        } catch (error) {
            if (active() && version === sequence && error.name !== 'AbortError') view.setState({ error: error.message });
        }
    }
    // A failed action also reloads persisted diagnostic/history evidence without claiming success.
    async function action(path, body, message) {
        if (!active() || view.state.busy || !view.state.canEdit) return;
        ++sequence;
        view.setState({ busy: true, error: '' });
        showToast('Account-compliance operation started', 'info');
        try {
            const data = await request(path, { tenant, ...body });
            if (!active()) return;
            dirty = false;
            view.setState({ data });
            showToast(message, path === '/purge' ? 'info' : 'success');
        } catch (error) {
            if (!active() || error.name === 'AbortError') return;
            dirty = false;
            await load();
            if (active()) {
                view.setState({ error: error.message });
                showToast(error.message, 'error');
            }
        } finally {
            if (active()) view.setState({ busy: false });
        }
    }
    delegate(root, {
        // Selecting another instance discards only unsaved local form changes.
        select(button) { dirty = false; view.setState({ selected: button.dataset.id }); },
        // Refresh cannot silently discard a pending protection change.
        refresh() { if (!dirty) load(); },
        // Link an existing tenant-vault secret, never an inline API key.
        add(form) {
            if (dirty) return;
            return action('/instances', { name: form.elements.name.value,
                vault_credential: { bucket: tenant, name: form.elements.vault_name.value } }, 'Audit-only instance added');
        },
        // Keep all removal controls disabled until the current form has been saved.
        policyInput(input) {
            dirty = true;
            const form = input.closest('form');
            if (input.name !== 'confirm_workspace_removal') form.elements.confirm_workspace_removal.checked = false;
            const enabled = form.elements.auto_purge.checked;
            const count = form.querySelectorAll('input[name="protected"]:checked:not(:disabled)').length;
            form.querySelector('button[type="submit"]').disabled = enabled
                && (!count || !form.elements.confirm_workspace_removal.checked);
            root.querySelectorAll('[data-action="purge"], [data-action="audit"], [data-action="refresh"], form[data-submit="add"] button, form[data-submit="removeInstance"] button')
                .forEach(button => button.setAttribute('disabled', ''));
        },
        // Confirmation belongs to this form and cannot discard an unsaved policy.
        removeInput(input) {
            input.closest('form').querySelector('button[type="submit"]').disabled =
                !input.checked || dirty || view.state.busy;
        },
        // Remove only the selected local connection; the API independently verifies the name and consent.
        removeInstance(form) {
            if (dirty || !form.elements.confirm_remove.checked) return;
            const instance = view.state.data.instances.find(i => i.id === form.dataset.id);
            if (!instance) return;
            return action('/instances/remove', { instance_id: instance.id, instance_name: instance.name,
                confirm_remove: true }, 'LM audit instance removed; vault and GreenLake records unchanged');
        },
        // Explicitly approve the policy and the exact selected protected identities.
        policy(form) {
            return action('/policy', { instance_id: form.dataset.id,
                period_days: Number(form.elements.period_days.value),
                protected_ids: [...form.querySelectorAll('input[name="protected"]:checked:not(:disabled)')].map(e => e.value),
                auto_purge: form.elements.auto_purge.checked,
                confirm_workspace_removal: form.elements.confirm_workspace_removal.checked }, 'Account policy saved');
        },
        // An explicit audit only reads accounts, even when automatic purge is enabled.
        audit(button) { if (!dirty) return action('/audit', { instance_id: button.dataset.id }, 'Account audit collected'); },
        // Submit exactly the names displayed in the batch preview, never a wildcard.
        purge(button) {
            if (dirty) return;
            const instance = view.state.data.instances.find(i => i.id === button.dataset.id);
            const user_ids = instance.users.filter(u => u.status === 'inactive').slice(0, 100).map(u => u.id);
            return action('/purge', { instance_id: instance.id, user_ids }, 'Removal batch finished; inspect individual outcomes');
        },
    });
    view.refresh();
    load();
    return view;
}

lmViews.complianceAccounts = renderAccounts;
