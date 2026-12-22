// Compliance -> API Credentials: cached inventory, protections and one explicitly confirmed deletion.
import { safeHtml } from '../core/safe-html.js';
import { createView, delegate } from '../core/view.js';

// Show metadata timestamps only; never infer inactivity from creation or update time.
function date(value) {
    const stamp = value ? new Date(typeof value === 'number' ? value * 1000 : value) : null;
    return stamp && Number.isFinite(stamp.getTime()) ? stamp.toLocaleString() : 'Unknown';
}

// Vendor UUID-like names remain hidden; identifiers belong only in request metadata.
// A UUID's 27-character suffix includes its three remaining hyphens.
function name(key) {
    return /^(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f-]{27})$/i.test(key.name) ? 'Unnamed API credential' : key.name;
}

// Render only public metadata and explicit saved safeguards, never key values or vendor URLs.
function markup(state) {
    const { data, busy, canEdit } = state;
    if (!data) return safeHtml`<div class="hpe-card rounded-lg shadow-sm p-5 space-y-3"><p role="status" class="text-sm text-slate-500">${state.error || 'Loading cached credential inventory...'}</p>
        <button data-action="refresh" ${busy ? safeHtml`disabled` : ''} class="bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-full px-3 py-1.5 text-xs font-bold">Retry cached report</button></div>`;
    const selected = data.instances.find(i => i.id === state.selected) || data.instances[0];
    const keys = selected?.credentials || [];
    const own = selected?.protected || [];
    const choices = keys.concat(own.filter(k => !keys.some(row => row.id === k.id)));
    const target = keys.find(k => k.id === state.credential && k.can_delete);
    return safeHtml`<div class="space-y-4">
        <h2 class="text-lg font-bold text-navy">Compliance - API Credentials</h2>
        <p class="text-sm text-slate-500">GreenLake returns credentials visible to this connection, not necessarily every user's keys.
            Last use and ownership are not reported here. There is no automatic age-based deletion.
            Deleting a credential can stop dependent integrations. Protected keys and identifiable Accounts connection clients are never deleted.</p>
        <div class="flex flex-wrap justify-between gap-3">
            <div class="flex flex-wrap gap-2">${data.instances.map(i => safeHtml`<button
                data-action="select" data-id="${i.id}" ${busy ? safeHtml`disabled` : ''}
                title="Show this instance's cached credential inventory" aria-pressed="${i.id === selected?.id}"
                class="${i.id === selected?.id ? 'bg-primary text-white' : 'bg-slate-100 hover:bg-slate-200 text-slate-700'} rounded-full px-3 py-1.5 text-xs font-bold">${i.name}</button>`)}</div>
            <button data-action="refresh" ${busy ? safeHtml`disabled` : ''}
                title="Read the cache only, without contacting GreenLake" class="bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-full px-3 py-1.5 text-xs font-bold">Refresh report</button>
        </div>
        ${selected ? safeHtml`<section class="hpe-card rounded-lg shadow-sm p-5 space-y-3">
            <h3 class="text-lg font-bold text-navy">${selected.name}</h3>
            <p class="text-sm">Vault: ${selected.vault_name} | Inventoried: ${date(selected.fetched_at)}
                ${selected.cached ? '(cached)' : ''}</p>
            ${selected.error ? safeHtml`<p role="status" class="text-sm text-amber-700">${selected.error}</p>` : ''}
            ${selected.deletion_blocked && !selected.error ? safeHtml`<p class="text-sm text-amber-700">
                Deletion blocked: ${selected.deletion_reason || 'Collect a fresh complete inventory.'}</p>` : ''}
            ${selected.pending_count ? safeHtml`<p class="text-sm text-amber-700">
                ${selected.pending_count} deletion outcome(s) await reconciliation, including credentials absent from this inventory.</p>` : ''}
            ${selected.retry_at ? safeHtml`<p class="text-xs text-slate-500">Next background retry: ${date(selected.retry_at)}.
                Manual inventory remains available after the five-minute minimum interval.</p>` : ''}
            ${canEdit ? safeHtml`<button data-action="audit" data-id="${selected.id}"
                ${busy ? safeHtml`disabled` : ''} title="Collect public metadata only; never delete a key"
                class="bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-full px-3 py-1.5 text-xs font-bold">Inventory now</button>` : ''}
            <div class="overflow-x-auto"><table class="w-full text-sm whitespace-nowrap">
                <thead class="bg-slate-50 text-xs text-slate-500"><tr class="text-left border-b border-slate-100"><th class="px-4 py-2 font-medium">Credential</th><th class="px-4 py-2 font-medium">Created</th><th class="px-4 py-2 font-medium">Updated</th>
                    <th class="px-4 py-2 font-medium">Last use</th><th class="px-4 py-2 font-medium">Status</th></tr></thead>
                <tbody>${keys.map(k => safeHtml`<tr class="border-b border-slate-100 hover:bg-slate-50"><td class="px-4 py-2">${name(k)}</td>
                    <td class="px-4 py-2">${date(k.created_at)}</td><td class="px-4 py-2">${date(k.updated_at)}</td>
                    <td class="px-4 py-2">Not reported</td><td class="px-4 py-2" title="${k.reason || ''}">${k.status === 'linked' ? 'Accounts connection client at audit' : k.status}</td></tr>`)}</tbody>
            </table></div>
            ${canEdit ? safeHtml`<form data-submit="protection" data-id="${selected.id}" class="space-y-3 border rounded p-3">
                <fieldset ${busy ? safeHtml`disabled` : ''} class="space-y-3">
                    <h4 class="text-sm font-bold text-slate-500">Protected API credentials</h4>
                    <p class="text-xs text-slate-500">Select critical integrations. Saved protections survive renames and missing rows
                        and apply across this tenant's connections. Accounts connection clients are protected automatically.
                        Protect other integrations explicitly; their ownership is not reported.</p>
                    <div class="flex flex-wrap gap-3">${choices.map(k => {
                        const checked = own.some(row => row.id === k.id);
                        const inherited = !checked && (k.status === 'protected' || k.status === 'linked');
                        return safeHtml`<label class="text-sm"><input type="checkbox" name="protected"
                            value="${k.id}" data-input="protectionInput" ${checked || inherited ? safeHtml`checked` : ''}
                            ${inherited ? safeHtml`disabled` : ''}> ${name(k)}${inherited ? ' (automatic / inherited)' : ''}</label>`;
                    })}</div>
                    <div class="text-right"><button type="submit" disabled
                        class="bg-primary hover:bg-primary-hover text-white rounded-full px-4 py-2 text-sm font-bold">Save protections</button></div>
                </fieldset></form>
                <form data-submit="remove" data-id="${selected.id}" class="space-y-3 border border-red-200 rounded p-3">
                    <fieldset ${busy ? safeHtml`disabled` : ''} class="space-y-3">
                        <h4 class="text-sm font-bold text-slate-500">Delete one named credential</h4>
                        <select name="credential" data-input="chooseCredential" title="Only freshly inventoried, unprotected credentials"
                            class="border rounded px-2 py-1"><option value="">Select credential</option>
                            ${keys.filter(k => k.can_delete).map(k => safeHtml`<option value="${k.id}"
                                ${state.credential === k.id ? safeHtml`selected` : ''}>${name(k)} - created ${date(k.created_at)}</option>`)}</select>
                        <label class="block text-sm"><input type="checkbox" name="confirmation" data-input="confirm"
                            ${state.confirmed ? safeHtml`checked` : ''} ${!target ? safeHtml`disabled` : ''}>
                            I confirm deleting ${target ? name(target) : 'the selected credential'} and accept that dependent integrations may stop.</label>
                        <div class="text-right"><button type="submit" ${!target || !state.confirmed ? safeHtml`disabled` : ''}
                            class="bg-red-50 text-red-700 rounded-full px-3 py-1.5 text-xs font-bold">Delete named credential</button></div>
                    </fieldset></form>` : ''}
            <h4 class="text-sm font-bold text-slate-500">Deletion history</h4>
            <div class="overflow-x-auto"><table class="w-full text-sm whitespace-nowrap">
                <thead class="bg-slate-50 text-xs text-slate-500"><tr class="text-left border-b border-slate-100"><th class="px-4 py-2 font-medium">Credential</th><th class="px-4 py-2 font-medium">Time</th><th class="px-4 py-2 font-medium">Outcome</th><th class="px-4 py-2 font-medium">Initiated by</th></tr></thead>
                <tbody>${selected.history.slice().reverse().map(h => safeHtml`<tr class="border-b border-slate-100 hover:bg-slate-50"><td class="px-4 py-2">${name(h)}</td>
                    <td class="px-4 py-2">${date(h.at)}</td><td class="px-4 py-2">${h.outcome}</td><td class="px-4 py-2">${h.actor}</td></tr>`)}</tbody>
            </table></div>
        </section>` : safeHtml`<p class="text-sm">Configure vault-linked connections in Compliance - Accounts first.</p>`}
        <p role="status" class="text-sm text-red-700">${state.error}</p>
    </div>`;
}

// Cancel superseded tenant/tab reads and preserve unsaved protections until a deliberate action.
function renderCredentials(root) {
    root._complianceAbort?.abort();
    const controller = new AbortController();
    root._complianceAbort = controller;
    const tenant = currentTenant;
    const view = createView({ el: root, state: { data: null, selected: '', credential: '', confirmed: false,
        busy: false, error: '', canEdit: (isTenantAdmin() || isAdmin())
            && !(typeof currentUser !== 'undefined' && currentUser?.permissions?.read_only) }, render: markup });
    let dirty = false;
    let sequence = 0;
    // A departed or replaced credential view cannot mutate the page or show a stale toast.
    const active = () => root.isConnected && root._complianceAbort === controller
        && currentView === 'compliance' && currentSubView === 'API Credentials' && currentTenant === tenant;
    // The browser uses only the hub API and never receives or submits a secret value.
    async function request(path, body) {
        const response = await fetch('/tenant/compliance/credentials' + path, { method: body ? 'POST' : 'GET',
            credentials: 'same-origin', cache: 'no-store', headers: body ? { 'Content-Type': 'application/json' } : {},
            body: body ? JSON.stringify(body) : undefined, signal: controller.signal });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || 'Credential-compliance request failed');
        return data;
    }
    // Page opening and report refresh read persisted cache only.
    async function load() {
        const version = ++sequence;
        try {
            const data = await request('?tenant=' + encodeURIComponent(tenant));
            if (active() && version === sequence && !dirty) view.setState({ data, error: '' });
        } catch (error) {
            if (active() && version === sequence && !dirty && error.name !== 'AbortError') view.setState({ error: error.message });
        }
    }
    // Uncertain deletion is not a success toast; reload saved history after any failed action.
    async function action(path, body, message) {
        if (!active() || view.state.busy || !view.state.canEdit) return;
        ++sequence;
        view.setState({ busy: true, error: '' });
        showToast('Credential-compliance operation started', 'info');
        try {
            const data = await request(path, { tenant, ...body });
            if (!active()) return;
            dirty = false;
            view.setState({ data, confirmed: false, credential: '' });
            showToast(message, path === '/delete' ? 'info' : 'success');
        } catch (error) {
            if (!active() || error.name === 'AbortError') return;
            dirty = false;
            await load();
            if (active()) {
                view.setState({ error: error.message, confirmed: false });
                showToast(error.message, 'error');
            }
        } finally {
            if (active()) view.setState({ busy: false });
        }
    }
    delegate(root, {
        // Switching connections deliberately discards only this unsaved local draft.
        select(button) { dirty = false; view.setState({ selected: button.dataset.id, credential: '', confirmed: false }); },
        // Manual refresh cannot silently replace an unsaved protection form.
        refresh() { if (!dirty) load(); },
        // Inventory is a read-only provider operation and never triggers deletion.
        audit(button) { if (!dirty) return action('/audit', { instance_id: button.dataset.id }, 'Credential inventory collected'); },
        // Freeze destructive and refresh controls until protections have been saved.
        protectionInput(input) {
            const form = input.closest('form');
            const instance = view.state.data.instances.find(i => i.id === form.dataset.id);
            const selected = [...form.querySelectorAll('input[name="protected"]:checked:not(:disabled)')].map(el => el.value);
            const saved = (instance?.protected || []).map(row => row.id);
            dirty = selected.length !== saved.length || selected.some(id => !saved.includes(id));
            form.querySelector('button[type="submit"]').disabled = !dirty;
            if (!dirty) { view.setState({ confirmed: false }); return; }
            root.querySelectorAll('[data-action="audit"], [data-action="refresh"], form[data-submit="remove"] input, form[data-submit="remove"] select, form[data-submit="remove"] button')
                .forEach(el => el.setAttribute('disabled', ''));
        },
        // Submit only named checked rows, retaining automatic/inherited protection on the server.
        protection(form) {
            return action('/protection', { instance_id: form.dataset.id,
                protected_ids: [...form.querySelectorAll('input[name="protected"]:checked:not(:disabled)')].map(el => el.value) },
            'Credential protections saved');
        },
        // Selecting a different credential always clears the previous deletion consent.
        chooseCredential(input) { if (!dirty) view.setState({ credential: input.value, confirmed: false }); },
        // Consent is bound to the currently selected named credential only.
        confirm(input) { if (!dirty) view.setState({ confirmed: input.checked }); },
        // Never submit a wildcard, protected key or an unsaved protection draft.
        remove(form) {
            if (dirty || !view.state.confirmed) return;
            const instance = view.state.data.instances.find(i => i.id === form.dataset.id);
            const key = instance?.credentials.find(k => k.id === view.state.credential && k.can_delete);
            if (!key) return;
            return action('/delete', { instance_id: instance.id, credential_id: key.id,
                credential_name: key.name, confirm_integration_impact: true }, 'Deletion request finished; inspect individual history');
        },
    });
    view.refresh();
    load();
    return view;
}

lmViews.complianceCredentials = renderCredentials;
