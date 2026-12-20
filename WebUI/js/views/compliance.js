// Tenant Compliance reads cached evidence; only explicit audits contact NW.
import { safeHtml } from '../core/safe-html.js';
import { createView, delegate } from '../core/view.js';
import { scanPasswordMarkup } from './credential-rotation.js';

const credentialLabels = { current: 'Current', non_compliant: 'Non-compliant',
    overdue: 'Overdue', unknown: 'Unknown', policy_disabled: 'Policy disabled' };

// Audit timestamps identify evidence age, not the age of a credential.
function date(value) {
    return value ? new Date(value * 1000).toLocaleString() : 'Never';
}

// Keep negation and unresolved alias expansion visible beside the original value.
function endpoint(value) {
    if (!value) return 'Unknown';
    const expanded = (value.resolved_addresses || []).join(', ');
    return `${value.negate ? 'NOT ' : ''}${value.address}${expanded && expanded !== value.address ? ` (${expanded})` : ''}`;
}

// Show port aliases/ranges without claiming that a service is reachable.
function ports(value) {
    if (!value) return 'Unknown';
    const expanded = (value.resolved_ports || []).join(', ');
    return `${value.port}${expanded && expanded !== value.port ? ` (${expanded})` : ''}`;
}

// Render projected evidence only; credentials and raw configuration are absent.
function markup(state) {
    const data = state.data;
    if (!data) return safeHtml`<p role="status" class="text-sm text-slate-500">${state.error || 'Loading compliance evidence...'}</p>`;
    const selected = data.firewalls.find(f => f.id === state.selected);
    const evidence = selected?.evidence;
    return safeHtml`<div class="space-y-4">
        <h2 class="text-xl font-bold text-slate-800">Compliance - ${data.tenant_name}</h2>
        <p class="text-sm text-slate-500">Read-only evidence for tenant-owned systems.
            Firewall criteria are not configured: policies are <strong>Not assessed</strong>.
            Missing, failed or stale audits are <strong>Unknown</strong>, never compliant.</p>
        <div class="flex justify-between items-center gap-3">
            <span class="text-sm">Collected: ${data.coverage.collected} | Partial: ${data.coverage.partial} | Unknown: ${data.coverage.unknown}</span>
            <button data-action="refresh" title="Refresh cached evidence without contacting devices"
                ${state.busy ? safeHtml`disabled` : ''} class="border border-slate-200 rounded px-3 py-1">Refresh report</button>
        </div>
        <h3 class="font-semibold">External firewalls</h3>
        <p class="text-xs text-slate-500">Add pfSense systems through device inventory, select a tenant NW agent and a tenant-vault SSH credential.</p>
        <div class="overflow-x-auto"><table class="w-full text-sm whitespace-nowrap">
            <thead><tr class="text-left border-b"><th>Firewall</th><th>Address</th><th>Evidence</th><th>Last successful audit</th><th>Actions</th></tr></thead>
            <tbody>${data.firewalls.map(f => safeHtml`<tr class="border-b">
                <td class="py-2 pr-3">${f.name}</td><td class="pr-3">${f.address}</td>
                <td title="${f.reason}" class="pr-3">${f.status}${f.cached ? ' (cached)' : ''}</td>
                <td class="pr-3">${date(f.last_success_at)}</td>
                <td class="space-x-2"><button data-action="select" data-id="${f.id}"
                    title="View cached configured rules and NAT mappings" class="border rounded px-2 py-1">View policies</button>
                    ${state.canAudit ? safeHtml`<button data-action="audit" data-id="${f.id}"
                        title="Read configuration and active-rule evidence over SSH; never change the firewall"
                        ${state.busy ? safeHtml`disabled` : ''}
                        class="bg-[#01A982]/10 hover:bg-[#01A982]/20 text-[#01A982] border border-[#01A982] rounded px-2 py-1">Audit now</button>` : ''}</td>
            </tr>`)}</tbody></table></div>
        ${!data.firewalls.length ? safeHtml`<p class="text-sm text-slate-500">No pfSense firewalls in this tenant's inventory.</p>` : ''}
        ${scanPasswordMarkup(data.credentials)}
        <h3 class="font-semibold">API-key age and rotation</h3>
        <p class="text-xs text-slate-500">Track LabManager, Aruba Central, Mist or other providers using a tenant vault reference.
            Enter the issue date or last known rotation date of the current key. Unknown dates are not inferred from vault edits.
            External dates are tenant-admin reported, not vendor-verified. Rotation due dates use the Credential Vault policy.
            Your tenant-bound LM LLM keys are included automatically; other keys must be registered.</p>
        ${state.canAudit ? safeHtml`<form data-submit="trackKey" class="space-y-2">
            <div class="flex flex-wrap gap-2">
                <select name="provider" required title="API-key tracking provider" class="border rounded px-2 py-1">
                    ${(data.key_providers || []).map(provider => safeHtml`<option value="${provider}">${provider}</option>`)}
                </select>
                <input name="name" required maxlength="120" placeholder="Key / integration name" class="border rounded px-2 py-1">
                <select name="vault_name" required title="Reference an existing key in this tenant's vault" class="border rounded px-2 py-1">
                    <option value="">Select vault credential</option>
                    ${(data.vault_names || []).map(name => safeHtml`<option value="${name}">${name}</option>`)}
                </select>
                <label class="text-sm">Issued / last rotated (UTC)<input name="issued_at" type="date" class="border rounded px-2 py-1"></label>
                <label class="text-sm">Expires (UTC)<input name="expires_at" type="date" class="border rounded px-2 py-1"></label>
            </div>
            <div class="text-right"><button title="Save reported key dates; never change the provider key"
                ${state.busy || !data.vault_names?.length ? safeHtml`disabled` : ''}
                type="submit" class="bg-[#01A982]/10 text-[#01A982] border border-[#01A982] rounded px-3 py-1">Save key tracking</button></div>
        </form>` : ''}
        <div class="overflow-x-auto"><table class="w-full text-sm whitespace-nowrap">
            <thead><tr class="text-left border-b"><th>Provider / key</th><th>Vault credential</th><th>Issued / last rotated</th>
                <th>Age (days)</th><th>Next due</th><th>Expiry</th><th>Status / date source</th></tr></thead>
            <tbody>${(data.api_keys || []).map(k => safeHtml`<tr class="border-b"><td class="py-2 pr-3">${k.provider} / ${k.name}</td>
                <td class="pr-3">${k.vault_name || 'LM hash-only key'}</td><td class="pr-3">${k.issued_at ? date(k.issued_at) : 'Unknown'}</td>
                <td class="pr-3">${k.age_days ?? 'Unknown'}</td><td class="pr-3">${k.next_due_at ? date(k.next_due_at) : 'Unknown'}</td>
                <td class="pr-3">${k.expires_at ? date(k.expires_at) : 'Not recorded'}</td>
                <td title="${k.date_source}">${k.status} / ${k.date_source}</td></tr>`)}</tbody></table></div>
        ${selected ? safeHtml`<section class="space-y-3">
            <h3 class="font-semibold">${selected.name} - configured firewall policies</h3>
            <p class="text-sm">Evidence: ${selected.status} | Policy compliance: Not assessed.
                ${selected.status === 'unknown' && evidence ? 'The following evidence is historical, not current.' : ''}</p>
            ${evidence ? safeHtml`
                <p class="text-xs text-slate-500">Enabled pass rules: ${evidence.allowed_rules}.
                    Unresolved rules: ${evidence.unresolved_rules}.
                    Active filter read: ${evidence.runtime?.filter?.collected ? 'collected' : 'unavailable'};
                    active NAT read: ${evidence.runtime?.nat?.collected ? 'collected' : 'unavailable'}.
                    These reads do not certify effective packet reachability.</p>
                <div class="overflow-x-auto"><table class="w-full text-sm whitespace-nowrap">
                    <thead><tr class="text-left border-b"><th>Order</th><th>Interface / direction</th><th>Action</th><th>Protocol</th>
                        <th>Source</th><th>Source ports</th><th>Destination</th><th>Destination ports</th><th>Flags</th><th>Description</th></tr></thead>
                    <tbody>${evidence.rules.map(r => safeHtml`<tr class="border-b">
                        <td class="py-2 pr-3">${r.order}</td><td class="pr-3">${r.interface} / ${r.direction}</td>
                        <td class="pr-3">${r.action}${r.disabled ? ' (disabled)' : ''}</td><td class="pr-3">${r.protocol} / ${r.ip_version}</td>
                        <td class="pr-3">${endpoint(r.source)}</td><td class="pr-3">${ports(r.source)}</td>
                        <td class="pr-3">${endpoint(r.destination)}</td><td class="pr-3">${ports(r.destination)}</td>
                        <td class="pr-3">${r.floating ? 'Floating ' : ''}${r.quick ? 'Quick ' : ''}${r.logging ? 'Logging ' : ''}${r.resolution === 'partial' ? 'Unresolved ' : ''}${r.schedule ? `Schedule: ${r.schedule} ` : ''}${r.gateway ? `Gateway: ${r.gateway}` : ''}</td>
                        <td>${r.description}</td></tr>`)}</tbody></table></div>
                <h4 class="font-semibold">Configured NAT mappings</h4>
                <div class="overflow-x-auto"><table class="w-full text-sm whitespace-nowrap">
                    <thead><tr class="text-left border-b"><th>Order</th><th>Interface</th><th>Protocol</th><th>Source</th>
                        <th>Destination / ports</th><th>Translation / ports</th><th>Description</th></tr></thead>
                    <tbody>${evidence.nat.map(n => safeHtml`<tr class="border-b"><td class="py-2 pr-3">${n.order}${n.disabled ? ' (disabled)' : ''}</td>
                        <td class="pr-3">${n.interface}</td><td class="pr-3">${n.protocol}</td><td class="pr-3">${endpoint(n.source)}</td>
                        <td class="pr-3">${endpoint(n.destination)} / ${ports(n.destination)}</td>
                        <td class="pr-3">${n.target} / ${n.target_port}</td><td>${n.description}</td></tr>`)}</tbody></table></div>
                ${evidence.limitations.map(note => safeHtml`<p class="text-xs text-slate-500">${note}</p>`)}`
                : safeHtml`<p class="text-sm text-slate-500">No usable audit evidence.</p>`}
        </section>` : ''}
        <h3 class="font-semibold">Credential rotation</h3>
        <p class="text-xs text-slate-500">Manage policy, stage new versions and verify SSH credentials in Credential Vault. Staging does not reset a device password.</p>
        <div class="overflow-x-auto"><table class="w-full text-sm whitespace-nowrap">
            <thead><tr class="text-left border-b"><th>Target</th><th>Credential</th><th>Status</th><th>Last verified change</th><th>Next due</th></tr></thead>
            <tbody>${data.credentials.targets.map(r => safeHtml`<tr class="border-b"><td class="py-2 pr-3">${r.target}</td>
                <td class="pr-3">${r.credential}</td><td class="pr-3" title="${r.reason}">${credentialLabels[r.status] || 'Unknown'}</td>
                <td class="pr-3">${date(r.last_verified_rotation_at)}</td><td>${date(r.next_due_at)}</td></tr>`)}</tbody></table></div>
        <p class="text-sm text-red-600" role="status">${state.error}</p>
    </div>`;
}

// Abort prior tenant requests and ignore replies after navigation or tenant switch.
function renderCompliance(root) {
    root._complianceAbort?.abort();
    const controller = new AbortController();
    root._complianceAbort = controller;
    const tenant = currentTenant;
    const view = createView({ el: root, state: { data: null, error: '', selected: '', busy: false,
        canAudit: isTenantAdmin() && !isAdmin()
            && !(typeof currentUser !== 'undefined' && currentUser?.permissions?.read_only) }, render: markup });
    // The tenant captured at request time must still be selected.
    const active = () => root.isConnected && root._complianceAbort === controller
        && currentView === 'compliance' && currentTenant === tenant;
    let loadSequence = 0;
    // Surface HTTP errors without exposing raw transport output.
    async function request(path = '', body = null) {
        const response = await fetch('/tenant/compliance' + path, {
            method: body ? 'POST' : 'GET', credentials: 'same-origin', cache: 'no-store',
            headers: body ? { 'Content-Type': 'application/json' } : {},
            body: body ? JSON.stringify(body) : undefined, signal: controller.signal,
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || 'Compliance request failed');
        return data;
    }
    // Loading the page reads persisted evidence; it never initiates an audit.
    async function load() {
        const sequence = ++loadSequence;
        try {
            const data = await request('?tenant=' + encodeURIComponent(tenant));
            if (active() && sequence === loadSequence) view.setState({ data });
        } catch (error) {
            if (active() && sequence === loadSequence && error.name !== 'AbortError') view.setState({ error: error.message });
        }
    }
    delegate(root, {
        // Save dates and a vault reference, never plaintext API credentials.
        async trackKey(form) {
            if (view.state.busy || !view.state.canAudit) return;
            ++loadSequence;
            const values = form.elements;
            view.setState({ busy: true, error: '' });
            try {
                await request('/keys', { tenant, provider: values.provider.value.trim(),
                    name: values.name.value.trim(), vault_name: values.vault_name.value,
                    issued_at: values.issued_at.value ? Date.parse(values.issued_at.value + 'T00:00:00Z') / 1000 : null,
                    expires_at: values.expires_at.value ? Date.parse(values.expires_at.value + 'T00:00:00Z') / 1000 : null });
                if (active()) {
                    await load();
                    if (active()) showToast('API-key dates recorded; provider key unchanged', 'success');
                }
            } catch (error) {
                if (active() && error.name !== 'AbortError') {
                    view.setState({ error: error.message });
                    showToast(error.message, 'error');
                }
            } finally {
                if (active()) view.setState({ busy: false });
            }
        },
        // Refresh only the report, never run SSH from a render.
        refresh() { view.setState({ error: '' }); load(); },
        // Drill down using already cached evidence.
        select(button) { view.setState({ selected: button.dataset.id }); },
        // Audit one inventory target; failure refreshes persisted Unknown evidence.
        async audit(button) {
            if (view.state.busy || !view.state.canAudit) return;
            ++loadSequence;
            view.setState({ busy: true, error: '', selected: button.dataset.id });
            showToast('Reading firewall policy evidence', 'info');
            try {
                const data = await request('/audit', { tenant, device_id: button.dataset.id });
                if (active()) {
                    view.setState({ data });
                    const partial = data.firewalls?.find(f => f.id === button.dataset.id)?.status === 'partial';
                    showToast(partial ? 'Partial firewall evidence collected; active evidence is incomplete'
                        : 'Firewall evidence collected; policy compliance is not assessed', partial ? 'info' : 'success');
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
                if (active()) view.setState({ busy: false });
            }
        },
    });
    view.refresh();
    load();
}

lmViews.compliance = renderCompliance;
