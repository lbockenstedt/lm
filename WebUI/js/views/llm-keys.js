// Tenant-bound LLM key controls in Settings → API Tokens.
import { safeHtml } from '../core/safe-html.js';
import { createView, delegate } from '../core/view.js';

// Draw a one-time key only in the current page; never log or persist it.
function controls(s) {
    const options = s.tenants.map(t => safeHtml`<option value="${t.id}" ${t.id === s.tenant ? 'selected' : ''}>${t.name}</option>`);
    const origin = (typeof window !== 'undefined' && window.location && window.location.origin) ? window.location.origin : '';
    const gatewayUrl = s.openaiPath ? `${origin}${s.openaiPath}` : '';
    const key = s.token ? safeHtml`<div class="rounded-md border border-green-300 bg-green-50 p-4 text-xs space-y-2">
        <div>
            <p class="font-bold text-green-800">Copy this LLM key now; it will not be shown again.</p>
            <code class="block break-all bg-white border border-slate-200 rounded px-2 py-1 mt-1">${s.token}</code>
        </div>
        ${gatewayUrl ? safeHtml`<div>
            <p class="font-bold text-green-800">OpenAI-compatible base URL</p>
            <code class="block break-all bg-white border border-slate-200 rounded px-2 py-1 mt-1">${gatewayUrl}</code>
        </div>` : safeHtml`<p class="text-slate-600">Give this tenant a unique URL-safe name to show a friendly gateway URL.</p>`}
    </div>` : '';
    const reset = s.admin ? safeHtml`<button type="button" data-action="reset"
        class="text-xs text-red-600 hover:text-red-700 font-medium" ${s.busy ? 'disabled' : ''}
        title="Revoke every LLM key and rebind its storage to the currently configured vault">Reset LLM key storage</button>` : '';
    return safeHtml`<div class="border-t border-slate-200 pt-4 space-y-3">
        <h4 class="text-sm font-bold text-slate-500">LLM API key</h4>
        <p class="text-xs text-slate-500">A non-expiring key for one tenant's LLM API. Store it securely; it is shown once.</p>
        ${s.error ? safeHtml`<p class="text-xs text-red-600">${s.error}</p>` : ''}
        <div class="flex items-end gap-2">
            <label class="text-xs text-slate-500 flex-1">Tenant
                <select data-action="pick" class="mt-1 w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm" ${s.busy ? 'disabled' : ''}>
                    <option value="">Select a tenant</option>${options}
                </select>
            </label>
            <label class="text-xs text-slate-500 flex-1">Key name
                <input id="llm-key-name" data-input="name" value="${s.name}" type="text" maxlength="64" class="mt-1 w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm">
            </label>
            <button type="button" data-action="create" ${s.busy || !s.tenant ? 'disabled' : ''}
                class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-2 rounded-full text-sm font-bold disabled:opacity-50"
                title="Create a non-expiring LLM key for the selected tenant">Create LLM key</button>
        </div>${key}${reset}
    </div>`;
}

// Mount a fresh view each time Settings is opened; ignore responses after navigation.
async function renderLlmKeys(id) {
    const root = document.getElementById(id);
    if (!root) return;
    const state = { tenants: [], tenant: '', name: '', token: '', openaiPath: '', busy: false, error: '',
        admin: typeof isAdmin === 'function' && isAdmin() };
    const view = createView({ el: root, state, render: controls });
    const current = () => document.getElementById(id) === root && root.isConnected;
    const refresh = () => { if (current()) view.refresh(); };
    delegate(root, {
        // Keep the selected tenant without exposing its identifier as visible text.
        pick: el => { state.tenant = el.value; refresh(); },
        // Keep the unsaved name when the view refreshes.
        name: el => { state.name = el.value; },
        // Show the returned credential once, and refresh the metadata table.
        create: async () => {
            if (state.busy || !state.tenant) return;
            const name = state.name;
            state.busy = true; state.error = ''; state.token = ''; state.openaiPath = ''; refresh();
            try {
                const data = await apiJson('/auth/token/llm', {
                    method: 'POST', credentials: 'same-origin',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ tenant: state.tenant, name }),
                });
                if (current()) {
                    state.token = data.access_token;
                    state.openaiPath = typeof data.openai_path === 'string' ? data.openai_path : '';
                    state.name = '';
                    loadApiTokens();
                }
            } catch (e) {
                if (current()) state.error = `Could not create LLM key: ${e.message || e}`;
            } finally { state.busy = false; refresh(); }
        },
        // Require an explicit confirmation before invalidating every LLM key.
        reset: async () => {
            if (state.busy || typeof showConfirmToast !== 'function') return;
            if (!await showConfirmToast('Revoke ALL LLM keys and rebind key storage? Every LLM client must be reconfigured.')) return;
            if (!current()) return;
            state.busy = true; state.error = ''; state.token = ''; state.openaiPath = ''; refresh();
            try {
                await apiJson('/auth/token/llm/reset', {
                    method: 'POST', credentials: 'same-origin',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ revoke_all_llm_keys: true }),
                });
                if (current()) { showToast('LLM key storage reset.', 'success'); loadApiTokens(); }
            } catch (e) {
                if (current()) state.error = `Could not reset LLM key storage: ${e.message || e}`;
            } finally { state.busy = false; refresh(); }
        },
    });
    refresh();
    try {
        const data = await apiJson('/auth/token/llm/tenants', { credentials: 'same-origin' });
        if (current()) { state.tenants = data.tenants || []; refresh(); }
    } catch (e) {
        if (current()) { state.error = `Could not load tenants: ${e.message || e}`; refresh(); }
    }
}

lmViews.llmKeys = renderLlmKeys;
