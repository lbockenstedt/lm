// Hub-wide HSM custody controls; data keys never enter this view.
import { safeHtml } from '../core/safe-html.js';
import { createView, delegate } from '../core/view.js';

// Render only key references, custody status and explicit opt-in controls.
function controls(s) {
    return safeHtml`<section class="mt-4 rounded-md border border-slate-200 bg-white p-4 space-y-3">
        <h3 class="font-bold text-sm">HSM key custody</h3>
        <p class="text-xs text-slate-500">${s.active === null ? 'HSM custody status unknown' : s.active ? 'HSM custody active' : 'HSM custody is not enabled'}.
            Protects wrapping-key custody, not root compromise inside the running hub.
            A restart requires access to the key service. Retain recovery material and all required key versions.
            Previously exported keys remain usable until separately retired; cloud secrets and historical backups are not erased.</p>
        <label class="block text-xs">Key provider
            <select class="block border rounded px-2 py-1 mt-1" title="Currently supported HSM key-operation adapter">
                <option value="azure-key-vault">Key Vault / Managed HSM</option>
            </select>
        </label>
        <label class="block text-xs">Versioned HSM key URL
            <input data-input="key" value="${s.key}" type="url" class="block w-full border rounded px-2 py-1 mt-1"
                placeholder="HTTPS key reference, including its version" title="An existing non-exportable RSA-HSM key, at least 3072 bits; no cloud key is created">
        </label>
        <div class="flex flex-wrap justify-end gap-2">
            <button type="button" data-action="test" ${s.busy || !s.key ? 'disabled' : ''}
                title="Test managed-identity metadata access and wrap/unwrap using a disposable data key; save nothing"
                class="text-xs rounded-full border border-slate-200 px-3 py-2 disabled:opacity-50">Test HSM</button>
            <button type="button" data-action="recovery" ${s.busy || !s.active ? 'disabled' : ''}
                title="Download wrapped recovery material to keep separately from encrypted backups; no plaintext data key is included"
                class="text-xs rounded-full border border-slate-200 px-3 py-2 disabled:opacity-50">Download recovery keyring</button>
            <button type="button" data-action="activate" ${s.busy || s.active === null || !s.key ? 'disabled' : ''}
                title="Wrap existing data keys, verify recovery, and save HSM boot configuration; no data-key rotation or automatic restart"
                class="text-xs rounded-full bg-[#01A982]/10 border border-[#01A982] px-3 py-2 disabled:opacity-50">${s.active ? 'Rewrap with this key' : 'Activate HSM custody'}</button>
        </div>
        <p class="text-xs text-slate-500">${s.message}</p>
    </section>`;
}

// Mount without polling a form, and discard results after navigation.
async function renderHsmKeys(id) {
    const root = document.getElementById(id);
    if (!root) return;
    const state = { active: null, key: '', keyEdited: false, busy: false, message: 'Loading HSM custody status…' };
    const view = createView({ el: root, state, render: controls });
    const current = () => root.isConnected && document.getElementById(id) === root;
    const refresh = () => { if (current()) view.refresh(); };
    // Use the existing JSON client so HTTP failures become explicit error toasts.
    const request = async action => {
        if (state.busy || !state.key || (action === 'activate' && state.active === null)) return;
        if (action === 'activate' && !await showConfirmToast(
            'Require HSM access on future restarts and remove raw-key boot sources? Keep recovery material off-box; existing backups are not erased.')) return;
        if (!current()) return;
        state.busy = true; refresh();
        showToast('Checking HSM key custody…', 'info');
        try {
            const data = await apiJson(`/setup/key-vault/hsm/${action}`, {
                method: 'POST', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ provider: 'azure-key-vault', key_id: state.key, confirm: 'activate-hsm' }),
            });
            if (current()) {
                state.message = data.message;
                if (action === 'activate') state.active = true;
                showToast(data.message, 'success');
            }
        } catch (e) {
            if (current()) { state.message = e.message; showToast(e.message, 'error'); }
        } finally { state.busy = false; refresh(); }
    };
    delegate(root, {
        // Preserve the unsaved reference and update button preconditions.
        key: el => { state.key = el.value.trim(); state.keyEdited = true; },
        // Run a non-persistent provider check.
        test: () => request('test'),
        // Activate or rewrap only after confirmation; no service restart.
        activate: () => request('activate'),
        // Download public wrapping metadata through the guarded backend only.
        recovery: async () => {
            try {
                const data = await apiJson('/setup/key-vault/hsm/recovery', { credentials: 'same-origin' });
                if (!current()) return;
                const url = URL.createObjectURL(new Blob([JSON.stringify(data)], { type: 'application/json' }));
                const link = document.createElement('a');
                link.href = url; link.download = 'lm-hsm-keyring.json'; link.click();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
            } catch (e) { if (current()) showToast(e.message, 'error'); }
        },
    });
    // Input does not trigger a rerender (which would discard keyboard focus).
    root.addEventListener('input', () => {
        for (const button of root.querySelectorAll('[data-action="test"], [data-action="activate"]')) {
            button.disabled = state.busy || !state.key || (button.dataset.action === 'activate' && state.active === null);
        }
    });
    refresh();
    try {
        const data = await apiJson('/setup/key-vault/hsm', { credentials: 'same-origin' });
        if (current()) {
            state.active = data.active;
            if (!state.keyEdited) state.key = data.key_id || '';
            state.message = '';
            refresh();
        }
    } catch (e) {
        if (current()) { state.message = e.message; refresh(); }
    }
}

lmViews.hsmKeys = renderHsmKeys;
