import { safeHtml } from '../core/safe-html.js';
import { delegate } from '../core/view.js';

// Configure the shared pool through the admin-only Vault-backed API.
lmViews.consoleDpaPool = (root, modal, hooks) => {
    root.innerHTML = safeHtml`
        <div class="space-y-2 border-t border-slate-200 pt-3">
            <label for="dpa-pool-credential" class="text-xs text-slate-500 font-bold">Shared pool Vault password</label>
            <select id="dpa-pool-credential" class="w-full border border-slate-300 rounded-md px-3 py-2 text-sm"
                title="Choose a distinct admin Vault password for the shared console pool"></select>
            <p class="text-xs text-slate-500">Choose an admin Vault credential different from every tenant's password.</p>
            <button type="button" data-action="savePool" disabled class="px-4 py-2 text-sm border border-brand rounded-full text-primary-text"
                title="Set the shared pool password and disconnect existing DPA sessions">Set pool password</button>
            <button type="button" data-action="clearPool" disabled class="px-4 py-2 text-sm border border-slate-300 rounded-full"
                title="Disable DPA and remove the pool password after all bindings are removed">Clear pool</button>
        </div>`;
    // Both actions use the currently displayed generation, never a Vault secret.
    async function changePool(clear) {
        if (!modal._dpaReady) return;
        const spoke = modal.querySelector('#dpa-spoke').value;
        if (clear && !await hooks.confirm('Clear the shared pool password and disable DPA?')) return;
        if (!clear && !modal._dpaScoped && !await hooks.confirm(
            'Switch this console to scoped SSH DPA? Existing DPA sessions will disconnect and the console-wide password, keys and Telnet will be disabled.')) return;
        const ref = clear ? null : hooks.credential();
        if (!clear && !ref) return;
        const body = {spoke_id: spoke, generation: modal._dpaGeneration};
        if (!clear) body.vault_credential = ref;
        modal._dpaReady = false;
        hooks.updateSelection();
        root.querySelectorAll('button').forEach(button => { button.disabled = true; });
        hooks.toast(clear ? 'Clearing the shared pool…' : 'Saving the shared pool…', 'info');
        try {
            const response = await fetch(clear ? '/api/console/dpa-scoped/pool/clear' : '/api/console/dpa-scoped/pool', {
                method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(body),
            });
            const result = await response.json();
            if (!response.ok) hooks.toast(result.detail || 'Shared pool update failed', 'error');
            else { hooks.toast(clear ? 'Shared pool cleared' : 'Shared pool password saved', 'success'); hooks.refreshPorts(); }
        } catch (error) {
            hooks.toast('Shared pool update failed: ' + error.message, 'error');
        }
        if (document.getElementById('console-dpa-modal') === modal &&
            modal.querySelector('#dpa-spoke').value === spoke) await hooks.reload(spoke);
    }
    delegate(root, {
        // Save the selected admin Vault reference.
        savePool: () => changePool(false),
        // Clearing is allowed only after all bindings are removed.
        clearPool: () => changePool(true),
    });
};
