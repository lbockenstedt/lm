// Generate an unsaved password through the tenant vault API; never retain it in view state.
import { safeHtml } from './safe-html.js';
import { delegate } from './view.js';

// Defaults apply independently each time a vault editor is opened.
export function passwordGeneratorMarkup() {
    return safeHtml`<fieldset class="border border-slate-200 rounded p-3 my-2" data-password-generator>
        <legend class="text-sm font-semibold">Random password</legend>
        <div class="flex flex-wrap items-center gap-3 text-sm">
            <label>Length <input name="generator_length" type="number" min="8" max="128"
                value="24" required class="border rounded px-2 py-1 w-20"
                title="Generated password length: 8 to 128 characters"></label>
            <label><input name="generator_numbers" type="checkbox" checked> Numbers</label>
            <label><input name="generator_specials" type="checkbox" checked> Special characters</label>
            <button type="button" data-action="generatePassword"
                title="Generate an unsaved random password into the password field; upper/lowercase are always included"
                class="border border-slate-200 rounded px-3 py-1 bg-slate-100 hover:bg-slate-200 text-slate-600">
                Generate password</button>
        </div>
        <p class="text-xs text-slate-500 mt-2">Upper/lowercase always included. Generate does not save or reset a device.
            Device adapters may have lower length limits.</p>
    </fieldset>`;
}

// Fill only the original active password input, never a later tenant/form or API-key field.
export function passwordGeneratorAction(bucket, getTarget, active) {
    let busy = false;
    return async function generatePassword(button) {
        if (busy || !active()) return;
        const root = button.closest('[data-password-generator]');
        const target = getTarget(button);
        if (!target || !root) {
            showToast('Select a password field before generating a password', 'error');
            return;
        }
        const length = Number(root.querySelector('[name="generator_length"]').value);
        const numbers = root.querySelector('[name="generator_numbers"]').checked;
        const specials = root.querySelector('[name="generator_specials"]').checked;
        busy = true;
        button.disabled = true;
        try {
            // This endpoint creates new randomness; it never reads a stored credential.
            const response = await fetch('/tenant/cred-vault/password/generate', {
                method: 'POST', credentials: 'same-origin', cache: 'no-store',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ bucket, length, numbers, specials }),
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.detail || 'Password generation failed');
            if (typeof data.password !== 'string' || data.password.length !== length) {
                throw new Error('Invalid password generator response');
            }
            // A type/tenant switch while the request runs must not receive its result.
            if (!active() || !root.isConnected || !target.isConnected || getTarget(button) !== target) return;
            target.value = data.password;
            showToast('Password generated; save or stage it when ready', 'success');
        } catch (error) {
            if (active()) showToast(error.message, 'error');
        } finally {
            busy = false;
            if (root.isConnected) button.disabled = false;
        }
    };
}

// Mount the same generator in a classic vault dialog without inline handlers or globals.
export function mountPasswordGenerator(root, bucket, getTarget, active) {
    root.innerHTML = passwordGeneratorMarkup();
    delegate(root, { generatePassword: passwordGeneratorAction(bucket, getTarget, active) });
}
