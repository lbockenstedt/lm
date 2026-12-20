import { safeHtml } from '../core/safe-html.js';

// Keep reasons as plain text and let the existing tenant Save config action persist edits.
lmViews.nwExclusions = (root, rules) => {
    root.innerHTML = safeHtml`
        <label for="nwt-exclusions" class="text-sm font-bold text-slate-700">Exclude subnets</label>
        <textarea id="nwt-exclusions" rows="3" class="w-full rounded border border-slate-300 p-2 text-sm font-mono"
            title="One IPv4 subnet or address per line, optionally followed by a reason. Save before scanning."
            placeholder="192.0.2.0/24 Reserved equipment"></textarea>
        <p class="text-xs text-slate-500">Save config to apply to all agents in this tenant. Known foreign networks are excluded automatically.</p>`;
    const field = root.querySelector('textarea');
    field.value = field.defaultValue = rules.map(r => `${r.cidr} ${r.reason || ''}`.trim()).join('\n');
};
