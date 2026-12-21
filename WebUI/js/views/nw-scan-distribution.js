import { safeHtml } from '../core/safe-html.js';

// Render the opt-in switch inside the existing Network Scan form.
function renderNwScanDistribution(root, enabled) {
    if (!root) return;
    root.innerHTML = safeHtml`<label class="flex items-center gap-2 text-sm text-slate-600"
        title="Divide scan batches across connected eligible agents; enable only when they can reach the same networks">
        <input type="checkbox" id="nwt-distributed" class="rounded border-slate-300 text-primary-text"
            ${enabled ? safeHtml`checked` : ''}> Distribute scans across eligible agents</label>
        <p class="text-xs text-slate-500 mt-1">When enabled, scans use multiple agents instead of the selected Scan Agent.
        Enable only when those agents can reach the same target networks. The background supernet sweep still uses the selected agent.</p>`;
}

lmViews.nwScanDistribution = renderNwScanDistribution;

// Show the agents that completed batches without rendering server text as HTML.
function showNwScanDistribution(root, result) {
    if (!root || !result.distributed) return;
    const summary = document.createElement('p');
    summary.className = 'text-xs text-slate-500 mt-1';
    summary.textContent = 'Scan agents: ' + (result.scan_agents || [])
        .map(agent => `${agent.name}: ${agent.batches} batch(es)`).join(', ');
    root.appendChild(summary);
}

lmViews.nwScanDistributionResult = showNwScanDistribution;
