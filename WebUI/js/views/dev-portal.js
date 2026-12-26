// Developer Portal page (left nav "Developer", shown to users with the
// "developer" right or admin/tenant-admin). An ES module: classic code opens
// it through lmViews.devPortal from VIEW_LOADERS in main.js; nothing here is
// a window global. Subviews (VIEW_SUBMENUS.devportal):
//   Environments — list the caller's dev environments via
//                  GET /api/environments (tenant-scoped server-side), with a
//                  create form (POST /api/environments) and per-row delete
//                  (DELETE /api/environments/{id}) for Developer Only users
//                  (isAdmin() or the explicit "developer" right — the server
//                  enforces the same, so a leaked button still can't write).
//                  Each row shows the environment's status (queued ->
//                  provisioning -> preview -> testing -> ready, or failed);
//                  the git-branch / UI-preview / test-stream integrations
//                  behind those transitions are hub-side stubs for now.
// All user strings escaped via safeHtml; every fetch checks r.ok and surfaces
// body.detail; every await is followed by the stale-render guard (pg.alive()).
import { safeHtml } from '../core/safe-html.js';
import { createView, delegate } from '../core/view.js';

// Statuses an environment moves through (mirrors routes/environments.py
// STATUS_TRANSITIONS) + their badge styling.
const STATE_ORDER = ['queued', 'provisioning', 'preview', 'testing', 'ready', 'failed'];
const STATE_LABELS = {
    queued: 'Queued', provisioning: 'Provisioning', preview: 'Preview',
    testing: 'Testing', ready: 'Ready', failed: 'Failed',
};
const STATE_COLORS = {
    queued: 'bg-slate-50 text-slate-600 border-slate-200',
    provisioning: 'bg-blue-50 text-blue-700 border-blue-200',
    preview: 'bg-indigo-50 text-indigo-700 border-indigo-200',
    testing: 'bg-amber-50 text-amber-700 border-amber-200',
    ready: 'bg-green-50 text-green-700 border-green-200',
    failed: 'bg-red-50 text-red-700 border-red-200',
};

const C = {
    card: 'hpe-card rounded-lg p-5 shadow-sm space-y-3',
    h3: 'text-sm font-bold text-slate-500',
    input: 'bg-white border border-slate-300 rounded-md px-3 py-1.5 text-sm outline-none focus:ring-2 focus:ring-green-500 text-slate-800 disabled:bg-slate-50 disabled:text-slate-500',
    label: 'text-xs text-slate-500 font-bold',
    btn: 'bg-primary hover:bg-primary-hover text-white px-4 py-2 rounded-full text-sm font-bold disabled:opacity-50 disabled:cursor-not-allowed',
    btnDanger: 'bg-red-50 hover:bg-red-100 text-red-700 px-3 py-1 rounded-full text-xs font-medium border border-red-200 disabled:opacity-50',
    chip: 'px-2 py-0.5 rounded text-xs font-bold border',
    th: 'px-3 py-2 text-left text-xs font-medium text-slate-500 whitespace-nowrap',
    td: 'px-3 py-2 text-xs text-slate-700 whitespace-nowrap',
};

// Page-generation token: a render is "alive" only while its generation is the
// newest AND the user is still on this view/tab (the stale-render guard — a
// slow fetch must not paint over the page the user navigated to).
let _seq = 0;

function newPage() {
    const token = ++_seq;
    return { alive: () => token === _seq && currentView === 'devportal' && currentSubView === 'Environments' };
}

// Developer Only (create/delete), mirroring access.has_developer_write on the
// server: a Global Admin or an explicit "developer" right. The tenant-admin
// tier does NOT auto-pass here — see the server docstring.
function canDevelop() {
    if (typeof isAdmin === 'function' && isAdmin()) return true;
    const perms = (typeof currentUser !== 'undefined' && currentUser) ? (currentUser.permissions || {}) : {};
    return perms.developer === true;
}

// Tenant-scoped fetch: _tenantQS() carries the selected tenant (?tenant=),
// every reply is checked (r.ok) and body.detail surfaced on failure.
async function api(path, method = 'GET', body = undefined) {
    const init = { method, headers: { 'Content-Type': 'application/json' } };
    if (body !== undefined) init.body = JSON.stringify(body);
    const r = await fetch(path + _tenantQS(path.includes('?') ? '&' : '?'), init);
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
        const d = j && j.detail;
        throw new Error((typeof d === 'string' ? d : d ? JSON.stringify(d) : '') || `${r.status} ${r.statusText}`);
    }
    return j || {};
}

function stateBadge(state) {
    const cls = STATE_COLORS[state] || 'bg-slate-50 text-slate-500 border-slate-200';
    return safeHtml`<span class="${C.chip} ${cls}">${STATE_LABELS[state] || state}</span>`;
}

// Draw the Environments subview into `container` (#devportal-content).
async function renderEnvironments(root, pg) {
    const st = { environments: [], error: '', busy: false };

    root.innerHTML = safeHtml`<div class="${C.card}">
        <h3 class="${C.h3}">Dev Environments</h3>
        <p class="text-xs text-slate-500">One environment per git branch: the branch, its UI preview, and its test stream. Provisioning, preview and test-stream integrations are stubbed on the hub — statuses advance as each lands.</p>
    </div>
    ${canDevelop() ? safeHtml`<div class="${C.card}">
        <form data-submit="create" class="flex flex-wrap items-end gap-3">
            <div class="space-y-1"><label class="${C.label}">Name</label><input name="name" id="devp-name" class="${C.input} w-48" placeholder="my-feature" maxlength="64" required></div>
            <div class="space-y-1"><label class="${C.label}">Git branch</label><input name="branch" id="devp-branch" class="${C.input} w-56" placeholder="feat/my-feature" maxlength="200" required></div>
            <button type="submit" id="devp-create" class="${C.btn}">+ Create Environment</button>
        </form>
    </div>` : ''}
    <div class="${C.card}" id="devp-body">
        <p class="text-xs text-slate-500 animate-pulse">Loading…</p>
    </div>`;

    const body = createView({ el: 'devp-body', state: st, render: s => {
        if (s.busy) return safeHtml`<p class="text-xs text-slate-500 animate-pulse">Loading…</p>`;
        if (s.error) return safeHtml`<p class="text-xs text-red-700">Failed to load environments: ${s.error}</p>`;
        if (!s.environments.length) return safeHtml`<p class="text-xs text-slate-500 italic py-4">No environments yet${canDevelop() ? ' — create one above.' : '.'}</p>`;
        return safeHtml`<div class="overflow-x-auto"><table class="text-left w-full"><thead><tr class="bg-slate-50 border-b border-slate-200">
            <th class="${C.th}">Name</th><th class="${C.th}">Branch</th><th class="${C.th}">Status</th><th class="${C.th}">Created</th>${canDevelop() ? safeHtml`<th class="${C.th}"></th>` : ''}
        </tr></thead><tbody>
            ${s.environments.map(env => safeHtml`<tr class="border-b border-slate-100">
                <td class="${C.td} font-medium">${env.name}</td>
                <td class="${C.td} font-mono" title="${env.branch}">${env.branch}</td>
                <td class="${C.td}">${stateBadge(env.status)}</td>
                <td class="${C.td}">${env.created_at ? new Date(env.created_at * 1000).toLocaleString() : '—'}</td>
                ${canDevelop() ? safeHtml`<td class="${C.td} text-right"><button type="button" data-action="delete" data-id="${env.id}" data-name="${env.name}" title="Delete ${env.name}" class="${C.btnDanger}">Delete</button></td>` : ''}
            </tr>`)}</tbody></table></div>`;
    } });

    delegate(root, {
        // Create: POST the name + branch, then redraw from the hub's reply.
        async create(el, ev) {
            if (st.busy || !pg.alive()) return;
            const name = String(new FormData(el).get('name') || '').trim();
            const branch = String(new FormData(el).get('branch') || '').trim();
            st.busy = true;
            body.refresh();
            try {
                await api('/api/environments', 'POST', { name, branch });
                const j = await api('/api/environments');
                if (!pg.alive()) return;   // navigated away mid-create: drop the reply
                st.environments = j.environments || [];
                st.error = '';
                if (typeof showToast === 'function') showToast(`Environment ${name} created`, 'success');
            } catch (e) {
                if (pg.alive()) {
                    st.error = e.message;
                    if (typeof showToast === 'function') showToast(`Failed to create: ${e.message}`, 'error');
                }
            }
            if (!pg.alive()) return;
            st.busy = false;
            body.refresh();
        },
        // Delete: confirm, then DELETE the row's id (Developer Only server-side).
        async delete(el) {
            if (st.busy || !pg.alive()) return;
            const name = el.getAttribute('data-name') || el.getAttribute('data-id');
            if (typeof confirm === 'function' && !confirm(`Delete environment ${name}? This cannot be undone.`)) return;
            st.busy = true;
            body.refresh();
            try {
                await api('/api/environments/' + encodeURIComponent(el.getAttribute('data-id')), 'DELETE');
                const j = await api('/api/environments');
                if (!pg.alive()) return;   // navigated away mid-delete: drop the reply
                st.environments = j.environments || [];
                st.error = '';
                if (typeof showToast === 'function') showToast(`Environment ${name} deleted`, 'success');
            } catch (e) {
                if (pg.alive()) {
                    st.error = e.message;
                    if (typeof showToast === 'function') showToast(`Failed to delete: ${e.message}`, 'error');
                }
            }
            if (!pg.alive()) return;
            st.busy = false;
            body.refresh();
        },
    });

    // Load the list; a failure surfaces as text in the card, never a throw.
    try {
        const j = await api('/api/environments');
        if (!pg.alive()) return;
        st.environments = j.environments || [];
    } catch (e) {
        if (!pg.alive()) return;
        st.error = e.message;
    }
    body.refresh();
}

const SUBVIEWS = {
    'Environments': renderEnvironments,
};

// Draw one Developer Portal subview into `container` (#devportal-content);
// unknown subview -> Environments.
function renderDevPortal(container, subMenu) {
    if (!container) return;
    const subview = SUBVIEWS[subMenu] ? subMenu : 'Environments';
    const pg = newPage();
    container.innerHTML = '';
    SUBVIEWS[subview](container, pg).catch(e => console.error('dev-portal: ' + subview + ' failed', e));
}

lmViews.devPortal = renderDevPortal;