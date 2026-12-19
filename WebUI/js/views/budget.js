// Budget page (left nav "Budget", shown when user has the "budget" right and
// module_enabled === true). An ES module: classic code opens it through lmViews.budget
// from VIEW_LOADERS / initView in main.js; nothing here is a window global.
// Subviews (VIEW_SUBMENUS.budget):
//   requests    — List requests via GET /api/budget/requests, filter by state/FY,
//                 Create Request modal (POST /api/budget/requests with optional
//                 catalog_item_id auto-cost), attachments list/upload/download/delete
//                 (GET/POST/DELETE /api/budget/requests/{id}/attachments), and
//                 workflow buttons (Approve/Reject/Order/Receive/Close) with
//                 budget_admin-only buttons hidden from non-budget_admin users.
//   catalog     — GET /api/budget/catalog, budget_admin-only Add/Edit/Delete
//                 (POST/PUT/DELETE /api/budget/catalog).
//   stock       — GET /api/budget/stock, GET /api/budget/stock/overdue,
//                 budget_admin-only Correct Stock (POST /api/budget/stock/correct)
//                 & Confirm-All (POST /api/budget/stock/confirm-all).
//   spend       — GET /api/budget/spend-summary, GET /api/budget/budgets,
//                 POST /api/budget/budgets (budget_admin), CSV Export
//                 (GET /api/budget/export/{kind}) & CSV Import
//                 (POST /api/budget/import/{kind}). NO over-budget warnings
//                 or blocking thresholds.
//   apoc        — budget_admin-only view calling GET /api/budget/apoc-tracker
//                 and rendering clickable apoc_url links.
//   messages    — GET /api/budget/messages, POST /api/budget/messages/{id}/read,
//                 POST /api/budget/nags/check-login on load, plus budget_admin-only
//                 Email Templates editor (GET /api/budget/email-templates,
//                 PUT /api/budget/email-templates/{key}).
// Every route is tenant-scoped (_tenantQS). All user strings escaped via
// safeHtml/escHtml.
import { safeHtml, rawHtml } from '../core/safe-html.js';
import { createView, delegate } from '../core/view.js';

const STATE_ORDER = ['submitted', 'approved', 'rejected', 'ordered', 'received', 'closed'];
const STATE_LABELS = {
    submitted: 'Submitted', approved: 'Approved', rejected: 'Rejected',
    ordered: 'Ordered', received: 'Received', closed: 'Closed', cancelled: 'Cancelled',
};
const STATE_COLORS = {
    submitted: 'bg-blue-50 text-blue-700 border-blue-200',
    approved: 'bg-green-50 text-green-700 border-green-200',
    rejected: 'bg-red-50 text-red-700 border-red-200',
    ordered: 'bg-amber-50 text-amber-700 border-amber-200',
    received: 'bg-indigo-50 text-indigo-700 border-indigo-200',
    closed: 'bg-slate-50 text-slate-600 border-slate-200',
    cancelled: 'bg-gray-50 text-gray-500 border-gray-200',
};

const C = {
    card: 'hpe-card rounded-lg p-5 shadow-sm space-y-3',
    h3: 'text-sm font-bold text-slate-500',
    input: 'bg-white border border-slate-300 rounded-md px-3 py-1.5 text-sm outline-none focus:ring-2 focus:ring-green-500 text-slate-800 disabled:bg-slate-50 disabled:text-slate-500',
    label: 'text-xs text-slate-500 font-bold',
    btn: 'bg-primary hover:bg-primary-hover text-white px-4 py-2 rounded-full text-sm font-bold disabled:opacity-50 disabled:cursor-not-allowed',
    btnSec: 'bg-slate-100 hover:bg-slate-200 text-slate-700 px-4 py-2 rounded-full text-sm font-medium border border-slate-200 disabled:opacity-50 disabled:cursor-not-allowed',
    btnDanger: 'bg-red-50 hover:bg-red-100 text-red-700 px-4 py-2 rounded-full text-sm font-medium border border-red-200 disabled:opacity-50',
    chip: 'px-3 py-1 rounded-full text-xs border',
    th: 'px-3 py-2 text-left text-xs font-medium text-slate-500 whitespace-nowrap',
    td: 'px-3 py-2 text-xs text-slate-700 whitespace-nowrap',
    pre: 'text-xs font-mono bg-slate-50 border border-slate-200 rounded p-3 overflow-auto max-h-96 whitespace-pre',
};

let _seq = 0;
let _poll = null;

function stopPoll() {
    if (_poll !== null) { pollManager.unregister(_poll); _poll = null; }
}

function startPoll(pg, fn, ms) {
    stopPoll();
    const id = pollManager.register(() => {
        if (!pg.alive()) { if (_poll === id) stopPoll(); else pollManager.unregister(id); return; }
        fn();
    }, ms);
    _poll = id;
}

function newPage(tab) {
    const token = ++_seq;
    stopPoll();
    return { tab, alive: () => token === _seq && currentView === 'budget' && currentSubView === tab };
}

function canWrite() {
    return isAdmin() || isBudgetAdmin();
}

function isBudgetAdmin() {
    const sess = window.__session || {};
    const user = sess.get('user', {});
    const perms = user.get('permissions', {});
    return perms.get('admin') || perms.get('budget_admin') || user.get('role') === 'budget_admin';
}

async function api(path, method = 'GET', body = undefined, background = false) {
    const init = { method, headers: { 'Content-Type': 'application/json' } };
    if (body !== undefined) init.body = JSON.stringify(body);
    if (background) init._background = true;
    const r = await fetch(path + _tenantQS(path.includes('?') ? '&' : '?'), init);
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
        const d = j && j.detail;
        throw new Error((typeof d === 'string' ? d : d ? JSON.stringify(d) : '') || `${r.status} ${r.statusText}`);
    }
    return j || {};
}

function fmtTime(ts) {
    if (ts === null || ts === undefined || ts === '') return '—';
    const t = typeof ts === 'number' ? ts : Date.parse(ts) / 1000;
    return new Date(t * 1000).toLocaleString();
}

function ago(ts) {
    const t = typeof ts === 'number' ? ts : Date.parse(ts) / 1000;
    if (t === null || t === undefined) return safeHtml`<span class="text-slate-500">never</span>`;
    const s = Math.max(0, Math.floor(Date.now() / 1000 - t));
    const age = s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m` : s < 86400 ? `${Math.floor(s / 3600)}h` : `${Math.floor(s / 86400)}d`;
    return safeHtml`<span title="${fmtTime(ts)}">${age} ago</span>`;
}

function stateBadge(state) {
    const cls = STATE_COLORS[state] || 'bg-slate-50 text-slate-500 border-slate-200';
    return safeHtml`<span class="px-2 py-0.5 rounded text-xs font-bold border ${cls}">${STATE_LABELS[state] || state}</span>`;
}

function head(title, tip) {
    return safeHtml`<div class="flex items-center justify-between gap-3">
        <h3 class="${C.h3}">${title} ${tip ? safeHtml` <span class="cursor-help font-normal text-slate-500" title="${tip}">ⓘ</span>` : ''}</h3>
    </div>`;
}

function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => showToast('Copied to the clipboard', 'success'),
            () => showToast('Could not copy: the browser blocked clipboard access', 'error'));
    } else {
        showToast('Could not copy: no clipboard access in this browser', 'error');
    }
}

function formatCurrency(amount) {
    if (amount === null || amount === undefined || amount === '') return '—';
    return new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }).format(Number(amount));
}

// ── Requests ───────────────────────────────────────────────────────────────────

async function renderRequests(root, pg) {
    const st = {
        requests: [],
        filter: { state: '', fy: '', q: '', requester: '' },
        names: [],
        busy: false,
        error: '',
        showCreateModal: false,
        createForm: { description: '', quantity: 1, site: '', cost: '', catalog_item_id: '' },
    };

    root.innerHTML = safeHtml`<div class="${C.card}">
        ${head('Purchase Requests', 'Submit, track, and approve purchase requests. Budget tracking is for reporting only—there are no over-budget warnings or blocking thresholds.')}
        <form data-submit="apply" class="space-y-3">
            <div class="flex flex-wrap items-center gap-3">
                <div class="space-y-1"><label class="${C.label}">State</label><select name="state" id="budget-req-state" class="${C.input}"><option value="">All</option>${STATE_ORDER.filter(s => s !== 'cancelled').map(s => safeHtml`<option value="${s}">${STATE_LABELS[s]}</option>`)}</select></div>
                <div class="space-y-1"><label class="${C.label}">Fiscal Year</label><input name="fy" id="budget-req-fy" class="${C.input} w-28" placeholder="FY2027"></div>
                <div class="space-y-1"><label class="${C.label}">Quarter</label><select name="q" id="budget-req-q" class="${C.input}"><option value="">All</option><option value="Q1">Q1</option><option value="Q2">Q2</option><option value="Q3">Q3</option><option value="Q4">Q4</option></select></div>
                <div class="space-y-1 flex-1 min-w-[12rem]"><label class="${C.label}">Requester</label><input name="requester" id="budget-req-requester" class="${C.input} w-full" placeholder="username"></div>
                <button type="submit" class="${C.btn} ml-auto">Apply</button>
                <button type="button" id="budget-create-btn" class="${C.btn}" title="Create a new purchase request">+ New Request</button>
            </div>
        </form>
    </div>
    <div class="${C.card}" id="budget-req-body">
        <p class="text-xs text-slate-500 animate-pulse">Loading…</p>
    </div>`;

    const body = createView({ el: 'budget-req-body', state: st, render: s => {
        if (s.busy) return safeHtml`<p class="text-xs text-slate-500 animate-pulse">Loading…</p>`;
        if (s.error) return safeHtml`<p class="text-xs text-red-700">Failed to load requests: ${s.error}</p>`;
        if (!s.requests.length) return safeHtml`<p class="text-xs text-slate-500 italic py-4">No purchase requests found.</p>`;
        return safeHtml`<div class="overflow-x-auto"><table class="text-left w-full"><thead><tr class="bg-slate-50 border-b border-slate-200">
            <th class="${C.th}">ID</th><th class="${C.th}">State</th><th class="${C.th}">Description</th><th class="${C.th}">Qty</th>
            <th class="${C.th}">Site</th><th class="${C.th}">Cost</th><th class="${C.th}">Fiscal Year</th><th class="${C.th}">Requester</th>
            <th class="${C.th}">Actions</th></tr></thead><tbody>${s.requests.map(r => safeHtml`<tr class="border-b border-slate-100 hover:bg-slate-50">
                <td class="${C.td} font-mono">${r.id}</td>
                <td class="${C.td}">${stateBadge(r.state)}</td>
                <td class="${C.td}">${r.description || '—'}</td>
                <td class="${C.td}">${r.quantity || 0}</td>
                <td class="${C.td}">${r.site || '—'}</td>
                <td class="${C.td}">${formatCurrency(r.cost)}</td>
                <td class="${C.td}">${r.fiscal_year_tag || '—'}</td>
                <td class="${C.td}">${r.requester_name || r.requester_user_id || '—'}</td>
                <td class="${C.td}"><span class="flex gap-2">${actionButtons(r, s.names.includes(r.requester_user_id))}</span></td>
            </tr>`)}</tbody></table></div>`;
    } });

    const statePicker = createView({ el: 'budget-req-state', state: st, render: s => {
        const opts = [`<option value="">All</option>`];
        STATE_ORDER.filter(s => s !== 'cancelled').forEach(s => {
            opts.push(`<option value="${s}" ${s === s.filter.state ? 'selected' : ''}>${STATE_LABELS[s]}</option>`);
        });
        return safeHtml`<select name="state" id="budget-req-state" class="${C.input}">${opts.join('')}</select>`;
    }});

    const fyInput = createView({ el: 'budget-req-fy', state: st, render: s => safeHtml`<input name="fy" id="budget-req-fy" class="${C.input} w-28" placeholder="FY2027" value="${s.filter.fy || ''}">`});
    const qPicker = createView({ el: 'budget-req-q', state: st, render: s => {
        const opts = ['<option value="">All</option>', '<option value="Q1">Q1</option>', '<option value="Q2">Q2</option>', '<option value="Q3">Q3</option>', '<option value="Q4">Q4</option>'];
        return safeHtml`<select name="q" id="budget-req-q" class="${C.input}">${opts[s.filter.q ? 'indexOf' : 'lastIndexOf'](s.filter.q + 'Q' + (s.filter.q ? '' : '1')) >= 0 ? opts.filter(o => o.includes(s.filter.q))[0] : opts[0]}</select>`;
    }});
    qPicker.refresh = () => qPicker.setState({ filter: { ...st.filter, q: st.filter.q } });

    const reqInput = createView({ el: 'budget-req-requester', state: st, render: s => safeHtml`<input name="requester" id="budget-req-requester" class="${C.input} w-full" placeholder="username" value="${s.filter.requester || ''}">`});

    delegate(root, {
        apply(form) {
            const f = new FormData(form);
            st.filter = {
                state: f.get('state') || '',
                fy: f.get('fy') || '',
                q: f.get('q') || '',
                requester: f.get('requester') || '',
            };
            body.refresh();
            loadRequests();
        },
        async create() {
            st.showCreateModal = true;
            body.refresh();
        },
    });

    function actionButtons(r, isRequester) {
        const admin = canWrite();
        const buttons = [];

        if (r.state === 'submitted' && (admin || r.requester_user_id === window.__session?.user?.user_id)) {
            buttons.push(`<button type="button" data-action="approve" data-id="${r.id}" class="text-xs text-green-700 hover:underline" title="Approve">Approve</button>`);
        }
        if (r.state === 'submitted' && admin) {
            buttons.push(`<button type="button" data-action="reject" data-id="${r.id}" class="text-xs text-red-700 hover:underline" title="Reject">Reject</button>`);
        }
        if (r.state === 'approved' && admin) {
            buttons.push(`<button type="button" data-action="order" data-id="${r.id}" class="text-xs text-amber-700 hover:underline" title="Order">Order</button>`);
        }
        if (r.state === 'ordered' && admin) {
            buttons.push(`<button type="button" data-action="receive" data-id="${r.id}" class="text-xs text-indigo-700 hover:underline" title="Receive">Receive</button>`);
        }
        if (r.state === 'received' && admin) {
            buttons.push(`<button type="button" data-action="close" data-id="${r.id}" class="text-xs text-slate-700 hover:underline" title="Close">Close</button>`);
        }
        if (r.state === 'submitted' && r.requester_user_id === window.__session?.user?.user_id) {
            buttons.push(`<button type="button" data-action="cancel" data-id="${r.id}" class="text-xs text-gray-700 hover:underline" title="Cancel">Cancel</button>`);
        }
        if (admin) {
            buttons.push(`<button type="button" data-action="view" data-id="${r.id}" class="text-xs text-primary-text hover:underline" title="View Details">View</button>`);
        }

        return safeHtml`<div class="flex gap-2">${buttons.join('')}</div>`;
    }

    async function loadRequests() {
        st.busy = true;
        st.error = '';
        body.refresh();
        try {
            const params = new URLSearchParams();
            if (st.filter.state) params.append('state', st.filter.state);
            if (st.filter.fy) params.append('fy', st.filter.fy);
            if (st.filter.q) params.append('q', st.filter.q);
            if (st.filter.requester) params.append('requester', st.filter.requester);
            const url = '/api/budget/requests?' + params.toString();
            const j = await api(url);
            if (!pg.alive()) return;
            st.requests = j.requests || [];
            st.names = [...new Set(st.requests.map(r => r.requester_user_id).filter(Boolean))];
            st.busy = false;
            body.refresh();
        } catch (e) {
            if (pg.alive()) {
                st.error = e.message;
                st.busy = false;
                body.refresh();
            }
        }
    }

    async function handleAction(action, requestId) {
        try {
            switch (action) {
                case 'approve':
                    const apoc = prompt('Enter APOC number:');
                    if (!apoc) return;
                    await api(`/api/budget/requests/${requestId}/approve`, 'POST', { apoc_number: apoc });
                    break;
                case 'reject':
                    const reason = prompt('Enter rejection reason:');
                    if (!reason) return;
                    await api(`/api/budget/requests/${requestId}/reject`, 'POST', { reason });
                    break;
                case 'order':
                    await api(`/api/budget/requests/${requestId}/order`, 'POST', {});
                    break;
                case 'receive':
                    const location = prompt('Enter receipt location (NetBox location ID):');
                    if (!location) return;
                    await api(`/api/budget/requests/${requestId}/receive`, 'POST', { location });
                    break;
                case 'close':
                    await api(`/api/budget/requests/${requestId}/close`, 'POST', {});
                    break;
                case 'cancel':
                    if (!confirm('Cancel this request?')) return;
                    await api(`/api/budget/requests/${requestId}`, 'DELETE', {});
                    break;
                case 'view':
                    showRequestModal(requestId);
                    return;
                default:
                    showToast(`Unknown action: ${action}`, 'error');
                    return;
            }
            if (pg.alive()) loadRequests();
        } catch (e) {
            if (pg.alive()) showToast(`Action failed: ${e.message}`, 'error');
        }
    }

    function showRequestModal(requestId) {
        st.busy = true;
        body.refresh();
        api(`/api/budget/requests/${requestId}`).then(req => {
            if (!pg.alive()) return;
            st.busy = false;
            body.refresh();
            const modal = document.createElement('div');
            modal.className = 'fixed inset-0 bg-black/50 flex items-center justify-center z-50';
            modal.innerHTML = `<div class="bg-white rounded-lg p-6 max-w-2xl w-full max-h-[80vh] overflow-y-auto">
                <div class="flex justify-between items-center mb-4">
                    <h3 class="text-lg font-bold">Request #${requestId}</h3>
                    <button type="button" data-action="closeModal" class="text-slate-500 hover:text-slate-700">✕</button>
                </div>
                <div class="space-y-3 text-sm">
                    <div><span class="font-bold">State:</span> ${stateBadge(req.state)}</div>
                    <div><span class="font-bold">Description:</span> ${req.description || '—'}</div>
                    <div><span class="font-bold">Quantity:</span> ${req.quantity || 0}</div>
                    <div><span class="font-bold">Site:</span> ${req.site || '—'}</div>
                    <div><span class="font-bold">Cost:</span> ${formatCurrency(req.cost)}</div>
                    <div><span class="font-bold">Fiscal Year:</span> ${req.fiscal_year_tag || '—'}</div>
                    <div><span class="font-bold">Requester:</span> ${req.requester_name || req.requester_user_id || '—'}</div>
                    <div><span class="font-bold">Created:</span> ${fmtTime(req.created_at)}</div>
                    ${req.apoc_number ? safeHtml`<div><span class="font-bold">APOC:</span> ${req.apoc_number ? `<a href="${renderApocUrl(req.apoc_number)}" target="_blank" class="text-primary-text hover:underline">${req.apoc_number}</a>` : '—'}</div>` : ''}
                </div>
                ${req.attachments && req.attachments.length ? safeHtml`<div class="mt-4"><h4 class="font-bold mb-2">Attachments (${req.attachments.length})</h4><ul class="space-y-1">` + req.attachments.map(a => safeHtml`<li><a href="/api/budget/requests/${requestId}/attachments/${encodeURIComponent(a.filename)}" target="_blank" class="text-primary-text hover:underline">${a.filename}</a> (${a.size || 0} bytes)</li>`).join('') + `</ul></div>` : ''}
            </div>`;
            document.body.appendChild(modal);
            modal.querySelector('[data-action="closeModal"]')?.addEventListener('click', () => modal.remove());
            modal.addEventListener('click', e => { if (e.target === modal) modal.remove(); });
        }).catch(e => {
            if (pg.alive()) {
                st.busy = false;
                body.refresh();
                showToast(`Failed to load request: ${e.message}`, 'error');
            }
        });
    }

    function renderApocUrl(apoc) {
        const template = window.__budgetSettings?.apoc_url_template || '';
        if (!template) return apoc;
        return template.replace('{apoc}', encodeURIComponent(apoc));
    }

    delegate(root, {
        approve: handleAction.bind(null, 'approve'),
        reject: handleAction.bind(null, 'reject'),
        order: handleAction.bind(null, 'order'),
        receive: handleAction.bind(null, 'receive'),
        close: handleAction.bind(null, 'close'),
        cancel: handleAction.bind(null, 'cancel'),
        view: showRequestModal,
        create: async () => {
            st.showCreateModal = true;
            st.createForm = { description: '', quantity: 1, site: '', cost: '', catalog_item_id: '' };
            body.refresh();
        },
    });

    body.refresh();
    loadRequests();

    // Create Request Modal
    if (st.showCreateModal) {
        const modal = document.createElement('div');
        modal.className = 'fixed inset-0 bg-black/50 flex items-center justify-center z-50';
        modal.innerHTML = safeHtml`<div class="bg-white rounded-lg p-6 max-w-lg w-full">
            <h3 class="text-lg font-bold mb-4">Create New Purchase Request</h3>
            <form data-submit="submitRequest" class="space-y-3">
                <div class="space-y-1">
                    <label class="${C.label}">Description *</label>
                    <input name="description" required class="${C.input} w-full" placeholder="What are you requesting?">
                </div>
                <div class="space-y-1">
                    <label class="${C.label}">Quantity</label>
                    <input type="number" name="quantity" min="1" class="${C.input} w-24" value="1">
                </div>
                <div class="space-y-1">
                    <label class="${C.label}">Site</label>
                    <input name="site" class="${C.input} w-full" placeholder="NetBox site ID">
                </div>
                <div class="space-y-1">
                    <label class="${C.label}">Cost</label>
                    <input type="number" name="cost" step="0.01" min="0" class="${C.input} w-32" placeholder="0.00">
                </div>
                <div class="space-y-1">
                    <label class="${C.label}">Catalog Item (optional)</label>
                    <select name="catalog_item_id" id="budget-catalog-select" class="${C.input} w-full"><option value="">— Browse catalog —</option></select>
                </div>
                <div class="flex justify-end gap-2 mt-4">
                    <button type="button" data-action="cancelCreate" class="${C.btnSec}">Cancel</button>
                    <button type="submit" class="${C.btn}">Create Request</button>
                </div>
            </form>
        </div>`;
        document.body.appendChild(modal);

        modal.addEventListener('submit', async e => {
            e.preventDefault();
            const f = new FormData(e.target);
            const data = Object.fromEntries(f.entries());
            try {
                const res = await api('/api/budget/requests', 'POST', data);
                modal.remove();
                if (pg.alive()) {
                    st.showCreateModal = false;
                    body.refresh();
                    loadRequests();
                    showToast(`Request #${res.request_id} created`, 'success');
                }
            } catch (err) {
                showToast(`Failed to create request: ${err.message}`, 'error');
            }
        });

        modal.addEventListener('click', e => { if (e.target === modal) modal.remove(); });
    }

    // Load catalog for dropdown
    api('/api/budget/catalog').then(catalog => {
        if (!pg.alive()) return;
        const sel = document.getElementById('budget-catalog-select');
        if (sel) {
            const opts = catalog.items?.map(item => safeHtml`<option value="${item.item_id}">${item.name} ($${item.unit_cost || 0})</option>`) || [];
            sel.innerHTML = '<option value="">— Browse catalog —</option>' + opts.join('');
        }
    }).catch(() => {});
}

// ── Catalog ───────────────────────────────────────────────────────────────────

async function renderCatalog(root, pg) {
    const st = { items: [], error: '', showAddModal: false, addItem: { item_id: '', name: '', unit_cost: '', description: '', stock_item: true } };

    root.innerHTML = safeHtml`<div class="${C.card}">
        ${head('Parts Catalog', 'Global parts catalog shared across all tenants. budget_admin can add, edit, and delete items.')}
        <button type="button" id="budget-catalog-add-btn" class="${C.btn}" ${canWrite() ? '' : 'disabled'} title="Add a new catalog item">+ Add Item</button>
    </div>
    <div class="${C.card}" id="budget-catalog-body">
        <p class="text-xs text-slate-500 animate-pulse">Loading…</p>
    </div>`;

    const body = createView({ el: 'budget-catalog-body', state: st, render: s => {
        if (s.error) return safeHtml`<p class="text-xs text-red-700">Failed to load catalog: ${s.error}</p>`;
        if (!s.items.length) return safeHtml`<p class="text-xs text-slate-500 italic py-4">No catalog items yet.</p>`;
        return safeHtml`<div class="overflow-x-auto"><table class="text-left"><thead><tr class="bg-slate-50 border-b border-slate-200">
            <th class="${C.th}">Item ID</th><th class="${C.th}">Name</th><th class="${C.th}">Unit Cost</th><th class="${C.th}">Stock Item</th><th class="${C.th}">Actions</th></tr></thead><tbody>${s.items.map(item => safeHtml`<tr class="border-b border-slate-100 hover:bg-slate-50">
                <td class="${C.td} font-mono">${item.item_id}</td>
                <td class="${C.td}">${item.name || '—'}</td>
                <td class="${C.td}">${formatCurrency(item.unit_cost)}</td>
                <td class="${C.td}">${item.stock_item ? 'Yes' : 'No'}</td>
                <td class="${C.td}"><span class="flex gap-2">${itemActions(item, canWrite())}</span></td>
            </tr>`)}</tbody></table></div>`;
    } });

    function itemActions(item, admin) {
        const actions = [];
        if (admin) {
            actions.push(`<button type="button" data-action="edit" data-id="${item.item_id}" class="text-xs text-primary-text hover:underline" title="Edit">Edit</button>`);
            actions.push(`<button type="button" data-action="delete" data-id="${item.item_id}" class="text-xs text-red-700 hover:underline" title="Delete">Delete</button>`);
        }
        return safeHtml`<div class="flex gap-2">${actions.join('')}</div>`;
    }

    delegate(root, {
        async edit(itemId) {
            const item = st.items.find(i => i.item_id === itemId);
            if (!item) return;
            const name = prompt('Name:', item.name || '');
            if (name === null) return;
            const cost = prompt('Unit cost:', item.unit_cost || '0');
            if (cost === null) return;
            const stock = confirm('Is this a stock item?');
            if (!stock && !confirm('Delete stock item flag?')) return;
            try {
                await api(`/api/budget/catalog/${itemId}`, 'PUT', { name, unit_cost: Number(cost), stock_item: stock });
                if (pg.alive()) loadCatalog();
            } catch (e) { showToast(`Failed to update: ${e.message}`, 'error'); }
        },
        async delete(itemId) {
            if (!confirm('Delete this catalog item? This will fail if active requests reference it.')) return;
            try {
                await api(`/api/budget/catalog/${itemId}`, 'DELETE', {});
                if (pg.alive()) loadCatalog();
            } catch (e) { showToast(`Failed to delete: ${e.message}`, 'error'); }
        },
        async add() {
            st.showAddModal = true;
            st.addItem = { item_id: '', name: '', unit_cost: '', description: '', stock_item: true };
            body.refresh();
        },
    });

    async function loadCatalog() {
        st.error = '';
        try {
            const j = await api('/api/budget/catalog');
            if (!pg.alive()) return;
            st.items = j.items || [];
            body.refresh();
        } catch (e) {
            if (pg.alive()) {
                st.error = e.message;
                body.refresh();
            }
        }
    }

    body.refresh();
    loadCatalog();

    // Add Item Modal
    if (st.showAddModal) {
        const modal = document.createElement('div');
        modal.className = 'fixed inset-0 bg-black/50 flex items-center justify-center z-50';
        modal.innerHTML = safeHtml`<div class="bg-white rounded-lg p-6 max-w-lg w-full">
            <h3 class="text-lg font-bold mb-4">Add Catalog Item</h3>
            <form data-submit="submitItem" class="space-y-3">
                <div class="space-y-1">
                    <label class="${C.label}">Item ID *</label>
                    <input name="item_id" required class="${C.input} w-full" placeholder="e.g., LAPTOP-001">
                </div>
                <div class="space-y-1">
                    <label class="${C.label}">Name *</label>
                    <input name="name" required class="${C.input} w-full" placeholder="e.g., Dell Latitude 7420">
                </div>
                <div class="space-y-1">
                    <label class="${C.label}">Unit Cost</label>
                    <input type="number" name="unit_cost" step="0.01" min="0" class="${C.input} w-32" placeholder="0.00">
                </div>
                <div class="space-y-1">
                    <label class="${C.label}">Description</label>
                    <textarea name="description" rows="3" class="${C.input} w-full" placeholder="Optional description"></textarea>
                </div>
                <div class="space-y-1">
                    <label class="flex items-center gap-2">
                        <input type="checkbox" name="stock_item" checked class="w-4 h-4">
                        <span>Stock item (tracks inventory)</span>
                    </label>
                </div>
                <div class="flex justify-end gap-2 mt-4">
                    <button type="button" data-action="cancelAdd" class="${C.btnSec}">Cancel</button>
                    <button type="submit" class="${C.btn}">Add Item</button>
                </div>
            </form>
        </div>`;
        document.body.appendChild(modal);

        modal.addEventListener('submit', async e => {
            e.preventDefault();
            const f = new FormData(e.target);
            const data = Object.fromEntries(f.entries());
            data.stock_item = f.get('stock_item') === 'on';
            try {
                await api('/api/budget/catalog', 'POST', data);
                modal.remove();
                if (pg.alive()) {
                    st.showAddModal = false;
                    body.refresh();
                    loadCatalog();
                    showToast('Catalog item added', 'success');
                }
            } catch (err) {
                showToast(`Failed to add item: ${err.message}`, 'error');
            }
        });

        modal.addEventListener('click', e => { if (e.target === modal) modal.remove(); });
    }
}

// ── Stock ────────────────────────────────────────────────────────────────────

async function renderStock(root, pg) {
    const st = { stock: [], overdue: [], error: '', showCorrectModal: false, correctForm: { item_id: '', location: '', quantity: 0 } };

    root.innerHTML = safeHtml`<div class="${C.card}">
        ${head('Stock & Inventory', 'Per-site stock tracking. budget_admin can correct stock counts or confirm all items.')}
        <div class="flex gap-2">
            <button type="button" id="budget-stock-overdue-btn" class="${C.btnSec}" title="Show overdue inventory">Overdue Items</button>
            <button type="button" id="budget-stock-confirm-btn" class="${C.btn}" ${canWrite() ? '' : 'disabled'} title="Confirm all inventory">Confirm All</button>
        </div>
    </div>
    <div class="${C.card}" id="budget-stock-body">
        <p class="text-xs text-slate-500 animate-pulse">Loading…</p>
    </div>`;

    const body = createView({ el: 'budget-stock-body', state: st, render: s => {
        if (s.error) return safeHtml`<p class="text-xs text-red-700">Failed to load stock: ${s.error}</p>`;
        if (!s.stock.length && !s.overdue.length) return safeHtml`<p class="text-xs text-slate-500 italic py-4">No stock data yet.</p>`;
        const items = s.overdue.length ? s.overdue : s.stock;
        return safeHtml`<div class="overflow-x-auto"><table class="text-left"><thead><tr class="bg-slate-50 border-b border-slate-200">
            <th class="${C.th}">Item ID</th><th class="${C.th}">Location</th><th class="${C.th}">Current Stock</th><th class="${C.th}">Status</th><th class="${C.th}">Actions</th></tr></thead><tbody>${items.map(item => safeHtml`<tr class="border-b border-slate-100 hover:bg-slate-50 ${s.overdue.length && s.overdue.includes(item.item_id + '::' + item.location) ? 'bg-amber-50' : ''}">
                <td class="${C.td} font-mono">${item.item_id}</td>
                <td class="${C.td}">${item.location || '—'}</td>
                <td class="${C.td}">${item.quantity || 0}</td>
                <td class="${C.td}">${s.overdue.length && s.overdue.includes(item.item_id + '::' + item.location) ? '<span class="text-amber-700">Overdue</span>' : '<span class="text-green-700">In stock</span>'}</td>
                <td class="${C.td}"><span class="flex gap-2">${stockActions(item, canWrite())}</span></td>
            </tr>`)}</tbody></table></div>`;
    } });

    function stockActions(item, admin) {
        if (!admin) return safeHtml`<div></div>`;
        return safeHtml`<div class="flex gap-2"><button type="button" data-action="correct" data-id="${item.item_id}::${item.location}" class="text-xs text-primary-text hover:underline" title="Correct stock">Correct</button></div>`;
    }

    delegate(root, {
        async correct(key) {
            const [itemId, location] = key.split('::');
            const qty = prompt(`Correct stock for ${itemId} at ${location} (current: ${st.stock.find(s => s.item_id + '::' + s.location === key)?.quantity || 0}):`, '0');
            if (qty === null) return;
            try {
                await api('/api/budget/stock/correct', 'POST', { item_id: itemId, location, quantity: Number(qty) });
                if (pg.alive()) loadStock();
            } catch (e) { showToast(`Failed to correct: ${e.message}`, 'error'); }
        },
        async overdue() {
            st.overdue = [];
            st.stock = [];
            body.refresh();
            try {
                const j = await api('/api/budget/stock/overdue');
                if (pg.alive()) {
                    st.overdue = j.overdue || [];
                    body.refresh();
                }
            } catch (e) { if (pg.alive()) showToast(`Failed to load overdue: ${e.message}`, 'error'); }
        },
        async confirmAll() {
            if (!confirm('Confirm all inventory items?')) return;
            try {
                await api('/api/budget/stock/confirm-all', 'POST', {});
                if (pg.alive()) {
                    showToast('Inventory confirmed', 'success');
                    loadStock();
                }
            } catch (e) { showToast(`Failed to confirm: ${e.message}`, 'error'); }
        },
    });

    async function loadStock() {
        st.error = '';
        st.stock = [];
        st.overdue = [];
        try {
            const j = await api('/api/budget/stock');
            if (!pg.alive()) return;
            st.stock = j.stock || [];
            body.refresh();
        } catch (e) {
            if (pg.alive()) {
                st.error = e.message;
                body.refresh();
            }
        }
    }

    body.refresh();
    loadStock();
}

// ── Spend ─────────────────────────────────────────────────────────────────────

async function renderSpend(root, pg) {
    const st = { spendSummary: null, budgets: [], error: '', exportKind: '', showImportModal: false };

    root.innerHTML = safeHtml`<div class="${C.card} space-y-4">
        ${head('Spend & Budget Tracking', 'Spend reporting by fiscal year, quarter, and tenant. Budget tracking is for reporting only—there are no over-budget warnings or blocking thresholds.')}
        <div class="flex gap-2">
            <select id="budget-export-kind" class="${C.input}" title="Export data as CSV"><option value="">— Export —</option><option value="spend">Spend</option><option value="stock">Stock</option><option value="catalog">Catalog</option><option value="requests">Requests</option></select>
            <button type="button" id="budget-export-btn" class="${C.btnSec}" title="Download CSV">Export CSV</button>
            <button type="button" id="budget-import-btn" class="${C.btnSec}" ${canWrite() ? '' : 'disabled'} title="Upload CSV">Import CSV</button>
        </div>
    </div>
    <div class="${C.card}" id="budget-spend-body">
        <p class="text-xs text-slate-500 animate-pulse">Loading…</p>
    </div>`;

    const body = createView({ el: 'budget-spend-body', state: st, render: s => {
        if (s.error) return safeHtml`<p class="text-xs text-red-700">Failed to load: ${s.error}</p>`;
        if (!s.spendSummary && !s.budgets.length) return safeHtml`<p class="text-xs text-slate-500 italic py-4">No spend data yet.</p>`;
        return safeHtml`<div class="space-y-4">
            ${s.spendSummary ? safeHtml`<div class="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div class="bg-slate-50 rounded-lg p-4"><div class="text-xs text-slate-500">Total Spend</div><div class="text-xl font-bold">${formatCurrency(s.spendSummary.total_spend)}</div></div>
                <div class="bg-slate-50 rounded-lg p-4"><div class="text-xs text-slate-500">Approved</div><div class="text-xl font-bold">${formatCurrency(s.spendSummary.approved_spend)}</div></div>
                <div class="bg-slate-50 rounded-lg p-4"><div class="text-xs text-slate-500">Ordered</div><div class="text-xl font-bold">${formatCurrency(s.spendSummary.ordered_spend)}</div></div>
                <div class="bg-slate-50 rounded-lg p-4"><div class="text-xs text-slate-500">Received</div><div class="text-xl font-bold">${formatCurrency(s.spendSummary.received_spend)}</div></div>
            </div>` : ''}
            ${s.budgets.length ? safeHtml`<div class="overflow-x-auto"><table class="text-left"><thead><tr class="bg-slate-50 border-b border-slate-200">
                <th class="${C.th}">Fiscal Year</th><th class="${C.th}">Quarter</th><th class="${C.th}">Tenant</th><th class="${C.th}">Spend</th></tr></thead><tbody>${s.budgets.map(b => safeHtml`<tr class="border-b border-slate-100 hover:bg-slate-50">
                    <td class="${C.td}">${b.fiscal_year || '—'}</td>
                    <td class="${C.td}">${b.quarter || '—'}</td>
                    <td class="${C.td}">${b.tenant || '—'}</td>
                    <td class="${C.td}">${formatCurrency(b.spend)}</td>
                </tr>`)}</tbody></table></div>` : ''}
        </div>`;
    } });

    delegate(root, {
        async export() {
            const kind = document.getElementById('budget-export-kind').value;
            if (!kind) { showToast('Select an export type', 'error'); return; }
            try {
                const res = await fetch(`/api/budget/export/${kind}?_t=${Date.now()}`, { credentials: 'same-origin' });
                if (!res.ok) throw new Error(`Export failed: ${res.status}`);
                const blob = await res.blob();
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `budget-${kind}-${new Date().toISOString().slice(0, 10)}.csv`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);
                showToast(`Exported ${kind} to CSV`, 'success');
            } catch (e) { showToast(`Export failed: ${e.message}`, 'error'); }
        },
        async import() {
            st.showImportModal = true;
            body.refresh();
        },
    });

    async function loadData() {
        st.error = '';
        try {
            const [summary, budgets] = await Promise.all([
                api('/api/budget/spend-summary').catch(() => ({})),
                api('/api/budget/budgets').catch(() => ({ budgets: [] })),
            ]);
            if (!pg.alive()) return;
            st.spendSummary = summary;
            st.budgets = budgets.budgets || [];
            body.refresh();
        } catch (e) {
            if (pg.alive()) {
                st.error = e.message;
                body.refresh();
            }
        }
    }

    body.refresh();
    loadData();

    // Import Modal
    if (st.showImportModal) {
        const modal = document.createElement('div');
        modal.className = 'fixed inset-0 bg-black/50 flex items-center justify-center z-50';
        modal.innerHTML = safeHtml`<div class="bg-white rounded-lg p-6 max-w-lg w-full">
            <h3 class="text-lg font-bold mb-4">Import CSV</h3>
            <p class="text-xs text-slate-500 mb-4">Upload a CSV file to import ${document.getElementById('budget-export-kind').value} data. This is an all-or-nothing operation—either all rows import successfully or none do.</p>
            <form data-submit="submitImport" class="space-y-3">
                <div class="space-y-1">
                    <label class="${C.label}">CSV File</label>
                    <input type="file" name="csv_file" accept=".csv" required class="${C.input} w-full">
                </div>
                <div class="flex justify-end gap-2 mt-4">
                    <button type="button" data-action="cancelImport" class="${C.btnSec}">Cancel</button>
                    <button type="submit" class="${C.btn}">Import</button>
                </div>
            </form>
        </div>`;
        document.body.appendChild(modal);

        modal.addEventListener('submit', async e => {
            e.preventDefault();
            const f = new FormData(e.target);
            const kind = document.getElementById('budget-export-kind').value;
            if (!kind) { showToast('Select an import type', 'error'); return; }
            try {
                const res = await fetch(`/api/budget/import/${kind}`, {
                    method: 'POST',
                    body: f,
                });
                const j = await res.json();
                modal.remove();
                if (pg.alive()) {
                    st.showImportModal = false;
                    body.refresh();
                    loadData();
                    if (res.ok) {
                        showToast(`Imported ${j.imported || 0} rows`, 'success');
                    } else {
                        showToast(`Import failed: ${j.detail || res.statusText}`, 'error');
                    }
                }
            } catch (err) {
                showToast(`Import failed: ${err.message}`, 'error');
            }
        });

        modal.addEventListener('click', e => { if (e.target === modal) modal.remove(); });
    }
}

// ── APOC Tracker ─────────────────────────────────────────────────────────────

async function renderApoc(root, pg) {
    const st = { apocs: [], error: '' };

    root.innerHTML = safeHtml`<div class="${C.card}">
        ${head('APOC Tracker', 'budget_admin-only view of all approved requests with APOC deep-links.')}
    </div>
    <div class="${C.card}" id="budget-apoc-body">
        <p class="text-xs text-slate-500 animate-pulse">Loading…</p>
    </div>`;

    const body = createView({ el: 'budget-apoc-body', state: st, render: s => {
        if (s.error) return safeHtml`<p class="text-xs text-red-700">Failed to load APOC tracker: ${s.error}</p>`;
        if (!s.apocs.length) return safeHtml`<p class="text-xs text-slate-500 italic py-4">No APOC tracker data yet.</p>`;
        return safeHtml`<div class="overflow-x-auto"><table class="text-left"><thead><tr class="bg-slate-50 border-b border-slate-200">
            <th class="${C.th}">Request ID</th><th class="${C.th}">APOC</th><th class="${C.th}">Description</th><th class="${C.th}">Cost</th><th class="${C.th}">Tenant</th><th class="${C.th}">Link</th></tr></thead><tbody>${s.apocs.map(a => safeHtml`<tr class="border-b border-slate-100 hover:bg-slate-50">
                <td class="${C.td} font-mono">${a.request_id}</td>
                <td class="${C.td}">${a.apoc_number || '—'}</td>
                <td class="${C.td}">${a.description || '—'}</td>
                <td class="${C.td}">${formatCurrency(a.cost)}</td>
                <td class="${C.td}">${a.tenant || '—'}</td>
                <td class="${C.td}">${a.apoc_url ? safeHtml`<a href="${a.apoc_url}" target="_blank" class="text-primary-text hover:underline" title="Open APOC">↗</a>` : '—'}</td>
            </tr>`)}</tbody></table></div>`;
    } });

    delegate(root, {
        async refresh() {
            st.error = '';
            st.apocs = [];
            body.refresh();
            try {
                const j = await api('/api/budget/apoc-tracker');
                if (!pg.alive()) return;
                st.apocs = j.apocs || [];
                body.refresh();
            } catch (e) {
                if (pg.alive()) {
                    st.error = e.message;
                    body.refresh();
                }
            }
        },
    });

    body.refresh();
    try {
        const j = await api('/api/budget/apoc-tracker');
        if (!pg.alive()) return;
        st.apocs = j.apocs || [];
        body.refresh();
    } catch (e) {
        if (pg.alive()) {
            st.error = e.message;
            body.refresh();
        }
    }
}

// ── Messages & Email Templates ───────────────────────────────────────────────

async function renderMessages(root, pg) {
    const st = { messages: [], error: '', showTemplateModal: false, templateKey: '', templateContent: '' };

    root.innerHTML = safeHtml`<div class="${C.card}">
        ${head('Messages & Notifications', 'In-app notifications for budget events. budget_admin can edit email templates.')}
        <button type="button" id="budget-check-login-btn" class="${C.btnSec}" title="Check for pending notifications">Check Notifications</button>
    </div>
    <div class="${C.card}" id="budget-msg-body">
        <p class="text-xs text-slate-500 animate-pulse">Loading…</p>
    </div>`;

    const body = createView({ el: 'budget-msg-body', state: st, render: s => {
        if (s.error) return safeHtml`<p class="text-xs text-red-700">Failed to load messages: ${s.error}</p>`;
        if (!s.messages.length) return safeHtml`<p class="text-xs text-slate-500 italic py-4">No messages yet.</p>`;
        return safeHtml`<div class="space-y-3">${s.messages.map(m => safeHtml`<div class="border border-slate-200 rounded-lg p-3">
            <div class="flex items-start gap-2">
                <div class="flex-1">
                    <div class="text-sm font-bold">${m.subject || '(no subject)'}</div>
                    <div class="text-xs text-slate-500">${fmtTime(m.created_at)}</div>
                </div>
                <div class="flex gap-2">${m.read ? '' : safeHtml`<button type="button" data-action="read" data-id="${m.message_id}" class="text-xs text-primary-text hover:underline" title="Mark as read">Mark Read</button>`}${canWrite() ? safeHtml`<button type="button" data-action="delete" data-id="${m.message_id}" class="text-xs text-red-700 hover:underline" title="Delete">Delete</button>` : ''}</div>
            </div>
            <div class="text-xs text-slate-600 mt-2">${m.body || ''}</div>
        </div>`)}</div>`;
    } });

    delegate(root, {
        async checkLogin() {
            try {
                await api('/api/budget/nags/check-login', 'POST', {});
                if (pg.alive()) loadMessages();
            } catch (e) { if (pg.alive()) showToast(`Check failed: ${e.message}`, 'error'); }
        },
        async read(msgId) {
            try {
                await api(`/api/budget/messages/${msgId}/read`, 'POST', {});
                if (pg.alive()) loadMessages();
            } catch (e) { if (pg.alive()) showToast(`Failed to mark read: ${e.message}`, 'error'); }
        },
        async delete(msgId) {
            if (!confirm('Delete this message?')) return;
            try {
                await fetch(`/api/budget/messages/${msgId}`, { method: 'DELETE' });
                if (pg.alive()) loadMessages();
            } catch (e) { if (pg.alive()) showToast(`Failed to delete: ${e.message}`, 'error'); }
        },
        async editTemplate() {
            const key = prompt('Template key (e.g., new_request):');
            if (!key) return;
            const content = prompt('Template content:', st.templateContent || '');
            if (content === null) return;
            try {
                await api(`/api/budget/email-templates/${key}`, 'PUT', { content });
                if (pg.alive()) {
                    showToast('Template updated', 'success');
                    loadTemplates();
                }
            } catch (e) { if (pg.alive()) showToast(`Failed to update: ${e.message}`, 'error'); }
        },
    });

    async function loadMessages() {
        st.error = '';
        try {
            const j = await api('/api/budget/messages');
            if (!pg.alive()) return;
            st.messages = j.messages || [];
            body.refresh();
        } catch (e) {
            if (pg.alive()) {
                st.error = e.message;
                body.refresh();
            }
        }
    }

    async function loadTemplates() {
        try {
            const j = await api('/api/budget/email-templates');
            if (!pg.alive()) return;
            st.templateKey = Object.keys(j.templates || {})[0] || '';
            st.templateContent = (j.templates || {})[st.templateKey]?.content || '';
        } catch (e) {}
    }

    body.refresh();
    loadMessages();

    // Load templates on module load
    if (canWrite()) {
        loadTemplates();
    }
}

// ── entry point ──────────────────────────────────────────────────────────────

const SUBVIEWS = {
    'requests': renderRequests,
    'catalog': renderCatalog,
    'stock': renderStock,
    'spend': renderSpend,
    'apoc': renderApoc,
    'messages': renderMessages,
};

// Draw one Budget subview into `container` (#budget-content); unknown subview -> requests.
function renderBudget(container, subMenu) {
    if (!container) return;
    const subview = SUBVIEWS[subMenu] ? subMenu : 'requests';
    const pg = newPage(subview);
    container.innerHTML = '';
    SUBVIEWS[subview](container, pg).catch(e => console.error('budget: ' + subview + ' failed', e));
}

lmViews.budget = renderBudget;
