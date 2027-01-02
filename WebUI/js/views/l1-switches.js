// Simulations → L1 Switches: the Virtual Switch Board (VSB) view for the
// tenant's L1 switches — connect/disconnect 2+ switch ports (SVLANs starting
// at 1, an optional tap port, OOBM management, no ISL) and show
// `show virtual-switchboard` status. The hub relays everything to the tenant's
// nw spoke: GET /sim/api/{tenant}/vsb/status, POST /sim/api/{tenant}/vsb/
// connect, POST /sim/api/{tenant}/vsb/disconnect (the gate itself is read
// from GET /sim/api/{tenant}/l1-config). Opened by loadCSData through
// lmViews.l1switches(container). The submenu is exposed only while the
// tenant's "Configure L1 Switches" gate is on (main.js _refreshCsL1Flag) and
// every route 403s when it is off, so a stale page re-checks the gate below
// and shows a pointer card instead of acting on the VSB.
import { safeHtml } from '../core/safe-html.js';
import { delegate } from '../core/view.js';

// Per-visit state: the selected switch id ('' = the tenant's default L1
// switch), the last status payload, and whether an action is in flight. It
// survives re-renders within one visit so a Connect does not lose the form.
const _l1 = { switchId: '', status: null, busy: false };

// Fetch a JSON endpoint, surfacing the server's detail on failure. The thrown
// error carries .status so callers can branch on 403 (the gate turned off).
async function _l1Json(path, opts = {}) {
    const r = await fetch(path, { credentials: 'same-origin', ...opts });
    if (r.ok) return r.json();
    const body = await r.json().catch(() => ({}));
    const err = new Error((body && (body.detail || body.message)) || `${r.status} ${r.statusText}`);
    err.status = r.status;
    throw err;
}

// Stale-render guard: true when the user has navigated away or switched
// tenants while an await was in flight — the caller must not touch the DOM.
function _l1Stale(tenant) {
    return tenant !== currentTenant || currentView !== 'cs' || currentSubView !== 'L1 Switches';
}

// Split a ports field (comma- or space-separated) into unique, trimmed ports.
function _l1Ports(text) {
    const parts = String(text || '').split(/[,\s]+/).filter(p => p);
    const seen = new Set();
    const out = [];
    for (const p of parts) {
        const k = p.toLowerCase();
        if (!seen.has(k)) { seen.add(k); out.push(p); }
    }
    return out;
}

// Read the form fields out of the rendered container at action time.
function _l1Form(container) {
    const val = id => {
        const el = container.querySelector('#' + id);
        return el ? el.value.trim() : '';
    };
    const oobmEl = container.querySelector('#l1-oobm');
    return {
        switchId: val('l1-switch'),
        ports: val('l1-ports'),
        svlanStart: val('l1-svlan'),
        tapPort: val('l1-tap'),
        oobm: !!(oobmEl && oobmEl.checked),
    };
}

// Pointer card shown when the gate is off (the nav hides the tab; this covers
// a stale page that still dispatches here).
function _l1GateCard() {
    return safeHtml`<div class="max-w-2xl mx-auto mt-10">
        <div class="hpe-card rounded-lg p-8 shadow-sm text-center">
            <div class="text-3xl mb-3">🔒</div>
            <h3 class="text-lg font-bold text-navy mb-1">L1 Switches is not configured for this tenant</h3>
            <p class="text-sm text-slate-500">Enable <b>Configure L1 Switches</b> in Simulations → Setup to expose the Virtual Switch Board (VSB) controls for this tenant.</p>
        </div>
    </div>`;
}

// Empty state: the tenant has no L1 switches registered yet.
function _l1NoSwitchCard() {
    return safeHtml`<div class="max-w-2xl mx-auto mt-10">
        <div class="hpe-card rounded-lg p-8 shadow-sm text-center">
            <div class="text-3xl mb-3">🔌</div>
            <h3 class="text-lg font-bold text-navy mb-1">No L1 switches for this tenant</h3>
            <p class="text-sm text-slate-500">Register the tenant's L1 switch first (object type <b>L1 Switch</b>) on Setup → Network Devices, then open this tab to run the Virtual Switch Board.</p>
        </div>
    </div>`;
}

// The status panel body: the spoke's `show virtual-switchboard` output in a
// <pre>, or a JSON dump when the reply carries structured data only.
function _l1StatusHtml(status) {
    if (!status) {
        return safeHtml`<div class="text-xs text-slate-500 italic py-2">No status loaded yet — use Refresh status.</div>`;
    }
    const text = status.output || status.text
        || (typeof status.result === 'string' ? status.result : '')
        || JSON.stringify(status, null, 2);
    return safeHtml`<pre class="text-xs font-mono bg-slate-50 border border-slate-200 rounded-md p-3 overflow-x-auto whitespace-pre-wrap">${text}</pre>`;
}

// Fetch `show virtual-switchboard` for the selected switch and update the
// status panel in place (no full re-render, so form values survive).
async function _l1LoadStatus(container, tenant) {
    const box = container.querySelector('#l1-status-box');
    const sel = container.querySelector('#l1-switch');
    const switchId = sel ? sel.value : '';
    if (box) box.innerHTML = safeHtml`<div class="text-xs text-slate-400 animate-pulse py-2">Loading status…</div>`;
    try {
        const params = new URLSearchParams({ tenant_id: tenant });
        if (switchId) params.set('switch', switchId);
        const data = await _l1Json(`/sim/api/${encodeURIComponent(tenant)}/vsb/status?${params}`);
        if (_l1Stale(tenant)) return;
        _l1.status = data;
        const box2 = container.querySelector('#l1-status-box');
        if (box2) box2.innerHTML = safeHtml`${_l1StatusHtml(data)}`;
    } catch (e) {
        if (_l1Stale(tenant)) return;
        _l1.status = null;
        if (e.status === 403) {
            // The gate turned off mid-visit — re-render (pointer card).
            await renderL1Switches(container);
            return;
        }
        const box2 = container.querySelector('#l1-status-box');
        if (box2) box2.innerHTML = safeHtml`<div class="text-xs text-red-600 py-2">Status failed: ${String(e.message || e)}</div>`;
    }
}

// Render the whole view: gate check → the tenant's L1 switches →
// the connect/disconnect form + the status panel.
async function renderL1Switches(container) {
    if (!container) return;
    const tenant = currentTenant;
    // The gate: off means the VSB does not exist for this tenant (the routes
    // 403 regardless — this is the nav-side half of the same contract).
    let gate;
    try {
        gate = await _l1Json(`/sim/api/${encodeURIComponent(tenant)}/l1-config?tenant_id=${encodeURIComponent(tenant)}`);
    } catch (e) {
        if (_l1Stale(tenant)) return;
        container.innerHTML = safeHtml`<div class="py-12 text-center text-amber-600 italic">Could not check the L1 Switches setting: ${String(e.message || e)}</div>`;
        return;
    }
    if (_l1Stale(tenant)) return;
    if (!gate || !gate.configure_l1_switches) {
        container.innerHTML = safeHtml`${_l1GateCard()}`;
        return;
    }
    // The tenant's L1 switches for the picker. Names, not UUIDs: the option
    // text is the device name; the raw id rides in the option value only.
    let devices = [];
    try {
        const d = await _l1Json(`/api/nw/devices?tenant=${encodeURIComponent(tenant)}`);
        const rows = Array.isArray(d) ? d : (Array.isArray(d && d.data) ? d.data : []);
        devices = rows.filter(row => row && row.object_type === 'l1_switch');
    } catch (e) {
        if (_l1Stale(tenant)) return;
        container.innerHTML = safeHtml`<div class="py-12 text-center text-amber-600 italic">Could not load the tenant's network devices: ${String(e.message || e)}</div>`;
        return;
    }
    if (_l1Stale(tenant)) return;
    if (!devices.length) {
        container.innerHTML = safeHtml`${_l1NoSwitchCard()}`;
        return;
    }
    // Keep the selection valid across re-renders.
    if (!devices.some(d => d.id === _l1.switchId)) _l1.switchId = devices[0].id;
    const opts = devices.map(d => safeHtml`<option value="${d.id}" ${d.id === _l1.switchId ? 'selected' : ''}>${d.name || d.id}</option>`);
    container.innerHTML = safeHtml`<div class="space-y-4">
        <div class="hpe-card rounded-lg p-5 shadow-sm space-y-3">
            <h3 class="text-sm font-bold text-slate-500 mb-1">Virtual Switch Board</h3>
            <p class="text-xs text-slate-500">Connect 2+ switch ports on the tenant's L1 switch: SVLANs start at the given SVLAN and increment per port, an optional tap port carries the tap, and OOBM adds out-of-band management. No ISL — the ports are connected directly, without an inter-switch link.</p>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
                <label class="text-xs text-slate-500">L1 Switch
                    <select id="l1-switch" data-action="l1Switch" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1" title="The tenant's L1 switch the Virtual Switch Board runs on">${opts}</select>
                </label>
                <label class="text-xs text-slate-500">SVLAN Start
                    <input id="l1-svlan" type="number" min="1" step="1" value="1" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1" title="First SVLAN of the board — each connected port gets the next SVLAN from here (1 or more)">
                </label>
                <label class="text-xs text-slate-500">Switch Ports
                    <input id="l1-ports" type="text" placeholder="1/0/1, 1/0/2" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1" title="Two or more ports, comma or space separated — used by both Connect and Disconnect">
                </label>
                <label class="text-xs text-slate-500">Tap Port (optional)
                    <input id="l1-tap" type="text" placeholder="" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1" title="Optional extra port carrying the tap — must differ from the connected ports">
                </label>
            </div>
            <label class="flex items-center gap-2 text-sm text-slate-600 cursor-pointer" title="Enable out-of-band management on the connected ports">
                <input id="l1-oobm" type="checkbox"> OOBM management
            </label>
            <div class="flex flex-wrap gap-2 pt-1">
                <button type="button" data-action="l1Connect" class="bg-[#01A982]/10 hover:bg-[#01A982]/20 text-[#01A982] border border-[#01A982] px-5 py-2 rounded-full text-sm font-bold shadow-sm" title="Connect the listed ports to the Virtual Switch Board (SVLANs from the start value, optional tap port and OOBM, no ISL)">Connect VSB</button>
                <button type="button" data-action="l1Disconnect" class="bg-red-100 hover:bg-red-200 text-red-700 px-5 py-2 rounded-full text-sm font-bold shadow-sm" title="Disconnect the listed ports from the Virtual Switch Board">Disconnect Ports</button>
                <button type="button" data-action="l1Refresh" class="bg-slate-100 hover:bg-slate-200 text-slate-600 border border-slate-200 px-5 py-2 rounded-full text-sm font-bold shadow-sm" title="Run show virtual-switchboard on the selected switch">Refresh status</button>
            </div>
        </div>
        <div class="hpe-card rounded-lg p-5 shadow-sm">
            <h3 class="text-sm font-bold text-slate-500 mb-2">show virtual-switchboard</h3>
            <div id="l1-status-box">${safeHtml`${_l1StatusHtml(_l1.status)}`}</div>
        </div>
    </div>`;
    // Wire the actions (delegate swaps the actions object on every re-render,
    // so re-delegating the same container is safe and idempotent).
    delegate(container, {
        // Switch picker: remember the selection; the actions read it at call time.
        l1Switch(el) { _l1.switchId = el.value; },
        // Connect: validate (the hub re-validates), POST, toast, refresh status.
        async l1Connect(el) {
            if (_l1.busy) return;
            const f = _l1Form(container);
            const ports = _l1Ports(f.ports);
            if (ports.length < 2) { showToast('Enter at least 2 switch ports (comma or space separated).', 'error'); return; }
            const svlan = Number(f.svlanStart);
            if (!Number.isInteger(svlan) || svlan < 1) { showToast('SVLAN Start must be an integer of 1 or more.', 'error'); return; }
            if (f.tapPort && ports.some(p => p.toLowerCase() === f.tapPort.toLowerCase())) { showToast('The tap port must differ from the connected ports.', 'error'); return; }
            _l1.busy = true;
            el.disabled = true;
            showToast('Connecting switch ports to the Virtual Switch Board…', 'info');
            try {
                const res = await _l1Json(`/sim/api/${encodeURIComponent(tenant)}/vsb/connect?tenant_id=${encodeURIComponent(tenant)}`, {
                    method: 'POST',
                    body: JSON.stringify({ switch: f.switchId, ports, svlan_start: svlan, tap_port: f.tapPort, oobm: f.oobm }),
                });
                if (_l1Stale(tenant)) return;
                showToast((res && res.message) || 'Virtual Switch Board connected.', 'success');
            } catch (e) {
                if (_l1Stale(tenant)) return;
                if (e.status === 403) { await renderL1Switches(container); return; }
                showToast(e.message || 'Connect failed.', 'error');
            } finally {
                _l1.busy = false;
                el.disabled = false;
            }
            // Show the board's state right after a successful change.
            await _l1LoadStatus(container, tenant);
        },
        // Disconnect: 1+ ports, POST, toast, refresh status.
        async l1Disconnect(el) {
            if (_l1.busy) return;
            const f = _l1Form(container);
            const ports = _l1Ports(f.ports);
            if (ports.length < 1) { showToast('Enter at least 1 switch port to disconnect.', 'error'); return; }
            _l1.busy = true;
            el.disabled = true;
            showToast('Disconnecting switch ports from the Virtual Switch Board…', 'info');
            try {
                const res = await _l1Json(`/sim/api/${encodeURIComponent(tenant)}/vsb/disconnect?tenant_id=${encodeURIComponent(tenant)}`, {
                    method: 'POST',
                    body: JSON.stringify({ switch: f.switchId, ports }),
                });
                if (_l1Stale(tenant)) return;
                showToast((res && res.message) || 'Ports disconnected from the Virtual Switch Board.', 'success');
            } catch (e) {
                if (_l1Stale(tenant)) return;
                if (e.status === 403) { await renderL1Switches(container); return; }
                showToast(e.message || 'Disconnect failed.', 'error');
            } finally {
                _l1.busy = false;
                el.disabled = false;
            }
            await _l1LoadStatus(container, tenant);
        },
        // Refresh status: run `show virtual-switchboard` on the selected switch.
        async l1Refresh() {
            await _l1LoadStatus(container, tenant);
        },
    });
}

lmViews.l1switches = renderL1Switches;