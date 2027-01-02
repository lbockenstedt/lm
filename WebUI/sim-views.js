/* ============================================================================
 * sim-views.js — Native Client-Sim (Simulations) views for the LM hub.
 *
 * Replaces the former <iframe src="/sim"> integration. The 7 Simulations
 * sub-nav tabs (Simulations / Clients / Central / VM Server /
 * Config / Setup) are rendered inline into #cs-content by loadCSData(), the
 * same way opnsense/ldap/netbox render into their #*-content containers.
 *
 * Data comes from the /sim/api/* tree (lm/core/src/simulations/routes.py),
 * called directly with the same-origin lm_session cookie — no sim_shim, no
 * iframe, no global fetch override. Tenant scoping reuses the hub's
 * currentTenant global (like netbox/pxmx).
 *
 * NOTE: several /sim/api/* endpoints are still backend stubs (UI-first phase).
 * Every renderer degrades gracefully to an empty state when data is absent.
 *
 * All top-level symbols are CS-prefixed to avoid colliding with main.js globals.
 * ========================================================================== */

(function () {
'use strict';

/* ---------------------------------------------------------------------------
 * Shared helpers
 * ------------------------------------------------------------------------- */

function csEl(id) { return document.getElementById(id); }

// Stable DOM id for a per-client control. Hostnames can contain characters that
// are not valid in an id (and would break querySelector), so they are collapsed
// to underscores. Restored after a dead-code sweep removed it while callers
// remained -- the result was `ReferenceError: Can't find variable: csCtlId`,
// which aborted rendering of the whole Clients view.
function csCtlId(host, flag) {
    const h = String(host || '').replace(/[^a-zA-Z0-9_-]/g, '_');
    return `cs-ctl-${h}-${flag}`;
}

// Status line under a client's control panel. Same story as csCtlId: still
// called from the sim-toggle, debug-toggle and clear-override paths.
function csCtlMsg(hostname, text, ok) {
    const m = csEl(csCtlId(hostname, 'msg'));
    if (m) { m.textContent = text; m.className = 'text-xs ' + (ok ? 'text-green-600' : 'text-red-500'); }
}


// Debounce a keystroke-driven filter so a fast typist doesn't re-render the
// whole list (csRenderClientRows / cs-sim-checks table) on every keypress.
// The select-driven filters (onchange) keep calling the immediate function —
// a single dropdown change should apply instantly, not on a 200ms delay.
function csDebounce(fn, wait) {
    let t = null;
    return function () {
        clearTimeout(t);
        const ctx = this, args = arguments;
        t = setTimeout(() => fn.apply(ctx, args), wait);
    };
}

function csSet(html) {
    // Auto-refresh chokepoint: while a telemetry-driven refresh cycle is in
    // flight (csRefreshInFlight, set only by csWsRefresh) AND the user is
    // actively editing a form control anywhere on the page, refuse to replace
    // #cs-content's innerHTML — that would wipe the field's value + focus/
    // cursor out from under an in-progress edit. The pre-fetch guard in
    // csWsRefresh can't see a user who focuses a field DURING an awaited
    // csFetch/csVmLoad inside a renderer (e.g. csRenderSetupCentralApi's two
    // fetches before this csSet); this gate closes that race for EVERY
    // renderer in one place. The next telemetry pulse (~10s, debounced)
    // retries once the user is done. Explicit renders (tab switch, Save/Test
    // buttons, post-action reloads) never set csRefreshInFlight, so they are
    // never blocked here.
    if (csRefreshInFlight && csUserIsEditing()) return;
    const el = csEl('cs-content');
    // A health-strip hourly popup is a body-level element; if the strip it was
    // anchored to is about to be replaced, force-hide it now so it can't linger
    // on top of the next view (removing the anchor mid-hover doesn't reliably
    // fire mouseleave).
    if (window.csHealthHidePop) csHealthHidePop();
    if (el) el.innerHTML = html;
}

function csSetToolbar(html) {
    const tb = csEl('cs-add-toolbar');
    if (!tb) return;
    tb.innerHTML = html || '';
    tb.classList.toggle('hidden', !html);
}

function csEscape(s) {
    if (s === null || s === undefined) return '';
    return String(s).replace(/[&<>"']/g, c => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
}

// Quote a value as a JS string argument inside an inline on*="..." handler.
// csEscape alone is not enough there: the browser decodes &#39; back to '
// before it runs the handler, so a hostname like x');alert(1);// would end
// the string. JSON.stringify makes a JS string literal, and csEscape then
// keeps its quotes from ending the HTML attribute.
function csJsArg(s) {
    return csEscape(JSON.stringify(s === null || s === undefined ? '' : String(s)));
}

function csTenantRaw() {
    return (typeof currentTenant !== 'undefined' && currentTenant && currentTenant !== '')
        ? currentTenant : 'default';
}
function csTenant() { return encodeURIComponent(csTenantRaw()); }

/**
 * Authenticated wrapper around the browser `fetch` for Simulations sub-module
 * REST routes under /sim/api/* (served by core/src/simulations/routes.py).
 * Credentials ride the same-origin lm_session cookie automatically, so no
 * explicit Authorization header is added; only a JSON Content-Type header is
 * set (and merged with any caller-supplied headers).
 *
 * Behavior:
 *   - 401 → calls handleSessionExpired() (main.js) and throws
 *     `Error('Session expired')`; the caller's await never continues.
 *   - 404 → throws `Error('Not implemented (404)')`; used to detect backend
 *     stubs so renderers can fall back to an empty state.
 *   - other !res.ok → attempts to parse the response body as JSON and
 *     surfaces `detail` / `message` / `error` in the thrown message
 *     (`${status} ${detail}`) so callers can show a meaningful error instead
 *     of just the status code; falls back to `${status} ${statusText}` when
 *     the body is not JSON.
 *   - res.ok → returns parsed JSON when Content-Type is application/json,
 *     otherwise the response text.
 *
 * When to use which fetch helper:
 *   - csFetch(path)    -> Simulations ONLY. Prepends `/sim/api` to `path`.
 *                         See SIM_ROUTES above for the handler→endpoint map.
 *   - setupFetch(url)  -> hub /setup/* + /api/* admin routes (main.js).
 *   - raw fetch(url)   -> public/same-origin routes needing no JSON header.
 *
 * @param {string} path    Request path relative to /sim/api (e.g.
 *                         '/aggregate/clients?tenant_id=default'). csFetch
 *                         appends ?tenant_id=<csTenant()> automatically if
 *                         the path doesn't already carry one (see below) —
 *                         you don't need to add it yourself, though existing
 *                         call sites that already do are left alone.
 * @param {RequestInit} [opts] Standard fetch options; `headers` are merged with
 *                         the default JSON Content-Type header.
 * @returns {Promise<any>} Parsed JSON (object/array) when the response is
 *                         JSON, otherwise a string (response text).
 * @throws {Error} On 401 (session expired), 404 (not implemented), or any
 *                         non-ok status with the server's detail surfaced.
 */
// Last-good cache of successful GET reads (url -> response), so a protect-shed
// 503 serves stale data instead of blanking the Simulations view.
const _csLastGood = {};
async function csFetch(path, opts = {}) {
    const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
    // The backend's get_tenant_id() dependency (core/src/simulations/routes.py)
    // resolves the tenant ONLY from the query string (?tenant_id= / ?tenant=)
    // — it never reads a {tenant} PATH segment, even though most routes have
    // one. Around two dozen call sites in this file built paths like
    // '/tenant/' + csTenant() + '/hub-config' with no query param at all,
    // so those requests silently fell back to whatever the admin's session
    // resolves to instead of the tenant actually selected in the UI —
    // causing e.g. the VM Server auto-provisioning toggle (whose call DID
    // append ?tenant_id=) and Setup/Proxmox's same setting (whose call did
    // NOT) to permanently read/write two different tenant buckets. Fixed
    // once here instead of auditing every call site: append tenant_id
    // unless the caller already put one in the query string.
    let url = '/sim/api' + path;
    if (!/[?&](tenant_id|tenant)=/.test(url)) {
        url += (url.includes('?') ? '&' : '?') + 'tenant_id=' + csTenant();
    }
    const res = await fetch(url, { ...opts, headers });
    if (res.status === 401) { handleSessionExpired(); throw new Error('Session expired'); }
    if (res.status === 404) throw new Error('Not implemented (404)');
    // Hub PROTECTING (503, /sim + /aggregate are shed under protect): serve the
    // last-good cached response for this GET so the Simulations view shows STALE
    // data instead of blanking with a "backing off" error. Reads only — a
    // mutation still surfaces the 503 so the operator knows it didn't apply.
    const _method = (opts.method || 'GET').toUpperCase();
    if (res.status === 503 && _method === 'GET' && opts.cache !== 'no-store' && _csLastGood[url] !== undefined) {
        window.__csServingStale = true;
        return _csLastGood[url];
    }
    if (!res.ok) {
        // Surface the server's JSON error detail (e.g. FastAPI's {detail: ...})
        // so the caller can show a meaningful message instead of just "409 Error".
        let detail = '';
        try {
            const j = await res.json();
            detail = (j && (j.detail || j.message || j.error)) || '';
        } catch (_e) { console.error('csFetch: error response body was not JSON, falling back to empty detail', _e); detail = ''; }
        throw new Error(detail ? `${res.status} ${detail}` : `${res.status} ${res.statusText}`);
    }
    const ct = res.headers.get('content-type') || '';
    const _data = ct.includes('application/json') ? await res.json() : await res.text();
    // Cache successful GET reads so a subsequent protect-shed (503) can serve the
    // last-good instead of blanking the view. Bounded by the (small) set of sim URLs.
    if (_method === 'GET') { _csLastGood[url] = _data; window.__csServingStale = false; }
    return _data;
}

/* ---------------------------------------------------------------------------
 * SIM_ROUTES — handler → /sim/api/* endpoint map.
 *
 * The greppable sim-endpoint table. Every csFetch(...) call in this file is
 * listed here, mapped to its HTTP method (`m`), path (`p`, with `{tenant}` /
 * `{spoke_id}` placeholders — `csFetch` prepends `/sim/api` and the real tenant
 * id is substituted at call time), and the `api` handler function in
 * core/src/simulations/routes.py. Mirror of main.js's ROUTES, scoped to the
 * Simulations sub-module. Update this table whenever you add, remove, or rename
 * a sim handler or csFetch call site.
 * ------------------------------------------------------------------------- */
const SIM_ROUTES = {
    // ── Aggregate (read-only dashboard / tab data) ──
    csSimLoadCentral:            { m: 'GET',    p: '/aggregate/central',                         api: 'get_central' },
    csRenderClients:             { m: 'GET',    p: '/aggregate/clients',                         api: 'get_clients' },
    csRenderCentral:             { m: 'GET',    p: '/aggregate/central-status',                  api: 'get_central_status' },
    csRenderCentralAlerts:       { m: 'GET',    p: '/aggregate/central',                         api: 'get_central' },
    csRenderCentralClients:      { m: 'GET',    p: '/aggregate/central',                         api: 'get_central' },
    csRenderConfig:              { m: 'GET',    p: '/aggregate/proxmox',                         api: 'get_proxmox' },          // PVE info on Config tab
    csSaveConfigPush:            { m: 'POST',   p: '/aggregate/config-push',                     api: 'config_push' },
    csVmLoad:                    { m: 'GET',    p: '/aggregate/proxmox',                         api: 'get_proxmox' },
    csRenderVmServerClients:     { m: 'GET',    p: '/aggregate/clients',                         api: 'get_clients' },
    csRenderVmServerCentral:     { m: 'GET',    p: '/aggregate/central',                         api: 'get_central' },
    csSaveCentralConn:           { m: 'POST',   p: '/aggregate/central',                         api: 'save_central' },

    // ── Central (Setup → Central API tab: status + sites / available / test) ──
    csRenderSetupCentralApi:     { m: 'GET',    p: '/aggregate/central-status',                  api: 'get_central_status',
                                   m2: 'GET',   p2: '/{tenant}/central-sites-config',            api2: 'get_central_sites' },
    csLoadCentralAvailable:      { m: 'GET',    p: '/{tenant}/central/available',                api: 'get_central_available' },
    csSaveCentralSites:          { m: 'POST',   p: '/{tenant}/central-sites-config',             api: 'set_central_sites' },
    csTestCentral:               { m: 'POST',   p: '/{tenant}/test-central',                     api: 'test_central' },

    // ── Mist (Setup → Mist API tab: status + sites / available / test) — MIRROR ──
    csSimLoadMist:               { m: 'GET',    p: '/aggregate/mist',                            api: 'get_mist' },
    csRenderMist:                { m: 'GET',    p: '/aggregate/mist-status',                     api: 'get_mist_status' },
    csRenderMistAlerts:          { m: 'GET',    p: '/aggregate/mist',                            api: 'get_mist' },
    csRenderMistClients:         { m: 'GET',    p: '/aggregate/mist',                            api: 'get_mist' },
    csSaveMistConn:              { m: 'POST',   p: '/aggregate/mist',                            api: 'save_mist' },
    csRenderSetupMistApi:        { m: 'GET',    p: '/aggregate/mist-status',                     api: 'get_mist_status',
                                   m2: 'GET',   p2: '/{tenant}/mist-sites-config',               api2: 'get_mist_sites' },
    csLoadMistAvailable:         { m: 'GET',    p: '/{tenant}/mist/available',                   api: 'get_mist_available' },
    csSaveMistSites:             { m: 'POST',   p: '/{tenant}/mist-sites-config',                api: 'set_mist_sites' },
    csTestMist:                  { m: 'POST',   p: '/{tenant}/test-mist',                        api: 'test_mist' },
    // ── Central On-Prem (Setup → Central On-Prem API tab + tab data) — MIRROR of Central ──
    csSimLoadCentralOnPrem:      { m: 'GET',    p: '/aggregate/central-on-prem',                  api: 'get_central_on_prem' },
    csRenderCentralOnPrem:       { m: 'GET',    p: '/aggregate/central-on-prem-status',           api: 'get_central_on_prem_status' },
    csRenderCentralOnPremAlerts: { m: 'GET',    p: '/aggregate/central-on-prem',                  api: 'get_central_on_prem' },
    csRenderCentralOnPremClients:{ m: 'GET',   p: '/aggregate/central-on-prem',                  api: 'get_central_on_prem' },
    csSaveCentralOnPremConn:    { m: 'POST',   p: '/aggregate/central-on-prem',                  api: 'save_central_on_prem' },
    csRenderSetupCentralOnPremApi: { m: 'GET',  p: '/aggregate/central-on-prem-status',          api: 'get_central_on_prem_status',
                                   m2: 'GET', p2: '/{tenant}/central-on-prem-sites-config',     api2: 'get_central_on_prem_sites' },
    csLoadCentralOnPremAvailable:{ m: 'GET',    p: '/{tenant}/central-on-prem/available',        api: 'get_central_on_prem_available' },
    csSaveCentralOnPremSites:   { m: 'POST',   p: '/{tenant}/central-on-prem-sites-config',     api: 'set_central_on_prem_sites' },
    csTestCentralOnPrem:        { m: 'POST',   p: '/{tenant}/test-central-on-prem',              api: 'test_central_on_prem' },

    // ── Hub-config (Setup → Hub Config card) ──
    csHubConfigCard:             { m: 'GET',    p: '/tenant/{tenant}/hub-config',                api: 'get_hub_config' },
    csInitHostPickers:           { m: 'GET',    p: '/aggregate/proxmox',                         api: 'get_proxmox' },
    csSaveHubConfig:             { m: 'PUT',    p: '/tenant/{tenant}/hub-config',                api: 'set_hub_config' },
    csResetHubConfig:            { m: 'POST',   p: '/tenant/{tenant}/hub-config/reset',          api: 'reset_hub_config' },

    // ── Config (simulation-conf editor) ──
    csRenderConfigSimulation:    { m: 'GET',    p: '/{tenant}/config/simulation-conf',           api: 'get_sim_conf' },
    csSaveSimConfStructured:     { m: 'PUT',    p: '/{tenant}/config/simulation-conf',           api: 'put_sim_conf' },

    // ── Settings / processing-modes / notifications ──
    csProcessingModesCard:       { m: 'GET',    p: '/{tenant}/settings',                         api: 'get_settings' },
    csNotificationsCard:         { m: 'GET',    p: '/{tenant}/settings',                         api: 'get_settings' },
    csSaveProcessingModes:       { m: 'PATCH',  p: '/hub/tenants/{tenant}/processing-modes',     api: 'set_processing_mode' },
    csSaveNotifications:         { m: 'POST',   p: '/{tenant}/settings/notifications',            api: 'set_notifications' },

    // ── Settings / github ──
    csRenderSetupGithub:         { m: 'GET',    p: '/{tenant}/settings/github',                  api: 'get_github' },
    csSaveGithub:                { m: 'POST',   p: '/{tenant}/settings/github',                  api: 'set_github' },
    csClearGithub:               { m: 'DELETE', p: '/{tenant}/settings/github',                  api: 'clear_github' },

    // ── Settings / security ──
    csRenderSetupSecurity:       { m: 'GET',    p: '/{tenant}/settings/security',                api: 'get_security' },
    csSaveSecurity:              { m: 'POST',   p: '/{tenant}/settings/security',                api: 'set_security' },

    // ── PSK (onboarding-psk; used by the Spoke Mgmt card — Setup/General's
    //    duplicate copy was removed since Spoke Management already owns PSKs) ──
    csSpokeMgmtPskCard:          { m: 'GET',    p: '/tenant/{tenant}/onboarding-psk',            api: 'get_psks' },
    csSpokeMgmtGenPsk:           { m: 'POST',   p: '/tenant/{tenant}/onboarding-psk',            api: 'gen_psk' },
    csSpokeMgmtRevokePsk:        { m: 'DELETE', p: '/tenant/{tenant}/onboarding-psk',            api: 'revoke_psk' },

    // ── USB (provisioning status + VID/PID allow/deny) ──
    csSetupAutoProvCard:         { m: 'GET',    p: '/{tenant}/usb-provisioning-status',          api: 'cs_usb_provisioning_status' },
    csRefreshAutoProvStatus:     { m: 'GET',    p: '/{tenant}/usb-provisioning-status',          api: 'cs_usb_provisioning_status' },
    csUsbVidpid:                 { m: 'POST',   p: '/{tenant}/usb-vidpids',                      api: 'cs_usb_vidpids' },

    // ── L1 Switches (Virtual Switch Board gate + toggle; the /vsb/* relay
    // routes are called by js/views/l1-switches.js with plain fetch, not
    // csFetch, so they are not listed here) ──
    csL1SwitchesCard:            { m: 'GET',    p: '/{tenant}/l1-config',                        api: 'cs_get_l1_config' },
    csSaveL1Config:              { m: 'POST',   p: '/{tenant}/toggle-l1-config',                 api: 'cs_toggle_l1_config' },

    // ── Fleet (reclone / auto-provision toggle / update-all) ──
    csFleetReclone:              { m: 'POST',   p: '/{tenant}/fleet-reclone',                    api: 'cs_fleet_reclone' },
    csFleetRecloneStop:          { m: 'POST',   p: '/{tenant}/fleet-reclone-stop',               api: 'cs_fleet_reclone_stop' },
    csFleetRecloneClear:         { m: 'POST',   p: '/{tenant}/fleet-reclone-clear',              api: 'cs_fleet_reclone_clear' },
    csToggleAutoProvision:       { m: 'POST',   p: '/{tenant}/toggle-auto-provision',            api: 'cs_toggle_auto_provision' },
    csUpdateAll:                 { m: 'POST',   p: '/{tenant}/update-all',                       api: 'cs_update_all' },

    // ── VM actions (per-spoke proxmox-command + proxmx command queue) ──
    csKillSwitchGet:             { m: 'GET',    p: '/{tenant}/kill-switch',                       api: 'cs_get_kill_switch' },
    csKillSwitchSet:             { m: 'POST',   p: '/{tenant}/kill-switch',                       api: 'cs_set_kill_switch' },
    csDemoActive:                { m: 'GET',    p: '/{tenant}/demo/active',                       api: 'cs_demo_active' },
    csDemoScenarios:             { m: 'GET',    p: '/{tenant}/demo/scenarios',                    api: 'cs_demo_scenarios' },
    csDemoTrigger:               { m: 'POST',   p: '/{tenant}/demo/client/{hostname}/scenario',   api: 'cs_demo_set_scenario' },
    csDemoClear:                 { m: 'DELETE', p: '/{tenant}/demo/client/{hostname}/scenario',   api: 'cs_demo_clear_scenario' },
    // ── per-client override Control Panel (persisted registry overrides) ──
    csGetClientControl:          { m: 'GET',    p: '/{tenant}/clients/{hostname}/control',        api: 'cs_get_client_control' },
    csSetClientControl:          { m: 'POST',   p: '/{tenant}/clients/{hostname}/control',        api: 'cs_set_client_control' },
    csClearClientControl:        { m: 'DELETE', p: '/{tenant}/clients/{hostname}/control',        api: 'cs_clear_client_control' },
    csClearAllClientOverrides:   { m: 'DELETE', p: '/{tenant}/clients/overrides',                 api: 'cs_clear_all_client_overrides' },
    csControlAll:                { m: 'POST',   p: '/{tenant}/clients/control-all',               api: 'cs_control_all' },
    csVmAction:                  { m: 'POST',   p: '/{tenant}/spokes/{spoke_id}/proxmox-command',api: 'cs_spoke_proxmox_command' },
    csVmBulk:                    { m: 'POST',   p: '/{tenant}/spokes/{spoke_id}/proxmox-command',api: 'cs_spoke_proxmox_command' },
    csRenderVmServerQueue:       { m: 'GET',    p: '/{tenant}/proxmx/commands',                  api: 'cs_list_commands' },
    csSendCommand:               { m: 'POST',   p: '/{tenant}/proxmx/command',                   api: 'cs_enqueue_command' },
    csClearCommands:             { m: 'DELETE', p: '/{tenant}/proxmx/commands',                  api: 'cs_clear_commands' },
    csDeleteCommand:             { m: 'DELETE', p: '/{tenant}/proxmx/commands/{cmd_id}',          api: 'cs_delete_command' },
    csExpirePending:             { m: 'DELETE', p: '/{tenant}/proxmx/commands/pending',           api: 'cs_expire_pending' },

    // ── Spoke management ──
    csRenderSpokeManagement:     { m: 'GET',    p: '/spokes',                                    api: 'get_spokes_list' },
    csSpokeApprove:              { m: 'POST',   p: '/{tenant}/spokes/{spoke_id}/approve',        api: 'cs_spoke_approve' },
    csSpokeEditLabel:            { m: 'PATCH',  p: '/{tenant}/spokes/{spoke_id}/label',          api: 'cs_spoke_set_label' },
    csSpokePatchConfig:          { m: 'PATCH',  p: '/{tenant}/spokes/{spoke_id}/config',         api: 'cs_spoke_patch_config' },
    csSpokeDiag:                 { m: 'GET',    p: '/{tenant}/spokes/{spoke_id}/config-diag',    api: 'cs_spoke_config_diag' },
    csSpokeDelete:               { m: 'DELETE', p: '/spokes/{spoke_id}',                         api: 'cs_spoke_delete' },
    csClaimSpoke:                { m: 'POST',   p: '/tenant/{tenant}/spokes/{spoke_id}/claim',   api: 'claim_spoke' },
};

function csLoading(label) {
    csSetToolbar('');
    csSet(`<div class="py-16 text-center text-slate-500 italic">${csEscape(label || 'Loading…')}</div>`);
}

function csEmpty(msg, hint) {
    return `<div class="py-16 text-center">
      <p class="text-slate-500 text-sm">${csEscape(msg)}</p>
      ${hint ? `<p class="text-slate-500 text-xs mt-2">${csEscape(hint)}</p>` : ''}
    </div>`;
}

// Shared toast for every "Save & Push to Spokes"-style route (they all
// return {pushed_to_spokes, queued}). The spoke may be approved+bound but
// momentarily unreachable (self-update restart, brief reconnect blip) — in
// that case push_or_queue_to_spoke (core/src/main.py) queues the change via
// the Mailbox instead of dropping it, so it applies the moment the spoke
// reconnects rather than being lost. Surface that as a distinct amber toast
// instead of claiming the change already landed.
function csPushToast(r, verb) {
    verb = verb || 'Saved';
    if (r && r.queued) {
        showToast(`${verb} — spoke temporarily unreachable, queued for delivery on reconnect.`, 'info');
        return;
    }
    // Only claim a fan-out count when the endpoint actually reports one. The
    // config-push routes return pushed_to_spokes; the per-command routes
    // (/proxmx/command) enqueue to a SINGLE spoke and return the queue result
    // instead — defaulting the missing field to 0 made every VM Server action
    // announce "Pushed to 0 spoke(s)" and read as a silent failure when the
    // command had in fact been queued (the route 503s when no spoke is
    // connected, and 403s on a safeguard refusal, so a 200 here means accepted).
    const n = (r && r.pushed_to_spokes != null) ? r.pushed_to_spokes : null;
    showToast(n === null ? `${verb}.` : `${verb}. Pushed to ${n} spoke(s).`, 'success');
}

function csErrorBox(label, err) {
    const msg = (err && err.message) ? err.message : String(err);
    const stub = /404|Not implemented/i.test(msg);
    return `<div class="py-10 text-center">
      <p class="text-sm font-semibold text-slate-600">${csEscape(label)}</p>
      <p class="text-xs mt-2 ${stub ? 'text-slate-500' : 'text-red-500'}">${csEscape(msg)}${stub ? ' — this endpoint is not wired in the backend yet (UI-first phase).' : ''}</p>
    </div>`;
}

function csOnlineBadge(online) {
    return online
        ? `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-green-100 text-green-700 text-xs font-bold"><span class="w-1.5 h-1.5 rounded-full bg-green-500"></span>Online</span>`
        : `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-slate-100 text-slate-500 text-xs font-bold"><span class="w-1.5 h-1.5 rounded-full bg-slate-400"></span>Offline</span>`;
}

// Host state badge — driven by the host's OWN telemetry freshness (host_online /
// host_stale / host_age_s, recomputed hub-side per request), not the parent
// spoke's socket. A fresh agent frame means the whole agent→spoke→hub chain is
// live, so:
//   Online  — host_online (fresh frame within the stale window)
//   Stale   — spoke up but this agent stopped reporting (shut down / hung); age shown
//   Cached  — no fresh host frame but the spoke's cache is recent (warm-start)
//   Offline — otherwise
// Fixes both reported bugs: live hosts wrongly reading "Cached" (spoke_online
// mis-keyed after a rename) and shut-down hosts stuck on "Online".
function _csAgeLabel(secs) {
    if (secs == null) return '';
    if (secs < 60) return secs + 's';
    if (secs < 3600) return Math.floor(secs / 60) + 'm';
    return Math.floor(secs / 3600) + 'h';
}
function csHostStateBadge(h) {
    if (!h) return csOnlineBadge(false);
    if (h.host_online) {
        // In contact (fresh frame), but the agent reused a snapshot this tick
        // because its live collect is failing/timing out — flag the data as stale
        // so it doesn't read as freshly-accurate (and so a busy/wedged host reads
        // "online · stale", never "offline while still connected").
        if (h.telemetry_stale) {
            return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-100 text-amber-700 text-xs font-bold" title="Connected — but the agent's live collect is failing/timing out, so VM/node data is a reused snapshot"><span class="w-1.5 h-1.5 rounded-full bg-amber-500"></span>Online · stale</span>`;
        }
        return csOnlineBadge(true);
    }
    // Spoke is up but this host's agent frame has gone stale → surface it
    // distinctly (amber) with the age so a dead/hung agent is obvious.
    if (h.host_stale && h.spoke_online) {
        const age = _csAgeLabel(h.host_age_s);
        return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-100 text-amber-700 text-xs font-bold" title="Agent last reported ${age ? age + ' ago' : 'a while ago'} — spoke is up but this host stopped sending telemetry"><span class="w-1.5 h-1.5 rounded-full bg-amber-500"></span>Stale${age ? ' · ' + csEscape(age) : ''}</span>`;
    }
    if (h.cache_fresh) {
        const age = (h.cache_age_s != null) ? Math.floor(h.cache_age_s / 60) + 'm' : '';
        return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-sky-100 text-sky-700 text-xs font-bold" title="Live connection down — showing cached data ${age ? '(' + csEscape(String(age)) + ' old)' : ''}"><span class="w-1.5 h-1.5 rounded-full bg-sky-400"></span>Cached</span>`;
    }
    return csOnlineBadge(false);
}

// Backpressure badge for a spoke tile (and, contextually, the clients it owns).
// Reads the hub's per-spoke throttle level from the shared status metrics stash
// (window.__lmHubMetrics, populated by main.js updateStatus). Defensive: returns
// '' when metrics aren't present (e.g. the standalone cs spoke WebUI) or the
// spoke isn't throttled. level 1 = offending, 2 = fleet-throttled.
function csThrottleBadge(spokeId) {
    try {
        const bp = (window.__lmHubMetrics || {}).backpressure || {};
        const lvl = (bp.spoke_levels || {})[spokeId] || 0;
        if (lvl === 1) return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-red-100 text-red-700 text-xs font-bold animate-pulse" title="Offending — over its message rate; coalescing updates locally at the hub's request">⚠ Offending</span>`;
        if (lvl >= 2) return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-orange-100 text-orange-700 text-xs font-bold" title="Throttled — fleet-wide slow-down active; coalescing updates locally">⏳ Throttled</span>`;
    } catch (e) { /* metrics not available — no badge */ }
    return '';
}

function csStatusBadge(status) {
    const s = String(status || 'unknown').toLowerCase();
    const map = {
        pass: 'bg-green-100 text-green-700', ok: 'bg-green-100 text-green-700', functional: 'bg-green-100 text-green-700',
        fail: 'bg-red-100 text-red-700', failed: 'bg-red-100 text-red-700',
        error: 'bg-red-100 text-red-700', critical: 'bg-red-100 text-red-700', down: 'bg-red-100 text-red-700',
        warning: 'bg-amber-100 text-amber-700', degraded: 'bg-amber-100 text-amber-700',
        no_data: 'bg-slate-100 text-slate-500', unknown: 'bg-slate-100 text-slate-500'
    };
    const cls = map[s] || 'bg-slate-100 text-slate-500';
    return `<span class="px-2 py-0.5 rounded text-xs font-bold ${cls}">${csEscape(s)}</span>`;
}

function csAlertBadge(status) {
    // Engine State "Alert" column: a compact OK / FAILED badge for whether the
    // quota's alert is currently firing. INVERTED semantics (a sim quota
    // monitors an EXPECTED failure): status "ok" == the expected error IS
    // present == the alert IS firing → green OK; "error"/"fail" == the sim
    // stopped producing it → red FAILED. Same color classes as csStatusBadge
    // but collapses the label to OK / FAILED (WARN for degraded, N/A for no
    // data) so the column reads as a binary firing indicator instead of the
    // raw check-status string. Use csStatusBadge elsewhere where the literal
    // status word is the point (Checks/Status tables).
    const s = String(status || 'unknown').toLowerCase();
    const green = 'bg-green-100 text-green-700';
    const red = 'bg-red-100 text-red-700';
    const amber = 'bg-amber-100 text-amber-700';
    const slate = 'bg-slate-100 text-slate-500';
    let cls = slate, label = 'N/A';
    if (['pass', 'ok', 'functional'].includes(s)) {
        cls = green; label = 'OK';
    } else if (['fail', 'failed', 'error', 'critical', 'down'].includes(s)) {
        cls = red; label = 'FAILED';
    } else if (['warning', 'degraded'].includes(s)) {
        cls = amber; label = 'WARN';
    }
    return `<span class="px-2 py-0.5 rounded text-xs font-bold ${cls}" title="Alert firing status — OK = the expected failure is present (firing), FAILED = the sim stopped producing it">${label}</span>`;
}

function csTable(headers, rowsHtml, opts = {}) {
    // opts.headerHtml: optional array (same length as headers) of raw HTML to
    // use for a given column's <th> instead of the escaped header text — used
    // by the VM Server VMs table to put a "select all" checkbox in the header.
    // opts.colWidths: optional array (same length as headers) of CSS widths
    // (e.g. '180px' / '7rem') emitted as a <colgroup> so wide tables (the
    // 11-column Clients table) get tunable per-column widths instead of auto.
    const rawHeaders = opts.headerHtml || [];
    const ths = headers.map((h, i) => `<th class="px-4 py-2 text-left font-semibold">${rawHeaders[i] || csEscape(h)}</th>`).join('');
    const colWidths = opts.colWidths;
    const colgroup = (Array.isArray(colWidths) && colWidths.length)
        ? `<colgroup>${colWidths.map(w => `<col style="width:${csEscape(String(w))}">`).join('')}</colgroup>`
        : '';
    return `<div class="overflow-x-auto">
      <table class="w-full text-sm">
        ${colgroup}
        <thead class="bg-slate-50 text-slate-500 text-xs">${ths}</thead>
        <tbody class="divide-y divide-slate-100">${rowsHtml || `<tr><td class="px-4 py-8 text-center text-slate-500 italic" colspan="${headers.length}">No data.</td></tr>`}</tbody>
      </table>
    </div>`;
}

function csJsonDump(obj) {
    return `<pre class="text-xs bg-slate-50 border border-slate-200 rounded-md p-3 overflow-auto max-h-64 mt-2">${csEscape(JSON.stringify(obj, null, 2))}</pre>`;
}

/* ---------------------------------------------------------------------------
 * Telemetry WebSocket (mirror of the CS app's connectHubWebSocket)
 * ------------------------------------------------------------------------- */

let csWs = null, csWsReconnect = null, csWsRefreshTimer = null;
// True only while a telemetry-driven refresh cycle (csWsRefresh → loadCSData →
// renderer → csSet) is in flight. Gates csSet's innerHTML replace so a user who
// focuses a field DURING a renderer's awaited fetch doesn't get stomped — see
// csSet. Explicit loadCSData calls (Save/post-action reloads) leave this false.
let csRefreshInFlight = false;

// Auto-refresh throttle knob — the minimum gap (seconds) between telemetry-
// driven re-renders. csWsRefresh fires on EVERY telemetry/aruba frame the cs
// WebSocket receives; with multiple cs spokes each relaying ~10-15s plus aruba
// updates, frames arrive every few seconds, so without a throttle the page
// re-renders far faster than the "15s" the per-spoke relay cadence implies.
// This gate coalesces that frame storm to at most one re-render per gap.
//   -1 = auto-refresh OFF (manual Refresh / tab switch only)
//    0 = no throttle (refresh on every debounced pulse — the legacy behavior)
//   >0 = min seconds between telemetry-driven re-renders
// Persisted in localStorage (cs_auto_refresh_gap_s) so it survives reloads.
// Default OFF (-1): telemetry-driven auto-refresh is opt-in. The cs WebSocket
// pushes a frame every few seconds (multi-spoke + aruba), so a default-on
// refresh re-renders the page out from under the user far too often. Users
// who want live updates pick a gap from the Auto-refresh select; the manual
// ↻ Refresh button always works regardless.
const CS_AUTOREFRESH_KEY = 'cs_auto_refresh_gap_s';
const CS_AUTOREFRESH_DEFAULT = -1;
let csAutoRefreshGapS = CS_AUTOREFRESH_DEFAULT;
let csLastAutoRefreshAt = 0;
try {
    const _v = parseInt(localStorage.getItem(CS_AUTOREFRESH_KEY), 10);
    if (!isNaN(_v)) csAutoRefreshGapS = _v;
} catch (e) { /* localStorage unavailable — keep default */ }
function csAutoRefreshOpts() {
    return [['-1', 'Off'], ['5', '5s'], ['15', '15s'],
            ['30', '30s'], ['60', '60s'], ['0', 'No throttle']];
}
function csSetAutoRefreshGap(v) {
    csAutoRefreshGapS = parseInt(v, 10);
    if (isNaN(csAutoRefreshGapS)) csAutoRefreshGapS = CS_AUTOREFRESH_DEFAULT;
    try { localStorage.setItem(CS_AUTOREFRESH_KEY, String(csAutoRefreshGapS)); } catch (e) {}
    // Reset so the next pulse after a change can fire promptly (e.g. switching
    // from a long gap back to 5s shouldn't wait out the old remainder).
    csLastAutoRefreshAt = 0;
}
// The <select> rendered next to the manual Refresh button (main.js cs shell).
function csAutoRefreshControl() {
    const opts = csAutoRefreshOpts()
        .map(([v, lbl]) => `<option value="${v}"${Number(v) === csAutoRefreshGapS ? ' selected' : ''}>${csEscape(lbl)}</option>`)
        .join('');
    return `<label class="text-xs text-slate-500 mr-1">Auto-refresh</label>`
        + `<select onchange="csSetAutoRefreshGap(this.value)" class="text-xs border border-slate-200 rounded-md px-2 py-1 bg-white text-slate-600" title="Throttle telemetry-driven page refreshes. Off = manual Refresh only.">`
        + opts + `</select>`;
}

// Pages that telemetry must NEVER auto-refresh, even when the user is idle.
// These are form-heavy / config pages where a silent innerHTML replace is
// disruptive (wipes un-saved local state, re-mounts widgets, drops scroll
// position) and the data is either static or has its own explicit Refresh
// button. Keyed by `${currentSubView}::${currentSubChild}` (matches the
// CS_CHILD_RENDERERS registry). Only the telemetry-driven csWsRefresh path
// honors this — explicit loadCSData calls (tab switch, Save, post-action
// reload, the Refresh button) always render.
const CS_NO_REFRESH = new Set([
    'Setup::Proxmox',   // Proxmox hypervisor config — manual Refresh only
    // Config form editors are manual-refresh only (a telemetry-driven rebuild
    // would stomp a half-edited form). Listed per child so Config::Engine State
    // — a live ledger view, not a form — is NOT here and auto-refreshes.
    'Config::Engine',        // Engine Config (sim quotas) editor — manual Refresh only
    'Config::Sites',         // PXMX site assignments — manual Refresh only
    'Config::Config Editor', // raw config editor — manual Refresh only
    'VM Server::Command Queue', // loads serve from the cached CS_TELEMETRY
                                // command_queue (instant); kept manual-refresh so
                                // a busy spoke's live=1 re-fetch after a mutation
                                // can't loop the telemetry auto-refresh.
    'VM Server::Remote USB', // Pairing form — telemetry refresh would erase unsaved input.
]);

function connectCSWebSocket() {
    if (typeof currentView === 'undefined' || currentView !== 'cs') return;
    if (csWs && (csWs.readyState === WebSocket.OPEN || csWs.readyState === WebSocket.CONNECTING)) return;
    try {
        const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
        csWs = new WebSocket(`${proto}//${location.host}/sim/ws`);
        csWs.onmessage = (ev) => {
            let m; try { m = JSON.parse(ev.data); } catch (e) { console.error('connectCSWebSocket: non-JSON telemetry frame ignored', e); return; }
            if (m && m.type === 'cs_progress') { csHandleLiveOp(m.data || {}); return; }
            if (m && (m.type === 'telemetry' || m.type === 'aruba_update')) {
                // Warm-start: if VM Server was showing STALE cached data, a fresh
                // telemetry frame means the spoke/agent reconnected — refresh once
                // to swap in live data + clear the "cached data" notice, even when
                // the auto-refresh knob is off (one-shot, not per-frame churn).
                if (window._csVmHadStale && typeof currentSubView !== 'undefined' && currentSubView === 'VM Server') {
                    window._csVmHadStale = false;
                    csVmTableRefreshSoon();
                }
                csWsRefresh();
            }
        };
        csWs.onclose = () => { csWs = null; scheduleCSReconnect(); };
        csWs.onerror = () => { try { csWs && csWs.close(); } catch (e) { console.error('connectCSWebSocket: error closing ws on onerror', e); } };
    } catch (e) { console.error('connectCSWebSocket: ws open failed, scheduling reconnect', e); csWs = null; scheduleCSReconnect(); }
}

// ── Realtime operations feed (per-VM reclone/provision/delete/clone phases) ──
// Fed by CS_PROGRESS events broadcast over /sim/ws (hub main.py). Each event is
// {cs_cmd_id, action, status, step, pct, vmid, message}. We keep a live map keyed
// by VM and render a compact feed; entries auto-expire ~12s after their last
// update (an op that finishes stops emitting progress), so no terminal is needed.
window._csLiveOps = window._csLiveOps || {};
const _CS_OP_LABEL = { reclone_vm: 'Recloning', delete_vm: 'Deleting', clone_lxc: 'Cloning CT', provision_unassigned: 'Provisioning', update_agent: 'Updating' };
// Actions that change the VM inventory/state shown in the VM Server table — the
// hub stamps prov_status / prunes a completed delete for exactly these (see
// main.py _VM_ACTION_STATE). Others (update_agent, …) don't touch the table.
const _CS_VM_OP_ACTIONS = new Set(['delete_vm', 'reclone_vm', 'clone_lxc', 'provision_unassigned']);
// Debounced immediate re-fetch of the VM Server table so a live op is reflected
// within a fetch RTT (the hub overlay already carries the transient state and
// prunes a completed delete) instead of only on the ≤15s burst cadence. A burst
// of progress frames coalesces into a single fetch.
window._csVmRefreshSoonTimer = null;
function csVmTableRefreshSoon() {
    if (window._csVmRefreshSoonTimer) return;
    window._csVmRefreshSoonTimer = setTimeout(async () => {
        window._csVmRefreshSoonTimer = null;
        if (typeof currentSubView === 'undefined' || currentSubView !== 'VM Server') return;
        try { await loadCSData('VM Server', currentSubChild, true); }
        catch (e) { /* the fast-refresh burst below covers the retry */ }
    }, 350);
}
// Live refresh for the VM Server → Overview in-flight panels (Provisioning now /
// Fleet Reclone), driven by cs_progress ws frames so the operations-in-flight
// list stays current within ~1s while an auto-prov or reclone batch runs —
// without rebuilding the whole Overview (no host-table churn / scroll reset).
// Debounced to coalesce a burst of frames, and self-sustaining every ~2.5s while
// work is still in flight (telemetry-driven reclone bars advance between frames).
window._csOvLiveTimer = null;
function csOverviewLiveRefresh() {
    if (typeof currentSubView === 'undefined' || currentSubView !== 'VM Server') return;
    if (!document.getElementById('cs-autoprov-live')) return;   // Overview not mounted
    if (window._csOvLiveTimer) return;                          // coalesce frame burst
    window._csOvLiveTimer = setTimeout(async () => {
        window._csOvLiveTimer = null;
        if (!document.getElementById('cs-autoprov-live')) return;
        try { await csVmLoad(); } catch (e) { return; }
        if (!document.getElementById('cs-autoprov-live')) return;   // navigated away mid-fetch
        csAutoProvLivePanel();
        csFleetRecloneProgress();
        if (window._csLiveOps && Object.keys(window._csLiveOps).length) setTimeout(csOverviewLiveRefresh, 2500);
    }, 800);
}
function csHandleLiveOp(d) {
    const key = (d.vmid != null && d.vmid !== '') ? 'vm' + d.vmid : (d.cs_cmd_id || '');
    if (!key) return;
    const st = String(d.status || '').toLowerCase();
    const terminal = (st === 'completed' || st === 'failed');
    const wasActive = !!window._csLiveOps[key];
    if (terminal) { delete window._csLiveOps[key]; }
    else { window._csLiveOps[key] = { vmid: d.vmid, action: d.action, step: d.step, pct: d.pct, ts: Date.now() }; }
    csRenderLiveOps();
    if (!window._csLiveOpsTicker) window._csLiveOpsTicker = pollManager.register(csRenderLiveOps, 2000);
    // Reflect VM-affecting ops in the VM Server TABLE (not just the live-ops
    // feed): refresh now on a NEW op or a TERMINAL (so a completed delete's row
    // drops immediately), and keep the sustained burst so intermediate telemetry
    // keeps flowing while the op runs.
    if (_CS_VM_OP_ACTIONS.has(d.action) && typeof currentSubView !== 'undefined' && currentSubView === 'VM Server') {
        if (terminal || !wasActive) csVmTableRefreshSoon();
        // On the Overview child, keep the in-flight panels (Provisioning now /
        // Fleet Reclone) live per-frame with a cheap targeted refresh instead of
        // the heavy full-page burst (which would churn the host table + reset the
        // panel's scroll). The VM table child keeps the sustained burst.
        if (document.getElementById('cs-autoprov-live')) csOverviewLiveRefresh();
        else csVmOpFastRefresh();
    }
}
function csRenderLiveOps() {
    const el = document.getElementById('cs-live-ops');
    if (!el) return;
    const now = Date.now();
    Object.keys(window._csLiveOps).forEach(k => { if (now - window._csLiveOps[k].ts > 12000) delete window._csLiveOps[k]; });
    const ops = Object.values(window._csLiveOps).sort((a, b) => (Number(a.vmid) || 0) - (Number(b.vmid) || 0));
    if (!ops.length) { el.innerHTML = ''; return; }
    el.innerHTML = `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <p class="text-sm font-bold text-slate-500 mb-2">Live operations <span class="text-slate-500 font-normal normal-case">(${ops.length} active)</span></p>
      <div class="space-y-1 max-h-48 overflow-y-auto">${ops.map(o => `<div class="flex items-center justify-between gap-2 text-xs py-0.5 border-b border-slate-100 last:border-0">
        <span class="font-mono text-slate-600">${csEscape(_CS_OP_LABEL[o.action] || o.action || 'op')} · VM ${csEscape(String(o.vmid != null ? o.vmid : '—'))}</span>
        <span class="px-2 py-0.5 rounded-full bg-sky-100 text-sky-700 font-bold text-xs"><span class="animate-spin inline-block w-2 h-2 rounded-full border-2 border-sky-500 border-t-transparent align-middle mr-1"></span>${csEscape(o.step || 'working')}${o.pct != null ? ' ' + o.pct + '%' : ''}</span>
      </div>`).join('')}</div></div>`;
}

function scheduleCSReconnect() {
    if (csWsReconnect) return;
    csWsReconnect = setTimeout(() => {
        csWsReconnect = null;
        if (typeof currentView !== 'undefined' && currentView === 'cs') connectCSWebSocket();
    }, 5000);
}

function disconnectCSWebSocket() {
    if (csWsReconnect) { clearTimeout(csWsReconnect); csWsReconnect = null; }
    if (csWsRefreshTimer) { clearTimeout(csWsRefreshTimer); csWsRefreshTimer = null; }
    if (csWs) { try { csWs.close(); } catch (e) { console.error('disconnectCSWebSocket: error closing ws', e); } csWs = null; }
}

// True while the user is actively focused on a form control anywhere on the
// page (typing in a text/number field, mid-interaction with a checkbox/select/
// textarea just clicked). loadCSData's re-render replaces the ENTIRE current
// view's innerHTML (csSet), which would otherwise wipe both the field's value
// AND focus/cursor position out from under an in-progress edit — matching
// what the original client-sim UI's per-field ``!input.matches(':focus')``
// guards prevented, but applied once at the render chokepoint instead of
// needing every render function to remember to add its own guard.
function csUserIsEditing() {
    const el = document.activeElement;
    if (el) {
        const tag = el.tagName;
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
    }
    // VM Server bulk-select: focus alone isn't enough here. Checking boxes
    // then moving toward Start/Stop/Delete shifts focus off any checkbox
    // (and off the page entirely once the mouse is down on the button) well
    // before the click lands, so a refresh landing in that gap wiped the
    // whole selection out from under the user even though they were still
    // actively mid-action. A checked box is a timing-independent signal that
    // the user has a pending selection, regardless of what currently has
    // focus — don't refresh (and rebuild the table from scratch) while one
    // exists.
    return !!document.querySelector('.cs-vm-sel:checked');
}

function csWsRefresh() {
    if (typeof currentView === 'undefined' || currentView !== 'cs') return;
    if (csWsRefreshTimer) return; // debounce
    csWsRefreshTimer = setTimeout(() => {
        csWsRefreshTimer = null;
        // Page-level denylist: never auto-refresh these even when idle.
        // Explicit renders (tab switch / Save / Refresh button) bypass this.
        const childKey = (typeof currentSubChild !== 'undefined' ? currentSubChild : '');
        // Match `primary::child` (a specific sub-tab) OR a bare `primary` (a
        // childless primary like Config — currentSubChild may also hold a stale
        // value from a prior primary, so the bare form is the reliable match).
        if (CS_NO_REFRESH.has(currentSubView + '::' + childKey) ||
            CS_NO_REFRESH.has(currentSubView)) return;
        // Auto-refresh throttle knob: -1 = OFF (manual Refresh only); >0 = skip
        // this pulse if less than the configured gap has elapsed since the last
        // telemetry-driven re-render (the next pulse retries, so a multi-spoke
        // frame storm coalesces to ~one refresh per gap). 0 = no throttle.
        if (csAutoRefreshGapS < 0) return;
        if (csAutoRefreshGapS > 0 && Date.now() - csLastAutoRefreshAt < csAutoRefreshGapS * 1000) return;
        // Don't stomp an in-progress edit on ANY page (Config, Auto-
        // Provisioning, Central API Setup, or a search box on a live-data
        // page) — skip this cycle and let the next telemetry pulse (~10s
        // later, debounced above) retry once the user is done.
        if (csUserIsEditing()) return;
        // Mark the refresh cycle in flight so csSet's innerHTML replace also
        // bails if the user focuses a field DURING a renderer's awaited fetch
        // (the pre-check above can't see that). Cleared in finally so a
        // thrown renderer still resets the gate.
        csRefreshInFlight = true;
        csLastAutoRefreshAt = Date.now();
        loadCSData(currentSubView, currentSubChild, true).finally(
            () => { csRefreshInFlight = false; });
    }, 1500);
}

/* ---------------------------------------------------------------------------
 * Dispatcher — called from main.js setSubView / initView + the Refresh button
 * ------------------------------------------------------------------------- */

async function loadCSData(subMenu, child, force) {
    const menu = subMenu || (typeof currentSubView !== 'undefined' ? currentSubView : 'Dashboard');
    // Resolve the active child for two-tier primaries. A primary with no
    // children (per VIEW_CHILDREN) ignores child entirely and renders its
    // primary view; a primary WITH children defaults to its first child.
    const kids = (typeof VIEW_CHILDREN !== 'undefined' && VIEW_CHILDREN.cs && VIEW_CHILDREN.cs[menu]) || null;
    let c = (child !== undefined && child !== null && child !== '') ? child
            : (typeof currentSubChild !== 'undefined' ? currentSubChild : '');
    if (!kids) c = '';
    else if (!c) c = kids[0];

    csLoading(`Loading ${menu}${c ? ' · ' + c : ''}…`);
    try {
        // Registered child renderer (waves register these as they land).
        const r = window.CS_CHILD_RENDERERS && CS_CHILD_RENDERERS[menu + '::' + c];
        if (c && r) {
            await r(force);
        } else if (c && kids && c !== kids[0]) {
            // A non-default child that hasn't been ported yet — show a clear
            // "in progress" card instead of silently re-rendering the primary.
            csChildPlaceholder(menu, c);
        } else {
            switch (menu) {
                case 'Dashboard': await csRenderSimulations(force); break;
                case 'Clients':     await csRenderClients(force); break;
                case 'Central':     await csRenderCentral(force); break;
                case 'Central On-Prem': await csRenderCentralOnPrem(force); break;
                case 'Mist':        await csRenderMist(force); break;
                case 'Config':      await csRenderConfigSimulation(force); break;
                case 'Setup':       await csRenderSetup(force); break;
                case 'VM Server':   await csRenderVmServer(force); break;
                case 'Spoke Management': await csRenderSpokeManagement(force); break;
                case 'L1 Switches': await csRenderL1Switches(force); break;
                case 'Assistant':   await csRenderAssistant(force); break;
                default:            csSet(csEmpty('Unknown Simulations view.'));
            }
        }
    } catch (err) {
        console.error(`loadCSData: could not load ${menu}:`, err);
        csSet(csErrorBox(`Could not load ${menu}`, err));
    }
    connectCSWebSocket();
}

// Per-child render registry. Waves populate this as each child view is ported:
//   CS_CHILD_RENDERERS['VM Server::VMs'] = csRenderVmServerVms;
// Keys are `${primary}::${child}`. An unregistered child falls back to the
// primary renderer (default child) or a placeholder (non-default child) above.
window.CS_CHILD_RENDERERS = window.CS_CHILD_RENDERERS || {};

// Placeholder for a child tab whose port is scheduled in a later wave. Keeps
// the two-tier nav structure fully visible without breaking working primaries.
function csChildPlaceholder(primary, child) {
    csSetToolbar('');
    csSet(`<div class="max-w-2xl mx-auto mt-10">
        <div class="hpe-card rounded-lg p-8 shadow-sm text-center">
            <div class="text-3xl mb-3">🚧</div>
            <h3 class="text-lg font-bold text-navy mb-1">${csEscape(primary)} · ${csEscape(child)} ${helpIcon('cs', null, 'Simulations help')}</h3>
            <p class="text-sm text-slate-500">This section is part of the ongoing webui-hub → cs module port and will be populated in a coming wave. The structure is in place so the navigation matches the original.</p>
        </div>
    </div>`);
}
// Exposed globally (main.js / onclick refer to loadCSData).
window.loadCSData = loadCSData;
window.connectCSWebSocket = connectCSWebSocket;
window.disconnectCSWebSocket = disconnectCSWebSocket;

// L1 Switches (Virtual Switch Board) primary — the view itself is an ES
// module (js/views/l1-switches.js, registered as lmViews.l1switches); this
// dispatcher hands it the #cs-content pane. The submenu is only exposed while
// the tenant's "Configure L1 Switches" gate is on (main.js _refreshCsL1Flag),
// and the module re-checks the gate on render, so a stale page shows a
// pointer card instead of acting on the VSB.
async function csRenderL1Switches(force) {
    if (typeof lmViews !== 'undefined' && typeof lmViews.l1switches === 'function') {
        await lmViews.l1switches(csEl('cs-content'));
    } else {
        csSet(csEmpty('The L1 Switches view did not load.', 'js/views/l1-switches.js is not registered — reload the page.'));
    }
}

/* ===========================================================================
 * 1. Simulations — checks / hardware / client-count
 *    GET /sim/api/aggregate/central?tenant_id={T}
 * ========================================================================= */

// Simulations → default child is 'Checks'. Children: Checks / Hardware / Client Count.
// All three read aggregate/central and render one dimension across spokes.
async function csSimLoadCentral() {
    try { return await csFetch(`/aggregate/central?tenant_id=${csTenant()}`) || {}; }
    catch (e) { console.error('csSimLoadCentral: aggregate/central fetch failed (likely 404/stub)', e); csSetToolbar(''); csSet(csEmpty('No simulation data yet.',
        'The /sim/api/aggregate/central endpoint is not wired in the backend yet (UI-first phase).')); return null; }
}

// MIRROR of csSimLoadCentral — the Dashboard Checks/Hardware/Client-Count tiles
// call this to read s.mist_status (the per-spoke Mist status block). Separate
// product; never shares Central's fetch or cache.
async function csSimLoadMist() {
    try { return await csFetch(`/aggregate/mist?tenant_id=${csTenant()}`) || {}; }
    catch (e) { console.error('csSimLoadMist: aggregate/mist fetch failed', e); return null; }
}

function csSimSpokes(data) {
    const spokes = (data && data.spokes) || [];
    if (spokes.length === 0) {
        csSetToolbar(''); csSet(csEmpty('No spokes reporting simulation data yet.',
            'Once spokes check in, their sim checks, hardware alerts, and client counts will appear here.'));
        return null;
    }
    return spokes;
}

function csCheckBuckets(st) {
    // st ∈ {'OK','ERROR','WARN','UNKNOWN',...} → bucket label
    const s = String(st || '').toUpperCase();
    if (s === 'OK' || s === 'PASS' || s === 'FUNCTIONAL') return 'functional';
    if (s === 'ERROR' || s === 'FAIL' || s === 'CRITICAL') return 'failing';
    if (s === 'WARN' || s === 'WARNING') return 'warning';
    return 'unknown';
}


window.csToggleKillSwitch = async function (on) {
    if (on && !confirm("EMERGENCY STOP: halt all simulations on this tenant's cs spoke?")) return;
    try {
        await csFetch(`/${csTenant()}/kill-switch?tenant_id=${csTenant()}`,
            { method: 'POST', body: JSON.stringify({ on }) });
        if (typeof showToast === 'function') showToast(on ? 'Kill switch ON — sims halted' : 'Kill switch OFF — sims resumed', on ? 'error' : 'success');
        loadCSData(currentSubView, currentSubChild, true);
        if (typeof window.csKillSwitchMountChip === 'function') window.csKillSwitchMountChip('cs-ks-chip');
    } catch (e) { console.error('csToggleKillSwitch: toggle failed', e); if (typeof showToast === 'function') showToast('Kill-switch toggle failed: ' + (e.message || e), 'error'); }
};

// Compact kill-switch control mounted into the Clients child strip (All/T1/T2),
// pinned far right by renderSecondaryNav. Reads the same GET /kill-switch state
// as the banner and toggles via csToggleKillSwitch. Spoke-offline → a muted label.
window.csKillSwitchMountChip = async function (elId) {
    const el = document.getElementById(elId);
    if (!el) return;
    let ks = false, connected = false;
    try {
        const r = await csFetch(`/${csTenant()}/kill-switch?tenant_id=${csTenant()}`);
        ks = r && r.kill_switch; connected = !!(r && r.spoke_connected);
    } catch (e) { console.warn('csKillSwitchMountChip: read failed', e); }
    if (!connected) {
        el.innerHTML = `<span class="text-xs normal-case tracking-normal text-slate-500">Kill switch: spoke offline</span>`;
        return;
    }
    const ksBtn = ks
        ? `<button onclick="csToggleKillSwitch(false)" title="Simulations halted — click to resume"
             class="normal-case tracking-normal bg-red-600 hover:bg-red-700 text-white px-3 py-1 rounded-full text-xs font-bold">▶ Resume Sims</button>`
        : `<button onclick="csToggleKillSwitch(true)" title="Emergency stop all simulations on this tenant"
             class="normal-case tracking-normal bg-white hover:bg-red-50 text-red-600 border border-red-300 px-3 py-1 rounded-full text-xs font-bold">⛔ Emergency Stop</button>`;
    // Purge Clients lives next to the Emergency Stop chip in this same strip,
    // sized identically to it (px-3 py-1 rounded-md text-xs font-bold, outline
    // red). Shown only on the Clients child strip — purge is client-specific.
    // Moved here from the csRenderClients toolbar so the destructive action sits
    // with the other emergency control at the top of the view.
    const purgeBtn = (typeof currentSubView !== 'undefined' && currentSubView === 'Clients')
        ? `<button id="cs-purge-clients-btn" onclick="csPurgeClients(this)" title="Remove all client records from memory and disk"
             class="normal-case tracking-normal bg-white hover:bg-red-50 text-red-600 border border-red-300 px-3 py-1 rounded-full text-xs font-bold">🗑 Purge Clients</button>`
        : '';
    el.innerHTML = ksBtn + purgeBtn;
};

// (A) Alert / (I) Insight tag for a check row, from the tenant's monitored_checks
// (window._csCheckType, keyed by BARE lowercased id so a Central:/Mist: prefix
// never hides the match). Empty when the check isn't a monitored alert/insight.
function csCheckTypeTag(checkId) {
    const t = (window._csCheckType || {})[String(checkId || '').trim().replace(/^(central|mist):/i, '').toLowerCase()];
    if (t === 'alert') return '<span class="text-xs" title="Alert">🔔</span> ';
    if (t === 'insight') return '<span class="text-xs" title="Insight">ℹ️</span> ';
    return '';
}

async function csRenderSimulations() {
    // Simulations → Checks child (default).
    csSetToolbar('');
    // Kill switch moved to the Checks/Hardware/Client Count child strip
    // (renderSecondaryNav → csKillSwitchMountChip), pinned far right — no longer
    // a content banner here.
    const data = await csSimLoadCentral();
    const spokes = csSimSpokes(data);
    if (!spokes) return;
    // 30-day per-check health history (for the strip under each check row) +
    // per-check success-% (polls OK) over 24h/7d/4w.
    try {
        const _ch = (await csFetch(`/aggregate/central-health?tenant_id=${csTenant()}`)) || {};
        window._csHealthDaily = _ch.daily || {};
        window._csHealthSuccess = _ch.success || {};
    } catch (e) { console.error('central-health fetch failed', e); window._csHealthDaily = {}; window._csHealthSuccess = {}; }
    window._csHealthHourly = window._csHealthHourly || {};
    // Type map for the (A)/(I) row tag: bare lowercased check id → 'alert'|'insight'
    // from the tenant's monitored_checks. Rebuilt each render.
    try {
        const _cfg = (await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`)) || {};
        const _mc = Array.isArray(_cfg.monitored_checks) ? _cfg.monitored_checks : [];
        window._csCheckType = {};
        _mc.forEach(c => { if (c && c.id) window._csCheckType[String(c.id).trim().replace(/^(central|mist):/i, '').toLowerCase()] = c.type || 'alert'; });
    } catch (e) { window._csCheckType = window._csCheckType || {}; }
    // Collect the universe of check ids + per-bucket counts.
    const checkIds = new Set();
    let bf = 0, bw = 0, bo = 0;
    spokes.forEach(s => {
        const sm = (s.central_status && s.central_status.status) || {};
        Object.keys(sm).forEach(w => Object.keys(sm[w]).forEach(c => {
            checkIds.add(c);
            const b = csCheckBuckets(sm[w][c] && sm[w][c].status);
            if (b === 'failing') bf++; else if (b === 'warning') bw++; else if (b === 'functional') bo++;
        }));
    });
    const ids = Array.from(checkIds).sort();
    csSetToolbar(`<input id="cs-sim-q" oninput="csSimChecksFilterKey()" placeholder="Filter by site or check…" class="bg-white border border-slate-300 rounded-md px-3 py-1.5 text-sm outline-none focus:ring-2 focus:ring-green-500 w-72">
      <select id="cs-sim-bucket" onchange="csSimChecksFilter()" class="bg-white border border-slate-300 rounded-md px-3 py-1.5 text-sm outline-none focus:ring-2 focus:ring-green-500">
        <option value="">All statuses</option><option value="failing">Failing</option><option value="warning">Warning</option><option value="functional">Functional</option><option value="unknown">Unknown</option>
      </select>`);
    const pills = csSummaryRow([[spokes.length, 'Spokes'], [ids.length, 'Checks'], [bf, 'Failing'], [bw, 'Warning']]);
    // Build a flat row per (spoke, site, check) for filtering.
    window._csSimCheckRows = [];
    spokes.forEach(s => {
        const sm = (s.central_status && s.central_status.status) || {};
        const name = s.spoke_name || s.spoke_id;
        Object.keys(sm).forEach(w => Object.keys(sm[w]).forEach(c => {
            const cell = sm[w][c];
            window._csSimCheckRows.push({ spoke: name, site: w, check: c, status: cell && cell.status, detail: cell });
        }));
    });
    // Client OS mix (10 Tesla / 40 Windows / 500 Linux) from the Central browse
    // payload, which is 60s-cached — opening the dashboard doesn't hit Central.
    // Filled in ASYNC so the dashboard paints immediately instead of blocking on
    // a browse; the strip stays empty if Central is unreachable.
    csSet(`<div class="space-y-4">${pills}<div id="cs-dash-os"></div><div id="cs-sim-checks-body"></div></div>`);
    csOsStripAsync('cs-dash-os');
    csSimChecksFilter();
}

window.csSimChecksFilter = function () {
    const q = (csEl('cs-sim-q') && csEl('cs-sim-q').value || '').toLowerCase();
    const bucket = csEl('cs-sim-bucket') && csEl('cs-sim-bucket').value;
    const rows = (window._csSimCheckRows || []).filter(r => {
        if (bucket && csCheckBuckets(r.status) !== bucket) return false;
        if (!q) return true;
        return (r.spoke + ' ' + r.site + ' ' + r.check).toLowerCase().includes(q);
    });
    // Order: errors (red) first, warnings (yellow) second, functional (green) third.
    const _rank = s => { const b = csCheckBuckets(s); return b === 'failing' ? 0 : b === 'warning' ? 1 : b === 'functional' ? 2 : 3; };
    rows.sort((a, b) => _rank(a.status) - _rank(b.status) || (a.site + a.check).localeCompare(b.site + b.check));
    const body = csEl('cs-sim-checks-body');
    if (!rows.length) { body.innerHTML = csEmpty('No checks match.', 'Adjust the filter above.'); return; }
    const rh = rows.map(r => {
      const daily = ((window._csHealthDaily || {})[r.site] || {})[r.check];
      const bar = csHealthBar(daily, r.site, r.check);
      const sx = ((window._csHealthSuccess || {})[r.site] || {})[r.check] || {};
      return `<tr>
      <td class="px-3 pt-2 pb-1 font-mono text-xs text-slate-600">${csEscape(r.site)}</td>
      <td class="px-3 pt-2 pb-1 font-mono text-xs">${csCheckTypeTag(r.check)}${csEscape(r.check)}</td>
      <td class="px-3 pt-2 pb-1">${csStatusBadge(r.status)}</td>
      <td class="px-3 pt-2 pb-1 text-right">${csPct(sx.h24)}</td>
      <td class="px-3 pt-2 pb-1 text-right">${csPct(sx.d7)}</td>
      <td class="px-3 pt-2 pb-1 text-right">${csPct(sx.w4)}</td>
      <td class="px-3 pt-2 pb-1 text-xs text-slate-500">${csEscape((r.detail && (r.detail.message || r.detail.last_error)) || '—')}${_csFormatCcDebug(r.detail && r.detail.debug)}</td>
    </tr>${bar ? `<tr><td colspan="7" class="px-3 pb-2 pt-0">${bar}</td></tr>` : ''}`;
    }).join('');
    body.innerHTML = csTable(['Site', 'Check', 'Status', '24h', '7d', '4w', 'Detail'], rh);
};

// Keystroke-debounced entry point for the free-text filter input (the bucket
// <select> stays on the immediate onchange= above). See csDebounce.
window.csSimChecksFilterKey = csDebounce(window.csSimChecksFilter, 200);

// Success-% cell for the checks table — % of polls OK over a window. Colored by
// band (≥99 green, ≥95 amber, else red); em-dash when no graded samples.
function csPct(v) {
    if (v === null || v === undefined) return '<span class="text-slate-500">—</span>';
    const col = v >= 99 ? 'text-emerald-600' : (v >= 95 ? 'text-amber-600' : 'text-red-500');
    const n = Number.isInteger(v) ? v : v;
    return `<span class="${col} font-semibold text-xs" title="${v}% of polls OK">${n}%</span>`;
}

// ── Per-check 30-day health strip (green/yellow/red) ─────────────────────────
// Full-width, thin daily bar rendered on its own row under each check. One
// segment per day, colored by the WORST status seen that day; the per-day title
// shows the green/yellow/red counts. Hovering a day pops the hourly breakdown
// (lazy-fetched once per check). Data from GET /aggregate/central-health.
// Share of FAILING probes in a bucket at or above which the segment goes red.
// Below it a failure is a WARNING: one bad probe in a busy cycle is noise, and
// painting the whole day red for it made the 30-day strip a wall of red that
// stopped distinguishing "briefly flaky" from "actually down".
const CS_HEALTH_RED_RATIO = 0.25;

// Segment colour for one health bucket (a day on the strip, an hour in the
// popup). Shared by BOTH so the two can't drift — they were separate copies of
// the same `e > 0 ? red : …` rule.
//   red    — failing probes are >= CS_HEALTH_RED_RATIO of the bucket
//   amber  — some failing (but under the ratio), or any warning probes
//   green  — probes ran, none failed or warned
//   grey   — no probes in the bucket (n/a only, or nothing recorded)
// `n` (n/a) is deliberately EXCLUDED from the denominator: a check that was not
// applicable did not fail, and counting it would dilute the ratio and hide real
// failures on a mostly-idle day.
function csHealthSegColor(d) {
    const o = Number((d && d.o) || 0), w = Number((d && d.w) || 0), e = Number((d && d.e) || 0);
    const total = o + w + e;
    if (!total) return '#cbd5e1';
    if (e > 0 && (e / total) >= CS_HEALTH_RED_RATIO) return '#ef4444';
    if (e > 0 || w > 0) return '#f59e0b';
    return '#10b981';
}

// "3/40 failing (8%)" — so the colour is explainable on hover rather than
// something the operator has to reverse-engineer from the counts.
function csHealthRatioText(d) {
    const o = Number((d && d.o) || 0), w = Number((d && d.w) || 0), e = Number((d && d.e) || 0);
    const total = o + w + e;
    if (!total) return 'no probes';
    const pct = Math.round((e / total) * 100);
    return `${e}/${total} failing (${pct}%)`
         + (e > 0 && (e / total) < CS_HEALTH_RED_RATIO
            ? ` — under ${Math.round(CS_HEALTH_RED_RATIO * 100)}%, shown as warning` : '');
}

function csHealthBar(daily, site, check) {
    if (!daily || !daily.length) return '';
    const pad = Math.max(0, 30 - daily.length);
    const padHtml = `<div style="flex:1 1 0;background:#eef2f6"></div>`.repeat(pad);
    const segs = daily.map(d => {
        const date = new Date(d.d * 1000).toISOString().slice(0, 10);
        const t = `${date}: ${d.o || 0} green / ${d.w || 0} yellow / ${d.e || 0} red${d.n ? ' / ' + d.n + ' n/a' : ''}`
                + ` · ${csHealthRatioText(d)}`;
        return `<div class="cs-hbar-seg" style="flex:1 1 0;background:${csHealthSegColor(d)};cursor:pointer"
                     data-day="${d.d}" title="${csEscape(t)}"></div>`;
    }).join('');
    return `<div class="cs-hbar flex gap-px h-2 rounded overflow-hidden w-full"
                 data-site="${csEscape(site)}" data-check="${csEscape(check)}"
                 onmouseover="csHealthHover(event)" onmouseleave="csHealthHoverOut()"
                 title="30-day health — hover a day for the hourly breakdown">${padHtml}${segs}</div>`;
}

async function csHealthLoadHourly(site, check) {
    const k = site + '\x1f' + check;
    window._csHealthHourly = window._csHealthHourly || {};
    if (window._csHealthHourly[k]) return window._csHealthHourly[k];
    try {
        const r = await csFetch(`/aggregate/central-health?tenant_id=${csTenant()}&site=${encodeURIComponent(site)}&check=${encodeURIComponent(check)}`);
        window._csHealthHourly[k] = (r && r.hourly) || [];
    } catch (e) { window._csHealthHourly[k] = []; }
    return window._csHealthHourly[k];
}

// Two-digit hour label ("07", "13") for the per-hour cells.
function _csHbarHH(i) { return (i < 10 ? '0' + i : '' + i); }

window.csHealthHover = async function (ev) {
    const seg = ev.target.closest && ev.target.closest('.cs-hbar-seg');
    const bar = ev.target.closest && ev.target.closest('.cs-hbar');
    if (!seg || !bar) return;
    clearTimeout(window._csHbarHideTimer);   // (re)entering the strip cancels a pending hide
    const site = bar.getAttribute('data-site'), check = bar.getAttribute('data-check');
    const day = parseInt(seg.getAttribute('data-day'), 10);
    const rect = seg.getBoundingClientRect();
    const hourly = await csHealthLoadHourly(site, check);
    const byHour = {};
    hourly.filter(h => h.h >= day && h.h < day + 86400).forEach(h => { byHour[Math.floor((h.h - day) / 3600)] = h; });
    const slots = Array.from({ length: 24 }, (_, i) => {
        const h = byHour[i];
        // Same ratio rule as the day strip (csHealthSegColor) — an hour with one
        // bad probe out of many is a warning, not an outage. Each cell carries
        // its own title so the operator can hover a single hour to read exactly
        // what made it red/yellow (the hour window + the green/yellow/red probe
        // counts and the failing ratio that drove the colour).
        const c = h ? csHealthSegColor(h) : '#e2e8f0';
        const t = h ? `${_csHbarHH(i)}:00–${_csHbarHH((i + 1) % 24)}:00 — ${h.o || 0} green / ${h.w || 0} yellow / ${h.e || 0} red · ${csHealthRatioText(h)}`
                    : `${_csHbarHH(i)}:00 — no probes recorded`;
        return `<div class="cs-hbar-hour" style="width:8px;height:18px;background:${c};cursor:default" title="${csEscape(t)}"></div>`;
    }).join('');
    let pop = document.getElementById('cs-hbar-pop');
    if (!pop) {
        pop = document.createElement('div');
        pop.id = 'cs-hbar-pop';
        // Keep the popup up while the pointer is ON it, so the operator can
        // travel from the day strip onto an individual hour cell; leaving the
        // popup schedules the same grace hide as leaving the strip.
        pop.addEventListener('mouseenter', () => clearTimeout(window._csHbarHideTimer));
        pop.addEventListener('mouseleave', () => window.csHealthHoverOut());
        document.body.appendChild(pop);
        if (!window._csHbarGlobalWired) {
            window._csHbarGlobalWired = true;
            // A scroll or a window blur strands the popup (its anchor slides out
            // from under it) — force-hide on either. csSet() force-hides on a
            // view re-render.
            window.addEventListener('scroll', () => window.csHealthHidePop(), true);
            window.addEventListener('blur', () => window.csHealthHidePop());
        }
    }
    const date = new Date(day * 1000).toISOString().slice(0, 10);
    pop.innerHTML = `<div style="font-size:12px;color:#64748b;margin-bottom:4px">${csEscape(check)} · ${date} · hourly <span style="opacity:.55">— hover an hour</span></div><div style="display:flex;gap:1px">${slots}</div>`;
    pop.style.cssText = 'position:fixed;z-index:9999;background:white;border:1px solid #cbd5e1;border-radius:6px;padding:6px;box-shadow:0 4px 12px rgba(0,0,0,.15);pointer-events:auto';
    pop.style.left = Math.min(rect.left, window.innerWidth - 230) + 'px';
    pop.style.top = (rect.bottom + 4) + 'px';
    pop.style.display = 'block';
};

// Grace hide: leaving the strip (or the popup) doesn't hide immediately, giving
// the pointer a moment to cross the small gap onto the popup — which cancels the
// timer. This is what makes the individual hour cells reachable.
window.csHealthHoverOut = function () {
    clearTimeout(window._csHbarHideTimer);
    window._csHbarHideTimer = setTimeout(() => {
        const pop = document.getElementById('cs-hbar-pop');
        if (pop) pop.style.display = 'none';
    }, 180);
};

// Immediate, unconditional hide — used when the view is torn down/re-rendered
// or the page scrolls, so a popup can never linger onto the next screen.
window.csHealthHidePop = function () {
    clearTimeout(window._csHbarHideTimer);
    const pop = document.getElementById('cs-hbar-pop');
    if (pop) pop.style.display = 'none';
};

async function csRenderSimHardware() {
    csSetToolbar('');
    const data = await csSimLoadCentral();
    const spokes = csSimSpokes(data);
    if (!spokes) return;
    let total = 0;
    spokes.forEach(s => { (((s.central_status || {}).hardware_alerts) || []).forEach(a => { total += a.total || 0; }); });
    const pills = csSummaryRow([[spokes.length, 'Spokes'], [total, 'Alerts'], [data.mode || '—', 'Mode']]);
    const cards = spokes.map(s => {
        const hw = ((s.central_status || {}).hardware_alerts) || [];
        let html;
        if (!hw.length) html = `<p class="text-xs text-slate-500 italic">No hardware alerts.</p>`;
        else {
            const rows = hw.map(a => `<tr>
              <td class="px-3 py-2">${csEscape(a.name || a.id)}</td>
              <td class="px-3 py-2">${csEscape(a.device_type || '—')}</td>
              <td class="px-3 py-2 font-bold ${a.total > 0 ? 'text-amber-600' : 'text-slate-500'}">${csEscape(a.total || 0)}</td>
            </tr>`).join('');
            html = csTable(['Check', 'Type', 'Alerts'], rows);
        }
        return `<details class="hpe-card rounded-lg p-0 shadow-sm overflow-hidden">
          <summary class="flex items-center justify-between px-5 py-3 cursor-pointer hover:bg-slate-50">
            <span class="font-bold text-slate-700">${csEscape(String(s.spoke_name || s.spoke_id || '').toUpperCase())}</span>${csOnlineBadge(s.spoke_online)}${csThrottleBadge(s.spoke_id)}
          </summary>
          <div class="px-5 pb-5 border-t border-slate-100">${html}</div>
        </details>`;
    }).join('');
    csSet(`<div class="space-y-4">${pills}${cards}</div>`);
}

async function csRenderSimClientCount() {
    csSetToolbar('');
    const data = await csSimLoadCentral();
    const spokes = csSimSpokes(data);
    if (!spokes) return;
    let sites = 0, cur = 0;
    spokes.forEach(s => {
        const cc = (s.central_status && s.central_status.client_count_status) || {};
        Object.keys(cc).forEach(w => { sites++; cur += (cc[w] && cc[w].current) || 0; });
    });
    const pills = csSummaryRow([[spokes.length, 'Spokes'], [sites, 'Sites'], [cur, 'Current Clients'], [data.mode || '—', 'Mode']]);
    const cards = spokes.map(s => {
        const cc = (s.central_status && s.central_status.client_count_status) || {};
        const ccSites = Object.keys(cc);
        let html;
        if (!ccSites.length) html = `<p class="text-xs text-slate-500 italic">No client-count data.</p>`;
        else {
            const rows = ccSites.map(w => {
                const c = cc[w] || {};
                return `<tr>
                  <td class="px-3 py-2 font-mono text-xs text-slate-600">${csEscape(c.site_name || w)}</td>
                  <td class="px-3 py-2">${csStatusBadge(c.status)}</td>
                  <td class="px-3 py-2 font-bold text-slate-700">${csEscape(c.current || 0)}</td>
                  <td class="px-3 py-2 text-slate-500">${csEscape(c.wired != null ? c.wired : '—')}</td>
                  <td class="px-3 py-2 text-slate-500">${csEscape(c.wireless != null ? c.wireless : '—')}</td>
                  <td class="px-3 py-2 text-slate-500">${csEscape(c.hourly_avg != null ? c.hourly_avg : '—')}</td>
                  <td class="px-3 py-2 ${c.drop_pct > 0 ? 'text-amber-600' : 'text-slate-500'}">${csEscape(c.drop_pct != null ? c.drop_pct + '%' : '—')}</td>
                  <td class="px-3 py-2 text-slate-500">${csEscape(c.max_7day != null ? c.max_7day : '—')}</td>
                  <td class="px-3 py-2 text-slate-500">${csEscape(c.max_30day != null ? c.max_30day : '—')}</td>
                </tr>`;
            }).join('');
            html = csTable(['Site', 'Status', 'Current', 'Wired', 'Wireless', 'Hourly Avg', 'Drop %', '7d Peak', '30d Peak'], rows);
        }
        return `<details class="hpe-card rounded-lg p-0 shadow-sm overflow-hidden">
          <summary class="flex items-center justify-between px-5 py-3 cursor-pointer hover:bg-slate-50">
            <span class="font-bold text-slate-700">${csEscape(String(s.spoke_name || s.spoke_id || '').toUpperCase())}</span>${csOnlineBadge(s.spoke_online)}${csThrottleBadge(s.spoke_id)}
          </summary>
          <div class="px-5 pb-5 border-t border-slate-100">${html}</div>
        </details>`;
    }).join('');
    csSet(`<div class="space-y-4">${pills}${cards}</div>`);
}

// Headline stat tile. Chrome + label match the Telemetry Freshness panel
// (csFreshnessPanel) so the Details page reads as ONE family instead of two —
// its grey-filled tiles sat directly above Freshness's bordered white ones.
// Keeps the larger centred value: this is the headline row, not a data grid.
function csStat(label, value) {
    return `<div class="rounded-md border border-slate-200 bg-white px-3 py-2 text-center">
      <p class="text-xs text-slate-500">${csEscape(label)}</p>
      <div class="text-xl font-mono font-bold text-slate-700 mt-1">${csEscape(value)}</div>
    </div>`;
}

// Compact key/value tile for the Details telemetry grid. Replaces the old
// full-width 2-column csTable whose Value column stretched across the entire
// content width and left a huge empty band on wide screens — tiling the
// entries into a responsive grid (csRenderVmServerDetails) packs the data
// across the available width instead. Object values are stringified; long
// values wrap (break-all) and are scroll-capped so one giant blob can't blow
// out a single tile's height.
function csKvTile(k, v) {
    const raw = (v !== null && typeof v === 'object') ? JSON.stringify(v) : String(v === null ? '' : v);
    const long = raw.length > 64;
    // Freshness-panel treatment (see csStat). break-all + the max-h scroll are
    // kept: this grid renders arbitrary telemetry values, some of them long.
    return `<div class="rounded-md border border-slate-200 bg-white px-3 py-2">
      <p class="text-xs text-slate-500 break-all">${csEscape(k)}</p>
      <div class="text-sm font-mono font-bold text-slate-700 break-all${long ? ' max-h-28 overflow-auto' : ''}">${csEscape(raw)}</div>
    </div>`;
}

// Full-width Auto-Provisioning card for the Details view. The ``provision``
// block (px.provision) is a nested object — rendering it through csKvTile
// stringifies the whole thing into one tile with heavy word-wrapping and no
// structure. Instead this formats the diagnostic fields readably (mirrors
// csRefreshAutoProvStatus) and spans the full content width so the reason
// string and config snapshot have room. Rendered LAST in the Details layout
// (after the telemetry grid), full-width via col-span-all.
function csProvisionCard(px) {
    const prov = (px && px.provision) || {};
    if (!Object.keys(prov).length) {
        return `<div class="rounded-md border border-slate-200 bg-white px-3 py-2 col-span-1 sm:col-span-2 lg:col-span-3 xl:col-span-4">
      <p class="text-xs text-slate-500 mb-1">Auto-Provisioning</p>
      <div class="text-sm text-slate-500">No provision diagnostic reported by this host's agent.</div>
    </div>`;
    }
    const cfg = prov.config || {};
    const reason = prov.reason ? csEscape(String(prov.reason)) : '—';
    const loopOn = !!prov.loop_running;
    const csOn = !!prov.cs_enabled;
    const autoOn = _autoProvEffective(prov.auto_provision_on) === true;
    const vidpids = (cfg.dongle_vidpids != null) ? csEscape(String(cfg.dongle_vidpids)) : '—';
    const img1 = cfg.image1_template_id ? 'yes' : (cfg.image1_template_id === false ? 'no' : '—');
    const img2 = cfg.image2_template_id ? 'yes' : (cfg.image2_template_id === false ? 'no' : '—');
    const maxSlots = (cfg.max_slots != null) ? csEscape(String(cfg.max_slots)) : '—';
    const vr = cfg.vmid_range || {};
    const vrStr = (vr && (vr.start || vr.end)) ? `${csEscape(String(vr.start))}–${csEscape(String(vr.end))}` : '—';
    const active = (cfg.active_usb_vms != null) ? csEscape(String(cfg.active_usb_vms)) : '—';
    // provision_halt is an OBJECT {halted,reason,cpu_pct,cpu_threshold,...} —
    // format it; String()'ing it yielded "Halt: [object Object]".
    const h = prov.halt || null;
    const halt = (h && h.halted)
        ? `${csEscape(String(h.reason || 'load'))} — CPU ${h.cpu_pct}% ≥ ${h.cpu_threshold}%, Mem ${h.mem_pct}% ≥ ${h.mem_threshold}%`
        : '';
    // Delete-gate decision trace — WHAT auto-prov decides on and WHY it did or
    // did not shed a VM. Its `reason` already carries the 1h averages vs the
    // thresholds, which is why the separate gate_averages line was removed.
    const dg = (px && px.delete_gate) || {};
    let dgLine = '';
    if (dg && dg.reason) {
        const cd = dg.cooldown_remaining_s ? ` · cooldown ${dg.cooldown_remaining_s}s` : '';
        const cand = (dg.eligible_candidates != null) ? ` · ${dg.eligible_candidates} eligible` : '';
        const shed = (dg.last_torn_down && dg.last_torn_down.length);
        dgLine = `<div class="${shed ? 'text-emerald-700' : 'text-slate-700'}"><b>Delete gate:</b> ${csEscape(String(dg.reason))}${cand}${cd}</div>`;
    }
    // Status chips: CS-enabled, loop-running, auto-provision-on. Amber when a
    // gate is closed (the most common "enabled but nothing provisions" causes).
    const chip = (label, ok) => `<span class="inline-block rounded-full px-2 py-0.5 text-xs font-bold ${ok ? 'bg-emerald-100 text-emerald-700' : 'bg-amber-100 text-amber-700'}">${csEscape(label)}</span>`;
    let html = `<div class="rounded-md border border-slate-200 bg-white px-3 py-2 col-span-1 sm:col-span-2 lg:col-span-3 xl:col-span-4">
      <div class="flex items-center gap-2 mb-2">
        <p class="text-xs text-slate-500">Auto-Provisioning</p>
        ${chip(csOn ? 'CS-enabled' : 'CS disabled', csOn)}${chip(loopOn ? 'loop running' : 'loop stopped', loopOn)}${chip(autoOn ? 'auto-provision on' : 'auto-provision off', autoOn)}
      </div>
      <div class="text-sm text-slate-700 space-y-1">
        <div><b>Last pass:</b> ${reason}${loopOn ? '' : ' <span class="text-amber-600">(provision loop not running — check the pxmx agent log)</span>'}</div>
        ${halt ? `<div class="text-amber-600"><b>Halt:</b> ${halt}</div>` : ''}
        ${dgLine}
        
        <div><b>Config:</b> dongle_vidpids=${vidpids} · image1=${img1} · image2=${img2} · max_slots=${maxSlots} · vmid_range=${vrStr} · active_usb_vms=${active}</div>
      </div>
    </div>`;
    return html;
}

// USB dongle count for a host — the number of physical dongles, NOT the number
// of distinct VID:PID types. The pxmx agent's cs_usb_telemetry scans
// /sys/bus/usb/devices and emits one entry PER PHYSICAL DEVICE under
// proxmox.present_usb (certified) and proxmox.unknown_usb (uncertified) — keyed
// by bus_path, NOT deduped by vidpid — and drops ignored vidpids entirely. So
// present_usb.length + unknown_usb.length IS the physical dongle count (ignored
// dongles excluded). proxmox.usb_state is only the ASSIGNED-dongle subset (built
// from bus_to_vmid), so it undercounts and must not be used for totals. This
// matches VM Server/USB (csRenderVmServerUsb), which the user confirmed correct.
function csUsbCount(h) {
    const px = (h && h.proxmox) || {};
    return (Array.isArray(px.present_usb) ? px.present_usb.length : 0)
         + (Array.isArray(px.unknown_usb) ? px.unknown_usb.length : 0);
}
// Present/unknown components of csUsbCount — same source (proxmox.present_usb /
// proxmox.unknown_usb arrays), split out so Setup/Proxmox "Present USB" and
// "Unknown USB" match the Overview/USB-view totals instead of reading the stale
// proxmox.usb_count field (the assigned-dongle subset) or a different endpoint.
function csPresentUsbCount(h) {
    const px = (h && h.proxmox) || {};
    return Array.isArray(px.present_usb) ? px.present_usb.length : 0;
}
function csUnknownUsbCount(h) {
    const px = (h && h.proxmox) || {};
    return Array.isArray(px.unknown_usb) ? px.unknown_usb.length : 0;
}

// Dongle availability breakdown for one host — {inUse, avail, qt, excluded,
// present}. Mirrors the agent's own provision-loop cull (usb_provision.py
// _usb_provision_pass): a certified PRESENT dongle is eligible only if its bus
// is not already assigned, not quarantined, and not excluded. Anything else is
// spare capacity the loop can place a VM on right now.
//
// `inUse` counts assigned buses from usb_state (the same set the agent reports
// as active_usb_vms), so it still counts a VM whose dongle has gone physically
// missing — that slot is occupied, not free. `avail` deliberately starts from
// present_usb so a missing dongle can never inflate it.
//
// Caveat: the agent ALSO culls dongles whose type doesn't match sim_phy, and
// sim_phy isn't relayed, so `avail` is "free and not sidelined" — a nonzero
// avail alongside a "no eligible dongles (type=…)" reason means the spares are
// the wrong type (wireless vs ethernet) for the configured sim_phy.
function csDongleCounts(h) {
    const px = (h && h.proxmox) || {};
    const present = Array.isArray(px.present_usb) ? px.present_usb : [];
    const state = Array.isArray(px.usb_state) ? px.usb_state : [];
    const assigned = new Set(state
        .filter(e => e && e.bus_path && e.vmid != null && e.vmid !== '')
        .map(e => e.bus_path));
    const qtBuses = new Set((Array.isArray(px.quarantine) ? px.quarantine : [])
        .filter(q => q && q.bus_path).map(q => q.bus_path));
    const exBuses = new Set((Array.isArray(px.excluded) ? px.excluded : [])
        .filter(x => x && x.bus_path).map(x => x.bus_path));
    const presentBuses = new Set(present.map(u => (u || {}).bus_path).filter(Boolean));

    // Every PRESENT dongle lands in exactly ONE bucket, priority
    // assigned > quarantined > excluded > available, so the four ALWAYS sum to
    // `present`. Previously inUse was assigned.size — every assignment in
    // usb_state, including buses whose dongle had vanished — while `present`
    // counted only what is on the bus. That produced "USB 13 · IN USE 15",
    // which reads as impossible even though both numbers were individually
    // right. A dongle assigned to a VM but no longer enumerated is a REAL and
    // actionable state (it is awaiting the missing-dongle teardown), so it gets
    // its own count instead of being folded into in-use.
    let inUse = 0, qt = 0, excluded = 0, avail = 0;
    presentBuses.forEach(b => {
        if (assigned.has(b)) inUse++;
        else if (qtBuses.has(b)) qt++;
        else if (exBuses.has(b)) excluded++;
        else avail++;
    });
    let absentAssigned = 0;
    assigned.forEach(b => { if (!presentBuses.has(b)) absentAssigned++; });
    // Sidelined buses whose dongle is also gone — counted so the QT/excluded
    // tiles still reflect fault state that a bare present-scan would hide.
    let absentQt = 0, absentEx = 0;
    qtBuses.forEach(b => { if (!presentBuses.has(b)) absentQt++; });
    exBuses.forEach(b => { if (!presentBuses.has(b)) absentEx++; });

    return { inUse, avail, qt, excluded, present: presentBuses.size,
             absentAssigned, absentQt, absentEx,
             qtTotal: qt + absentQt, excludedTotal: excluded + absentEx };
}

// ── VM class (tier) breakdown ────────────────────────────────────────────────
// Per-host T1/T2/T3 counts over the SIM VMs. The agent classifies each VM in
// compute_vm_tiers — T1/T3 by PCI passthrough vidpid, T2 by holding a USB
// dongle — and stamps it as v.tier. Counted over sim clients only: a template or
// an infrastructure guest has no tier and would otherwise inflate "unclassified".
function csTierCounts(h) {
    const vms = (Array.isArray(h && h.proxmox_vms) ? csHostVms(h) : [])
        .filter(v => csVmCategory(v) === 'Simulation Clients');
    const out = { t1: 0, t2: 0, t3: 0, unknown: 0, total: vms.length };
    vms.forEach(v => {
        const t = String((v && v.tier) || '').toLowerCase();
        if (t === 't1' || t === 't2' || t === 't3') out[t]++;
        else out.unknown++;   // not yet classified — compute_vm_tiers is cached ~60s
    });
    return out;
}

function csTierTitle(d) {
    return `${d.total} simulation VM(s) = ${d.t1} T1 + ${d.t2} T2 + ${d.t3} T3`
         + (d.unknown ? ` + ${d.unknown} unclassified` : '')
         + `. T1/T3 are PCI-passthrough tiers (protected — never torn down by the `
         + `delete gate); T2 holds a USB dongle.`
         + (d.unknown ? ` Unclassified usually means the agent has not run compute_vm_tiers `
                        + `for them yet (cached ~60s) — persistent unclassified is worth a look.` : '');
}

// Same treatment as csDongleTriplet: one compact cell, zeros greyed so a nonzero
// number is what the eye lands on.
// ALWAYS four segments: T1 / T2 / T3 / unclassified, same reasoning as
// csDongleTriplet -- a column that sometimes shows three numbers and sometimes
// four cannot be scanned vertically.
function csTierTriplet(d) {
    const sep = '<span class="text-slate-500">/</span>';
    const seg = (n, cls) => `<span class="${n ? cls : 'text-slate-500'}">${csEscape(String(n || 0))}</span>`;
    return `<span class="font-mono text-xs font-bold" title="${csEscape(csTierTitle(d))}">`
         + seg(d.t1, 'text-purple-700')
         + sep + seg(d.t2, 'text-slate-700')
         + sep + seg(d.t3, 'text-sky-700')
         + sep + seg(d.unknown, 'text-amber-600')
         + `</span>`;
}

// Shared tooltip for the dongle breakdown so the Overview column and the
// Details tiles explain the numbers identically.
function csDongleTitle(d) {
    // Every present dongle is in exactly one bucket, so the four ALWAYS add up
    // to `present` — state the arithmetic so the numbers are checkable at a
    // glance rather than looking contradictory.
    return `${d.present} certified dongle(s) present = ${d.inUse} in use + `
         + `${d.avail} available + ${d.qt} quarantined + ${d.excluded} excluded.`
         + (d.absentAssigned
            ? ` PLUS ${d.absentAssigned} assigned to a VM but NO LONGER on the bus `
              + `(awaiting missing-dongle teardown) — those are not counted above.`
            : '')
         + (d.absentQt || d.absentEx
            ? ` ${d.absentQt + d.absentEx} sidelined bus(es) are also absent.` : '')
         + ` Available 0 with empty VM slots = out of working dongles.`;
}

// "in-use / available / QT" triplet, colour-coded: available in green when
// there is spare capacity and amber at 0, QT red when nonzero. Rendered on the
// Overview fleet table (Dongles column) and reused for the Details tiles.
// ALWAYS four segments: in-use / available / quarantined / excluded, zeros
// included. Optional segments made the column ragged -- one host showing three
// numbers next to another showing five, so nothing lined up down the column and
// the figures could not be compared by eye, which is the entire point of a
// fixed-width mono triplet.
//
// absent-assigned (a dongle assigned to a VM but no longer on the bus) does NOT
// get a fifth segment. It is flagged by colouring the in-use figure red, since
// that is the number it makes untrustworthy, and spelled out in the tooltip.
function csDongleTriplet(d) {
    const sep = '<span class="text-slate-500">/</span>';
    // Zero is grey everywhere: a nonzero figure should be what catches the eye.
    const seg = (n, cls, title) =>
        `<span class="${n ? cls : 'text-slate-500'}"${title ? ` title="${csEscape(title)}"` : ''}>${csEscape(String(n || 0))}</span>`;
    const inUseCls = d.absentAssigned ? 'text-red-600' : 'text-slate-700';
    return `<span class="font-mono text-xs font-bold" title="${csEscape(csDongleTitle(d))}">`
         + `<span class="${inUseCls}">${csEscape(String(d.inUse || 0))}</span>`
         + sep + seg(d.avail, d.avail > 0 ? 'text-primary-text' : 'text-amber-600')
         + sep + seg(d.qtTotal, 'text-red-600')
         + sep + seg(d.excludedTotal, 'text-amber-600')
         + `</span>`;
}

// CPU + Mem 1h averages in ONE tile. They were two tiles showing one number
// each — the same metric family, read together, taking twice the width. Each
// value keeps its own colour against the csPctCell thresholds (>=90 red,
// >=75 amber) so a hot CPU next to a cool memory figure is still obvious.
function csResourceStat(px) {
    const p = px || {};
    const val = v => {
        const n = Number(v);
        if (v == null || v === '' || !isFinite(n)) return { txt: '—', cls: 'text-slate-500' };
        return { txt: n.toFixed(1) + '%',
                 cls: n >= 90 ? 'text-red-600' : n >= 75 ? 'text-amber-600' : 'text-slate-700' };
    };
    const c = val(p.cpu_1h_avg), m = val(p.mem_1h_avg);
    return `<div class="rounded-md border border-slate-200 bg-white px-3 py-2 text-center"
                 title="Rolling 1-hour averages the auto-provision delete gate acts on. Amber at 75%, red at 90%.">
      <p class="text-xs text-slate-500">CPU / Mem 1h</p>
      <div class="text-xl font-mono font-bold mt-1" style="font-variant-numeric:tabular-nums">
        <span class="${c.cls}">${csEscape(c.txt)}</span><span class="text-slate-500 mx-1">/</span><span class="${m.cls}">${csEscape(m.txt)}</span>
      </div>
    </div>`;
}

// Per-host dongle tiles for the VM Server → Details stat grid. Same shape as
// csStat but colour-coded (csStat escapes its value, so it can't carry markup):
// Available amber at 0 (no spare capacity), QT red when nonzero. The Excluded
// tile only appears when there are exclusions, so the common case stays 3 tiles.
function csDongleStats(h) {
    const d = csDongleCounts(h);
    const t = csEscape(csDongleTitle(d));
    // Freshness-panel chrome, matching csStat / csKvTile.
    const tile = (label, value, cls) => `<div class="rounded-md border border-slate-200 bg-white px-3 py-2 text-center" title="${t}">
      <p class="text-xs text-slate-500">${csEscape(label)}</p>
      <div class="text-xl font-mono font-bold ${cls} mt-1">${value}</div>
    </div>`;
    return tile('In use', d.inUse, 'text-slate-700')
         + tile('Available', d.avail, d.avail > 0 ? 'text-primary-text' : 'text-amber-600')
         + tile('Quarantined', d.qtTotal, d.qtTotal > 0 ? 'text-red-600' : 'text-slate-700')
         // Assigned to a VM but gone from the bus. Shown only when nonzero, and
         // deliberately NOT folded into "In use" — that is what made USB 13 /
         // IN USE 15 look impossible.
         + (d.absentAssigned ? tile('Assigned, absent', d.absentAssigned, 'text-red-600') : '')
         + (d.excludedTotal ? tile('Excluded', d.excludedTotal, 'text-amber-600') : '');
}

// Trim a Proxmox version string to just the version number (e.g. "8.1.4"),
// dropping the "pve-manager" prefix and the build id the cs spoke appends
// (e.g. "pve-manager: 8.1.4/abc12345" → "8.1.4").
function csPveVersion(v) {
    const s = String(v || '').trim();
    if (!s || s === '—') return '—';
    const m = s.match(/\d+(?:\.\d+)+/);
    return m ? m[0] : s;
}

// Human-readable formatter for last_seen values. The Clients table (and any
// last_seen telemetry tile) receives a fractional epoch-seconds float
// (heartbeat.py time.time()) or occasionally an ISO string; rendering it raw
// shows "1751400000.123", which is unreadable. This normalizes either form to a
// local "YYYY-MM-DD HH:MM:SS" string. Values >= 1e11 are treated as already-ms.
// Returns a RAW (unescaped) string — callers wrap in csEscape / csKvTile, the
// same convention as csPveVersion. Unknown formats fall back to String(v).
function csLastSeen(v) {
    if (v == null || v === '' || v === '—') return '—';
    let ms = NaN;
    if (typeof v === 'number') ms = v;
    else {
        const s = String(v).trim();
        ms = /^[\d.]+$/.test(s) ? Number(s) : Date.parse(s);
    }
    if (isNaN(ms)) return String(v);
    if (ms < 1e11) ms *= 1000;            // epoch seconds → ms
    const d = new Date(ms);
    if (isNaN(d.getTime())) return String(v);
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

// Relative "minutes ago" for the Clients Last Seen column + the age in minutes
// so the cell can turn red past 30 min. Falls back to the raw value when
// unparseable. Same timestamp parsing as csLastSeen (epoch s/ms or ISO string).
function csLastSeenAgo(v) {
    if (v == null || v === '' || v === '—') return { text: '—', mins: null };
    let ms = NaN;
    if (typeof v === 'number') ms = v;
    else { const s = String(v).trim(); ms = /^[\d.]+$/.test(s) ? Number(s) : Date.parse(s); }
    if (isNaN(ms)) return { text: String(v), mins: null };
    if (ms < 1e11) ms *= 1000;
    const mins = Math.max(0, Math.floor((Date.now() - ms) / 60000));
    // Decimal hours (can be < 1, e.g. "0.23 hrs"); red when > 0.5 h (mins > 30).
    const hrs = Math.max(0, (Date.now() - ms) / 3600000);
    return { text: `${hrs.toFixed(2)} hrs`, mins };
}

// Compact inline stat row — "<b>N</b> Label <b>N</b> Label …" — the overview
// header style used by VM Server, Spoke Management, Clients, and the Simulations
// sub-views. `items` is a list of [value, label] pairs.
function csSummaryRow(items) {
    return `<div class="flex flex-wrap items-center gap-x-4 gap-y-1 mb-3 text-xs text-slate-500">
      ${items.map(([v, label]) => `<span><b class="text-sm text-slate-700">${csEscape(v)}</b> ${csEscape(label)}</span>`).join('')}
    </div>`;
}


/* ===========================================================================
 * 2. Clients — filterable table
 *    GET /sim/api/aggregate/clients?tenant_id={T}
 * ========================================================================= */

let csClientCache = [];
let csClientTier = 'all'; // 'all' | 't1' | 't2' | 't3' | 'offline'

// ── Faceted Clients drill-down (scales to thousands) ─────────────────────────
// Instead of one flat table of every client, the Clients tab summarizes by
// Simulation, then drills Simulation → Tier → Site → the client list, with a
// name/IP/MAC search that works at any level. Each facet is a chip row whose
// counts reflect the OTHER active facets (standard faceted counting).
let csFacet = { sim: null, tier: null, site: null, notWorking: null };

// "Not working" = the Clients::Offline tab's filter. Matches _fleet_health's
// API-check-in basis EXACTLY: a client is WORKING iff it is checking into the
// API (online == a recent heartbeat). That heartbeat rides a backend network
// independent of any SSID/gateway, so EVERY client must report in — even ones
// intentionally running a connectivity-failure sim (auth_fail, ssidpw_fail,
// assoc_fail, mac_auth_fail, port_flap, …). Previously this ANDed in
// gateway_reachable (false-by-design for a client that never associates) and
// excluded those failure sims, which wrongly listed API-healthy/green clients
// (reporting fine) under "offline / not working" — the reported bug.
function csClientNotWorking(c) {
    return !c.online;
}
// Client-list paging: 10 per page by default; the user can pick up to 100 from
// a selector at the bottom of the table. Capping the page size at 100 also keeps
// the DOM bounded no matter how large the match set is.
let csClientPage = 1;
let csClientPageSize = 10;
const CS_CLIENT_PAGE_SIZES = [10, 25, 50, 100];

// Reset to page 1 + re-render — called whenever the filter set changes (facet,
// search, or status) so the user isn't stranded on a now-empty page.
window.csClientResetPage = function () { csClientPage = 1; csRenderClientsFaceted(); };
window.csClientGoPage = function (delta) { csClientPage += Number(delta) || 0; csRenderClientsFaceted(); };
window.csClientSetPageSize = function (size) {
    csClientPageSize = Math.max(1, Math.min(100, Number(size) || 10));
    csClientPage = 1;
    csRenderClientsFaceted();
};

// Active simulation flags for a client — a per-client override WINS, else its
// active_simulations / effective config. Mirrors csClientSimBar's isOn.
function csClientActiveSims(c) {
    const active = new Set((Array.isArray(c.active_simulations) ? c.active_simulations : [])
        .map(s => String(s).toLowerCase()));
    const cfg = c.effective_config || c.config || {};
    const ov = c.overrides || {};
    return CS_CONTROL_FLAGS.filter(f => {
        if (Object.prototype.hasOwnProperty.call(ov, f))
            return ['on', 'true', '1'].includes(String(ov[f]).toLowerCase());
        // "Enabled" reflects the resolved CONFIG (per-client override wins, else
        // the bucket/user-overrides effective config) — NOT active_simulations
        // (what the client is momentarily running), so a cleared override drops
        // off immediately instead of lingering until the client stops the sim.
        return ['on', 'true', '1'].includes(String(cfg[f] == null ? '' : cfg[f]).toLowerCase());
    });
}
function csClientSite(c) { return (c.config && c.config.wsite) || c.wsite || '—'; }
function csClientSearchHay(c) {
    return [c.hostname, c.id, c.connected_ssid, c.simulation_id, c.platform,
            c.ip, c.mac, c.address, c.config && c.config.address, c.config && c.config.ip]
        .filter(Boolean).join(' ').toLowerCase();
}
// Passes the active facets? `skip` omits one dimension (used for facet counts so
// a facet's own selection doesn't collapse its counts to the chosen value).
function csClientPass(c, skip) {
    const st = csEl('cs-client-status') && csEl('cs-client-status').value;
    const q = ((csEl('cs-client-search') && csEl('cs-client-search').value) || '').trim().toLowerCase();
    if (skip !== 'status') {
        if (st === 'online' && !c.online) return false;
        if (st === 'offline' && c.online) return false;
    }
    if (skip !== 'search' && q && !csClientSearchHay(c).includes(q)) return false;
    if (skip !== 'sim' && csFacet.sim && csClientActiveSims(c).indexOf(csFacet.sim) === -1) return false;
    if (skip !== 'tier' && csFacet.tier && csClassifyClient(c) !== csFacet.tier) return false;
    if (skip !== 'site' && csFacet.site && csClientSite(c) !== csFacet.site) return false;
    if (skip !== 'notWorking' && csFacet.notWorking && !csClientNotWorking(c)) return false;
    return true;
}
window.csFacetSelect = function (dim, val) {
    csFacet[dim] = val || null;   // '' (the All option) clears the facet
    if (dim === 'tier') csClientTier = csFacet.tier || 'all';
    csClientPage = 1;             // a new filter set → back to page 1
    csRenderClientsFaceted();
};
window.csFacetReset = function () {
    csFacet = { sim: null, tier: null, site: null, notWorking: null };
    csClientTier = 'all';
    csClientPage = 1;
    if (csEl('cs-client-search')) csEl('cs-client-search').value = '';
    if (csEl('cs-client-status')) csEl('cs-client-status').value = '';
    csRenderClientsFaceted();
};

// Render the facet chip bar + either the summary hint (no facet/search) or the
// filtered, PAGED client list (10/page default, up to 100; pager at the bottom).
// Cheap: O(clients × facets), and only one page of rows ever hits the DOM.
function csRenderClientsFaceted() {
    const facetsEl = csEl('cs-facets');
    const bodyEl = csEl('cs-client-body') || csEl('cs-content');
    if (!facetsEl || !bodyEl) return;
    const q = ((csEl('cs-client-search') && csEl('cs-client-search').value) || '').trim();

    const simCounts = {};
    CS_CONTROL_FLAGS.forEach(f => { simCounts[f] = 0; });
    const tierCounts = { t1: 0, t2: 0, t3: 0 };
    const siteCounts = {};
    csClientCache.forEach(c => {
        if (csClientPass(c, 'sim')) csClientActiveSims(c).forEach(f => { if (f in simCounts) simCounts[f]++; });
        if (csClientPass(c, 'tier')) { const t = csClassifyClient(c); if (t in tierCounts) tierCounts[t]++; }
        if (csClientPass(c, 'site')) { const s = csClientSite(c); siteCounts[s] = (siteCounts[s] || 0) + 1; }
    });

    // Compact <select> dropdowns (Simulation / Tier / Site) — all available from
    // the start, so there can be many simulations/sites without overflowing.
    // Option labels carry the (other-facet-scoped) counts; the value is passed at
    // runtime via this.value (no interpolation into the handler → injection-safe).
    const selCls = 'bg-white border border-slate-300 rounded-md px-3 py-1.5 text-sm outline-none focus:ring-2 focus:ring-green-500';
    const lblCls = 'text-xs font-bold text-slate-500';
    const opt = (v, label, count, cur) =>
        `<option value="${csEscape(v)}"${v === cur ? ' selected' : ''}>${csEscape(label)}${count != null ? ` (${count})` : ''}</option>`;
    const dropdown = (dim, allLabel, opts, cur) =>
        `<select onchange="csFacetSelect(${csJsArg(dim)}, this.value)" class="${selCls}"><option value="">${csEscape(allLabel)}</option>${opts.join('')}</select>`;

    const simOpts = CS_CONTROL_FLAGS.filter(f => simCounts[f] > 0 || csFacet.sim === f)
        .map(f => opt(f, f, simCounts[f], csFacet.sim));
    const tierOpts = ['t1', 't2', 't3'].map(t => opt(t, t.toUpperCase(), tierCounts[t], csFacet.tier));
    const siteOpts = Object.keys(siteCounts).sort().map(s => opt(s, s, siteCounts[s], csFacet.site));

    // Any facet OR search lists clients (Simulation, Tier, and Site are all entry
    // points); nothing selected → the summary hint.
    const showList = !!(csFacet.sim || csFacet.tier || csFacet.site || csFacet.notWorking || q);
    const total = csClientCache.length;
    facetsEl.innerHTML = `
      <div class="flex flex-wrap items-center gap-x-2 gap-y-2 mb-3">
        <span class="${lblCls}">Simulation</span>${dropdown('sim', `All Simulations (${total})`, simOpts, csFacet.sim)}
        <span class="${lblCls} ml-2">Tier</span>${dropdown('tier', 'All Tiers', tierOpts, csFacet.tier)}
        <span class="${lblCls} ml-2">Site</span>${dropdown('site', 'All Sites', siteOpts, csFacet.site)}
        ${showList ? `<button onclick="csFacetReset()" class="text-xs text-slate-500 hover:text-slate-600 underline ml-2">Clear</button>` : ''}
      </div>`;

    if (!showList) {
        bodyEl.innerHTML = `<div class="text-center text-slate-500 text-sm py-10 border border-dashed border-slate-200 rounded-lg">${total.toLocaleString()} client(s). Pick a <span class="font-semibold text-slate-600">Simulation</span>, <span class="font-semibold text-slate-600">Tier</span>, or <span class="font-semibold text-slate-600">Site</span> above — or search by name / IP / MAC — to list clients.</div>`;
        return;
    }
    const matches = csClientCache.filter(c => csClientPass(c))
        .sort((a, b) => String(a.hostname || a.id || '')
            .localeCompare(String(b.hostname || b.id || ''), undefined, { numeric: true, sensitivity: 'base' }));
    // Paginate.
    const pageSize = csClientPageSize;
    const totalPages = Math.max(1, Math.ceil(matches.length / pageSize));
    if (csClientPage > totalPages) csClientPage = totalPages;
    if (csClientPage < 1) csClientPage = 1;
    const start = (csClientPage - 1) * pageSize;
    const shown = matches.slice(start, start + pageSize);
    const first = matches.length ? start + 1 : 0;
    const last = Math.min(start + pageSize, matches.length);

    const sizeOpts = CS_CLIENT_PAGE_SIZES.map(n =>
        `<option value="${n}"${n === pageSize ? ' selected' : ''}>${n}</option>`).join('');
    const btn = (label, delta, disabled) =>
        `<button onclick="csClientGoPage(${delta})" ${disabled ? 'disabled' : ''} class="px-2 py-0.5 rounded-full border ${disabled ? 'border-slate-100 text-slate-500 cursor-not-allowed' : 'border-slate-200 text-slate-600 hover:bg-slate-50'}">${label}</button>`;
    // Pager sits at the BOTTOM of the table.
    const pager = `<div class="flex flex-wrap items-center justify-between gap-2 mt-3 text-xs text-slate-500">
        <span>Showing ${first.toLocaleString()}–${last.toLocaleString()} of ${matches.length.toLocaleString()}</span>
        <div class="flex items-center gap-2">
          ${btn('‹ Prev', -1, csClientPage <= 1)}
          <span>Page ${csClientPage} of ${totalPages}</span>
          ${btn('Next ›', 1, csClientPage >= totalPages)}
          <span class="ml-2">Per page</span>
          <select onchange="csClientSetPageSize(this.value)" class="bg-white border border-slate-200 rounded px-2 py-0.5 text-xs">${sizeOpts}</select>
        </div>
      </div>`;
    bodyEl.innerHTML = `<div class="text-xs text-slate-500 mb-2">${matches.length.toLocaleString()} client(s)</div><div id="cs-client-rows"></div>${pager}`;
    csRenderClientRows(shown, 'cs-client-rows');
}

// T1 = no USB passthrough; T2 = USB dongle passthrough (reclone bus / has_usb).
// Mirrors webui-hub classifyClient (app.js:2275). Falls back to t1 when no signal.
function csClassifyClient(c) {
    if (!c) return 't1';
    // Tier by PASSTHROUGH (authoritative, from the agent's compute_vm_tiers):
    // T2 = USB dongle; T1/T3 = PCI passthrough. Prefer the agent-computed
    // c.tier; fall back to has_usb (T2/T1) when the VM wasn't classified.
    if (c.tier === 't1' || c.tier === 't2' || c.tier === 't3') return c.tier;
    if (c.has_usb === true) return 't2';
    if (c.has_usb === false) return 't1';
    if (c.vm_type === 't2' || c.client_type === 't2') return 't2';
    if (c.reclone_bus_path || c.bus_path) return 't2';
    return 't1';
}

async function csRenderClients(tier) {
    // tier may come in as a boolean `force` arg from the legacy primary-switch
    // fallback; only accept real tier strings. The Clients::T1/T2/T3 sub-nav tabs
    // pre-seed the Tier facet (drill still goes Simulation → Tier → Site).
    if (tier === 't1' || tier === 't2' || tier === 't3' || tier === 'all') {
        csClientTier = tier;
        csFacet.tier = (tier === 'all') ? null : tier;
        csFacet.notWorking = null;
    } else if (tier === 'offline') {
        // Spans every tier by design (clears the tier facet) — same
        // "not working" criterion Fleet Health counts against eligible,
        // inverted. The Tier dropdown inside this view still narrows
        // further (e.g. "T2, not working") since it's a separate facet.
        csClientTier = 'offline';
        csFacet.tier = null;
        csFacet.notWorking = true;
    }
    csSetToolbar(`<input id="cs-client-search" oninput="csClientFilterKey()" placeholder="Search name / IP / MAC…" class="bg-white border border-slate-300 rounded-md px-3 py-1.5 text-sm outline-none focus:ring-2 focus:ring-green-500 w-64">
      <select id="cs-client-status" onchange="csClientResetPage()" class="bg-white border border-slate-300 rounded-md px-3 py-1.5 text-sm outline-none focus:ring-2 focus:ring-green-500">
        <option value="">All</option><option value="online">Online</option><option value="offline">Offline</option>
      </select>
      <button id="cs-clear-all-overrides-btn" onclick="csClearAllOverrides(this)" title="Clear EVERY override layer /api/config bakes into [username] — the per-client registry overrides AND any active demo scenarios (the failure-flag source that survives a registry-only clear) — for every client, then re-fetch each client's local simulation.conf" class="ml-auto bg-white border border-amber-300 text-amber-700 hover:bg-amber-50 rounded-full px-3 py-1.5 text-sm font-semibold">✕ Clear All Overrides</button>`);
    // Initial load: fan out the clients fetch and the demo card together.
    // /aggregate/clients is a fast hub cache read, but csDemoCard() does two
    // relay round-trips to the spoke (/demo/active + /demo/scenarios) — running
    // them serially after the cache read made the page feel slow on first
    // access. Parallelizing cuts initial paint to max(fast read, relay) instead
    // of their sum.
    const [data, demoCard] = await Promise.all([
        csFetch(`/aggregate/clients?tenant_id=${csTenant()}`),
        csDemoCard(),
    ]);
    csClientCache = csNormalizeClients(data);
    csClientCache = csMergeNotReporting(csClientCache, data && data.fleet_health);
    const fhBadge = csFleetHealthBadge(data && data.fleet_health);
    // Faceted drill-down: fleet-health banner, the demo card, then the
    // Simulation/Tier/Site facet bar, then the (drill-gated, capped) client list,
    // then a static legend. Kill switch stays in the secondary-nav chip.
    csSet(`<div class="space-y-4">${fhBadge}${demoCard}<div id="cs-facets"></div><div id="cs-client-body"></div>${csClientsLegend()}</div>`);
    csRenderClientsFaceted();
}

// Fleet-health banner: clients checking into the API ÷ running sim VMs. Every
// sim VM is expected to check in (the heartbeat rides a backend network,
// independent of the sim SSID), so a VM whose client never reports is dead and
// counts against health — those are the reclone candidates (not_reporting).
// gateway_reachable is NOT used (connectivity-breaking sims still beacon).
// ≥90% OK, 75–90% LOW (blink amber), <75% CRITICAL (blink red).
function csFleetHealthBadge(fh) {
    if (!fh || fh.pct == null) return '';
    const cls = fh.status === 'ok' ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
        : fh.status === 'warning' ? 'bg-amber-50 text-amber-800 border-amber-300 animate-pulse'
        : fh.status === 'critical' ? 'bg-red-50 text-red-700 border-red-300 animate-pulse'
        : 'bg-slate-50 text-slate-500 border-slate-200';
    const label = fh.status === 'critical' ? 'CRITICAL' : fh.status === 'warning' ? 'LOW' : 'OK';
    return `<div class="flex items-center gap-3 text-sm px-4 py-2 rounded-md border ${cls}"
        title="Clients checking into the API ÷ running sim VMs. Every VM should check in (heartbeat is independent of the sim SSID); a running VM whose client never reports is dead and will be recloned. Bands: ≥90% OK, 75–90% low, <75% critical.">
      <span class="font-bold">Fleet Health</span>
      <span class="font-mono">${csEscape(String(fh.working))}/${csEscape(String(fh.eligible))} working · ${csEscape(String(fh.pct))}%</span>
      <span class="text-xs font-bold px-1.5 py-0.5 rounded bg-white/60">${label}</span>
      ${fh.not_reporting ? `<span class="text-xs font-semibold ${fh.status === 'critical' ? 'text-red-600' : 'text-amber-600'}">${csEscape(String(fh.not_reporting))} not checking in</span>` : ''}
    </div>`;
}

// Static legend under the Clients view — what the sim-bar button colors, the
// demo mark, the red last-seen, and the tier badges mean. Swatch classes mirror
// csSimBtnClass / the row renderer so the samples match the live UI exactly.
function csClientsLegend() {
    const sw = cls => `<span class="${cls} px-2 py-0.5 rounded-md text-xs font-bold">sim</span>`;
    const tier = (cls, t) => `<span class="font-bold text-slate-600">${t}</span>`;
    const lbl = t => `<span class="font-bold text-slate-500 mr-1">${t}</span>`;
    return `<div class="mt-4 pt-3 border-t border-slate-100 text-xs text-slate-500">
      <span class="font-bold text-slate-500">Legend</span>
      <div class="mt-2 space-y-1.5">
        <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
          ${lbl('Status')}
          <span class="flex items-center gap-1.5"><span class="inline-block w-2 h-2 rounded-full bg-green-500"></span> Online</span>
          <span class="flex items-center gap-1.5"><span class="inline-block w-2 h-2 rounded-full bg-amber-400"></span> Offline &lt; 30 min</span>
          <span class="flex items-center gap-1.5"><span class="inline-block w-2 h-2 rounded-full bg-red-500"></span> Offline &gt; 30 min</span>
          <span class="flex items-center gap-1.5"><span class="text-red-600 font-bold">0.75 hrs</span> Last Seen over 30 min ago</span>
        </div>
        <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
          ${lbl('Sim')}
          <span class="flex items-center gap-1.5">${sw('bg-navy/10 text-navy border border-navy')} SID default ON</span>
          <span class="flex items-center gap-1.5">${sw('bg-white text-slate-500 border border-slate-200')} SID default OFF</span>
          <span class="flex items-center gap-1.5">${sw('bg-white text-navy border-2 border-navy')} Override ON</span>
          <span class="flex items-center gap-1.5">${sw('bg-navy/5 text-navy/60 border border-navy/40')} Override OFF</span>
          <span class="flex items-center gap-1.5"><span class="bolt text-amber-600 font-bold">⚡</span> Demo scenario active (auto-reverts in 2h)</span>
          <span class="flex items-center gap-1.5"><span class="bg-amber-50 border border-amber-200 px-1.5 rounded">row</span> highlighted while a demo runs</span>
        </div>
        <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
          ${lbl('Tier')}
          <span class="flex items-center gap-1.5">${tier('', 'T1')} Physical Hardware · ${tier('', 'T2')} USB dongle · ${tier('', 'T3')} PCI passthrough</span>
        </div>
      </div>
    </div>`;
}

// "Purge Clients" — ports the original solutions-hpe cs-webui button
// (DELETE /api/clients/history → clients_purged WS). Clears every client
// record from the spoke's registry (memory + clients.json on disk). Hits the
// tenant's cs spoke via the hub relay DELETE /sim/api/{tenant}/clients (or the
// spoke's own local_ui_routes equivalent when run from the cs standalone
// dashboard — same /sim/api/* contract). The hub also drops its cached
// `clients` for the spoke, so re-rendering shows empty immediately.
window.csPurgeClients = async function (btn) {
    if (!confirm('Clear all client history? Records on disk will also be deleted. This cannot be undone.'))
        return;
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = '⏳ Purging…';
    try {
        const r = await csFetch(`/${csTenant()}/clients`, { method: 'DELETE' });
        const n = (r && r.purged != null) ? r.purged : '?';
        if (typeof showToast === 'function') showToast(`Purged ${n} client record(s)`, 'success');
        // Re-render the Clients tab so the now-empty list shows immediately.
        await csRenderClients(csClientTier);
        // The Purge button now lives in the kill-switch chip (secondary nav),
        // which csRenderClients doesn't touch — re-mount it so the button
        // resets from its disabled "⏳ Purging…" state.
        if (typeof window.csKillSwitchMountChip === 'function') window.csKillSwitchMountChip('cs-ks-chip');
    } catch (e) {
        console.error('csPurgeClients: purge failed', e);
        if (typeof showToast === 'function') showToast('Purge failed: ' + (e.message || e), 'error');
        btn.disabled = false;
        btn.textContent = orig;
    }
};

// Surgical counterpart to Purge Clients — removes ONE client's registry
// record instead of wiping the entire fleet's history. For a stale/
// unrecognized entry (a renamed/recloned VM's old hostname left behind, a
// one-off manual test client) that never ages out on its own within the
// hourly stale-prune sweep's window. Hits DELETE /{tenant}/clients/{hostname}.
window.csRemoveClient = async function (hostname, btn) {
    if (!confirm(`Remove client record "${hostname}"? This only removes its registry entry (last-seen, config, overrides) — it does NOT affect any actual VM. A client that's still alive just re-registers on its next check-in.`))
        return;
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = '⏳';
    try {
        const r = await csFetch(`/${csTenant()}/clients/${encodeURIComponent(hostname)}`, { method: 'DELETE' });
        if (typeof showToast === 'function') showToast(
            (r && r.removed) ? `Removed ${hostname}` : `${hostname} was already gone`,
            (r && r.removed) ? 'success' : 'warn');
        await csRenderClients(csClientTier);
    } catch (e) {
        console.error('csRemoveClient: remove failed', e);
        if (typeof showToast === 'function') showToast('Remove failed: ' + (e.message || e), 'error');
        btn.disabled = false;
        btn.textContent = orig;
    }
};

// Bulk-clear the legacy per-client REGISTRY override layer (the hidden
// [username] sim-flag source /api/config bakes in) for every registered client.
// Model A moved the editor to user-overrides.conf, but stale registry overrides
// persist in clients.json and are invisible in the User Overrides card / Control
// Panel — this wipes them in one shot so the served simulation.conf drops the
// stale [username] sim flags on the next client fetch. Lighter than Purge
// (keeps the client records; only clears the override dict).
window.csClearAllOverrides = async function (btn) {
    if (!confirm('Clear EVERY override layer for ALL clients — the per-client registry overrides AND any active demo scenarios (the failure flags the Demo column sets, which survive a registry-only clear)? Each client is told to re-fetch immediately so its local simulation.conf drops the stale [username] section.'))
        return;
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = '⏳ Clearing…';
    try {
        const r = await csFetch(`/${csTenant()}/clients/overrides`, { method: 'DELETE' });
        const n = (r && r.cleared != null) ? r.cleared : '?';
        const d = (r && r.demos_cleared != null) ? r.demos_cleared : 0;
        if (typeof showToast === 'function') showToast(`Cleared ${n} registry override(s) + ${d} demo(s); clients re-fetching`, 'success');
        await csRenderClients(csClientTier);
    } catch (e) {
        console.error('csClearAllOverrides: clear failed', e);
        if (typeof showToast === 'function') showToast('Clear failed: ' + (e.message || e), 'error');
    } finally {
        btn.disabled = false;
        btn.textContent = orig;
    }
};

function csNormalizeClients(data) {
    if (!data) return [];
    if (Array.isArray(data)) return data;
    if (Array.isArray(data.clients)) return data.clients;
    if (Array.isArray(data.rows)) return data.rows;
    return [];
}

// The Fleet Health badge counts RUNNING sim VMs whose client never checked into
// the API as "not checking in" — but those VMs have NO client row (the payload
// only carries clients that DID report), so the Clients/Offline view had nothing
// to list and the count looked like a mystery gap (78 shown vs 98 counted).
// Synthesize a lightweight, clearly-flagged row for each such VM (from
// fleet_health.not_reporting_names) so it's visible AND verifiable under Offline
// (never_reported → !online → csClientNotWorking). Deduped against real rows: a
// VM that has a stale-but-present offline client keeps its real row.
function csMergeNotReporting(rows, fh) {
    const missing = fh && Array.isArray(fh.not_reporting_names) ? fh.not_reporting_names : [];
    if (!missing.length) return rows;
    const have = new Set((rows || []).map(c =>
        String((c && (c.hostname || c.id)) || '').trim().toLowerCase()).filter(Boolean));
    const synth = [];
    for (const m of missing) {
        const name = String((m && m.hostname) || '').trim();
        if (!name || have.has(name.toLowerCase())) continue;
        synth.push({
            hostname: name, id: name, vmid: (m && m.vmid) || null,
            online: false, last_seen: null,
            never_reported: true,
            active_simulations: [], simulation_id: '', config: {},
        });
    }
    return synth.length ? (rows || []).concat(synth) : rows;
}

// Clients render as TWO rows each (ported from webui-hub's client + control-row
// pair): a data row — no Spoke column — plus a second "sim bar" row of clickable
// per-simulation override buttons. Columns: Hostname (with a status dot), Site,
// SID, PHY, OS, Tier, SSID, Last Seen, Errors, Demo.
const CS_CLIENT_COLS = 10;

// Status dot shown next to the hostname (replaces the Status column):
//   green  = online
//   yellow = offline, last seen < 30 min ago (just dropped)
//   red    = offline, last seen > 30 min ago (stale)
function csClientStatusDot(c) {
    if (c && c.never_reported) {
        return `<span class="inline-block w-2 h-2 rounded-full bg-red-500 mr-1.5 align-middle" title="Running sim VM that has NEVER checked into the API — dead/silent, a reclone candidate"></span>`;
    }
    const ls = csLastSeenAgo(c.last_seen);
    let color, label;
    if (c.online) { color = 'bg-green-500'; label = 'Online'; }
    else if (ls.mins != null && ls.mins > 30) { color = 'bg-red-500'; label = 'Offline > 30 min'; }
    else { color = 'bg-amber-400'; label = 'Offline < 30 min'; }
    return `<span class="inline-block w-2 h-2 rounded-full ${color} mr-1.5 align-middle" title="${csEscape(label)}"></span>`;
}
// In-guest dongle health flag (agent QGA probe → spoke → hub). Rendered inline
// by the hostname so a dongle that is USB-present but NOT WORKING (no driver
// bound, never associated, or associated-but-no-gateway) is visibly flagged —
// distinct from plain "offline". Empty for healthy / no probe data.
function csHealthBadge(c) {
    const h = c && c.health;
    if (!h || h === 'healthy') return '';
    const M = {
        no_driver:   ['no driver', 'text-red-600',    'USB dongle present but NO network driver loaded (netdev missing) — reboot / firmware'],
        not_visible: ['no USB',    'text-red-600',    'Guest cannot see the USB dongle (lsusb) — detached / wedged bus'],
        no_gateway:  ['no gw',     'text-orange-600', 'Associated but default gateway unreachable — likely infrastructure, NOT the dongle'],
        no_scan:     ['no wifi',   'text-red-600',    'Driver loaded but the radio sees NO APs at all — dead dongle suspected (a working radio in the same room sees the lab SSIDs)'],
        no_assoc:    ['no assoc',  'text-amber-600',  'Driver loaded and APs are visible, but it will not associate — check PSK / SSID / RF'],
    };
    const m = M[h] || [String(h), 'text-slate-500', 'In-guest health: ' + h];
    // What the radio can actually see, when the agent collected it. This is the
    // difference between "dead dongle" and "the SSID we want is not on air" —
    // an empty list here IS the evidence for no_scan, so render it explicitly
    // rather than leaving the badge to be interpreted.
    const sv = c && c.visible_ssids;
    let seen = '';
    if (Array.isArray(sv)) {
        seen = sv.length
            ? ` · sees ${sv.length}: ` + sv.slice(0, 4).map(x =>
                  csEscape(String(x.ssid)) + (x.signal != null ? ` (${x.signal})` : '')).join(', ')
                + (sv.length > 4 ? ` +${sv.length - 4}` : '')
            : ' · sees NO SSIDs';
    }
    const seenTitle = Array.isArray(sv)
        ? (sv.length ? 'Radio sees: ' + sv.map(x => String(x.ssid)).join(', ')
                     : 'Radio sees NO SSIDs at all — compare with a working client on the same host')
        : '';
    return `<span class="ml-1 text-xs font-semibold ${m[1]}" title="${csEscape(m[2])}">${csEscape(m[0])}</span>`
         + (seen ? `<span class="ml-1 text-xs text-slate-500" title="${csEscape(seenTitle)}">${seen}</span>` : '');
}

function csRenderClientRows(rows, targetId) {
    const body = (targetId && csEl(targetId)) || csEl('cs-client-body') || csEl('cs-content');
    if (!rows || rows.length === 0) {
        body.innerHTML = csEmpty('No clients reported.',
            'Connected client simulators will appear here once spokes check in.');
        return;
    }
    const rowHtml = rows.map(c => {
        const t = csClassifyClient(c);
        const host = c.hostname || c.id || '';
        const cfg = c.config || {};
        const _demoOn = window._csDemoActive && window._csDemoActive[host];
        const _ls = csLastSeenAgo(c.last_seen);
        const line1 = `<tr class="border-t border-slate-100 ${_demoOn ? 'bg-amber-50' : ''}${c.never_reported ? ' bg-red-50/40' : ''}">
          <td class="px-4 py-2 font-mono text-xs whitespace-nowrap">${csClientStatusDot(c)}${csEscape(host || '—')}${c.dns_ceiling ? `<span class="ml-1 text-xs font-semibold text-amber-600" title="Current DNS self-throttle rate (failures/min) the AIMD ratchet settled on for this dongle">DNS≤${csEscape(c.dns_ceiling)}/m</span>` : ''}${csHealthBadge(c)}${c.never_reported ? `<span class="ml-1 text-xs font-semibold text-red-600" title="This running sim VM has never checked into the API — dead/silent, a reclone candidate. It has no client record yet.">never checked in${c.vmid ? ` · vm ${csEscape(c.vmid)}` : ''}</span>` : ''}</td>
          <td class="px-4 py-2 text-slate-500">${csEscape(cfg.wsite || '—')}</td>
          <td class="px-4 py-2 font-mono text-xs text-slate-500">${csEscape(c.simulation_id || '—')}</td>
          <td class="px-4 py-2 text-slate-500">${csEscape(cfg.sim_phy || '—')}</td>
          <td class="px-4 py-2 text-slate-500">${csEscape(c.platform || c.hw_type || '—')}</td>
          <td class="px-4 py-2 text-xs font-semibold text-slate-600">${t.toUpperCase()}</td>
          <td class="px-4 py-2 text-slate-500">${csEscape(c.connected_ssid || '—')}</td>
          <td class="px-4 py-2 ${c.never_reported ? 'text-red-600 font-bold' : (_ls.mins != null && _ls.mins > 30 ? 'text-red-600 font-bold' : 'text-slate-500')}" title="${csEscape(c.never_reported ? 'Never checked into the API' : csLastSeen(c.last_seen))}">${csEscape(c.never_reported ? 'never' : _ls.text)}</td>
          <td class="px-4 py-2 ${c.error_count > 0 ? 'text-amber-600 font-bold' : 'text-slate-500'}">${csEscape(c.error_count || 0)}</td>
          ${host && !c.never_reported ? csDemoCell(host) : '<td class="px-4 py-2 text-slate-500">—</td>'}
        </tr>`;
        const line2 = (host && !c.never_reported) ? `<tr>
          <td colspan="${CS_CLIENT_COLS}" class="px-4 pb-3 pt-0">
            <div class="flex flex-wrap items-center justify-between gap-2">
              ${csClientSimBar(c, host)}
              <button onclick="csRemoveClient(${csJsArg(host)}, this)" class="text-xs px-2 py-0.5 rounded-full font-bold whitespace-nowrap bg-white hover:bg-red-50 text-red-500 border border-red-200 flex-shrink-0" title="Remove this client's registry record — for a stale/unrecognized entry (a renamed VM's old hostname, a one-off test client). Does NOT affect any actual VM; a client that's still alive just re-registers on its next check-in.">🗑 Remove</button>
            </div>
          </td>
        </tr>` : '';
        return line1 + line2;
    }).join('');
    body.innerHTML = csTable(
        ['Name', 'Site', 'SID', 'PHY', 'OS', 'Tier', 'SSID', 'Last Seen', 'Err', 'Demo'],
        rowHtml,
        // Column widths (10 cols — Status column dropped; status is now a dot by
        // the hostname). Tunable: adjust these and the header order as needed.
        { colWidths: ['200px', '90px', '70px', '80px', '90px', '60px',
                      '216px', '132px', '35px', '300px'] }
    );
    csDemoStartTicker();
}

// The second line under each client: one clickable button per simulation (the
// original webui-hub FLAG_ORDER set). A button is highlighted when that sim is
// currently on (in the client's active_simulations or effective config).
// Clicking toggles a per-client override; the server REPLACES the whole override
// map, so csSimToggle sends every flag for the host with the clicked one flipped
// (POST /clients/{host}/control {overrides:{flag:on/off}} — same endpoint the
// original Apply used). "Clear" removes all overrides for the client.
function csSimBtnClass(on, isOverride) {
    // isOverride (truthy) → border-ONLY purple, same color family as the filled
    // bucket-default-on button, so an operator can tell a per-client override
    // apart from the bucket default at a glance. Filled purple = bucket-on;
    // slate border = bucket-off; purple border = override (on = bold, off =
    // faint). The override object is pruned server-side when it matches the
    // bucket default (see ClientRegistry.set_overrides), so an override button
    // only appears for a REAL deviation from the bucket.
    // HPE-navy (#263040) with a light fill + solid navy border (the "gradient"
    // treatment, same as the left-menu active items): filled light-navy = default
    // ON; navy border = override (bold=on / faint=off); slate = default OFF.
    if (isOverride) {
        return 'px-[0.152rem] py-[0.051rem] rounded text-[12px] font-bold border transition-colors ' +
            (on ? 'bg-white text-navy border-2 border-navy hover:bg-navy/5'
                : 'bg-navy/5 text-navy/60 border-navy/40 hover:bg-navy/10');
    }
    return 'px-[0.152rem] py-[0.051rem] rounded text-[12px] font-bold border transition-colors ' +
        (on ? 'bg-navy/10 text-navy border-navy'
            : 'bg-white text-slate-500 border-slate-200 hover:bg-slate-100');
}

function csClientSimBar(c, host) {
    const cfg = c.effective_config || c.config || {};
    // "Running now" = the sim the client is ACTUALLY executing this cycle
    // (active_simulations, from its heartbeat). In hub/engine-driven mode the
    // ambient + quota-assigned sims are runtime-only (the weighted roll / engine
    // pick is NEVER written back to the pushed config), so the config-based
    // "enabled" state below shows them OFF — which is why every client read
    // "no active simulations". Surface a distinct pulsing-dot + emerald ring for
    // what's live, WITHOUT touching the deliberate enabled=resolved-config button
    // semantics (a cleared override still drops off on the next frame).
    const running = new Set((Array.isArray(c.active_simulations) ? c.active_simulations : [])
        .map(s => String(s).toLowerCase()));
    // Model A: a button is "on" iff the client's RESOLVED config has the flag on.
    // Per-user overrides (user-overrides.conf [username]) and the 2h demo are
    // already folded into that resolved config by the spoke, so this single
    // source matches exactly what the client is configured to run — a cleared
    // override drops off as soon as the next telemetry frame lands. There is no
    // separate registry-override layer to style anymore (isOv = false).
    const isOn = f =>
        ['on', 'true', '1'].includes(String(cfg[f] == null ? '' : cfg[f]).toLowerCase());
    const btns = CS_CONTROL_FLAGS.map(f => {
        const on = isOn(f);
        const ovFlag = false;
        const run = running.has(String(f).toLowerCase());
        const runDot = run ? '<span class="inline-block w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse mr-1 align-middle" title="running now"></span>' : '';
        return `<button data-cs-sim-host="${csEscape(host)}" data-cs-sim-flag="${csEscape(f)}" data-cs-sim-on="${on ? '1' : '0'}" data-cs-sim-ov="${ovFlag ? '1' : '0'}" data-cs-sim-running="${run ? '1' : '0'}"
          onclick="csSimToggle(this)" title="${ovFlag ? 'Override' : 'SID'}: ${csEscape(f)} ${on ? 'on' : 'off'} on ${csEscape(host)}${run ? ' · RUNNING now' : ''} — click to ${on ? 'disable' : 'enable'}"
          class="${csSimBtnClass(on, ovFlag)}${run ? ' ring-2 ring-emerald-400' : ''} w-full text-center">${runDot}${csEscape(f)}</button>`;
    }).join('');
    // Uniform-size sim knobs laid out in a 2-ROW grid (columns = half the flag
    // count, rounded up) so every button is the same width and the set stays
    // tidy as more simulations are added (it grows into more columns, still 2
    // rows; overflow-x-auto scrolls if it ever gets very wide). Clear + status
    // message sit on their own line below.
    const _simCols = Math.max(1, Math.ceil(CS_CONTROL_FLAGS.length / 2));
    return `<div class="space-y-1.5">
      <div class="grid gap-1 overflow-x-auto pb-0.5" style="grid-template-columns: repeat(${_simCols}, minmax(46px, 1fr));">${btns}</div>
      <div class="flex items-center gap-1.5">
        <span id="${csEscape(csCtlId(host, 'msg'))}" class="text-xs text-slate-500"></span>
      </div>
      <div class="flex items-center gap-1.5 pt-1 border-t border-slate-100">
        <span class="text-xs font-bold text-slate-500">Debug</span>
        <select id="${csEscape(csCtlId(host, 'dbglvl'))}" data-cs-debug-host="${csEscape(host)}"
          class="border border-slate-200 rounded px-1 py-0.5 text-xs">
          <option value="basic">basic</option>
          <option value="advanced">advanced</option>
        </select>
        <button data-cs-debug-host="${csEscape(host)}" data-cs-debug-on="0" onclick="csDebugToggle(this)"
          title="Stream this client's logs up to the hub for remote troubleshooting (30-min auto-off)"
          class="bg-slate-100 hover:bg-slate-200 text-slate-600 px-2 py-0.5 rounded-full text-xs font-bold">Enable Debug</button>
        <button data-cs-debug-host="${csEscape(host)}" onclick="csDebugLogs(this)"
          title="Open the Client Debug log panel for this host"
          class="bg-indigo-100 hover:bg-indigo-200 text-indigo-700 px-2 py-0.5 rounded-full text-xs font-bold">View Logs</button>
      </div>
    </div>`;
}

// ── Per-client sim toggle (model A: per-USER override in user-overrides.conf) ─
// A single click toggles one sim for the client's USER (username = host minus
// the trailing -N). The HUB owns the write: cs_set_client_control edits the
// [username] section of user-overrides.conf, pushes it through the source-of-
// truth flow, commits+pushes to GitHub when a token is configured, and clears
// any legacy per-client registry override. No client-side user-overrides mirror
// is needed here — the dashboard just flips the button and lets the next
// telemetry frame confirm the resolved config.
window.csSimToggle = async function (btn) {
    const host = btn.dataset.csSimHost, flag = btn.dataset.csSimFlag;
    if (!host || !flag) return;
    const next = btn.dataset.csSimOn === '1' ? 'off' : 'on';
    const user = String(host || '').split('-')[0] || host;
    csCtlMsg(host, `${next === 'on' ? 'Enabling' : 'Disabling'} ${flag}…`, true);
    // Optimistic flip; cs_set_client_control patches the hub cache so the next
    // render already reflects it, and the ~10s telemetry frame is authoritative.
    const on = (next === 'on');
    const prevOn = btn.dataset.csSimOn;
    btn.dataset.csSimOn = on ? '1' : '0';
    btn.className = csSimBtnClass(on, false) + ' w-full text-center';
    try {
        await csFetch(`/${csTenant()}/clients/${encodeURIComponent(host)}/control?tenant_id=${csTenant()}`,
            { method: 'POST', body: JSON.stringify({ overrides: { [flag]: next } }) });
        btn.title = `${flag} ${on ? 'on' : 'off'} for ${user} — click to ${on ? 'disable' : 'enable'}`;
        csCtlMsg(host, `${flag} ${next} (user override)`, true);
        if (typeof showToast === 'function') showToast(`${flag} ${next} for ${user} (user override)`, 'success');
    } catch (e) {
        // Revert the optimistic flip so the button matches the true state.
        btn.dataset.csSimOn = prevOn;
        btn.className = csSimBtnClass(prevOn === '1', false) + ' w-full text-center';
        console.error('csSimToggle failed', e);
        csCtlMsg(host, e.message || 'failed', false);
        if (typeof showToast === 'function') showToast(`toggle failed: ${e.message || 'error'}`, 'error');
    }
};

// ── Remote Client Debug Mode (per-client, immediate, non-persistent) ─────────
// Flip one cs client into debug mode so its agent.sh tailer streams sim.log +
// debug logs (advanced adds journal/dmesg) up to the hub's per-host ring buffer
// (CS_DEBUG_LOG → hub._handle_cs_debug_log → GET /api/cs/clients/{host}/debug-
// logs). 30-min auto-off both client-side (the flag deadline) and hub-side.
// POST /api/cs/clients/{host}/debug rides the same CS_QUEUE_COMMAND path
// kill_switch/reboot use. See .claude/plans/precious-napping-seahorse.md.
window.csDebugToggle = async function (btn) {
    const host = btn.dataset.csDebugHost;
    if (!host) return;
    const lvlEl = csEl(csCtlId(host, 'dbglvl'));
    const level = (lvlEl && lvlEl.value) || 'basic';
    const enabling = btn.dataset.csDebugOn !== '1';
    const prev = btn.dataset.csDebugOn || '0';
    csCtlMsg(host, enabling ? `Enabling debug (${level})…` : 'Stopping debug…', true);
    btn.dataset.csDebugOn = enabling ? '1' : '0';
    btn.textContent = enabling ? 'Stop Debug' : 'Enable Debug';
    try {
        // /api/cs/* (not /sim/api/*), so bypass csFetch (which prepends /sim/api)
        // and fetch directly. ?tenant= is what routes/client_debug._resolve reads.
        const res = await fetch(`/api/cs/clients/${encodeURIComponent(host)}/debug?tenant=${csTenant()}`,
            { method: 'POST', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ enabled: enabling, level }) });
        if (res.status === 401) { if (typeof handleSessionExpired === 'function') handleSessionExpired(); throw new Error('Session expired'); }
        if (!res.ok) {
            let detail = ''; try { const j = await res.json(); detail = (j && (j.detail || j.message)) || ''; } catch (_e) {}
            throw new Error(detail || `${res.status}`);
        }
        csCtlMsg(host, enabling ? `Debug ${level} on (30m auto-off)` : 'Debug stopped', true);
        if (typeof showToast === 'function') showToast(`Debug ${enabling ? 'on' : 'off'} for ${host}`, 'success');
    } catch (e) {
        btn.dataset.csDebugOn = prev;
        btn.textContent = prev === '1' ? 'Stop Debug' : 'Enable Debug';
        console.error('csDebugToggle failed', e);
        csCtlMsg(host, e.message || 'failed', false);
        if (typeof showToast === 'function') showToast(`debug toggle failed: ${e.message || 'error'}`, 'error');
    }
};

// Open the Client Debug log panel (lives in main.js — openModal/apiJson/
// _renderGroupedLogs/pollManager are main.js globals this file already relies
// on, e.g. showToast). Falls back to a toast if the panel helper isn't loaded.
window.csDebugLogs = function (btn) {
    const host = btn.dataset.csDebugHost;
    if (!host) return;
    if (typeof window.openClientDebugLog === 'function') window.openClientDebugLog(host, csTenantRaw());
    else if (typeof showToast === 'function') showToast('Debug log panel unavailable', 'error');
};

// ── Demo scenarios (named per-client failure presets, 120-min TTL) ───────────
// Ports the legacy cs webui-spoke demo system. Trigger a named failure on one
// client for 2h, or 'normal' to clear. The override is ephemeral on the spoke
// (layered on top of persisted overrides at config delivery). The active-demos
// card + per-row Demo column live on the Clients tab.
window._csDemoActive = {};      // hostname → {scenario, minutes_remaining, ...}
window._csDemoScenarios = {};   // scenario name → {flag: on/off}

async function csDemoLoad() {
    try {
        const a = await csFetch(`/${csTenant()}/demo/active?tenant_id=${csTenant()}`);
        const active = (a && a.active) || [];
        window._csDemoActive = {};
        active.forEach(d => { window._csDemoActive[d.hostname] = d; });
    } catch (e) { console.warn('csDemoLoad: active read failed', e); window._csDemoActive = {}; }
    if (window._csDemoScenarios && Object.keys(window._csDemoScenarios).length) return;
    try {
        const s = await csFetch(`/${csTenant()}/demo/scenarios?tenant_id=${csTenant()}`);
        window._csDemoScenarios = (s && s.scenarios) || {};
    } catch (e) { console.warn('csDemoLoad: scenarios read failed', e); window._csDemoScenarios = {}; }
}

function csDemoOptions(activeScenario) {
    const names = Object.keys(window._csDemoScenarios || {});
    if (!names.length) names.push('normal', 'dns_fail', 'dns_latency', 'dhcp_fail', 'assoc_fail', 'auth_fail', 'ssidpw_fail', 'mac_auth_fail', 'port_flap', 'rogue_dns', 'rogue_dns_burst');
    return names.map(n => `<option value="${csEscape(n)}" ${n === activeScenario ? 'selected' : ''}>${csEscape(n)}</option>`).join('');
}

// Live countdown ticker for active demo scenarios — a ⚡ pill + H:MM:SS that
// ticks every second from the scenario's expires_at (epoch). Mirrors the source
// project's active-simulation visual (colored + lightning bolt + countdown).
function _csFmtCountdown(secs) {
    secs = Math.max(0, Math.floor(secs));
    const h = Math.floor(secs / 3600), m = Math.floor((secs % 3600) / 60), s = secs % 60;
    const pad = n => String(n).padStart(2, '0');
    return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`;
}
let _csDemoTicker = null;
function csDemoStartTicker() {
    if (_csDemoTicker) return;
    _csDemoTicker = pollManager.register(csDemoTickCountdowns, 1000);
    csDemoTickCountdowns();
}
function csDemoTickCountdowns() {
    const spans = document.querySelectorAll('.cs-demo-countdown[data-demo-expires]');
    if (!spans.length) { if (_csDemoTicker) { pollManager.unregister(_csDemoTicker); _csDemoTicker = null; } return; }
    const now = Date.now() / 1000;
    spans.forEach(el => {
        const exp = parseFloat(el.getAttribute('data-demo-expires')) || 0;
        const rem = exp - now;
        el.textContent = rem <= 0 ? 'expired' : _csFmtCountdown(rem);
    });
}

function csDemoCell(hostname) {
    const a = window._csDemoActive[hostname];
    const exp = a && a.expires_at != null ? a.expires_at : '';
    const badge = a ? `<span class="inline-flex items-center gap-1 bg-amber-100 text-amber-800 border border-amber-300 rounded px-1.5 py-0.5 text-xs font-bold mr-1 animate-pulse" title="Simulation '${csEscape(a.scenario)}' active">⚡ ${csEscape(a.scenario)} <span class="cs-demo-countdown font-mono" data-demo-expires="${csEscape(String(exp))}">${csEscape(a.minutes_remaining != null ? Math.round(a.minutes_remaining) + 'm' : '')}</span></span>` : '';
    return `<td class="px-4 py-2 whitespace-nowrap ${a ? 'bg-amber-50' : ''}">
      ${badge}
      <select id="cs-demo-${csEscape(hostname)}" class="border border-slate-200 rounded-md px-1 py-0.5 text-xs">
        ${csDemoOptions(a ? a.scenario : 'normal')}
      </select>
      <button data-cs-demo-host="${csEscape(hostname)}" onclick="csDemoTrigger(this)"
        class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-1.5 py-0.5 rounded-full text-xs font-bold">Go</button>
      <button data-cs-ctl-host="${csEscape(hostname)}" onclick="csCtlClear(this)"
        class="bg-red-50 hover:bg-red-100 text-red-600 border border-red-200 px-1.5 py-0.5 rounded-full text-xs font-bold" title="Clear this client's sim overrides">Clear</button>
    </td>`;
}

async function csDemoCard() {
    await csDemoLoad();
    const active = Object.values(window._csDemoActive || {});
    if (!active.length) return '';
    const rows = active.map(a => `<div class="flex items-center justify-between py-1">
      <span class="text-sm"><span class="font-mono text-xs font-bold">${csEscape(a.hostname)}</span>
        <span class="ml-2 inline-block bg-amber-100 text-amber-700 rounded px-1.5 py-0.5 text-xs font-bold">${csEscape(a.scenario)}</span>
        <span class="ml-2 text-xs text-slate-500">${csEscape(a.minutes_remaining)}m remaining</span></span>
      <button data-cs-demo-host="${csEscape(a.hostname)}" onclick="csDemoClear(this)"
        class="bg-red-100 hover:bg-red-200 text-red-700 px-2 py-1 rounded-full text-xs font-bold">Clear</button>
    </div>`).join('');
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <p class="text-xs font-bold text-slate-500 mb-2">Active Demo Scenarios (${active.length})</p>
      ${rows}
    </div>`;
}

window.csDemoTrigger = async function (btn) {
    const host = btn.dataset.csDemoHost;
    const sel = csEl('cs-demo-' + host);
    const scenario = sel ? sel.value : 'normal';
    try {
        await csFetch(`/${csTenant()}/demo/client/${encodeURIComponent(host)}/scenario?tenant_id=${csTenant()}`,
            { method: 'POST', body: JSON.stringify({ scenario }) });
        if (typeof showToast === 'function') showToast(`Demo '${scenario}' triggered on ${host}`, 'success');
        loadCSData('Clients', currentSubChild, true);
    } catch (e) { console.error('csDemoTrigger: trigger failed', e); if (typeof showToast === 'function') showToast('Demo trigger failed: ' + (e.message || e), 'error'); }
};

window.csDemoClear = async function (btn) {
    const host = btn.dataset.csDemoHost;
    try {
        await csFetch(`/${csTenant()}/demo/client/${encodeURIComponent(host)}/scenario?tenant_id=${csTenant()}`, { method: 'DELETE' });
        if (typeof showToast === 'function') showToast(`Demo cleared on ${host}`, 'success');
        loadCSData('Clients', currentSubChild, true);
    } catch (e) { console.error('csDemoClear: clear failed', e); if (typeof showToast === 'function') showToast('Demo clear failed: ' + (e.message || e), 'error'); }
};

// ── per-client override Control Panel (ports the legacy cs webui-spoke) ──────
// Live sim-flag toggles per client + Apply / Clear / Apply-to-ALL / Save-to-
// user-overrides. Unlike the ephemeral demo flags, these write the spoke's
// PERSISTED registry overrides (sticky across reconnects/reboots). The panel
// is an expandable row beneath each client; opening it fetches the host's
// current overrides and seeds the toggles.
// Alphabetical so the sim knobs + the Simulation facet dropdown list in order.
const CS_CONTROL_FLAGS = ['assoc_fail', 'auth_fail', 'client_offline', 'collab', 'dhcp_fail', 'dns_fail',
    'dns_latency', 'download', 'iperf', 'kill_switch', 'mac_auth_fail', 'ping_test', 'port_flap',
    'rogue_dns', 'rogue_dns_burst', 'ssidpw_fail', 'www_discover', 'www_traffic'];





window.csCtlClear = async function (btn) {
    const host = btn.dataset.csCtlHost;
    csCtlMsg(host, 'Clearing…', true);
    try {
        await csFetch(`/${csTenant()}/clients/${encodeURIComponent(host)}/control?tenant_id=${csTenant()}`, { method: 'DELETE' });
        // Reset toggles to 'off' to reflect the cleared state.
        for (const f of CS_CONTROL_FLAGS) {
            const el = csEl(csCtlId(host, f));
            if (el) el.value = 'off';
        }
        csCtlMsg(host, 'Cleared.', true);
        if (typeof showToast === 'function') showToast(`Overrides cleared on ${host}`, 'success');
    } catch (e) { console.error('csCtlClear: clear failed', e); csCtlMsg(host, e.message || 'failed', false); }
};



// Back-compat alias — the faceted renderer is the single filter path now
// (search + status + Simulation/Tier/Site facets). Any external caller still
// invoking csClientFilter() gets a faceted re-render.
window.csClientFilter = function () { csRenderClientsFaceted(); };

// Keystroke-debounced entry point for the search input (the status <select>
// re-renders immediately via its onchange=). Search matches name / IP / MAC /
// SSID / Sim-ID and works at any drill level. Resets to page 1. See csDebounce.
window.csClientFilterKey = csDebounce(function () { csClientResetPage(); }, 200);

/* ===========================================================================
 * 3. Central — sites / alerts / clients + save form
 *    GET /sim/api/aggregate/central-status?tenant_id={T}
 *    POST /sim/api/aggregate/central  {mode, hub_central_config}
 * ========================================================================= */

// The Central Sites/Alerts/Clients tabs now pull the FULL Central inventory via
// /aggregate/central-browse (hub forwards CS_CENTRAL_BROWSE → spoke browse_all),
// independent of site_mappings. Shared fetch with a short in-memory cache so
// switching tabs doesn't re-hit Central each time.
let _csCentralBrowseCache = null, _csCentralBrowseAt = 0, _csCentralBrowseTenant = null;
// ── client OS breakdown ──────────────────────────────────────────────────────
// "500 Linux · 40 Windows · 10 Tesla" from a browse payload. The spoke already
// aggregates this into os_counts (so the WebUI, the dashboard and any API caller
// all read the same numbers); recompute locally only when talking to a spoke
// that predates that field.
function csOsCounts(data) {
    const oc = data && data.os_counts;
    if (oc && typeof oc === 'object' && Object.keys(oc).length) return oc;
    const out = {};
    ((data && data.clients) || []).forEach(c => {
        const raw = String((c && c.os) || '').trim();
        const k = (raw && raw !== '\u2014') ? raw : 'Unknown';
        out[k] = (out[k] || 0) + 1;
    });
    return out;
}

// Ordered [label, count], biggest first (the spoke already sorts; sort again so
// the locally-computed fallback matches).
function csOsCountPairs(data) {
    return Object.entries(csOsCounts(data))
        .sort((a, b) => (b[1] - a[1]) || a[0].toLowerCase().localeCompare(b[0].toLowerCase()));
}

function csOsChipsHtml(data, opts) {
    opts = opts || {};
    const pairs = csOsCountPairs(data);
    if (!pairs.length) return '';
    const total = pairs.reduce((n, p) => n + p[1], 0);
    const chips = pairs.map(function (p) {
        return '<span class="inline-flex items-baseline gap-1 bg-white border border-slate-200 rounded-full px-2.5 py-0.5">'
            + '<span class="font-bold text-slate-700">' + csEscape(String(p[1])) + '</span>'
            + '<span class="text-slate-500">' + csEscape(p[0]) + '</span></span>';
    }).join('');
    const label = opts.label === undefined ? 'Client OS' : opts.label;
    return '<div class="flex flex-wrap items-center gap-1.5 text-xs">'
        + (label ? '<span class="text-xs text-slate-500 mr-1">' + csEscape(label) + '</span>' : '')
        + chips
        + '<span class="text-slate-500 ml-1">\u00b7 ' + csEscape(String(total)) + ' total</span></div>';
}

// Dashboard OS strip — fills the placeholder once the (cached) browse resolves.
// Silent on failure: an unreachable Central should not put an error banner on
// the dashboard, the Central tab already reports that.
async function csOsStripAsync(elId) {
    try {
        const data = await csCentralBrowse();
        const html = csOsChipsHtml(data);
        const el = document.getElementById(elId);
        if (el && html) el.innerHTML = html;
    } catch (e) { /* dashboard must still render */ }
}

async function csCentralBrowse() {
    const t = csTenant();
    if (_csCentralBrowseCache && _csCentralBrowseTenant === t && (Date.now() - _csCentralBrowseAt) < 60000) {
        return _csCentralBrowseCache;
    }
    let data = {};
    try { data = await csFetch(`/aggregate/central-browse?tenant_id=${t}`) || {}; }
    catch (e) { console.error('csCentralBrowse: /aggregate/central-browse failed', e); data = { warning: String(e && e.message || e) }; }
    _csCentralBrowseCache = data; _csCentralBrowseAt = Date.now(); _csCentralBrowseTenant = t;
    return data;
}
function _csCentralWarn(data) {
    return data && data.warning ? `<div class="text-xs text-amber-600 mb-3">${csEscape(data.warning)}</div>` : '';
}

// ── Central raw-query freshness ──────────────────────────────────────────────
// The Alerts/Insights/Clients tabs render straight from the last raw
// /aggregate/central-browse response — every row IS "in the last query" by
// construction. What's NOT visible without this is whether that raw query to
// Central actually SUCCEEDED just now. That's the realtime signal this gives:
// distinct from the dashboard's Checks tab, which is a derived, over-time,
// hysteresis-smoothed status — this is "did the live API call to Central work,
// right now." A missing fetched_at (older spoke build) degrades gracefully to
// no age shown, not a false failure.
//
// ok = status !== 'ERROR' — a `warning` alone (e.g. "Central not configured
// for this tenant") does NOT count as failed: that's a normal, successful
// response describing an empty/unconfigured account, already surfaced by its
// own _csCentralWarn banner. Conflating "warning" with "failed" here produced
// a false "query failed" alarm for every not-yet-configured tenant.
function _csCentralOk(data) {
    return !!(data && data.status !== 'ERROR');
}
// Distinct name: a later global csAgeShort(secs) (duration → '1d') would
// otherwise shadow this one and render an epoch as ~20000 days.
function csEpochAgeShort(epochSeconds) {
    if (epochSeconds == null || epochSeconds === '') return null;
    let ms = Number(epochSeconds);
    if (isNaN(ms)) return null;
    if (ms < 1e11) ms *= 1000;   // epoch seconds -> ms
    const s = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    if (s < 60) return `${s}s ago`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m}m ago`;
    return `${Math.floor(m / 60)}h ago`;
}
// Renders unconditionally — including when the tab has no rows to show, which
// is exactly when this matters most (empty tab because Central genuinely has
// nothing, vs. empty tab because the last query failed). Callers put this
// ABOVE any empty-state early-return, not after it.
function csCentralFreshnessBadge(data) {
    const ok = _csCentralOk(data);
    const age = csEpochAgeShort(data && data.fetched_at);
    const label = ok
        ? `✓ Last query to Central succeeded${age ? ' · ' + age : ''}`
        : `✗ Last query to Central failed${age ? ' · ' + age : ''}`;
    const cls = ok ? 'bg-emerald-50 text-emerald-700 border-emerald-200' : 'bg-amber-50 text-amber-700 border-amber-200';
    const title = data && data.fetched_at
        ? `Raw Central API query attempted at ${csLastSeen(data.fetched_at)}. This is the live call to Central, not the dashboard's over-time derived status.`
        : `Query timestamp unavailable (older spoke build). This is the live call to Central, not the dashboard's over-time derived status.`;
    return `<div class="mb-3"><span class="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-bold border ${cls}" title="${csEscape(title)}">${csEscape(label)}</span></div>`;
}
// Per-row "Live" flag for the Central tables — every row shares the same
// query outcome (the browse call succeeds/fails as a whole), but repeating it
// per row means a scanned/sorted/filtered/exported view never loses the
// context that this data is (or isn't) from a query that just succeeded.
function csCentralLiveCol(data) {
    const ok = _csCentralOk(data);
    return {
        label: 'Live',
        render: (r) => ok
            ? `<span class="inline-flex items-center gap-1 text-emerald-600 text-xs font-bold" title="From the last successful raw Central query">● Live</span>`
            : `<span class="inline-flex items-center gap-1 text-amber-600 text-xs font-bold" title="Last raw Central query failed">● Stale</span>`,
        sort: (r) => ok ? 1 : 0,
    };
}

// ── Central shared table: clickable column sort + Monitored on/off filter ────
// The five Central tabs (Sites/Alerts/Insights/Clients/Hardware) each render a
// table with a per-row Monitor toggle. This wrapper gives them click-to-sort on
// any column header (▲/▼ marks the active column; click toggles asc/desc) and a
// quick All / On / Off filter above the table for the Monitored flag (when
// opts.monitorOf is supplied). Sort + filter state is kept per table-id across
// re-renders, so toggling a Monitor button (which re-fetches + re-renders the
// tab) preserves the user's sort/filter. Re-sorting/re-filtering is LOCAL — it
// rebuilds only the table slot from the cached rows in _csCentralTbl[id], never
// re-hitting Central.
const _csCentralTbl = {};   // id -> {columns, rows, opts, sort:{col,dir}|null, filter:'all'|'mon'|'unmon'}

function csCentralTable(id, columns, rows, opts = {}) {
    // columns: [{label, render(row)->html, sort(row)->comparable, width?}]
    // opts.monitorOf: (row)->bool  — enables the Monitored All/On/Off filter
    // opts.caption:   small grey caption rendered under the filter row
    const st = _csCentralTbl[id] || (_csCentralTbl[id] = { sort: null, filter: 'all' });
    st.columns = columns; st.rows = rows; st.opts = opts;
    return `<div id="cs-central-table-${csEscape(id)}">${_csCentralTableBuild(id)}</div>`;
}

function _csCentralTableBuild(id) {
    const st = _csCentralTbl[id]; if (!st) return '';
    const { columns, rows, opts, sort, filter } = st;
    const monOf = opts.monitorOf || null;
    let view = rows;
    if (monOf && filter !== 'all') view = rows.filter(r => filter === 'mon' ? !!monOf(r) : !monOf(r));
    if (sort && columns[sort.col] && typeof columns[sort.col].sort === 'function') {
        const ci = sort.col, dir = sort.dir, acc = columns[ci].sort;
        view = view.slice().sort((a, b) => {
            const av = acc(a), bv = acc(b);
            let cmp;
            if (typeof av === 'number' && typeof bv === 'number') cmp = av - bv;
            else {
                const as = String(av == null ? '' : av).toLowerCase();
                const bs = String(bv == null ? '' : bv).toLowerCase();
                cmp = as < bs ? -1 : as > bs ? 1 : 0;
            }
            return dir === 'desc' ? -cmp : cmp;
        });
    }
    const ths = columns.map((c, i) => {
        const active = sort && sort.col === i;
        const arrow = active ? (sort.dir === 'desc' ? ' ▼' : ' ▲') : '';
        const w = c.width ? ` style="width:${csEscape(String(c.width))}"` : '';
        return `<th${w} class="px-3 py-2 text-left font-semibold cursor-pointer select-none hover:text-slate-700" onclick="csCentralSort(${csJsArg(id)}, ${i})" title="Sort by ${csEscape(c.label)}">${csEscape(c.label)}${active ? `<span class="text-slate-500">${arrow}</span>` : ''}</th>`;
    }).join('');
    const body = view.length
        ? view.map(r => `<tr>${columns.map(c => `<td class="px-3 py-2">${c.render(r)}</td>`).join('')}</tr>`).join('')
        : `<tr><td class="px-3 py-8 text-center text-slate-500 italic" colspan="${columns.length}">No data.</td></tr>`;
    let bar = '';
    if (monOf) {
        const nMon = rows.filter(r => monOf(r)).length;
        const mk = (val, label) => `<button onclick="csCentralFilter(${csJsArg(id)},${csJsArg(val)})" class="px-2.5 py-1 rounded-full text-xs font-bold border ${filter === val ? 'bg-navy/10 text-navy border-navy' : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'}">${label}</button>`;
        bar = `<div class="flex items-center gap-2 mb-3">
            <span class="text-xs text-slate-500 font-semibold">Monitored:</span>
            ${mk('all', `All (${rows.length})`)}${mk('mon', `On (${nMon})`)}${mk('unmon', `Off (${rows.length - nMon})`)}
        </div>`;
    }
    const caption = opts.caption ? `<div class="text-xs text-slate-500 mb-2">${csEscape(opts.caption)}</div>` : '';
    return `${bar}${caption}<div class="overflow-x-auto"><table class="w-full text-sm"><thead class="bg-slate-50 text-slate-500 text-xs">${ths}</thead><tbody class="divide-y divide-slate-100">${body}</tbody></table></div>`;
}

// Click handlers — local re-render from the cached rows (NO Central refetch).
window.csCentralSort = function (id, col) {
    const st = _csCentralTbl[id]; if (!st) return;
    if (st.sort && st.sort.col === col) st.sort.dir = st.sort.dir === 'asc' ? 'desc' : 'asc';
    else st.sort = { col, dir: 'asc' };
    const wrap = document.getElementById(`cs-central-table-${id}`);
    if (wrap) wrap.innerHTML = _csCentralTableBuild(id);
};
window.csCentralFilter = function (id, val) {
    const st = _csCentralTbl[id]; if (!st) return;
    st.filter = val;
    const wrap = document.getElementById(`cs-central-table-${id}`);
    if (wrap) wrap.innerHTML = _csCentralTableBuild(id);
};

async function csRenderCentral() {
    csSetToolbar('');
    // Browse (full site inventory) + the monitoring config, so each row shows a
    // Monitor toggle reflecting whether the site is already enrolled.
    const [data, sitesCfg] = await Promise.all([
        csCentralBrowse(),
        csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const sites = (data && data.sites) || [];
    const warn = _csCentralWarn(data);
    if (!sites.length) { csSet(`${warn}${csEmpty('No Central sites returned.', 'Verify the Central API token/mode in Setup → Central API and that the account has sites.')}`); return; }
    const sm = (sitesCfg && sitesCfg.site_mappings && typeof sitesCfg.site_mappings === 'object') ? sitesCfg.site_mappings : {};
    const monitored = new Set(Object.values(sm).map(v => String(v)));  // Central-site names enrolled
    const minBySite = (sitesCfg && sitesCfg.site_min_clients && typeof sitesCfg.site_min_clients === 'object') ? sitesCfg.site_min_clients : {};  // per-site min-client floor
    // Per-site alert/insight counts from the browse data. Insights tagged
    // "All Sites" (global) count toward every site.
    const alertsBySite = {}, insightsBySite = {}; let globalInsights = 0;
    ((data && data.alerts) || []).forEach(a => { const s = a.site || '—'; alertsBySite[s] = (alertsBySite[s] || 0) + 1; });
    ((data && data.insights) || []).forEach(i => { const s = i.site || '—'; if (s === 'All Sites') globalInsights++; else insightsBySite[s] = (insightsBySite[s] || 0) + 1; });
    const rows = sites.map(st => {
        const name = st.name || '';
        const isMon = monitored.has(String(name));
        const nAlerts = alertsBySite[name] || 0;
        const nInsights = (insightsBySite[name] || 0) + globalInsights;
        const _minLbl = minBySite[name] ? ` · min ${csEscape(String(minBySite[name]))}` : '';
        const btn = isMon
            ? `<button onclick="csMonitorSiteModal(${csEscape(JSON.stringify(name))})" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Edit monitoring / min-client threshold">✓ Monitored${_minLbl}</button>`
            : `<button onclick="csMonitorSiteModal(${csEscape(JSON.stringify(name))})" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this site's client count (set a min-client floor)">Monitor</button>`;
        return { name, health: st.health_score, clients: st.wireless_clients != null ? st.wireless_clients : 0,
                 alerts: nAlerts, insights: nInsights, monitored: isMon, btn: name ? btn : '' };
    });
    const siteCols = [
        { label: 'Site',     render: r => `<span class="font-medium text-slate-700">${csEscape(r.name || '—')}</span>`, sort: r => r.name || '' },
        { label: 'Health',   render: r => r.health != null && r.health !== '' ? csEscape(r.health) : '—', sort: r => (r.health == null || r.health === '' ? -1 : Number(r.health) || 0) },
        { label: 'Clients',  render: r => `<span class="font-bold text-slate-700">${csEscape(r.clients)}</span>`, sort: r => r.clients },
        { label: 'Alerts',   render: r => `<span class="${r.alerts ? 'text-amber-600 font-bold' : 'text-slate-500'}">${r.alerts}</span>`, sort: r => r.alerts },
        { label: 'Insights', render: r => `<span class="${r.insights ? 'text-slate-600' : 'text-slate-500'}">${r.insights}</span>`, sort: r => r.insights },
        { label: 'Monitor',  render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csCentralTable('central-sites', siteCols, rows, { monitorOf: r => r.monitored, caption: `${sites.length} site(s) — Monitor a site to track its client count for change on the dashboard` })}</div></div>`);
}

// Open the Monitor dialog for a Central site. Enrolls/stops client-count
// monitoring AND sets an optional per-site minimum-client floor: if the live
// count drops below the floor the poller raises a "Minimum Client Threshold"
// error check on the dashboard, IN ADDITION to the existing % drop check.
// ``rerender`` is 'clients' when opened from the Clients view so the save
// re-renders the right pane.
window.csMonitorSiteModal = async function (siteName, rerender) {
    const existing = document.getElementById('cs-monitor-site-modal');
    if (existing) { existing.remove(); return; }
    let cfg = {};
    try { cfg = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`) || {}; } catch (e) { /* tolerate, defaults below */ }
    const sm = (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {};
    const isMon = Object.values(sm).some(v => String(v) === String(siteName));
    const minBySite = (cfg.site_min_clients && typeof cfg.site_min_clients === 'object') ? cfg.site_min_clients : {};
    const curMin = minBySite[siteName] || '';
    const rr = rerender === 'clients' ? 'clients' : 'sites';
    const esc = csEscape;  // shared escaper (escapes &<>"')

    const modal = document.createElement('div');
    modal.id = 'cs-monitor-site-modal';
    modal.dataset.rerender = rr;
    modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50 backdrop-blur-sm p-4';
    modal.innerHTML = `
        <div class="bg-white rounded-xl shadow-2xl w-full max-w-md overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-200 flex justify-between items-center bg-slate-50">
                <h3 class="text-lg font-bold text-navy">${isMon ? 'Monitored' : 'Monitor'} — ${esc(siteName)}</h3>
                <button onclick="this.closest('#cs-monitor-site-modal').remove()" class="text-slate-500 hover:text-slate-600 transition-colors">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg>
                </button>
            </div>
            <div class="p-6 space-y-4">
                <div class="space-y-2">
                    <label class="text-xs text-slate-500 font-bold">Minimum clients <span class="font-normal normal-case text-slate-500">(optional floor)</span></label>
                    <input id="cs-monitor-min" type="number" min="0" step="1" value="${esc(curMin)}" placeholder="blank = no floor (drop-based only)" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">
                    <p class="text-xs text-slate-500 leading-relaxed">If this site's live client count drops below this number, an error is raised on the dashboard — in addition to the existing % drop check. Leave blank to monitor for change only.</p>
                </div>
                <div id="cs-monitor-status" class="text-xs text-slate-500 hidden"></div>
                <div class="pt-2 flex justify-between gap-3">
                    ${isMon ? `<button onclick="csSaveMonitorSite(${csEscape(JSON.stringify(siteName))}, false, null)" class="px-4 py-2 text-sm font-medium text-rose-600 hover:text-rose-800 border border-rose-200 rounded-full">Stop monitoring</button>` : `<span></span>`}
                    <div class="flex gap-3">
                        <button onclick="this.closest('#cs-monitor-site-modal').remove()" class="px-4 py-2 text-sm font-medium text-slate-600 hover:text-slate-800">Cancel</button>
                        <button id="cs-monitor-save" class="bg-emerald-100 hover:bg-emerald-200 text-emerald-800 border border-emerald-300 px-6 py-2 rounded-full text-sm font-bold transition-all shadow-sm">${isMon ? 'Save' : 'Start monitoring'}</button>
                    </div>
                </div>
            </div>
        </div>`;
    document.body.appendChild(modal);
    const inp = document.getElementById('cs-monitor-min');
    if (inp) { inp.focus(); inp.select(); }
    const saveBtn = document.getElementById('cs-monitor-save');
    if (saveBtn) saveBtn.addEventListener('click', () => {
        const raw = ((inp || {}).value || '').trim();
        const n = raw === '' ? 0 : parseInt(raw, 10);
        if (raw !== '' && (!Number.isFinite(n) || n < 0)) {
            if (typeof showToast === 'function') showToast('Minimum clients must be a non-negative integer', 'error');
            return;
        }
        csSaveMonitorSite(siteName, true, n);
    });
};

// Worker for the monitor dialog: writes site_mappings (+ site_min_clients) into
// central_sites_config, preserving the monitored alert/insight + hardware
// checks. ``minClients``: null = leave the floor untouched (Stop), 0 = clear it,
// >0 = set it. Reads data-rerender on the modal to re-render the opening pane.
window.csSaveMonitorSite = async function (siteName, monitor, minClients) {
    const modal = document.getElementById('cs-monitor-site-modal');
    const statusEl = modal ? modal.querySelector('#cs-monitor-status') : null;
    const saveBtn = modal ? modal.querySelector('#cs-monitor-save') : null;
    if (saveBtn) { saveBtn.disabled = true; saveBtn.classList.add('opacity-50', 'cursor-not-allowed'); }
    if (statusEl) { statusEl.textContent = 'Saving…'; statusEl.classList.remove('hidden'); }
    try {
        const cfg = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`) || {};
        const sm = (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? { ...cfg.site_mappings } : {};
        const minBySite = (cfg.site_min_clients && typeof cfg.site_min_clients === 'object') ? { ...cfg.site_min_clients } : {};
        if (monitor) {
            sm[siteName] = siteName;
            if (minClients === null) { /* keep existing floor */ }
            else if (minClients > 0) { minBySite[siteName] = minClients; }
            else { delete minBySite[siteName]; }
        } else {
            Object.keys(sm).forEach(k => { if (String(sm[k]) === String(siteName) || k === siteName) delete sm[k]; });
            delete minBySite[siteName];
        }
        const body = {
            site_mappings: sm,
            site_min_clients: minBySite,
            monitored_checks: Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : [],
            hardware_checks: Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : [],
        };
        const r = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        if (typeof csPushToast === 'function') csPushToast(r, monitor ? `Monitoring ${siteName}` : `Stopped monitoring ${siteName}`);
        else if (typeof showToast === 'function') showToast(monitor ? `Monitoring ${siteName}` : `Stopped monitoring ${siteName}`, 'success');
        if (modal) modal.remove();
        ((modal && modal.dataset.rerender) === 'clients' ? csRenderCentralClients : csRenderCentral)();
    } catch (e) {
        console.error('csSaveMonitorSite failed', e);
        if (typeof showToast === 'function') showToast(e.message, 'error');
        if (statusEl) { statusEl.textContent = (e.message || 'Save failed'); statusEl.classList.remove('hidden'); }
        if (saveBtn) { saveBtn.disabled = false; saveBtn.classList.remove('opacity-50', 'cursor-not-allowed'); }
    }
};

// ── Central → Alerts (live active alerts from Central) ───────────────────────
// Displays the live active alerts Central returns (/network-notifications/v1/
// alerts, status Active) — the same data the source browse view shows. Alert
// CHECK-TYPE monitoring (the fixed new_central alert types) lives in Setup ->
// Central API; new_central does not expose insights as monitorable checks
// (the poller never counts them), so these are inventory views like Clients.
async function csRenderCentralAlerts() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csCentralBrowse(),
        csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const alerts = (data && data.alerts) || [];
    const warn = _csCentralWarn(data);
    const monChecks = (Array.isArray(sitesCfg && sitesCfg.monitored_checks) ? sitesCfg.monitored_checks : [])
        .filter(c => c && c.type === 'alert');
    const monSet = new Set(monChecks.map(c => `${c.id}::${c.site || ''}`));
    const _sevRank = { critical: 4, error: 3, fail: 3, failed: 3, warning: 2, degraded: 2, info: 1, unknown: 0 };
    const seen = new Set();   // id::site keys already represented by a live row
    const rows = alerts.map(a => {
        const id = String((a.name || a.category) || '').trim();
        const name = a.name || a.category || id;
        const site = (a.site && a.site !== '—') ? a.site : '';
        const isMon = id && monSet.has(`${id}::${site}`);
        if (id) seen.add(`${id}::${site}`);
        const btn = !id ? '—' : (isMon
            ? `<button onclick="csToggleMonitorCheck('alert', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, false, ${csEscape(JSON.stringify(site))})" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Stop monitoring this alert at ${csEscape(site || 'all sites')}">✓ Monitored</button>`
            : `<button onclick="csToggleMonitorCheck('alert', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, true, ${csEscape(JSON.stringify(site))})" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this alert at ${csEscape(site || 'all sites')}">Monitor</button>`);
        return { name: a.name || '—', site: a.site || '—', severity: a.severity || 'warning',
                 category: a.category || '—', status: a.status || 'active', monitored: !!isMon, btn };
    });
    // Monitored alerts NOT present in the live browse response at all — Central
    // has nothing to report for them right now (distinct from "cleared", which
    // still shows up in the browse window as a closed alert). Without this, a
    // monitored alert that stops firing just silently vanishes from the list
    // instead of showing the operator it's watched-but-quiet.
    monChecks.forEach(c => {
        const id = String(c.id || '').trim();
        const site = c.site || '';
        const key = `${id}::${site}`;
        if (!id || seen.has(key)) return;
        seen.add(key);
        rows.push({
            name: c.name || id, site: site || '—', severity: 'unknown', category: '—',
            status: 'not_firing', monitored: true,
            btn: `<button onclick="csToggleMonitorCheck('alert', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(c.name || id))}, false, ${csEscape(JSON.stringify(site))})" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Stop monitoring this alert at ${csEscape(site || 'all sites')}">✓ Monitored</button>`,
        });
    });
    if (!rows.length) { csSet(`${csCentralFreshnessBadge(data)}${warn}${csEmpty('No Central alerts.', 'Alerts come from Central /network-notifications/v1/alerts (active + recently closed).')}`); return; }
    const alertCols = [
        { label: 'Alert',    render: r => `<span class="text-sm">${csEscape(r.name)}</span>`, sort: r => r.name },
        { label: 'Site',     render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'Severity', render: r => r.status === 'not_firing' ? '<span class="text-slate-500">—</span>' : csStatusBadge(r.severity),
          sort: r => _sevRank[String(r.severity).toLowerCase()] || 0 },
        { label: 'State',    render: r => r.status === 'not_firing'
            ? `<span class="text-xs font-semibold text-slate-500 bg-slate-50 border border-slate-200 px-2 py-0.5 rounded-full" title="Monitored, but Central isn't reporting it right now">Not Firing</span>`
            : r.status === 'cleared'
            ? `<span class="text-xs font-semibold text-slate-500 bg-slate-100 border border-slate-200 px-2 py-0.5 rounded-full">Closed</span>`
            : `<span class="text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded-full">Active</span>`,
          sort: r => r.status === 'not_firing' ? -1 : r.status === 'cleared' ? 0 : 1 },
        { label: 'Category', render: r => `<span class="text-slate-500 text-xs">${csEscape(r.category)}</span>`, sort: r => r.category },
        csCentralLiveCol(data),
        { label: 'Monitor',  render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    const _active = rows.filter(r => r.status === 'active').length;
    const _notFiring = rows.filter(r => r.status === 'not_firing').length;
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csCentralFreshnessBadge(data)}${csCentralTable('central-alerts', alertCols, rows, { monitorOf: r => r.monitored, caption: `${alerts.length} alert(s) from Central — ${_active} active, ${alerts.length - _active} closed${_notFiring ? ` · ${_notFiring} monitored but not firing` : ''}` })}</div></div>`);
}

// ── Central → Insights (live AI insights, with Monitor toggle) ───────────────
// Displays live insights (/network-notifications/v1/insights) with a Monitor
// toggle per row. Monitoring adds {type:'insight', id:name||category, name} to
// central_sites_config.monitored_checks; the new_central poller counts insights
// per site by that same key so the enrolled insight's status shows on the
// dashboard Checks tab.
async function csRenderCentralInsights() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csCentralBrowse(),
        csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const insights = (data && data.insights) || [];
    const warn = _csCentralWarn(data);
    const monChecks = (Array.isArray(sitesCfg && sitesCfg.monitored_checks) ? sitesCfg.monitored_checks : [])
        .filter(c => c && c.type === 'insight');
    const monSet = new Set(monChecks.map(c => `${c.id}::${c.site || ''}`));
    const seen = new Set();   // id::site keys already represented by a live row
    const rows = insights.map(i => {
        const id = String((i.name || i.category) || '').trim();
        const name = i.name || i.category || id;
        const site = i.site || '';
        const isMon = id && monSet.has(`${id}::${site}`);
        if (id) seen.add(`${id}::${site}`);
        const btn = !id ? '—' : (isMon
            ? `<button onclick="csToggleMonitorCheck('insight', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, false, ${csEscape(JSON.stringify(site))})" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Stop monitoring this insight at ${csEscape(site || 'all sites')}">✓ Monitored</button>`
            : `<button onclick="csToggleMonitorCheck('insight', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, true, ${csEscape(JSON.stringify(site))})" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this insight at ${csEscape(site || 'all sites')}">Monitor</button>`);
        return { name: i.name || '—', category: i.category || '—', site: i.site || '—',
                 firing: true, monitored: !!isMon, btn };
    });
    // Same treatment as Alerts: a monitored insight NOT present in the live
    // browse response gets a synthesized "Not Firing" row instead of silently
    // vanishing from the list once it stops firing.
    monChecks.forEach(c => {
        const id = String(c.id || '').trim();
        const site = c.site || '';
        const key = `${id}::${site}`;
        if (!id || seen.has(key)) return;
        seen.add(key);
        rows.push({
            name: c.name || id, category: '—', site: site || '—', firing: false, monitored: true,
            btn: `<button onclick="csToggleMonitorCheck('insight', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(c.name || id))}, false, ${csEscape(JSON.stringify(site))})" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Stop monitoring this insight at ${csEscape(site || 'all sites')}">✓ Monitored</button>`,
        });
    });
    if (!rows.length) { csSet(`${csCentralFreshnessBadge(data)}${warn}${csEmpty('No Central insights.', 'AI insights come from Central /network-notifications/v1/insights.')}`); return; }
    const insightCols = [
        { label: 'Insight',  render: r => `<span class="text-sm">${csEscape(r.name)}</span>`, sort: r => r.name },
        { label: 'Category', render: r => `<span class="text-slate-500">${csEscape(r.category)}</span>`, sort: r => r.category },
        { label: 'Site',     render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'Firing',   render: r => r.firing
            ? `<span class="text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded-full">Firing</span>`
            : `<span class="text-xs font-semibold text-slate-500 bg-slate-50 border border-slate-200 px-2 py-0.5 rounded-full" title="Monitored, but Central isn't reporting it right now">Not Firing</span>`,
          sort: r => r.firing ? 1 : 0 },
        csCentralLiveCol(data),
        { label: 'Monitor',  render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    const _notFiring = rows.filter(r => !r.firing).length;
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csCentralFreshnessBadge(data)}${csCentralTable('central-insights', insightCols, rows, { monitorOf: r => r.monitored, caption: `${insights.length} insight(s) from Central${_notFiring ? ` · ${_notFiring} monitored but not firing` : ''}` })}</div></div>`);
}

// Toggle an insight (or alert) TYPE in central_sites_config.monitored_checks
// (keyed type:id), preserving site_mappings + hardware_checks.
window.csToggleMonitorCheck = async function (type, id, name, monitor, site) {
    try {
        const cfg = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`) || {};
        site = site || '';
        const key = `${type}:${id}:${site}`;
        let checks = (Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : []).filter(c => `${c.type}:${c.id}:${c.site || ''}` !== key);
        if (monitor) checks.push({ type, id, name, site });
        const body = {
            site_mappings: (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {},
            monitored_checks: checks,
            hardware_checks: Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : [],
        };
        const r = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        if (typeof csPushToast === 'function') csPushToast(r, monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`);
        else if (typeof showToast === 'function') showToast(monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`, 'success');
        (type === 'alert' ? csRenderCentralAlerts : csRenderCentralInsights)();
    } catch (e) {
        console.error('csToggleMonitorCheck failed', e);
        if (typeof showToast === 'function') showToast(e.message, 'error');
    }
};

// ── Central → Clients ────────────────────────────────────────────────────────
async function csRenderCentralClients() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csCentralBrowse(),
        csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const clients = (data && data.clients) || [];
    const warn = _csCentralWarn(data);
    if (!clients.length) { csSet(`${csCentralFreshnessBadge(data)}${warn}${csEmpty('No Central clients returned.')}`); return; }
    const sm = (sitesCfg && sitesCfg.site_mappings && typeof sitesCfg.site_mappings === 'object') ? sitesCfg.site_mappings : {};
    const monitored = new Set(Object.values(sm).map(v => String(v)));
    const minBySite = (sitesCfg && sitesCfg.site_min_clients && typeof sitesCfg.site_min_clients === 'object') ? sitesCfg.site_min_clients : {};
    const rows = clients.map(cl => {
        const site = cl.site || '';
        const isMon = site && monitored.has(String(site));
        const _minLbl = site && minBySite[site] ? ` · min ${csEscape(String(minBySite[site]))}` : '';
        const btn = !site ? '—' : (isMon
            ? `<button onclick="csMonitorSiteModal(${csEscape(JSON.stringify(site))}, 'clients')" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Edit monitoring / min-client threshold">✓ Site monitored${_minLbl}</button>`
            : `<button onclick="csMonitorSiteModal(${csEscape(JSON.stringify(site))}, 'clients')" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this client's site (set a min-client floor)">Monitor</button>`);
        return { host: cl.hostname || cl.mac || '—', ip: cl.ip || '—', mac: cl.mac || '—',
                 site: cl.site || '—', os: cl.os || '—', status: cl.status || 'unknown',
                 monitored: !!isMon, btn };
    });
    const clientCols = [
        { label: 'Client',  render: r => `<span class="text-sm">${csEscape(r.host)}</span>`, sort: r => r.host },
        { label: 'IP',      render: r => `<span class="font-mono text-xs">${csEscape(r.ip)}</span>`, sort: r => r.ip },
        { label: 'MAC',     render: r => `<span class="font-mono text-xs">${csEscape(r.mac)}</span>`, sort: r => r.mac },
        { label: 'Site',    render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'OS',      render: r => `<span class="text-slate-500">${csEscape(r.os)}</span>`, sort: r => String(r.os || '') },
        { label: 'Status',  render: r => csStatusBadge(r.status), sort: r => String(r.status || '') },
        csCentralLiveCol(data),
        { label: 'Monitor', render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">
        ${csCentralFreshnessBadge(data)}
        <div class="mb-3">${csOsChipsHtml(data)}</div>
        ${csCentralTable('central-clients', clientCols, rows, { monitorOf: r => r.monitored, caption: `${clients.length} client(s)` })}</div></div>`);
}

// ── Central → Hardware (device-down check types) ─────────────────────────────
// Lists the monitorable hardware checks (AP/Switch/Gateway Down) from the
// available-checks catalog with a Monitor toggle -> central_sites_config
// .hardware_checks (SEPARATE from monitored_checks). The poller consumes
// hardware_checks to produce the dashboard Hardware alerts.

async function csRenderCentralHardware() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csCentralBrowse(),
        csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    // Pull ALL hardware devices (APs / switches / gateways) from the browse
    // inventory, flattened across sites.
    const dbs = (data && data.devices_by_site) || {};
    const devices = [];
    Object.keys(dbs).forEach(site => (dbs[site] || []).forEach(d => devices.push(Object.assign({ site }, d))));
    const warn = _csCentralWarn(data);
    if (!devices.length) { csSet(`${warn}${csEmpty('No Central hardware devices returned.', 'Devices (APs, switches, gateways) come from Central for your monitored account.')}`); return; }
    const monSet = new Set((Array.isArray(sitesCfg && sitesCfg.hardware_checks) ? sitesCfg.hardware_checks : []).map(c => `${c.id}::${c.site || ''}`));
    const rows = devices.map(d => {
        const id = String((d.serial || d.name) || '').trim();
        const name = d.name || d.serial || id;
        const dt = d.type || '';
        const site = d.site || '';
        const isMon = id && monSet.has(`${id}::${site}`);
        const btn = !id ? '—' : (isMon
            ? `<button onclick="csToggleMonitorHardware(${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, ${csEscape(JSON.stringify(dt))}, ${csEscape(JSON.stringify(site))}, false)" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Stop monitoring this device">✓ Monitored</button>`
            : `<button onclick="csToggleMonitorHardware(${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, ${csEscape(JSON.stringify(dt))}, ${csEscape(JSON.stringify(site))}, true)" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this device (alerts on the dashboard when it goes down)">Monitor</button>`);
        return { name, type: dt || '—', model: d.model || '—', site: site || '—',
                 status: d.status || 'unknown', monitored: !!isMon, btn };
    });
    const hwCols = [
        { label: 'Device',  render: r => `<span class="text-sm text-slate-700">${csEscape(r.name)}</span>`, sort: r => r.name },
        { label: 'Type',    render: r => `<span class="text-slate-500">${csEscape(r.type)}</span>`, sort: r => r.type },
        { label: 'Model',   render: r => `<span class="text-slate-500 text-xs">${csEscape(r.model)}</span>`, sort: r => r.model },
        { label: 'Site',    render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'Status',  render: r => csStatusBadge(r.status), sort: r => String(r.status || '') },
        { label: 'Monitor', render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csCentralTable('central-hardware', hwCols, rows, { monitorOf: r => r.monitored, caption: `${devices.length} device(s) — Monitor a switch / AP / gateway to track it on the dashboard` })}</div></div>`);
}

// Toggle a hardware check in central_sites_config.hardware_checks (keyed by id),
// preserving site_mappings + monitored_checks.
window.csToggleMonitorHardware = async function (id, name, deviceType, site, monitor) {
    try {
        const cfg = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`) || {};
        site = site || '';
        const key = `${id}::${site}`;
        let hw = (Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : []).filter(c => `${c.id}::${c.site || ''}` !== key);
        if (monitor) hw.push({ id, name, device_type: deviceType, site });
        const body = {
            site_mappings: (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {},
            monitored_checks: Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : [],
            hardware_checks: hw,
        };
        const r = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        if (typeof csPushToast === 'function') csPushToast(r, monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`);
        else if (typeof showToast === 'function') showToast(monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`, 'success');
        csRenderCentralHardware();
    } catch (e) {
        console.error('csToggleMonitorHardware failed', e);
        if (typeof showToast === 'function') showToast(e.message, 'error');
    }
};

// ── Central → Diagnostic (RAW Central API vs derived dashboard status) ────────
// Side-by-side of what Central's API actually reports (raw alerts/insights) and
// the status the dashboard DERIVES from it, per monitored check + site — so an
// operator can tell a LOGIC problem (our mapping) from an API/reality issue.
// The INVERTED rule a sim quota lives by: it monitors an EXPECTED failure, so
// green/"ok" = the fault IS present in Central (alert FIRING); red/"error" = the
// fault is ABSENT (the sim stopped producing it) — red does NOT mean Central is
// down. Uses only data already forwarded: /aggregate/central-browse (raw) +
// /sim-quota-state (derived check_status + monitored_checks). No new endpoint.

/* ===========================================================================
 * 3b. Central On-Prem — sites / alerts / clients + save form  (MIRROR of Central;
 *    same Aruba Central API, separate config slot).
 *    GET /sim/api/aggregate/central-on-prem-status?tenant_id={T}
 *    POST /sim/api/aggregate/central-on-prem  {mode, hub_central_on_prem_config}
 * ========================================================================= */

// The Central Sites/Alerts/Clients tabs now pull the FULL Central inventory via
// /aggregate/central-on-prem-browse (hub forwards CS_CENTRAL_BROWSE → spoke browse_all),
// independent of site_mappings. Shared fetch with a short in-memory cache so
// switching tabs doesn't re-hit Central each time.
let _csCentralOnPremBrowseCache = null, _csCentralOnPremBrowseAt = 0, _csCentralOnPremBrowseTenant = null;
async function csCentralOnPremBrowse() {
    const t = csTenant();
    if (_csCentralOnPremBrowseCache && _csCentralOnPremBrowseTenant === t && (Date.now() - _csCentralOnPremBrowseAt) < 60000) {
        return _csCentralOnPremBrowseCache;
    }
    let data = {};
    try { data = await csFetch(`/aggregate/central-on-prem-browse?tenant_id=${t}`) || {}; }
    catch (e) { console.error('csCentralOnPremBrowse: /aggregate/central-on-prem-browse failed', e); data = { warning: String(e && e.message || e) }; }
    _csCentralOnPremBrowseCache = data; _csCentralOnPremBrowseAt = Date.now(); _csCentralOnPremBrowseTenant = t;
    return data;
}
function _csCentralOnPremWarn(data) {
    return data && data.warning ? `<div class="text-xs text-amber-600 mb-3">${csEscape(data.warning)}</div>` : '';
}

// ── Central shared table: clickable column sort + Monitored on/off filter ────
// The five Central tabs (Sites/Alerts/Insights/Clients/Hardware) each render a
// table with a per-row Monitor toggle. This wrapper gives them click-to-sort on
// any column header (▲/▼ marks the active column; click toggles asc/desc) and a
// quick All / On / Off filter above the table for the Monitored flag (when
// opts.monitorOf is supplied). Sort + filter state is kept per table-id across
// re-renders, so toggling a Monitor button (which re-fetches + re-renders the
// tab) preserves the user's sort/filter. Re-sorting/re-filtering is LOCAL — it
// rebuilds only the table slot from the cached rows in _csCentralOnPremTbl[id], never
// re-hitting Central.
const _csCentralOnPremTbl = {};   // id -> {columns, rows, opts, sort:{col,dir}|null, filter:'all'|'mon'|'unmon'}

function csCentralOnPremTable(id, columns, rows, opts = {}) {
    // columns: [{label, render(row)->html, sort(row)->comparable, width?}]
    // opts.monitorOf: (row)->bool  — enables the Monitored All/On/Off filter
    // opts.caption:   small grey caption rendered under the filter row
    const st = _csCentralOnPremTbl[id] || (_csCentralOnPremTbl[id] = { sort: null, filter: 'all' });
    st.columns = columns; st.rows = rows; st.opts = opts;
    return `<div id="cs-central-on-prem-table-${csEscape(id)}">${_csCentralOnPremTableBuild(id)}</div>`;
}

function _csCentralOnPremTableBuild(id) {
    const st = _csCentralOnPremTbl[id]; if (!st) return '';
    const { columns, rows, opts, sort, filter } = st;
    const monOf = opts.monitorOf || null;
    let view = rows;
    if (monOf && filter !== 'all') view = rows.filter(r => filter === 'mon' ? !!monOf(r) : !monOf(r));
    if (sort && columns[sort.col] && typeof columns[sort.col].sort === 'function') {
        const ci = sort.col, dir = sort.dir, acc = columns[ci].sort;
        view = view.slice().sort((a, b) => {
            const av = acc(a), bv = acc(b);
            let cmp;
            if (typeof av === 'number' && typeof bv === 'number') cmp = av - bv;
            else {
                const as = String(av == null ? '' : av).toLowerCase();
                const bs = String(bv == null ? '' : bv).toLowerCase();
                cmp = as < bs ? -1 : as > bs ? 1 : 0;
            }
            return dir === 'desc' ? -cmp : cmp;
        });
    }
    const ths = columns.map((c, i) => {
        const active = sort && sort.col === i;
        const arrow = active ? (sort.dir === 'desc' ? ' ▼' : ' ▲') : '';
        const w = c.width ? ` style="width:${csEscape(String(c.width))}"` : '';
        return `<th${w} class="px-3 py-2 text-left font-semibold cursor-pointer select-none hover:text-slate-700" onclick="csCentralOnPremSort(${csJsArg(id)}, ${i})" title="Sort by ${csEscape(c.label)}">${csEscape(c.label)}${active ? `<span class="text-slate-500">${arrow}</span>` : ''}</th>`;
    }).join('');
    const body = view.length
        ? view.map(r => `<tr>${columns.map(c => `<td class="px-3 py-2">${c.render(r)}</td>`).join('')}</tr>`).join('')
        : `<tr><td class="px-3 py-8 text-center text-slate-500 italic" colspan="${columns.length}">No data.</td></tr>`;
    let bar = '';
    if (monOf) {
        const nMon = rows.filter(r => monOf(r)).length;
        const mk = (val, label) => `<button onclick="csCentralOnPremFilter(${csJsArg(id)},${csJsArg(val)})" class="px-2.5 py-1 rounded-full text-xs font-bold border ${filter === val ? 'bg-navy/10 text-navy border-navy' : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'}">${label}</button>`;
        bar = `<div class="flex items-center gap-2 mb-3">
            <span class="text-xs text-slate-500 font-semibold">Monitored:</span>
            ${mk('all', `All (${rows.length})`)}${mk('mon', `On (${nMon})`)}${mk('unmon', `Off (${rows.length - nMon})`)}
        </div>`;
    }
    const caption = opts.caption ? `<div class="text-xs text-slate-500 mb-2">${csEscape(opts.caption)}</div>` : '';
    return `${bar}${caption}<div class="overflow-x-auto"><table class="w-full text-sm"><thead class="bg-slate-50 text-slate-500 text-xs">${ths}</thead><tbody class="divide-y divide-slate-100">${body}</tbody></table></div>`;
}

// Click handlers — local re-render from the cached rows (NO Central refetch).
window.csCentralOnPremSort = function (id, col) {
    const st = _csCentralOnPremTbl[id]; if (!st) return;
    if (st.sort && st.sort.col === col) st.sort.dir = st.sort.dir === 'asc' ? 'desc' : 'asc';
    else st.sort = { col, dir: 'asc' };
    const wrap = document.getElementById(`cs-central-on-prem-table-${id}`);
    if (wrap) wrap.innerHTML = _csCentralOnPremTableBuild(id);
};
window.csCentralOnPremFilter = function (id, val) {
    const st = _csCentralOnPremTbl[id]; if (!st) return;
    st.filter = val;
    const wrap = document.getElementById(`cs-central-on-prem-table-${id}`);
    if (wrap) wrap.innerHTML = _csCentralOnPremTableBuild(id);
};

async function csRenderCentralOnPrem() {
    csSetToolbar('');
    // Browse (full site inventory) + the monitoring config, so each row shows a
    // Monitor toggle reflecting whether the site is already enrolled.
    const [data, sitesCfg] = await Promise.all([
        csCentralOnPremBrowse(),
        csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const sites = (data && data.sites) || [];
    const warn = _csCentralOnPremWarn(data);
    if (!sites.length) { csSet(`${warn}${csEmpty('No Central On-Prem sites returned.', 'Verify the Central On-Prem API token/mode in Setup → Central On-Prem API and that the account has sites.')}`); return; }
    const sm = (sitesCfg && sitesCfg.site_mappings && typeof sitesCfg.site_mappings === 'object') ? sitesCfg.site_mappings : {};
    const monitored = new Set(Object.values(sm).map(v => String(v)));  // Central-site names enrolled
    const minBySite = (sitesCfg && sitesCfg.site_min_clients && typeof sitesCfg.site_min_clients === 'object') ? sitesCfg.site_min_clients : {};  // per-site min-client floor
    // Per-site alert/insight counts from the browse data. Insights tagged
    // "All Sites" (global) count toward every site.
    const alertsBySite = {}, insightsBySite = {}; let globalInsights = 0;
    ((data && data.alerts) || []).forEach(a => { const s = a.site || '—'; alertsBySite[s] = (alertsBySite[s] || 0) + 1; });
    ((data && data.insights) || []).forEach(i => { const s = i.site || '—'; if (s === 'All Sites') globalInsights++; else insightsBySite[s] = (insightsBySite[s] || 0) + 1; });
    const rows = sites.map(st => {
        const name = st.name || '';
        const isMon = monitored.has(String(name));
        const nAlerts = alertsBySite[name] || 0;
        const nInsights = (insightsBySite[name] || 0) + globalInsights;
        const _minLbl = minBySite[name] ? ` · min ${csEscape(String(minBySite[name]))}` : '';
        const btn = isMon
            ? `<button onclick="csMonitorCentralOnPremSiteModal(${csEscape(JSON.stringify(name))})" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Edit monitoring / min-client threshold">✓ Monitored${_minLbl}</button>`
            : `<button onclick="csMonitorCentralOnPremSiteModal(${csEscape(JSON.stringify(name))})" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this site's client count (set a min-client floor)">Monitor</button>`;
        return { name, health: st.health_score, clients: st.wireless_clients != null ? st.wireless_clients : 0,
                 alerts: nAlerts, insights: nInsights, monitored: isMon, btn: name ? btn : '' };
    });
    const siteCols = [
        { label: 'Site',     render: r => `<span class="font-medium text-slate-700">${csEscape(r.name || '—')}</span>`, sort: r => r.name || '' },
        { label: 'Health',   render: r => r.health != null && r.health !== '' ? csEscape(r.health) : '—', sort: r => (r.health == null || r.health === '' ? -1 : Number(r.health) || 0) },
        { label: 'Clients',  render: r => `<span class="font-bold text-slate-700">${csEscape(r.clients)}</span>`, sort: r => r.clients },
        { label: 'Alerts',   render: r => `<span class="${r.alerts ? 'text-amber-600 font-bold' : 'text-slate-500'}">${r.alerts}</span>`, sort: r => r.alerts },
        { label: 'Insights', render: r => `<span class="${r.insights ? 'text-slate-600' : 'text-slate-500'}">${r.insights}</span>`, sort: r => r.insights },
        { label: 'Monitor',  render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csCentralOnPremTable('central-on-prem-sites', siteCols, rows, { monitorOf: r => r.monitored, caption: `${sites.length} site(s) — Monitor a site to track its client count for change on the dashboard` })}</div></div>`);
}

// Open the Monitor dialog for a Central site. Enrolls/stops client-count
// monitoring AND sets an optional per-site minimum-client floor: if the live
// count drops below the floor the poller raises a "Minimum Client Threshold"
// error check on the dashboard, IN ADDITION to the existing % drop check.
// ``rerender`` is 'clients' when opened from the Clients view so the save
// re-renders the right pane.
window.csMonitorCentralOnPremSiteModal = async function (siteName, rerender) {
    const existing = document.getElementById('cs-monitor-central-on-prem-site-modal');
    if (existing) { existing.remove(); return; }
    let cfg = {};
    try { cfg = await csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`) || {}; } catch (e) { /* tolerate, defaults below */ }
    const sm = (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {};
    const isMon = Object.values(sm).some(v => String(v) === String(siteName));
    const minBySite = (cfg.site_min_clients && typeof cfg.site_min_clients === 'object') ? cfg.site_min_clients : {};
    const curMin = minBySite[siteName] || '';
    const rr = rerender === 'clients' ? 'clients' : 'sites';
    const esc = csEscape;  // shared escaper (escapes &<>"')

    const modal = document.createElement('div');
    modal.id = 'cs-monitor-central-on-prem-site-modal';
    modal.dataset.rerender = rr;
    modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50 backdrop-blur-sm p-4';
    modal.innerHTML = `
        <div class="bg-white rounded-xl shadow-2xl w-full max-w-md overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-200 flex justify-between items-center bg-slate-50">
                <h3 class="text-lg font-bold text-navy">${isMon ? 'Monitored' : 'Monitor'} — ${esc(siteName)}</h3>
                <button onclick="this.closest('#cs-monitor-central-on-prem-site-modal').remove()" class="text-slate-500 hover:text-slate-600 transition-colors">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg>
                </button>
            </div>
            <div class="p-6 space-y-4">
                <div class="space-y-2">
                    <label class="text-xs text-slate-500 font-bold">Minimum clients <span class="font-normal normal-case text-slate-500">(optional floor)</span></label>
                    <input id="cs-monitor-min" type="number" min="0" step="1" value="${esc(curMin)}" placeholder="blank = no floor (drop-based only)" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">
                    <p class="text-xs text-slate-500 leading-relaxed">If this site's live client count drops below this number, an error is raised on the dashboard — in addition to the existing % drop check. Leave blank to monitor for change only.</p>
                </div>
                <div id="cs-monitor-status" class="text-xs text-slate-500 hidden"></div>
                <div class="pt-2 flex justify-between gap-3">
                    ${isMon ? `<button onclick="csSaveMonitorCentralOnPremSite(${csEscape(JSON.stringify(siteName))}, false, null)" class="px-4 py-2 text-sm font-medium text-rose-600 hover:text-rose-800 border border-rose-200 rounded-full">Stop monitoring</button>` : `<span></span>`}
                    <div class="flex gap-3">
                        <button onclick="this.closest('#cs-monitor-central-on-prem-site-modal').remove()" class="px-4 py-2 text-sm font-medium text-slate-600 hover:text-slate-800">Cancel</button>
                        <button id="cs-monitor-save" class="bg-emerald-100 hover:bg-emerald-200 text-emerald-800 border border-emerald-300 px-6 py-2 rounded-full text-sm font-bold transition-all shadow-sm">${isMon ? 'Save' : 'Start monitoring'}</button>
                    </div>
                </div>
            </div>
        </div>`;
    document.body.appendChild(modal);
    const inp = document.getElementById('cs-monitor-min');
    if (inp) { inp.focus(); inp.select(); }
    const saveBtn = document.getElementById('cs-monitor-save');
    if (saveBtn) saveBtn.addEventListener('click', () => {
        const raw = ((inp || {}).value || '').trim();
        const n = raw === '' ? 0 : parseInt(raw, 10);
        if (raw !== '' && (!Number.isFinite(n) || n < 0)) {
            if (typeof showToast === 'function') showToast('Minimum clients must be a non-negative integer', 'error');
            return;
        }
        csSaveMonitorCentralOnPremSite(siteName, true, n);
    });
};

// Worker for the monitor dialog: writes site_mappings (+ site_min_clients) into
// central_sites_config, preserving the monitored alert/insight + hardware
// checks. ``minClients``: null = leave the floor untouched (Stop), 0 = clear it,
// >0 = set it. Reads data-rerender on the modal to re-render the opening pane.
window.csSaveMonitorCentralOnPremSite = async function (siteName, monitor, minClients) {
    const modal = document.getElementById('cs-monitor-central-on-prem-site-modal');
    const statusEl = modal ? modal.querySelector('#cs-monitor-status') : null;
    const saveBtn = modal ? modal.querySelector('#cs-monitor-save') : null;
    if (saveBtn) { saveBtn.disabled = true; saveBtn.classList.add('opacity-50', 'cursor-not-allowed'); }
    if (statusEl) { statusEl.textContent = 'Saving…'; statusEl.classList.remove('hidden'); }
    try {
        const cfg = await csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`) || {};
        const sm = (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? { ...cfg.site_mappings } : {};
        const minBySite = (cfg.site_min_clients && typeof cfg.site_min_clients === 'object') ? { ...cfg.site_min_clients } : {};
        if (monitor) {
            sm[siteName] = siteName;
            if (minClients === null) { /* keep existing floor */ }
            else if (minClients > 0) { minBySite[siteName] = minClients; }
            else { delete minBySite[siteName]; }
        } else {
            Object.keys(sm).forEach(k => { if (String(sm[k]) === String(siteName) || k === siteName) delete sm[k]; });
            delete minBySite[siteName];
        }
        const body = {
            site_mappings: sm,
            site_min_clients: minBySite,
            monitored_checks: Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : [],
            hardware_checks: Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : [],
        };
        const r = await csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        if (typeof csPushToast === 'function') csPushToast(r, monitor ? `Monitoring ${siteName}` : `Stopped monitoring ${siteName}`);
        else if (typeof showToast === 'function') showToast(monitor ? `Monitoring ${siteName}` : `Stopped monitoring ${siteName}`, 'success');
        if (modal) modal.remove();
        ((modal && modal.dataset.rerender) === 'clients' ? csRenderCentralOnPremClients : csRenderCentralOnPrem)();
    } catch (e) {
        console.error('csSaveMonitorCentralOnPremSite failed', e);
        if (typeof showToast === 'function') showToast(e.message, 'error');
        if (statusEl) { statusEl.textContent = (e.message || 'Save failed'); statusEl.classList.remove('hidden'); }
        if (saveBtn) { saveBtn.disabled = false; saveBtn.classList.remove('opacity-50', 'cursor-not-allowed'); }
    }
};

// ── Central → Alerts (live active alerts from Central) ───────────────────────
// Displays the live active alerts Central returns (/network-notifications/v1/
// alerts, status Active) — the same data the source browse view shows. Alert
// CHECK-TYPE monitoring (the fixed new_central alert types) lives in Setup ->
// Central API; new_central does not expose insights as monitorable checks
// (the poller never counts them), so these are inventory views like Clients.
async function csRenderCentralOnPremAlerts() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csCentralOnPremBrowse(),
        csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const alerts = (data && data.alerts) || [];
    const warn = _csCentralOnPremWarn(data);
    if (!alerts.length) { csSet(`${warn}${csEmpty('No Central On-Prem alerts.', 'Alerts come from Central On-Prem /network-notifications/v1/alerts (active + recently closed).')}`); return; }
    const monSet = new Set((Array.isArray(sitesCfg && sitesCfg.monitored_checks) ? sitesCfg.monitored_checks : [])
        .filter(c => c && c.type === 'alert').map(c => `${c.id}::${c.site || ''}`));
    const _sevRank = { critical: 4, error: 3, fail: 3, failed: 3, warning: 2, degraded: 2, info: 1, unknown: 0 };
    const rows = alerts.map(a => {
        const id = String((a.name || a.category) || '').trim();
        const name = a.name || a.category || id;
        const site = (a.site && a.site !== '—') ? a.site : '';
        const isMon = id && monSet.has(`${id}::${site}`);
        const btn = !id ? '—' : (isMon
            ? `<button onclick="csToggleMonitorCentralOnPremCheck('alert', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, false, ${csEscape(JSON.stringify(site))})" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Stop monitoring this alert at ${csEscape(site || 'all sites')}">✓ Monitored</button>`
            : `<button onclick="csToggleMonitorCentralOnPremCheck('alert', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, true, ${csEscape(JSON.stringify(site))})" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this alert at ${csEscape(site || 'all sites')}">Monitor</button>`);
        return { name: a.name || '—', site: a.site || '—', severity: a.severity || 'warning',
                 category: a.category || '—', status: a.status || 'active', monitored: !!isMon, btn };
    });
    const alertCols = [
        { label: 'Alert',    render: r => `<span class="text-sm">${csEscape(r.name)}</span>`, sort: r => r.name },
        { label: 'Site',     render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'Severity', render: r => csStatusBadge(r.severity), sort: r => _sevRank[String(r.severity).toLowerCase()] || 0 },
        { label: 'State',    render: r => r.status === 'cleared'
            ? `<span class="text-xs font-semibold text-slate-500 bg-slate-100 border border-slate-200 px-2 py-0.5 rounded-full">Closed</span>`
            : `<span class="text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded-full">Active</span>`,
          sort: r => r.status === 'cleared' ? 0 : 1 },
        { label: 'Category', render: r => `<span class="text-slate-500 text-xs">${csEscape(r.category)}</span>`, sort: r => r.category },
        { label: 'Monitor',  render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    const _active = rows.filter(r => r.status !== 'cleared').length;
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csCentralOnPremTable('central-on-prem-alerts', alertCols, rows, { monitorOf: r => r.monitored, caption: `${alerts.length} alert(s) — ${_active} active, ${alerts.length - _active} closed` })}</div></div>`);
}

// ── Central → Insights (live AI insights, with Monitor toggle) ───────────────
// Displays live insights (/network-notifications/v1/insights) with a Monitor
// toggle per row. Monitoring adds {type:'insight', id:name||category, name} to
// central_sites_config.monitored_checks; the new_central poller counts insights
// per site by that same key so the enrolled insight's status shows on the
// dashboard Checks tab.
async function csRenderCentralOnPremInsights() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csCentralOnPremBrowse(),
        csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const insights = (data && data.insights) || [];
    const warn = _csCentralOnPremWarn(data);
    if (!insights.length) { csSet(`${warn}${csEmpty('No Central On-Prem insights.', 'AI insights come from Central On-Prem /network-notifications/v1/insights.')}`); return; }
    const monSet = new Set((Array.isArray(sitesCfg && sitesCfg.monitored_checks) ? sitesCfg.monitored_checks : [])
        .filter(c => c && c.type === 'insight').map(c => `${c.id}::${c.site || ''}`));
    const rows = insights.map(i => {
        const id = String((i.name || i.category) || '').trim();
        const name = i.name || i.category || id;
        const site = i.site || '';
        const isMon = id && monSet.has(`${id}::${site}`);
        const btn = !id ? '—' : (isMon
            ? `<button onclick="csToggleMonitorCentralOnPremCheck('insight', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, false, ${csEscape(JSON.stringify(site))})" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Stop monitoring this insight at ${csEscape(site || 'all sites')}">✓ Monitored</button>`
            : `<button onclick="csToggleMonitorCentralOnPremCheck('insight', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, true, ${csEscape(JSON.stringify(site))})" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this insight at ${csEscape(site || 'all sites')}">Monitor</button>`);
        return { name: i.name || '—', category: i.category || '—', site: i.site || '—',
                 monitored: !!isMon, btn };
    });
    const insightCols = [
        { label: 'Insight',  render: r => `<span class="text-sm">${csEscape(r.name)}</span>`, sort: r => r.name },
        { label: 'Category', render: r => `<span class="text-slate-500">${csEscape(r.category)}</span>`, sort: r => r.category },
        { label: 'Site',     render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'Monitor',  render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csCentralOnPremTable('central-on-prem-insights', insightCols, rows, { monitorOf: r => r.monitored, caption: `${insights.length} insight(s)` })}</div></div>`);
}

// Toggle an insight (or alert) TYPE in central_sites_config.monitored_checks
// (keyed type:id), preserving site_mappings + hardware_checks.
window.csToggleMonitorCentralOnPremCheck = async function (type, id, name, monitor, site) {
    try {
        const cfg = await csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`) || {};
        site = site || '';
        const key = `${type}:${id}:${site}`;
        let checks = (Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : []).filter(c => `${c.type}:${c.id}:${c.site || ''}` !== key);
        if (monitor) checks.push({ type, id, name, site });
        const body = {
            site_mappings: (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {},
            monitored_checks: checks,
            hardware_checks: Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : [],
        };
        const r = await csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        if (typeof csPushToast === 'function') csPushToast(r, monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`);
        else if (typeof showToast === 'function') showToast(monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`, 'success');
        (type === 'alert' ? csRenderCentralOnPremAlerts : csRenderCentralOnPremInsights)();
    } catch (e) {
        console.error('csToggleMonitorCentralOnPremCheck failed', e);
        if (typeof showToast === 'function') showToast(e.message, 'error');
    }
};

// ── Central → Clients ────────────────────────────────────────────────────────
async function csRenderCentralOnPremClients() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csCentralOnPremBrowse(),
        csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const clients = (data && data.clients) || [];
    const warn = _csCentralOnPremWarn(data);
    if (!clients.length) { csSet(`${warn}${csEmpty('No Central On-Prem clients returned.')}`); return; }
    const sm = (sitesCfg && sitesCfg.site_mappings && typeof sitesCfg.site_mappings === 'object') ? sitesCfg.site_mappings : {};
    const monitored = new Set(Object.values(sm).map(v => String(v)));
    const minBySite = (sitesCfg && sitesCfg.site_min_clients && typeof sitesCfg.site_min_clients === 'object') ? sitesCfg.site_min_clients : {};
    const rows = clients.map(cl => {
        const site = cl.site || '';
        const isMon = site && monitored.has(String(site));
        const _minLbl = site && minBySite[site] ? ` · min ${csEscape(String(minBySite[site]))}` : '';
        const btn = !site ? '—' : (isMon
            ? `<button onclick="csMonitorCentralOnPremSiteModal(${csEscape(JSON.stringify(site))}, 'clients')" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Edit monitoring / min-client threshold">✓ Site monitored${_minLbl}</button>`
            : `<button onclick="csMonitorCentralOnPremSiteModal(${csEscape(JSON.stringify(site))}, 'clients')" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this client's site (set a min-client floor)">Monitor</button>`);
        return { host: cl.hostname || cl.mac || '—', ip: cl.ip || '—', mac: cl.mac || '—',
                 site: cl.site || '—', os: cl.os || '—', status: cl.status || 'unknown',
                 monitored: !!isMon, btn };
    });
    const clientCols = [
        { label: 'Client',  render: r => `<span class="text-sm">${csEscape(r.host)}</span>`, sort: r => r.host },
        { label: 'IP',      render: r => `<span class="font-mono text-xs">${csEscape(r.ip)}</span>`, sort: r => r.ip },
        { label: 'MAC',     render: r => `<span class="font-mono text-xs">${csEscape(r.mac)}</span>`, sort: r => r.mac },
        { label: 'Site',    render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'OS',      render: r => `<span class="text-slate-500">${csEscape(r.os)}</span>`, sort: r => String(r.os || '') },
        { label: 'Status',  render: r => csStatusBadge(r.status), sort: r => String(r.status || '') },
        { label: 'Monitor', render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">
        <div class="mb-3">${csOsChipsHtml(data)}</div>
        ${csCentralOnPremTable('central-on-prem-clients', clientCols, rows, { monitorOf: r => r.monitored, caption: `${clients.length} client(s)` })}</div></div>`);
}

// ── Central → Hardware (device-down check types) ─────────────────────────────
// Lists the monitorable hardware checks (AP/Switch/Gateway Down) from the
// available-checks catalog with a Monitor toggle -> central_sites_config
// .hardware_checks (SEPARATE from monitored_checks). The poller consumes
// hardware_checks to produce the dashboard Hardware alerts.
let _csCentralOnPremAvailCache = null, _csCentralOnPremAvailAt = 0, _csCentralOnPremAvailTenant = null;
async function csCentralOnPremAvailable() {
    const t = csTenant();
    if (_csCentralOnPremAvailCache && _csCentralOnPremAvailTenant === t && (Date.now() - _csCentralOnPremAvailAt) < 60000) return _csCentralOnPremAvailCache;
    let cat;
    try { cat = await csFetch(`/${t}/central-on-prem/available?tenant_id=${t}`) || {}; }
    catch (e) { console.error('csCentralOnPremAvailable: fetch failed', e); cat = { warning: String(e && e.message || e) }; }
    _csCentralOnPremAvailCache = cat; _csCentralOnPremAvailAt = Date.now(); _csCentralOnPremAvailTenant = t;
    return cat;
}

async function csRenderCentralOnPremHardware() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csCentralOnPremBrowse(),
        csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    // Pull ALL hardware devices (APs / switches / gateways) from the browse
    // inventory, flattened across sites.
    const dbs = (data && data.devices_by_site) || {};
    const devices = [];
    Object.keys(dbs).forEach(site => (dbs[site] || []).forEach(d => devices.push(Object.assign({ site }, d))));
    const warn = _csCentralOnPremWarn(data);
    if (!devices.length) { csSet(`${warn}${csEmpty('No Central On-Prem hardware devices returned.', 'Devices (APs, switches, gateways) come from Central On-Prem for your monitored account.')}`); return; }
    const monSet = new Set((Array.isArray(sitesCfg && sitesCfg.hardware_checks) ? sitesCfg.hardware_checks : []).map(c => `${c.id}::${c.site || ''}`));
    const rows = devices.map(d => {
        const id = String((d.serial || d.name) || '').trim();
        const name = d.name || d.serial || id;
        const dt = d.type || '';
        const site = d.site || '';
        const isMon = id && monSet.has(`${id}::${site}`);
        const btn = !id ? '—' : (isMon
            ? `<button onclick="csToggleMonitorOnPremHardware(${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, ${csEscape(JSON.stringify(dt))}, ${csEscape(JSON.stringify(site))}, false)" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Stop monitoring this device">✓ Monitored</button>`
            : `<button onclick="csToggleMonitorOnPremHardware(${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, ${csEscape(JSON.stringify(dt))}, ${csEscape(JSON.stringify(site))}, true)" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this device (alerts on the dashboard when it goes down)">Monitor</button>`);
        return { name, type: dt || '—', model: d.model || '—', site: site || '—',
                 status: d.status || 'unknown', monitored: !!isMon, btn };
    });
    const hwCols = [
        { label: 'Device',  render: r => `<span class="text-sm text-slate-700">${csEscape(r.name)}</span>`, sort: r => r.name },
        { label: 'Type',    render: r => `<span class="text-slate-500">${csEscape(r.type)}</span>`, sort: r => r.type },
        { label: 'Model',   render: r => `<span class="text-slate-500 text-xs">${csEscape(r.model)}</span>`, sort: r => r.model },
        { label: 'Site',    render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'Status',  render: r => csStatusBadge(r.status), sort: r => String(r.status || '') },
        { label: 'Monitor', render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csCentralOnPremTable('central-on-prem-hardware', hwCols, rows, { monitorOf: r => r.monitored, caption: `${devices.length} device(s) — Monitor a switch / AP / gateway to track it on the dashboard` })}</div></div>`);
}

// Toggle a hardware check in central_sites_config.hardware_checks (keyed by id),
// preserving site_mappings + monitored_checks.
window.csToggleMonitorOnPremHardware = async function (id, name, deviceType, site, monitor) {
    try {
        const cfg = await csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`) || {};
        site = site || '';
        const key = `${id}::${site}`;
        let hw = (Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : []).filter(c => `${c.id}::${c.site || ''}` !== key);
        if (monitor) hw.push({ id, name, device_type: deviceType, site });
        const body = {
            site_mappings: (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {},
            monitored_checks: Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : [],
            hardware_checks: hw,
        };
        const r = await csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        if (typeof csPushToast === 'function') csPushToast(r, monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`);
        else if (typeof showToast === 'function') showToast(monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`, 'success');
        csRenderCentralOnPremHardware();
    } catch (e) {
        console.error('csToggleMonitorOnPremHardware failed', e);
        if (typeof showToast === 'function') showToast(e.message, 'error');
    }
};// Copy text to the clipboard (async API with a legacy execCommand fallback for
// non-secure contexts), flashing the button label on success.
function csCopyText(text, btn) {
    const done = () => { if (btn) { const o = btn.textContent; btn.textContent = '✓ Copied'; setTimeout(() => { btn.textContent = o; }, 1500); } };
    const fallback = () => {
        try {
            const ta = document.createElement('textarea');
            ta.value = text || ''; ta.style.position = 'fixed'; ta.style.opacity = '0';
            document.body.appendChild(ta); ta.focus(); ta.select();
            document.execCommand('copy'); document.body.removeChild(ta); done();
        } catch (e) { console.error('csCopyText fallback failed', e); }
    };
    try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text || '').then(done, fallback);
        } else { fallback(); }
    } catch (e) { fallback(); }
}

async function csRenderCentralDiagnostic() { return _csRenderDiag('central'); }
async function csRenderMistDiagnostic() { return _csRenderDiag('mist'); }
async function csRenderCentralOnPremDiagnostic() { return _csRenderDiag('central_on_prem'); }

// Raw product API (Central / Central On-Prem / Mist alerts+insights) next to the
// derived dashboard status + firing, per monitored check + site. `source` =
// 'central' | 'central_on_prem' | 'mist' — each routes to its OWN browse + its
// OWN monitored_checks (filtered by source) so the three tabs never collide.
// Steady Client Count debug breakdown (per-series thresholds/averages/peaks +
// which rule fired, this cycle) — added so "why is this check red" reads off
// the numbers directly instead of someone reproducing the arithmetic by hand
// against the config. See central_hub_poller.py ClientCountTracker.entry's
// `triggered` field for what populates this.
function _csFormatCcDebug(debug) {
    if (!debug || typeof debug !== 'object') return '';
    const series = ['total', 'wired', 'wireless'].filter(k => debug[k]);
    if (!series.length) return '';
    const fmt = v => (v === null || v === undefined) ? '—' : v;
    const rows = series.map(k => {
        const e = debug[k] || {};
        const trig = Array.isArray(e.triggered) && e.triggered.length
            ? `<span class="text-red-600">${e.triggered.map(csEscape).join(', ')}</span>`
            : '<span class="text-slate-500">none</span>';
        return `<tr>
            <td class="pr-3 font-semibold">${csEscape(k)}</td>
            <td class="pr-3">${fmt(e.status)}</td>
            <td class="pr-3">${fmt(e.current)}</td>
            <td class="pr-3">${fmt(e.hourly_avg)}</td>
            <td class="pr-3">${fmt(e.avg_7day)}</td>
            <td class="pr-3">${fmt(e.avg_30day)}</td>
            <td class="pr-3">${fmt(e.max_7day)}</td>
            <td class="pr-3">${fmt(e.max_30day)}</td>
            <td class="pr-3">${fmt(e.day_drop_pct)}</td>
            <td class="pr-3">${fmt(e.week_drop_pct)}</td>
            <td class="pr-3">${fmt(e.rate_drop_pct)}</td>
            <td class="pr-3">${trig}</td>
        </tr>`;
    }).join('');
    const t0 = debug.total || {};
    const thresh = `floor=${fmt(t0.floor)} warn%=${fmt(t0.warn_pct)} error%=${fmt(t0.error_pct)} `
        + `weekly_frac=${fmt(t0.weekly_frac)} monthly_frac=${fmt(t0.monthly_frac)} min_peak=${fmt(t0.min_peak)} `
        + `period_drop%=${fmt(t0.period_drop_pct)} rate_drop%=${fmt(t0.rate_drop_thresh)} `
        + `samples=${fmt(t0.sample_count)}/${fmt(t0.min_samples)}`;
    const pw = debug.poll_window;
    const pwLine = pw
        ? `<div class="mt-1">Sticky 1h window: live this cycle = <b>${csEscape(fmt(pw.live_status))}</b>, `
          + `overridden to <b>${csEscape(fmt(pw.sticky_verdict))}</b> (${fmt(pw.passes)}/${fmt(pw.total)} polls OK in last 1h)`
          + (pw.live_status !== pw.sticky_verdict
              ? ' <span class="text-amber-600">— displayed status is STALE-WINDOW driven, not this cycle\'s own numbers</span>'
              : ' <span class="text-slate-500">— displayed status matches this cycle\'s own numbers</span>')
          + `</div>`
        : '';
    return `<details class="mt-1"><summary class="text-xs text-indigo-600 cursor-pointer select-none">🔍 debug breakdown</summary>
        <div class="mt-1 text-xs text-slate-500 font-mono">${csEscape(thresh)}</div>
        <div class="mt-1 overflow-x-auto"><table class="text-xs font-mono">
        <thead class="text-slate-500"><tr><td class="pr-3">series</td><td class="pr-3">status</td><td class="pr-3">current</td>
        <td class="pr-3">hr_avg</td><td class="pr-3">avg_7d</td><td class="pr-3">avg_30d</td><td class="pr-3">max_7d</td>
        <td class="pr-3">max_30d</td><td class="pr-3">day%</td><td class="pr-3">week%</td><td class="pr-3">rate%</td>
        <td class="pr-3">triggered</td></tr></thead><tbody>${rows}</tbody></table></div>
        <div class="text-xs text-slate-500">${pwLine}</div>
    </details>`;
}

async function _csRenderDiag(source) {
    csSetToolbar('');
    const prod = source === 'mist' ? 'Mist' : source === 'central_on_prem' ? 'Central On-Prem' : 'Central';
    const t = csTenant();
    const [browse, st] = await Promise.all([
        source === 'mist' ? csMistBrowse() : source === 'central_on_prem' ? csCentralOnPremBrowse() : csCentralBrowse(),
        csFetch(`/${t}/sim-quota-state?tenant_id=${t}`).catch(e => ({ warning: String((e && e.message) || e) })),
    ]);
    const warn = _csCentralWarn(browse);
    const norm = s => String(s == null ? '' : s).trim().toLowerCase();
    const nsite = s => { const v = norm(s); return v === '—' ? '' : v; };

    // RAW: index Central findings (alerts + insights) by normalized id = name||category.
    const raw = [
        ...((browse && browse.alerts) || []).map(a => ({ id: a.name || a.category, site: a.site, severity: a.severity, state: a.status, kind: 'alert' })),
        ...((browse && browse.insights) || []).map(i => ({ id: i.name || i.category, site: i.site, severity: i.severity, state: i.status, kind: 'insight' })),
    ];
    const rawById = {};
    raw.forEach(f => { const id = norm(f.id); if (id) (rawById[id] = rawById[id] || []).push(f); });

    // DERIVED: check_status {site: {id: {status,message}}} is SHARED (bare-keyed,
    // both products); monitored_checks filtered to THIS product.
    const checkStatus = (st && st.check_status && typeof st.check_status === 'object') ? st.check_status : {};
    const mc = (Array.isArray(st && st.monitored_checks) ? st.monitored_checks : [])
        .filter(c => c && (String(c.source || 'central').toLowerCase() === source));
    const metaOf = id => mc.find(c => c && norm(c.id) === norm(id)) || null;

    // Rows = THIS product's monitored checks (at their sites) ∪ THIS product's raw
    // findings (so a firing check that isn't monitored still shows). Derived status
    // is joined from the shared check_status. NOT sourced from all check_status
    // keys — that would leak the other product's checks into this tab.
    const rowKeys = new Map();   // `${site}||${normId}` -> {site, id}
    mc.forEach(c => {
        if (!c || !c.id) return;
        const sites = c.site ? [c.site] : (Object.keys(checkStatus).length ? Object.keys(checkStatus) : ['']);
        sites.forEach(s => { const k = `${s}||${norm(c.id)}`; if (!rowKeys.has(k)) rowKeys.set(k, { site: s, id: c.id }); });
    });
    raw.forEach(f => {
        const id = norm(f.id); if (!id) return;
        const k = `${nsite(f.site)}||${id}`;
        if (!rowKeys.has(k)) rowKeys.set(k, { site: f.site || '', id: f.id });
    });

    const _FIRE = ['ok', 'pass', 'functional', 'up', 'healthy'];
    const _NOFIRE = ['error', 'fail', 'failed', 'down', 'critical'];
    const rows = [...rowKeys.values()].map(({ site, id }) => {
        const meta = metaOf(id);
        const name = (meta && meta.name) || id;
        const type = (meta && meta.type) || '';
        const info = (checkStatus[site] || {})[id];
        const derived = info != null ? (typeof info === 'object' ? info.status : info) : null;
        const dmsg = (info && typeof info === 'object') ? (info.message || '') : '';
        const debug = (info && typeof info === 'object') ? info.debug : null;
        const matches = (rawById[norm(id)] || []).filter(f => !nsite(site) || !nsite(f.site) || nsite(f.site) === nsite(site));
        const rawN = matches.length;
        const rawSev = [...new Set(matches.map(m => m.severity).filter(Boolean))].join(', ');
        const ds = norm(derived);
        const firing = _FIRE.includes(ds) ? 'firing' : _NOFIRE.includes(ds) ? 'not_firing'
            : (derived == null ? 'unresolved' : 'other');
        let diag, dcls;
        if (derived == null) {
            diag = rawN > 0 ? `⚠️ Resolution miss — ${prod} reports it, but no derived status here (alert-id / site alias)`
                : 'No derived status (not polled / not at this site)';
            dcls = rawN > 0 ? 'amber' : 'slate';
        } else if (rawN > 0 && firing === 'firing') { diag = '✓ Consistent — fault present, firing'; dcls = 'green'; }
        else if (rawN === 0 && firing === 'not_firing') { diag = `✓ Consistent — fault absent (expected; red ≠ ${prod} down)`; dcls = 'green'; }
        else if (rawN > 0 && firing === 'not_firing') { diag = `⚠️ Logic — ${prod} reports it, but the check reads absent (count / id mismatch)`; dcls = 'amber'; }
        else if (rawN === 0 && firing === 'firing') { diag = `⚠️ Logic — check reads firing, but ${prod} reports nothing`; dcls = 'amber'; }
        else { diag = '—'; dcls = 'slate'; }
        return { site: site || '(all)', name, id, type, rawN, rawSev, derived, dmsg, debug, firing, diag, dcls };
    }).sort((a, b) => ({ amber: 0, slate: 2, green: 1 }[a.dcls] - { amber: 0, slate: 2, green: 1 }[b.dcls]) || a.name.localeCompare(b.name));

    const dc = { green: 'text-emerald-700', amber: 'text-amber-700', slate: 'text-slate-500' };
    const chip = (txt, cls) => `<span class="text-xs font-medium ${cls}">${csEscape(txt)}</span>`;
    const legend = `<div class="rounded-lg border border-sky-200 bg-sky-50 text-sky-900 text-xs px-4 py-3 space-y-1">
        <div class="font-semibold">How to read this</div>
        <div>Status is <b>inverted</b> on purpose: <b>green / OK = the alert IS firing in ${prod}</b> (the expected fault is present); <b>red / error = the alert is NOT firing</b> (the sim stopped producing the fault). Red does <b>not</b> mean ${prod} is down, and a device shown "offline" is a <b>separate</b> host/device signal, not this check's state.</div>
        <div><b>Diagnosis</b> — <b>✓ Consistent</b>: raw ${prod} and the derived status agree. <b>⚠️ Logic</b>: they disagree (a mapping / count / id bug). <b>⚠️ Resolution miss</b>: ${prod} has the alert but it never resolved to a derived status for this site (alert-id or site-alias mismatch) — why a check can look green on Checks yet read "not firing".</div>
    </div>`;
    const cols = [
        { label: 'Check', render: r => `<div><div class="text-sm">${csEscape(r.name)}</div><div class="text-xs text-slate-500 font-mono">${csEscape(r.id)}${r.type ? ' · ' + csEscape(r.type) : ''}</div></div>`, sort: r => r.name },
        { label: 'Site', render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: `${prod} (raw API)`, render: r => r.rawN > 0
            ? `<span class="text-emerald-700 font-semibold">${r.rawN} present</span>${r.rawSev ? `<span class="text-xs text-slate-500"> · ${csEscape(r.rawSev)}</span>` : ''}`
            : `<span class="text-slate-500">none</span>`, sort: r => r.rawN },
        { label: 'Dashboard (derived)', render: r => r.derived != null
            ? `${csStatusBadge(r.derived)}${r.dmsg ? `<div class="text-xs text-slate-500 mt-0.5">${csEscape(r.dmsg)}</div>` : ''}${_csFormatCcDebug(r.debug)}`
            : `<span class="text-slate-500">—</span>`, sort: r => String(r.derived || '~') },
        { label: 'Firing', render: r => r.derived != null ? csAlertBadge(r.derived) : `<span class="text-xs text-slate-500 italic">unresolved</span>`, sort: r => r.firing },
        { label: 'Diagnosis', render: r => chip(r.diag, dc[r.dcls] || dc.slate), sort: r => r.dcls },
    ];
    // Copy payload: TSV of every row so it pastes cleanly into a sheet or chat.
    const _cp = [`Check\tType\tSite\t${prod} (raw)\tDashboard (derived)\tFiring\tDiagnosis`];
    rows.forEach(r => _cp.push([r.name, r.type || '', r.site,
        r.rawN > 0 ? `${r.rawN} present${r.rawSev ? ' · ' + r.rawSev : ''}` : 'none',
        r.derived != null ? r.derived : '—', r.firing, r.diag].join('\t')));
    window._csDiagCopyText = _cp.join('\n');
    const copyBtn = `<button onclick="csCopyText(window._csDiagCopyText, this)" class="text-xs font-semibold px-3 py-1.5 rounded-full border border-slate-300 bg-white hover:bg-slate-50 text-slate-700">📋 Copy raw data</button>`;
    if (!rows.length) { csSet(`${warn}${legend}${csEmpty(`No monitored checks / ${prod} data to compare.`, `Monitor an alert or insight (${prod} → Alerts / Insights) and let the poller run, then compare here.`)}`); return; }
    csSet(`<div class="space-y-4">${warn}${legend}<div class="hpe-card rounded-lg p-5 shadow-sm"><div class="flex justify-end mb-2">${copyBtn}</div>${csCentralTable('central-diag', cols, rows, { caption: `${rows.length} check × site row(s) — raw ${prod} vs derived dashboard status` })}</div></div>`);
}

window.CS_CHILD_RENDERERS['Central::Sites']      = csRenderCentral;
window.CS_CHILD_RENDERERS['Central::Alerts']     = csRenderCentralAlerts;
window.CS_CHILD_RENDERERS['Central::Insights']   = csRenderCentralInsights;
window.CS_CHILD_RENDERERS['Central::Clients']    = csRenderCentralClients;
window.CS_CHILD_RENDERERS['Central::Hardware']   = csRenderCentralHardware;
window.CS_CHILD_RENDERERS['Central::Diagnostic'] = csRenderCentralDiagnostic;

window.CS_CHILD_RENDERERS['Central On-Prem::Sites']      = csRenderCentralOnPrem;
window.CS_CHILD_RENDERERS['Central On-Prem::Alerts']     = csRenderCentralOnPremAlerts;
window.CS_CHILD_RENDERERS['Central On-Prem::Insights']   = csRenderCentralOnPremInsights;
window.CS_CHILD_RENDERERS['Central On-Prem::Clients']    = csRenderCentralOnPremClients;
window.CS_CHILD_RENDERERS['Central On-Prem::Hardware']   = csRenderCentralOnPremHardware;
window.CS_CHILD_RENDERERS['Central On-Prem::Diagnostic'] = csRenderCentralOnPremDiagnostic;

/* ===========================================================================
 * 4b. Mist — Juniper Mist cloud (MIRROR of Central, separate product)
 *    Central and Mist are separate products: these renderers DUPLICATE the
 *    Central patterns against /mist endpoints — they do not import or share
 *    Central state. The Central:/Mist: prefix on a sim-quota row's alert_id is
 *    the only seam (Phase 4); the dashboard Mist tiles read s.mist_status.
 * ========================================================================= */

// Full Mist inventory via /aggregate/mist-browse (hub forwards CS_MIST_BROWSE →
// spoke, or the centralized MistHubPoller answers directly). Shared fetch with
// a short in-memory cache so switching tabs doesn't re-hit Mist each time.
// MIRROR of csCentralBrowse — separate cache, never shared with Central.
let _csMistBrowseCache = null, _csMistBrowseAt = 0, _csMistBrowseTenant = null;
async function csMistBrowse() {
    const t = csTenant();
    if (_csMistBrowseCache && _csMistBrowseTenant === t && (Date.now() - _csMistBrowseAt) < 60000) {
        return _csMistBrowseCache;
    }
    let data = {};
    try { data = await csFetch(`/aggregate/mist-browse?tenant_id=${t}`) || {}; }
    catch (e) { console.error('csMistBrowse: /aggregate/mist-browse failed', e); data = { warning: String(e && e.message || e) }; }
    _csMistBrowseCache = data; _csMistBrowseAt = Date.now(); _csMistBrowseTenant = t;
    return data;
}
function _csMistWarn(data) {
    return data && data.warning ? `<div class="text-xs text-amber-600 mb-3">${csEscape(data.warning)}</div>` : '';
}

// ── Mist shared table (MIRROR of csCentralTable — separate sort/filter cache) ──
const _csMistTbl = {};
function csMistTable(id, columns, rows, opts = {}) {
    const st = _csMistTbl[id] || (_csMistTbl[id] = { sort: null, filter: 'all' });
    st.columns = columns; st.rows = rows; st.opts = opts;
    return `<div id="cs-mist-table-${csEscape(id)}">${_csMistTableBuild(id)}</div>`;
}
function _csMistTableBuild(id) {
    const st = _csMistTbl[id]; if (!st) return '';
    const { columns, rows, opts, sort, filter } = st;
    const monOf = opts.monitorOf || null;
    let view = rows;
    if (monOf && filter !== 'all') view = rows.filter(r => filter === 'mon' ? !!monOf(r) : !monOf(r));
    if (sort && columns[sort.col] && typeof columns[sort.col].sort === 'function') {
        const ci = sort.col, dir = sort.dir, acc = columns[ci].sort;
        view = view.slice().sort((a, b) => {
            const av = acc(a), bv = acc(b);
            let cmp;
            if (typeof av === 'number' && typeof bv === 'number') cmp = av - bv;
            else {
                const as = String(av == null ? '' : av).toLowerCase();
                const bs = String(bv == null ? '' : bv).toLowerCase();
                cmp = as < bs ? -1 : as > bs ? 1 : 0;
            }
            return dir === 'desc' ? -cmp : cmp;
        });
    }
    const ths = columns.map((c, i) => {
        const active = sort && sort.col === i;
        const arrow = active ? (sort.dir === 'desc' ? ' ▼' : ' ▲') : '';
        const w = c.width ? ` style="width:${csEscape(String(c.width))}"` : '';
        return `<th${w} class="px-3 py-2 text-left font-semibold cursor-pointer select-none hover:text-slate-700" onclick="csMistSort(${csJsArg(id)}, ${i})" title="Sort by ${csEscape(c.label)}">${csEscape(c.label)}${active ? `<span class="text-slate-500">${arrow}</span>` : ''}</th>`;
    }).join('');
    const body = view.length
        ? view.map(r => `<tr>${columns.map(c => `<td class="px-3 py-2">${c.render(r)}</td>`).join('')}</tr>`).join('')
        : `<tr><td class="px-3 py-8 text-center text-slate-500 italic" colspan="${columns.length}">No data.</td></tr>`;
    let bar = '';
    if (monOf) {
        const nMon = rows.filter(r => monOf(r)).length;
        const mk = (val, label) => `<button onclick="csMistFilter(${csJsArg(id)},${csJsArg(val)})" class="px-2.5 py-1 rounded-full text-xs font-bold border ${filter === val ? 'bg-navy/10 text-navy border-navy' : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'}">${label}</button>`;
        bar = `<div class="flex items-center gap-2 mb-3">
            <span class="text-xs text-slate-500 font-semibold">Monitored:</span>
            ${mk('all', `All (${rows.length})`)}${mk('mon', `On (${nMon})`)}${mk('unmon', `Off (${rows.length - nMon})`)}
        </div>`;
    }
    const caption = opts.caption ? `<div class="text-xs text-slate-500 mb-2">${csEscape(opts.caption)}</div>` : '';
    return `${bar}${caption}<div class="overflow-x-auto"><table class="w-full text-sm"><thead class="bg-slate-50 text-slate-500 text-xs">${ths}</thead><tbody class="divide-y divide-slate-100">${body}</tbody></table></div>`;
}
window.csMistSort = function (id, col) {
    const st = _csMistTbl[id]; if (!st) return;
    if (st.sort && st.sort.col === col) st.sort.dir = st.sort.dir === 'asc' ? 'desc' : 'asc';
    else st.sort = { col, dir: 'asc' };
    const wrap = document.getElementById(`cs-mist-table-${id}`);
    if (wrap) wrap.innerHTML = _csMistTableBuild(id);
};
window.csMistFilter = function (id, val) {
    const st = _csMistTbl[id]; if (!st) return;
    st.filter = val;
    const wrap = document.getElementById(`cs-mist-table-${id}`);
    if (wrap) wrap.innerHTML = _csMistTableBuild(id);
};

// ── Mist → Sites ────────────────────────────────────────────────────────────
async function csRenderMist() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csMistBrowse(),
        csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const sites = (data && data.sites) || [];
    const warn = _csMistWarn(data);
    if (!sites.length) { csSet(`${warn}${csEmpty('No Mist sites returned.', 'Verify the Mist API token + org_id in Setup → Mist API and that the org has sites.')}`); return; }
    const sm = (sitesCfg && sitesCfg.site_mappings && typeof sitesCfg.site_mappings === 'object') ? sitesCfg.site_mappings : {};
    const monitored = new Set(Object.values(sm).map(v => String(v)));
    const minBySite = (sitesCfg && sitesCfg.site_min_clients && typeof sitesCfg.site_min_clients === 'object') ? sitesCfg.site_min_clients : {};
    const alertsBySite = {}, insightsBySite = {}; let globalInsights = 0;
    ((data && data.alerts) || []).forEach(a => { const s = a.site || '—'; alertsBySite[s] = (alertsBySite[s] || 0) + 1; });
    ((data && data.insights) || []).forEach(i => { const s = i.site || '—'; if (s === 'All Sites') globalInsights++; else insightsBySite[s] = (insightsBySite[s] || 0) + 1; });
    const rows = sites.map(st => {
        const name = st.name || '';
        const isMon = monitored.has(String(name));
        const nAlerts = alertsBySite[name] || 0;
        const nInsights = (insightsBySite[name] || 0) + globalInsights;
        const _minLbl = minBySite[name] ? ` · min ${csEscape(String(minBySite[name]))}` : '';
        const btn = isMon
            ? `<button onclick="csMonitorMistSiteModal(${csEscape(JSON.stringify(name))})" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Edit monitoring / min-client threshold">✓ Monitored${_minLbl}</button>`
            : `<button onclick="csMonitorMistSiteModal(${csEscape(JSON.stringify(name))})" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this site's client count (set a min-client floor)">Monitor</button>`;
        return { name, health: st.health_score, clients: st.wireless_clients != null ? st.wireless_clients : 0,
                 alerts: nAlerts, insights: nInsights, monitored: isMon, btn: name ? btn : '' };
    });
    const siteCols = [
        { label: 'Site',     render: r => `<span class="font-medium text-slate-700">${csEscape(r.name || '—')}</span>`, sort: r => r.name || '' },
        { label: 'Health',   render: r => r.health != null && r.health !== '' ? csEscape(r.health) : '—', sort: r => (r.health == null || r.health === '' ? -1 : Number(r.health) || 0) },
        { label: 'Clients',  render: r => `<span class="font-bold text-slate-700">${csEscape(r.clients)}</span>`, sort: r => r.clients },
        { label: 'Alerts',   render: r => `<span class="${r.alerts ? 'text-amber-600 font-bold' : 'text-slate-500'}">${r.alerts}</span>`, sort: r => r.alerts },
        { label: 'Insights', render: r => `<span class="${r.insights ? 'text-slate-600' : 'text-slate-500'}">${r.insights}</span>`, sort: r => r.insights },
        { label: 'Monitor',  render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csMistTable('mist-sites', siteCols, rows, { monitorOf: r => r.monitored, caption: `${sites.length} site(s) — Monitor a site to track its client count for change on the dashboard` })}</div></div>`);
}

// Open the Monitor dialog for a Mist site (MIRROR of csMonitorSiteModal). Writes
// site_mappings + site_min_clients into mist_sites_config.
window.csMonitorMistSiteModal = async function (siteName, rerender) {
    const existing = document.getElementById('cs-monitor-mist-site-modal');
    if (existing) { existing.remove(); return; }
    let cfg = {};
    try { cfg = await csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`) || {}; } catch (e) { /* tolerate */ }
    const sm = (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {};
    const isMon = Object.values(sm).some(v => String(v) === String(siteName));
    const minBySite = (cfg.site_min_clients && typeof cfg.site_min_clients === 'object') ? cfg.site_min_clients : {};
    const curMin = minBySite[siteName] || '';
    const rr = rerender === 'clients' ? 'clients' : 'sites';
    const esc = csEscape;
    const modal = document.createElement('div');
    modal.id = 'cs-monitor-mist-site-modal';
    modal.dataset.rerender = rr;
    modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50 backdrop-blur-sm p-4';
    modal.innerHTML = `
        <div class="bg-white rounded-xl shadow-2xl w-full max-w-md overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-200 flex justify-between items-center bg-slate-50">
                <h3 class="text-lg font-bold text-navy">${isMon ? 'Monitored' : 'Monitor'} — ${esc(siteName)}</h3>
                <button onclick="this.closest('#cs-monitor-mist-site-modal').remove()" class="text-slate-500 hover:text-slate-600 transition-colors">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg>
                </button>
            </div>
            <div class="p-6 space-y-4">
                <div class="space-y-2">
                    <label class="text-xs text-slate-500 font-bold">Minimum clients <span class="font-normal normal-case text-slate-500">(optional floor)</span></label>
                    <input id="cs-monitor-mist-min" type="number" min="0" step="1" value="${esc(curMin)}" placeholder="blank = no floor (drop-based only)" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">
                    <p class="text-xs text-slate-500 leading-relaxed">If this site's live client count drops below this number, an error is raised on the dashboard — in addition to the existing % drop check. Leave blank to monitor for change only.</p>
                </div>
                <div id="cs-monitor-mist-status" class="text-xs text-slate-500 hidden"></div>
                <div class="pt-2 flex justify-between gap-3">
                    ${isMon ? `<button onclick="csSaveMistMonitorSite(${csEscape(JSON.stringify(siteName))}, false, null)" class="px-4 py-2 text-sm font-medium text-rose-600 hover:text-rose-800 border border-rose-200 rounded-full">Stop monitoring</button>` : `<span></span>`}
                    <div class="flex gap-3">
                        <button onclick="this.closest('#cs-monitor-mist-site-modal').remove()" class="px-4 py-2 text-sm font-medium text-slate-600 hover:text-slate-800">Cancel</button>
                        <button id="cs-monitor-mist-save" class="bg-emerald-100 hover:bg-emerald-200 text-emerald-800 border border-emerald-300 px-6 py-2 rounded-full text-sm font-bold transition-all shadow-sm">${isMon ? 'Save' : 'Start monitoring'}</button>
                    </div>
                </div>
            </div>
        </div>`;
    document.body.appendChild(modal);
    const inp = document.getElementById('cs-monitor-mist-min');
    if (inp) { inp.focus(); inp.select(); }
    const saveBtn = document.getElementById('cs-monitor-mist-save');
    if (saveBtn) saveBtn.addEventListener('click', () => {
        const raw = ((inp || {}).value || '').trim();
        const n = raw === '' ? 0 : parseInt(raw, 10);
        if (raw !== '' && (!Number.isFinite(n) || n < 0)) {
            if (typeof showToast === 'function') showToast('Minimum clients must be a non-negative integer', 'error');
            return;
        }
        csSaveMistMonitorSite(siteName, true, n);
    });
};

// Worker: writes site_mappings (+ site_min_clients) into mist_sites_config,
// preserving monitored_checks + hardware_checks. MIRROR of csSaveMonitorSite.
window.csSaveMistMonitorSite = async function (siteName, monitor, minClients) {
    const modal = document.getElementById('cs-monitor-mist-site-modal');
    const statusEl = modal ? modal.querySelector('#cs-monitor-mist-status') : null;
    const saveBtn = modal ? modal.querySelector('#cs-monitor-mist-save') : null;
    if (saveBtn) { saveBtn.disabled = true; saveBtn.classList.add('opacity-50', 'cursor-not-allowed'); }
    if (statusEl) { statusEl.textContent = 'Saving…'; statusEl.classList.remove('hidden'); }
    try {
        const cfg = await csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`) || {};
        const sm = (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? { ...cfg.site_mappings } : {};
        const minBySite = (cfg.site_min_clients && typeof cfg.site_min_clients === 'object') ? { ...cfg.site_min_clients } : {};
        if (monitor) {
            sm[siteName] = siteName;
            if (minClients === null) { /* keep existing floor */ }
            else if (minClients > 0) { minBySite[siteName] = minClients; }
            else { delete minBySite[siteName]; }
        } else {
            Object.keys(sm).forEach(k => { if (String(sm[k]) === String(siteName) || k === siteName) delete sm[k]; });
            delete minBySite[siteName];
        }
        const body = {
            site_mappings: sm,
            site_min_clients: minBySite,
            monitored_checks: Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : [],
            hardware_checks: Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : [],
        };
        const r = await csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        if (typeof csPushToast === 'function') csPushToast(r, monitor ? `Monitoring ${siteName}` : `Stopped monitoring ${siteName}`);
        else if (typeof showToast === 'function') showToast(monitor ? `Monitoring ${siteName}` : `Stopped monitoring ${siteName}`, 'success');
        if (modal) modal.remove();
        ((modal && modal.dataset.rerender) === 'clients' ? csRenderMistClients : csRenderMist)();
    } catch (e) {
        console.error('csSaveMistMonitorSite failed', e);
        if (typeof showToast === 'function') showToast(e.message, 'error');
        if (statusEl) { statusEl.textContent = (e.message || 'Save failed'); statusEl.classList.remove('hidden'); }
        if (saveBtn) { saveBtn.disabled = false; saveBtn.classList.remove('opacity-50', 'cursor-not-allowed'); }
    }
};

// ── Mist → Alerts ───────────────────────────────────────────────────────────
async function csRenderMistAlerts() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csMistBrowse(),
        csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const alerts = (data && data.alerts) || [];
    const warn = _csMistWarn(data);
    if (!alerts.length) { csSet(`${warn}${csEmpty('No Mist alerts.', 'Alerts come from the Mist org inventory (active + recently closed).')}`); return; }
    const monSet = new Set((Array.isArray(sitesCfg && sitesCfg.monitored_checks) ? sitesCfg.monitored_checks : [])
        .filter(c => c && c.type === 'alert').map(c => `${c.id}::${c.site || ''}`));
    const _sevRank = { critical: 4, error: 3, fail: 3, failed: 3, warning: 2, degraded: 2, info: 1, unknown: 0 };
    const rows = alerts.map(a => {
        const id = String((a.name || a.category) || '').trim();
        const name = a.name || a.category || id;
        const site = (a.site && a.site !== '—') ? a.site : '';
        const isMon = id && monSet.has(`${id}::${site}`);
        const btn = !id ? '—' : (isMon
            ? `<button onclick="csToggleMistMonitorCheck('alert', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, false, ${csEscape(JSON.stringify(site))})" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Stop monitoring this alert at ${csEscape(site || 'all sites')}">✓ Monitored</button>`
            : `<button onclick="csToggleMistMonitorCheck('alert', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, true, ${csEscape(JSON.stringify(site))})" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this alert at ${csEscape(site || 'all sites')}">Monitor</button>`);
        return { name: a.name || '—', site: a.site || '—', severity: a.severity || 'warning',
                 category: a.category || '—', status: a.status || 'active', monitored: !!isMon, btn };
    });
    const alertCols = [
        { label: 'Alert',    render: r => `<span class="text-sm">${csEscape(r.name)}</span>`, sort: r => r.name },
        { label: 'Site',     render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'Severity', render: r => csStatusBadge(r.severity), sort: r => _sevRank[String(r.severity).toLowerCase()] || 0 },
        { label: 'State',    render: r => r.status === 'cleared'
            ? `<span class="text-xs font-semibold text-slate-500 bg-slate-100 border border-slate-200 px-2 py-0.5 rounded-full">Closed</span>`
            : `<span class="text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded-full">Active</span>`,
          sort: r => r.status === 'cleared' ? 0 : 1 },
        { label: 'Category', render: r => `<span class="text-slate-500 text-xs">${csEscape(r.category)}</span>`, sort: r => r.category },
        { label: 'Monitor',  render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    const _active = rows.filter(r => r.status !== 'cleared').length;
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csMistTable('mist-alerts', alertCols, rows, { monitorOf: r => r.monitored, caption: `${alerts.length} alert(s) — ${_active} active, ${alerts.length - _active} closed` })}</div></div>`);
}

// ── Mist → Insights ─────────────────────────────────────────────────────────
async function csRenderMistInsights() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csMistBrowse(),
        csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const insights = (data && data.insights) || [];
    const warn = _csMistWarn(data);
    if (!insights.length) { csSet(`${warn}${csEmpty('No Mist insights.', 'AI insights come from the Mist org inventory.')}`); return; }
    const monSet = new Set((Array.isArray(sitesCfg && sitesCfg.monitored_checks) ? sitesCfg.monitored_checks : [])
        .filter(c => c && c.type === 'insight').map(c => `${c.id}::${c.site || ''}`));
    const rows = insights.map(i => {
        const id = String((i.name || i.category) || '').trim();
        const name = i.name || i.category || id;
        const site = i.site || '';
        const isMon = id && monSet.has(`${id}::${site}`);
        const btn = !id ? '—' : (isMon
            ? `<button onclick="csToggleMistMonitorCheck('insight', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, false, ${csEscape(JSON.stringify(site))})" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Stop monitoring this insight at ${csEscape(site || 'all sites')}">✓ Monitored</button>`
            : `<button onclick="csToggleMistMonitorCheck('insight', ${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, true, ${csEscape(JSON.stringify(site))})" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this insight at ${csEscape(site || 'all sites')}">Monitor</button>`);
        return { name: i.name || '—', category: i.category || '—', site: i.site || '—',
                 monitored: !!isMon, btn };
    });
    const insightCols = [
        { label: 'Insight',  render: r => `<span class="text-sm">${csEscape(r.name)}</span>`, sort: r => r.name },
        { label: 'Category', render: r => `<span class="text-slate-500">${csEscape(r.category)}</span>`, sort: r => r.category },
        { label: 'Site',     render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'Monitor',  render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csMistTable('mist-insights', insightCols, rows, { monitorOf: r => r.monitored, caption: `${insights.length} insight(s)` })}</div></div>`);
}

// Toggle an insight/alert TYPE in mist_sites_config.monitored_checks. MIRROR of
// csToggleMonitorCheck — writes to mist-sites-config, never Central's config.
window.csToggleMistMonitorCheck = async function (type, id, name, monitor, site) {
    try {
        const cfg = await csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`) || {};
        site = site || '';
        const key = `${type}:${id}:${site}`;
        let checks = (Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : []).filter(c => `${c.type}:${c.id}:${c.site || ''}` !== key);
        if (monitor) checks.push({ type, id, name, site });
        const body = {
            site_mappings: (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {},
            monitored_checks: checks,
            hardware_checks: Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : [],
        };
        const r = await csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        if (typeof csPushToast === 'function') csPushToast(r, monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`);
        else if (typeof showToast === 'function') showToast(monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`, 'success');
        (type === 'alert' ? csRenderMistAlerts : csRenderMistInsights)();
    } catch (e) {
        console.error('csToggleMistMonitorCheck failed', e);
        if (typeof showToast === 'function') showToast(e.message, 'error');
    }
};

// ── Mist → Clients ──────────────────────────────────────────────────────────
async function csRenderMistClients() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csMistBrowse(),
        csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const clients = (data && data.clients) || [];
    const warn = _csMistWarn(data);
    if (!clients.length) { csSet(`${warn}${csEmpty('No Mist clients returned.')}`); return; }
    const sm = (sitesCfg && sitesCfg.site_mappings && typeof sitesCfg.site_mappings === 'object') ? sitesCfg.site_mappings : {};
    const monitored = new Set(Object.values(sm).map(v => String(v)));
    const minBySite = (sitesCfg && sitesCfg.site_min_clients && typeof sitesCfg.site_min_clients === 'object') ? sitesCfg.site_min_clients : {};
    const rows = clients.map(cl => {
        const site = cl.site || '';
        const isMon = site && monitored.has(String(site));
        const _minLbl = site && minBySite[site] ? ` · min ${csEscape(String(minBySite[site]))}` : '';
        const btn = !site ? '—' : (isMon
            ? `<button onclick="csMonitorMistSiteModal(${csEscape(JSON.stringify(site))}, 'clients')" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Edit monitoring / min-client threshold">✓ Site monitored${_minLbl}</button>`
            : `<button onclick="csMonitorMistSiteModal(${csEscape(JSON.stringify(site))}, 'clients')" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this client's site (set a min-client floor)">Monitor</button>`);
        return { host: cl.hostname || cl.mac || '—', ip: cl.ip || '—', mac: cl.mac || '—',
                 site: cl.site || '—', os: cl.os || '—', status: cl.status || 'unknown',
                 monitored: !!isMon, btn };
    });
    const clientCols = [
        { label: 'Client',  render: r => `<span class="text-sm">${csEscape(r.host)}</span>`, sort: r => r.host },
        { label: 'IP',      render: r => `<span class="font-mono text-xs">${csEscape(r.ip)}</span>`, sort: r => r.ip },
        { label: 'MAC',     render: r => `<span class="font-mono text-xs">${csEscape(r.mac)}</span>`, sort: r => r.mac },
        { label: 'Site',    render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'OS',      render: r => `<span class="text-slate-500">${csEscape(r.os)}</span>`, sort: r => String(r.os || '') },
        { label: 'Status',  render: r => csStatusBadge(r.status), sort: r => String(r.status || '') },
        { label: 'Monitor', render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">
        <div class="mb-3">${csOsChipsHtml(data)}</div>
        ${csMistTable('mist-clients', clientCols, rows, { monitorOf: r => r.monitored, caption: `${clients.length} client(s)` })}</div></div>`);
}

// ── Mist → Hardware (device-down checks) ────────────────────────────────────

async function csRenderMistHardware() {
    csSetToolbar('');
    const [data, sitesCfg] = await Promise.all([
        csMistBrowse(),
        csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
    ]);
    const dbs = (data && data.devices_by_site) || {};
    const devices = [];
    Object.keys(dbs).forEach(site => (dbs[site] || []).forEach(d => devices.push(Object.assign({ site }, d))));
    const warn = _csMistWarn(data);
    if (!devices.length) { csSet(`${warn}${csEmpty('No Mist hardware devices returned.', 'Devices (APs, switches, gateways) come from the Mist org inventory.')}`); return; }
    const monSet = new Set((Array.isArray(sitesCfg && sitesCfg.hardware_checks) ? sitesCfg.hardware_checks : []).map(c => `${c.id}::${c.site || ''}`));
    const rows = devices.map(d => {
        const id = String((d.serial || d.name) || '').trim();
        const name = d.name || d.serial || id;
        const dt = d.type || '';
        const site = d.site || '';
        const isMon = id && monSet.has(`${id}::${site}`);
        const btn = !id ? '—' : (isMon
            ? `<button onclick="csToggleMistMonitorHardware(${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, ${csEscape(JSON.stringify(dt))}, ${csEscape(JSON.stringify(site))}, false)" class="bg-emerald-50 text-emerald-700 border border-emerald-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-emerald-100" title="Stop monitoring this device">✓ Monitored</button>`
            : `<button onclick="csToggleMistMonitorHardware(${csEscape(JSON.stringify(id))}, ${csEscape(JSON.stringify(name))}, ${csEscape(JSON.stringify(dt))}, ${csEscape(JSON.stringify(site))}, true)" class="bg-slate-100 text-slate-700 border border-slate-200 px-2.5 py-1 rounded-full text-xs font-bold hover:bg-slate-200" title="Monitor this device (alerts on the dashboard when it goes down)">Monitor</button>`);
        return { name, type: dt || '—', model: d.model || '—', site: site || '—',
                 status: d.status || 'unknown', monitored: !!isMon, btn };
    });
    const hwCols = [
        { label: 'Device',  render: r => `<span class="text-sm text-slate-700">${csEscape(r.name)}</span>`, sort: r => r.name },
        { label: 'Type',    render: r => `<span class="text-slate-500">${csEscape(r.type)}</span>`, sort: r => r.type },
        { label: 'Model',   render: r => `<span class="text-slate-500 text-xs">${csEscape(r.model)}</span>`, sort: r => r.model },
        { label: 'Site',    render: r => `<span class="text-slate-500">${csEscape(r.site)}</span>`, sort: r => r.site },
        { label: 'Status',  render: r => csStatusBadge(r.status), sort: r => String(r.status || '') },
        { label: 'Monitor', render: r => r.btn, sort: r => r.monitored ? 1 : 0 },
    ];
    csSet(`<div class="space-y-4">${warn}<div class="hpe-card rounded-lg p-5 shadow-sm">${csMistTable('mist-hardware', hwCols, rows, { monitorOf: r => r.monitored, caption: `${devices.length} device(s) — Monitor a switch / AP / gateway to track it on the dashboard` })}</div></div>`);
}

// Toggle a hardware check in mist_sites_config.hardware_checks. MIRROR of
// csToggleMonitorHardware — writes to mist-sites-config.
window.csToggleMistMonitorHardware = async function (id, name, deviceType, site, monitor) {
    try {
        const cfg = await csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`) || {};
        site = site || '';
        const key = `${id}::${site}`;
        let hw = (Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : []).filter(c => `${c.id}::${c.site || ''}` !== key);
        if (monitor) hw.push({ id, name, device_type: deviceType, site });
        const body = {
            site_mappings: (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {},
            monitored_checks: Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : [],
            hardware_checks: hw,
        };
        const r = await csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        if (typeof csPushToast === 'function') csPushToast(r, monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`);
        else if (typeof showToast === 'function') showToast(monitor ? `Monitoring ${name}` : `Stopped monitoring ${name}`, 'success');
        csRenderMistHardware();
    } catch (e) {
        console.error('csToggleMistMonitorHardware failed', e);
        if (typeof showToast === 'function') showToast(e.message, 'error');
    }
};

window.CS_CHILD_RENDERERS['Mist::Sites']      = csRenderMist;
window.CS_CHILD_RENDERERS['Mist::Alerts']     = csRenderMistAlerts;
window.CS_CHILD_RENDERERS['Mist::Insights']   = csRenderMistInsights;
window.CS_CHILD_RENDERERS['Mist::Clients']    = csRenderMistClients;
window.CS_CHILD_RENDERERS['Mist::Hardware']   = csRenderMistHardware;
window.CS_CHILD_RENDERERS['Mist::Diagnostic'] = csRenderMistDiagnostic;

/* ===========================================================================
 * 5. Config — config-push + simulation-conf editor + hub-config
 * ========================================================================= */

async function csRenderConfig() {
    // Config → API child (default): config-push JSON editor + per-spoke state.
    csSetToolbar('');
    const pushCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">API Config Push ${helpIcon('cs', null, 'Simulations help')}</h3>
      <p class="text-xs text-slate-500 mb-2">Paste a JSON config object to push to all spokes (unwrapped at the spoke's <code>_apply_hub_config</code>).</p>
      <textarea id="cs-configpush" rows="10" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-xs font-mono outline-none focus:ring-2 focus:ring-green-500" placeholder='{ "key": "value" }'></textarea>
      <div class="mt-3 flex justify-end"><button onclick="csSaveConfigPush()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-5 py-2 rounded-full text-sm font-bold shadow-sm">Push Config</button></div>
    </div>`;

    // per-spoke config state (desired vs applied) — best-effort read from cache.
    let stateCard = '';
    try {
        const px = await csFetch(`/aggregate/proxmox?tenant_id=${csTenant()}`);
        const hosts = (px && px.hosts) || [];
        const rows = hosts.map(h => `<tr>
          <td class="px-3 py-2 text-sm">${csEscape(String(h.spoke_name || h.spoke_id || '').toUpperCase())}</td>
          <td class="px-3 py-2">${csOnlineBadge(h.spoke_online)}</td>
          <td class="px-3 py-2 font-mono text-xs text-slate-500">${csEscape(h.sim_conf_read_error || '—')}</td>
          <td class="px-3 py-2 text-xs text-slate-500">${csEscape(h.hub_last_checkin ? new Date(h.hub_last_checkin * 1000).toLocaleString() : '—')}</td>
        </tr>`).join('');
        stateCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">
          <h3 class="text-sm font-bold text-slate-500 mb-2">Per-Spoke Config State ${helpIcon('cs', null, 'Simulations help')}</h3>
          ${csTable(['Spoke', 'Online', 'Conf Read Error', 'Last Check-in'], rows)}
        </div>`;
    } catch (e) { console.error('csRenderConfig: per-spoke config state load failed, hiding card', e); stateCard = ''; }

    csSet(`<div class="space-y-4">${pushCard}${stateCard}</div>`);
}

window.csSaveConfigPush = async function () {
    const raw = csEl('cs-configpush').value;
    let cfg;
    try { cfg = raw.trim() ? JSON.parse(raw) : {}; } catch (e) {
        console.error('csSaveConfigPush: invalid JSON config', e);
        showToast('Invalid JSON: ' + e.message, 'error');
        return;
    }
    try {
        await csFetch('/aggregate/config-push', { method: 'POST', body: JSON.stringify({ config: cfg }) });
        showToast('Pushed.', 'success');
    } catch (e) {
        console.error('csSaveConfigPush: config push failed', e);
        showToast(e.message, 'error');
    }
};


// ── Simulations Config tab (legacy solutions-hpe/client-sim port) ─────────────
// Structured editor for configs/simulation.conf + configs/user-overrides.conf.
// The hub is the source of truth for hub-owned config: edits save as the
// hub-managed override (sim_conf_override / user_conf_override INI text →
// CS_CONFIG_UPDATE → spoke writes configs/hub-*-overrides.conf, merged on top
// of the repo base files by sim_config.load_configs). The spoke's CS_GET_CONFIG
// returns the MERGED effective config, which is what the editor loads on Refresh
// (so the UI shows what's actually in effect). Mirrors the legacy "Hub-managed
// override (no GitHub API key)" tab.

// Keys whose value is an on/off flag → rendered as a toggle select (on/off).
// (allow_offline and l1 use yes/no in the canon; they stay text inputs so the
// exact value is preserved losslessly.)
const CS_ONOFF_KEYS = new Set([
    'client_offline', 'kill_switch', 'rapid_update', 'github_repo', 'smb_repo', 'site_based_ssid',
    'ssidpw_fail', 'auth_fail', 'mac_auth_fail', 'syslog', 'web_server',
    'dhcp_fail', 'dns_fail', 'dns_latency', 'assoc_fail', 'port_flap', 'ping_test',
    'download', 'www_traffic', 'www_discover', 'collab', 'iperf', 'rogue_dns',
    'rogue_dns_burst',
]);

// Choices shared by the structured editor and the Pool & SSID matrix.
const CS_SELECT_OPTIONS = {
    dot1x_eap: ['peap', 'tls'],
    ssid: ['PSK', '1X'],
};

// Keep unknown saved values as options, just like the Site Links selector.
function csSimSelectOptions(key, value) {
    const v = (value === undefined || value === null) ? '' : String(value);
    const options = CS_SELECT_OPTIONS[key] || [];
    const placeholder = key === 'dot1x_eap' ? '— default (peap) —' : '— default —';
    let out = `<option value="" ${v === '' ? 'selected' : ''}>${csEscape(placeholder)}</option>`;
    out += options.map(opt => `<option value="${csEscape(opt)}" ${opt === v ? 'selected' : ''}>${csEscape(opt)}</option>`).join('');
    if (v && !options.includes(v)) {
        out += `<option value="${csEscape(v)}" selected>${csEscape(v)}</option>`;
    }
    return out;
}

// Ordered field schema per section → [{key, label}]. Drives the labeled-input
// editor (the legacy tab showed named fields, not raw INI). Keys not in the
// schema for a section are still rendered as generic key=value rows so edits
// are never lost (and any extra section falls back to a raw textarea).
const CS_SIM_SECTION_FIELDS = {
    simulation: [
        ['sim_load', 'Sim Load'], ['mutter_cpu_limit', 'Mutter CPU Limit (% of 1 core; 0=off)'],
        ['repo_location', 'Repo Location'],
        ['repo_branch', 'Repo Branch'], ['reboot_schedule', 'Reboot Schedule'],
        ['dot1x_password', 'Dot1x Password (PEAP; falls back to the SSID Ssidpw when empty)'],
        ['dot1x_eap', 'Dot1x EAP (tls is Linux-only; Windows clients report unsupported)', 'select'],
        ['dot1x_client_cert', 'EAP-TLS only (Linux): path to client certificate'],
        ['dot1x_private_key', 'EAP-TLS only (Linux): path to private key'],
        ['dot1x_ca_cert', 'EAP-TLS only (Linux): path to CA certificate'],
        ['iperf_bw', 'Iperf Bw'], ['kill_switch', 'Kill Switch'],
        ['rapid_update', 'Rapid Update'], ['github_repo', 'Github Repo'],
        ['smb_repo', 'Smb Repo'], ['site_based_ssid', 'Site Based Ssid'],
        ['allow_offline', 'Allow Offline'], ['ssidpw_fail', 'Ssidpw Fail'],
        ['client_offline_min_minutes', 'Client Offline Min (minutes)'],
        ['client_offline_max_minutes', 'Client Offline Max (minutes)'],
        ['auth_fail', 'Auth Fail'], ['mac_auth_fail', 'Mac Auth Fail'], ['syslog', 'Syslog'],
        ['web_server', 'Web Server'],
        ['dns_fail_rate', 'DNS Fail Rate (/min)'],
        ['dns_fail_duration', 'DNS Fail Duration (s)'],
        ['dns_latency_rate', 'DNS Latency Rate (/min)'],
        ['dns_latency_duration', 'DNS Latency Duration (s)'],
        ['dns_latency_threshold_ms', 'DNS Latency Threshold (ms)'],
        ['dns_latency_recheck_s', 'DNS Latency Recheck (s)'],
        ['dns_max_inflight', 'DNS Max In-Flight Digs'],
        ['rogue_dns_dhcp_interval', 'Rogue DNS DHCP Interval (s)'],
        ['rogue_dns_duration', 'Rogue DNS Duration (s)'],
        ['rogue_dns_browse_interval', 'Rogue DNS Browse Interval (s)'],
        ['rogue_dns_burst_dhcp_interval', 'Rogue DNS Burst DHCP Interval (s)'],
        ['rogue_dns_burst_duration', 'Rogue DNS Burst Duration (s)'],
        ['rogue_dns_burst_browse_interval', 'Rogue DNS Burst Browse Interval (s)'],
        ['rogue_dns_burst_rate', 'Rogue DNS Burst Rate (queries/s)'],
        ['rogue_dns_burst_max_pending', 'Rogue DNS Burst Max In-Flight Queries'],
        ['gw_ping_timeout_s', 'Gateway Ping Timeout'],
    ],
    server: [['server_url', 'Server Url']],
    address: [
        ['smb_address', 'Smb Address'], ['ping_address', 'Ping Address'],
        ['dns_latency', 'DNS Latency Servers (one per line — unlimited; sim auto-selects a slow one + rotates off blacklisted)', 'list'],
        ['dns_bad_ip_1', 'Dns Bad Ip 1'], ['dns_bad_ip_2', 'Dns Bad Ip 2'],
        ['dns_bad_ip_3', 'Dns Bad Ip 3'],
        ['rogue_dns_server', 'Rogue DNS Server IP'],
        ['rogue_dns_burst_server', 'Rogue DNS Burst Server IP'],
        ['rogue_dns_burst_domains', 'Rogue DNS Burst Domains (one per line)', 'list'],
        ['dns_bad_record_1', 'Dns Bad Record 1'], ['dns_bad_record_2', 'Dns Bad Record 2'],
        ['dns_bad_record_3', 'Dns Bad Record 3'],
        ['iperf_server', 'Iperf Server'], ['syslog_server', 'Syslog Server'],
        ['mac_auth_fail_mac', 'Mac Auth Fail Mac (deny-listed MAC — pre-configure this exact MAC as a RADIUS/ClearPass MAC-Auth deny entry)'],
    ],
};
// Per-bucket [s0]–[s9] field schema (identical for each bucket).
const CS_SIM_BUCKET_FIELDS = [
    ['wsite', 'Wsite'], ['ssid', 'Ssid', 'select'], ['ssidpw', 'Ssidpw'],
    ['client_offline', 'Client Offline'],
    ['dhcp_fail', 'Dhcp Fail'], ['dns_fail', 'Dns Fail'], ['dns_latency', 'Dns Latency'],
    ['rogue_dns', 'Rogue DNS (static IP + fixed DNS)'],
    ['rogue_dns_burst', 'Rogue DNS Burst (static IP + fixed DNS + query load)'],
    ['assoc_fail', 'Assoc Fail'], ['port_flap', 'Port Flap'],
    ['ping_test', 'Ping Test'], ['download', 'Download'],
    ['www_traffic', 'Www Traffic'], ['www_discover', 'WWW Discover - Network Diagnostics'], ['collab', 'Collab'], ['iperf', 'Iperf'],
    ['sim_phy', 'Sim Phy'], ['l1', 'L1'],
];
const CS_SIM_BUCKETS = ['s0', 's1', 's2', 's3', 's4', 's5', 's6', 's7', 's8', 's9'];

// Parse raw INI text → {section: {key: value}}. Lines before the first [section]
// are dropped (the canon has none). Comments (#/;) and blank lines are skipped.
// Used client-side for the user-overrides editor (the sim-conf editor uses the
// server's parsed view, but user-overrides round-trips as raw text).
function csParseIni(text) {
    const out = {};
    let cur = null;
    for (const ln of String(text || '').split('\n')) {
        const sm = /^\s*\[([^\]]*)\]\s*$/.exec(ln);
        if (sm) { cur = sm[1]; out[cur] = {}; continue; }
        if (cur === null) continue;  // preamble — skip
        const km = /^\s*([^=#;\s][^=]*?)\s*=\s*(.*)$/.exec(ln);
        if (km) out[cur][km[1].trim()] = km[2].trim();
    }
    return out;
}

// Render one labeled field for a section: text, list, select or on/off.
// Each input carries data-cs-section + data-cs-key so the serializer can walk
// them regardless of which section card they live in.
function csSimField(section, key, label, value, type) {
    const id = `cs-sim-${csEscape(section)}-${csEscape(key)}`;
    const v = (value === undefined || value === null) ? '' : String(value);
    if (type === 'select') {
        // Empty defaults are omitted by the existing INI serializer.
        return `<div class="flex flex-col gap-1">
          <label class="text-xs text-slate-500 font-bold">${csEscape(label)}</label>
          <select id="${id}" data-cs-section="${csEscape(section)}" data-cs-key="${csEscape(key)}"
                  class="border border-slate-200 rounded-md px-2 py-1.5 text-sm text-slate-600">${csSimSelectOptions(key, v)}</select>
        </div>`;
    }
    if (type === 'list') {
        // Space/comma-separated config value ↔ one-per-line textarea (unlimited).
        // data-cs-list tells the serializer to re-join lines with a space.
        const lines = String(v).trim().split(/[\s,]+/).filter(Boolean).join('\n');
        return `<div class="flex flex-col gap-1 md:col-span-3">
          <label class="text-xs text-slate-500 font-bold">${csEscape(label)}</label>
          <textarea id="${id}" data-cs-section="${csEscape(section)}" data-cs-key="${csEscape(key)}" data-cs-list="1"
                    rows="6" placeholder="one DNS server IP per line — add as many as you want" class="border border-slate-200 rounded-md px-2 py-1.5 text-sm font-mono">${csEscape(lines)}</textarea>
        </div>`;
    }
    if (CS_ONOFF_KEYS.has(key)) {
        const lc = v.toLowerCase();
        const on = ['on', 'true', '1'].includes(lc), off = ['off', 'false', '0'].includes(lc);
        // A missing/empty value shows "— default —" (empty), NOT "off" — so a
        // field absent from the source is never silently saved as off (which had
        // been flipping web_server off and disabling clients). Empty serializes
        // to nothing, so the client keeps its base/bucket value.
        return `<div class="flex flex-col gap-1">
          <label class="text-xs text-slate-500 font-bold">${csEscape(label)}</label>
          <select id="${id}" data-cs-section="${csEscape(section)}" data-cs-key="${csEscape(key)}"
                  class="border border-slate-200 rounded-md px-2 py-1.5 text-sm ${on ? 'text-emerald-700 font-semibold' : 'text-slate-600'}">
            <option value="" ${(!on && !off) ? 'selected' : ''}>— default —</option>
            <option value="on" ${on ? 'selected' : ''}>on</option>
            <option value="off" ${off ? 'selected' : ''}>off</option>
          </select></div>`;
    }
    return `<div class="flex flex-col gap-1">
      <label class="text-xs text-slate-500 font-bold">${csEscape(label)}</label>
      <input id="${id}" data-cs-section="${csEscape(section)}" data-cs-key="${csEscape(key)}"
             value="${csEscape(v)}" class="border border-slate-200 rounded-md px-2 py-1.5 text-sm font-mono">
    </div>`;
}

// Generic key=value row for keys the schema doesn't name (so an extra key a fork
// added isn't silently dropped on save). Rendered as a labeled text input.
function csSimExtraField(section, key, value) {
    return csSimField(section, key, key, value);
}

// Render a section's fields from its schema + any extra keys present in `kv`.
function csSimSectionFields(section, schema, kv) {
    kv = kv || {};
    const seen = new Set();
    const fields = schema.map(([key, label, type]) => {
        seen.add(key);
        return csSimField(section, key, label, kv[key], type);
    }).join('');
    // Extra keys not in the schema → generic rows so they survive a save.
    const extras = Object.keys(kv).filter(k => !seen.has(k))
        .map(k => csSimExtraField(section, k, kv[k])).join('');
    return fields + extras;
}

async function csRenderConfigSimulation() {
    csSetToolbar('');
    // Load the MERGED effective simulation.conf (parsed) + user-overrides.conf
    // (raw) from the spoke via the hub. source='spoke' when the spoke is online;
    // 'stored-override' when it fell back to the hub's stored override text.
    let sim = null, uo = null, simErr = null, uoErr = null;
    try { sim = await csFetch(`/${csTenant()}/config/simulation-conf-parsed`); }
    catch (e) { console.error('csRenderConfigSimulation: simulation-conf-parsed load failed', e); simErr = e; }
    try { uo = await csFetch(`/${csTenant()}/config/user-overrides-conf`); }
    catch (e) { console.error('csRenderConfigSimulation: user-overrides-conf load failed', e); uoErr = e; }
    // Config Source of Truth (Hub vs GitHub) — drives the toggle + read-only gate.
    let srcCfg = null;
    try { srcCfg = await csFetch(`/${csTenant()}/config/source`); }
    catch (e) { srcCfg = { source: 'github', has_token: false, writable: true }; }
    const cfgSource = (srcCfg && srcCfg.source) || 'github';
    const cfgWritable = !!(srcCfg && srcCfg.writable);

    const fetchedSim = (sim && sim.fetched_at) ? csFmtFetched(sim.fetched_at) : '—';
    const simSource = (sim && sim.source) || 'spoke';
    const simConnected = !!(sim && sim.spoke_connected);
    const sections = (sim && sim.sections) || {};
    const raw = (sim && sim.raw) || '';

    // ── Simulation Config card ──────────────────────────────────────────────
    let simBody;
    if (simErr) {
        simBody = csErrorBox('Simulation Config', simErr).replace('py-10', 'py-6');
    } else {
        // Known sections rendered as labeled field grids; unknown sections fall
        // back to raw textareas so a fork's extra sections aren't dropped.
        // Hub / engine mode: web_server=on means the engine drives placement and
        // the s0–s9 buckets are dead config, so the bucket editor is hidden below.
        const webServerOn = String((sections.simulation || {}).web_server || '').trim().toLowerCase() === 'on';
        const simFields = csSimSectionFields('simulation', CS_SIM_SECTION_FIELDS.simulation, sections.simulation);
        const serverFields = csSimSectionFields('server', CS_SIM_SECTION_FIELDS.server, sections.server);
        const addressFields = csSimSectionFields('address', CS_SIM_SECTION_FIELDS.address, sections.address);
        const known = new Set(['simulation', 'server', 'address', ...CS_SIM_BUCKETS]);
        const extras = Object.keys(sections).filter(s => !known.has(s));
        const extraBlocks = extras.map(s => {
            // Re-emit the extra section's key=value lines as a raw textarea.
            const body = Object.entries(sections[s]).map(([k, v]) => `${k}=${v}`).join('\n');
            return `<details class="border border-slate-200 rounded-md mb-2">
              <summary class="px-3 py-2 cursor-pointer bg-slate-50 font-mono text-xs text-slate-600">[${csEscape(s)}] <span class="text-slate-500">(extra)</span></summary>
              <textarea data-cs-ini-section="${csEscape(s)}" rows="6" class="w-full bg-white border-0 px-3 py-2 text-xs font-mono outline-none focus:ring-1 focus:ring-green-400">${csEscape(body)}</textarea>
            </details>`;
        }).join('');
        // [s0]–[s9] buckets — collapsible, s0 open by default.
        const bucketCards = CS_SIM_BUCKETS.map((b, i) => {
            const fields = csSimSectionFields(b, CS_SIM_BUCKET_FIELDS, sections[b]);
            return `<details class="border border-slate-200 rounded-md mb-2" ${i === 0 ? 'open' : ''}>
              <summary class="px-3 py-2 cursor-pointer bg-slate-50 font-mono text-xs text-slate-600">Simulation ${b.toUpperCase()} <span class="text-slate-500">(${Object.keys(sections[b] || {}).length})</span></summary>
              <div class="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-3 p-3">${fields || '<p class="text-xs text-slate-500 italic col-span-full">No values set.</p>'}</div>
            </details>`;
        }).join('');
        simBody = `
          <div class="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-4">
            <div class="border border-slate-200 rounded-lg p-3">
              <p class="text-xs text-slate-500 font-bold mb-2">[simulation]</p>
              <div class="grid grid-cols-2 md:grid-cols-3 gap-3">${simFields}</div>
            </div>
            <div class="border border-slate-200 rounded-lg p-3">
              <p class="text-xs text-slate-500 font-bold mb-2">[server] / [address]</p>
              <div class="grid grid-cols-1 md:grid-cols-2 gap-3">${serverFields}${addressFields}</div>
            </div>
          </div>
          ${webServerOn
            ? `<div class="border border-slate-200 rounded-lg p-3 bg-slate-50/60">
                 <p class="text-xs font-bold text-slate-500 mb-1">Per-simulation profiles [s0]–[s9]</p>
                 <p class="text-xs text-slate-500 leading-snug">This deployment runs in <span class="font-semibold">hub / engine mode</span> (<code>web_server=on</code>), so the engine drives placement and ambient distribution and the <span class="font-semibold">s0–s9 buckets are ignored</span>. Configure how sims spread across the fleet in <span class="font-semibold">Config → Engine → Pool &amp; SSID → Simulation distribution</span>. The buckets only apply to standalone (GitHub-synced) deployments with <code>web_server=off</code>.</p>
               </div>`
            : `<p class="text-xs font-bold text-slate-500 mb-2">Per-simulation profiles [s0]–[s9]</p>
          ${bucketCards}`}
          ${extras.length ? `<p class="text-xs font-bold text-slate-500 mt-3 mb-2">Extra sections</p>${extraBlocks}` : ''}
          <details class="mt-3 text-xs"><summary class="cursor-pointer text-slate-500">Raw merged simulation.conf</summary><pre class="mt-2 p-2 bg-slate-50 rounded font-mono text-xs whitespace-pre-wrap break-all">${csEscape(raw)}</pre></details>`;
    }
    const simCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <div class="flex flex-wrap justify-between items-center mb-3 gap-2">
        <div class="flex items-center gap-2">
          <h3 class="text-sm font-bold text-slate-500">Simulation Config ${helpIcon('cs', null, 'Simulations help')}</h3>
          ${cfgSource === 'hub'
            ? '<span class="inline-block bg-emerald-100 text-emerald-700 rounded-full px-2 py-0.5 text-xs font-bold">Hub-owned (GitHub sync ignored)</span>'
            : (cfgWritable
              ? '<span class="inline-block bg-brand/10 text-primary-text border border-brand rounded-full px-2 py-0.5 text-xs font-bold">GitHub-managed (commits on save)</span>'
              : '<span class="inline-block bg-amber-100 text-amber-700 rounded-full px-2 py-0.5 text-xs font-bold">GitHub-managed — READ-ONLY (no API key)</span>')}
          ${simSource === 'hub'
            ? '<span class="inline-block bg-slate-100 text-slate-500 rounded-full px-2 py-0.5 text-xs font-bold">hub config (from GitHub)</span>'
            : (simSource === 'spoke' ? '' : (simConnected
              ? '<span class="inline-block bg-amber-100 text-amber-700 rounded-full px-2 py-0.5 text-xs font-bold">spoke online — live config fetch timed out, showing stored override</span>'
              : '<span class="inline-block bg-amber-100 text-amber-700 rounded-full px-2 py-0.5 text-xs font-bold">spoke offline — showing stored override</span>'))}
        </div>
        <span class="text-xs text-slate-500">Last fetched: ${csEscape(fetchedSim)}</span>
      </div>
      <p class="text-xs text-slate-500 mb-3">Edit the labeled fields. Saved as the hub-managed <code>sim_conf_override</code> INI and pushed to the spoke (merged on top of the repo's simulation.conf). Clearing a field reverts it to the repo default.</p>
      <div id="cs-ini-sections">${simBody}</div>
      <div class="flex justify-end items-center gap-3 mt-4">
        <button onclick="csSaveSimConfStructured()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-5 py-2 rounded-full text-sm font-bold shadow-sm">Save</button>
        <button onclick="csRenderConfigSimulation()" class="bg-slate-100 hover:bg-slate-200 text-slate-600 px-4 py-2 rounded-full text-sm font-bold">Refresh</button>
      </div>
    </div>`;

    // ── User overrides card ─────────────────────────────────────────────────
    const uoCard = csRenderUserOverridesCard(uo, uoErr);

    // ── Hub config card (kept at the bottom) ────────────────────────────────
    let hubCard = '';
    try { hubCard = await csHubConfigCard('/tenant/' + csTenant() + '/hub-config'); }
    catch (e) { console.error('csRenderConfigSimulation: hub-config load failed', e); hubCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">${csErrorBox('Hub Config', e).replace('py-10', 'py-6')}</div>`; }
    // Source of Truth toggle (top) + read-only wrapper for the conf editors when
    // GitHub-managed with no API key. The Hub Config card stays editable (it's
    // central/notification config, not the simulation.conf files).
    const sotCard = csConfigSourceCard(cfgSource, srcCfg);
    const roBanner = cfgWritable ? '' :
        `<div class="rounded-lg border border-amber-200 bg-amber-50 text-amber-800 text-xs px-4 py-2">GitHub is the source of truth and no API key is configured — the config below is read-only. Add a GitHub API key (Setup → GitHub) or switch Source of Truth to Hub.</div>`;
    const roWrap = cfgWritable ? '' : 'pointer-events-none opacity-60 select-none';
    csSet(`<div class="space-y-4">${sotCard}${roBanner}<div class="${roWrap} space-y-4">${simCard}${uoCard}</div>${hubCard}</div>`);
    csInitHostPickers();
}

// ── Config → Engine sub-tab (sim quotas + pool/SSID) ─────────────────
// Declares alert/insight → simulation linkage + the per-site client quota
// the SimQuotaEngine (Chunk 2) keeps filled from the online pool. Renders
// against the cs spoke's /sim-quota-catalog (sims + sites derived from this
// tenant's simulation.conf + the global suggested linkage). Save is a
// GET-merge-POST on central-sites-config so site_mappings / monitored_checks /
// hardware_checks are preserved (mirrors csToggleMonitorCheck). The server
// re-validates + dedups and returns the cleaned rows, which we adopt.
let csSimQuotaCatalog = null;       // {sims, sites, suggested, meta}
let csSimQuotaRows = [];            // working set of quota rows
let csSimQuotaMonitored = [];       // monitored_checks → {type,id,name,site} for the ID dropdown
let csSimQuotaAvailable = [];        // all Central alerts+insights (active+closed) → {type,id,name,site} for the ID dropdown

async function csRenderConfigSimQuotas() {
    csSetToolbar('');
    try {
        // Source-aware (Phase 4): sim-quota rows live in TWO configs —
        // central_sites_config.sim_quotas (Central: rows) and
        // mist_sites_config.sim_quotas (Mist: rows). ONE editor unions them;
        // each row's alert_id carries its Central:/Mist: prefix. The alert/insight
        // picker draws from BOTH sources' browse + monitored checks (prefixed) so
        // a row can be linked to a Central OR a Mist alert.
        const [cat, cfg, mcfg, browse, mbrowse] = await Promise.all([
            csFetch(`/${csTenant()}/sim-quota-catalog?tenant_id=${csTenant()}`).catch(() => null),
            csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
            csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
            (typeof csCentralBrowse === 'function' ? csCentralBrowse() : Promise.resolve(null)).catch(() => null),
            (typeof csMistBrowse === 'function' ? csMistBrowse() : Promise.resolve(null)).catch(() => null),
        ]);
        // Full alert/insight universe (active AND closed) from BOTH products, ids
        // PREFIXED so the picker offers Central: / Mist: ids and a new row's
        // alert_id carries its source. cat.alerts/insights are already prefixed
        // (Phase 1 catalog); browse ids are bare → prefix here.
        const _av = [];
        const _pushBrowse = (b, src) => {
            if (!b) return;
            ((b.alerts) || []).forEach(a => {
                const id = String((a.name || a.category) || '').trim();
                if (id) _av.push({ type: 'alert', id: _csPrefixId(src, id), name: a.name || a.category || id, site: (a.site && a.site !== '—') ? a.site : '', status: a.status || 'active' });
            });
            ((b.insights) || []).forEach(i => {
                const id = String((i.name || i.category) || '').trim();
                if (id) _av.push({ type: 'insight', id: _csPrefixId(src, id), name: i.name || i.category || id, site: (i.site && i.site !== '—' && i.site !== 'All Sites') ? i.site : '', status: i.status || 'active' });
            });
        };
        _pushBrowse(browse, 'central');
        _pushBrowse(mbrowse, 'mist');
        // SHARED alert/insight history (catalog.alerts/insights — every alert any
        // tenant has ever seen, already prefixed in Phase 1) so the picker works
        // even when an alert isn't firing right now (dedup in the options builder).
        ((cat && cat.alerts) || []).forEach(a => { if (a && a.id) _av.push({ type: 'alert', id: a.id, name: a.name || a.id, site: a.site || '' }); });
        ((cat && cat.insights) || []).forEach(i => { if (i && i.id) _av.push({ type: 'insight', id: i.id, name: i.name || i.id, site: i.site || '' }); });
        csSimQuotaAvailable = _av;
        // Augment the catalog's site list with Mist site_mappings so a Mist row's
        // Site selector can target a Mist site (the engine resolves via the row's
        // source's alias groups).
        const _cat = cat || { sims: [], sites: [], suggested: {}, meta: {} };
        const _mistSites = [];
        Object.entries((mcfg && mcfg.site_mappings) || {}).forEach(([k, v]) => { if (k) _mistSites.push(k); if (v) _mistSites.push(String(v)); });
        if (_mistSites.length) _cat.sites = Array.from(new Set(((_cat.sites) || []).concat(_mistSites))).sort();
        csSimQuotaCatalog = _cat;
        // Monitored checks from BOTH configs, ids PREFIXED (the picker's first
        // section — alerts/insights the tenant explicitly watches).
        const _mon = [];
        (Array.isArray(cfg && cfg.monitored_checks) ? cfg.monitored_checks : []).forEach(c => {
            if (c && c.id) _mon.push({ type: c.type || 'alert', id: _csPrefixId('central', String(c.id)), name: c.name || c.id, site: c.site || '' });
        });
        (Array.isArray(mcfg && mcfg.monitored_checks) ? mcfg.monitored_checks : []).forEach(c => {
            if (c && c.id) _mon.push({ type: c.type || 'alert', id: _csPrefixId('mist', String(c.id)), name: c.name || c.id, site: c.site || '' });
        });
        csSimQuotaMonitored = _mon;
        window._csIgnoreGlobalQuotas = !!(cfg && cfg.ignore_global_quotas);
        // Site Links (name↔wsite) — the site selectors below route on the wsite
        // (the value), shown by the link Name, so every site field lines up.
        window._csSiteLinks = Array.isArray(cfg && cfg.site_links) ? cfg.site_links : [];
        // Pool / SSID config (design doc §4-5) — edited by the Pool & SSID card.
        window._csPoolCfg = {
            site_source: (cfg && cfg.site_source) || 'pxmx',
            randomizable_sims: Array.isArray(cfg && cfg.randomizable_sims) ? cfg.randomizable_sims.slice()
                : ['ping_test', 'download', 'www_traffic', 'www_discover', 'iperf'],
            random_pool: (cfg && cfg.random_pool && typeof cfg.random_pool === 'object') ? { ...cfg.random_pool } : {},
            ssid_matrix: Array.isArray(cfg && cfg.ssid_matrix) ? cfg.ssid_matrix.map(c => ({ ...c })) : [],
            ssid_placement: (cfg && cfg.ssid_placement && typeof cfg.ssid_placement === 'object') ? JSON.parse(JSON.stringify(cfg.ssid_placement)) : {},
            ssid_weights: Array.isArray(cfg && cfg.ssid_weights) ? cfg.ssid_weights.map(w => ({ ...w })) : [],
            // Ambient distribution (HUB mode). ambient_pct = the automatic uniform
            // weight; ambient_control=on unlocks per-sim ambient_weights so the
            // operator can hand some sims a bigger share of the fleet.
            ambient_pct: (cfg && cfg.ambient_pct != null) ? Number(cfg.ambient_pct) : 50,
            ambient_control: !!(cfg && cfg.ambient_control),
            ambient_weights: (cfg && cfg.ambient_weights && typeof cfg.ambient_weights === 'object') ? { ...cfg.ambient_weights } : {},
            // Per-site load multiplier (100 = normal). Higher = more random load.
            ambient_site_weights: (cfg && cfg.ambient_site_weights && typeof cfg.ambient_site_weights === 'object') ? { ...cfg.ambient_site_weights } : {},
            // Tier priority: T1 = dedicated PCI radios (reliable → run the
            // issue-generating quota sims), T2 = USB dongles (background noise,
            // fill quotas only when the T1s run out). Sets the default tier for
            // quotas that don't pin one. Default t1_first (historical).
            tier_priority: (cfg && ['t1_first', 't2_first', 't1_only', 't2_only'].indexOf(cfg.tier_priority) >= 0) ? cfg.tier_priority : 't1_first',
        };
        // UNION the tenant's Central + Mist sim-quota rows. Each row's alert_id
        // is normalized to prefixed form by csSimQuotaRowFromServer, so Central:
        // and Mist: rows are distinct dedup keys (independent learning + separate
        // clients, per Phase 4).
        const centralQuotas = Array.isArray(cfg && cfg.sim_quotas) ? cfg.sim_quotas : [];
        const mistQuotas = Array.isArray(mcfg && mcfg.sim_quotas) ? mcfg.sim_quotas : [];
        csSimQuotaRows = centralQuotas.concat(mistQuotas).map(csSimQuotaRowFromServer);
        csRenderSimQuotaEditor();
    } catch (e) {
        console.error('csRenderConfigSimQuotas: load failed', e);
        csSet(csErrorBox('Could not load Engine Config', e));
    }
}

function csSimQuotaRowFromServer(q) {
    // Source-aware (Phase 4): a row's alert_id carries a Central:/Mist: prefix
    // (the only seam between the two products). Normalize to prefixed form on
    // load so the editor's prefix-aware picker matches, and tag the row's source
    // for the badge + split-save. Legacy bare ids default to Central.
    const _src = _csQuotaSource(q.alert_id);
    const _aid = q.alert_id ? _csPrefixId(_src, q.alert_id) : '';
    return {
        alert_type: q.alert_type || 'alert',
        alert_id: _aid,
        source: _src,
        sim_id: q.sim_id || '',
        count: q.count != null ? q.count : 10,
        site: q.site || '',
        tier: q.tier || 'best',
        multi_capable: !!q.multi_capable,
        rehome: !!q.rehome,
        enabled: !!q.enabled,
        // A sim quota with no alert_id was saved untethered; presence rows ignore this.
        tied: !!(q.sim_id && q.alert_id),
        // Learning lab toggle (design §9): ON = the LAB — full thermostat (ramps
        // up AND down to find the floor) + tunes the sim's config knobs + publishes
        // the learned count + knobs so production goes straight to learned + 20%.
        // Default OFF.
        learning: !!q.learning,
        // Adaptive (keep firing) = the production CONSUMER — up-only, seeded from
        // the learned op + knobs, CAPPED at Max. Mutually exclusive with Learning:
        // a stored lab row (learning ON, max>min) loads with Adaptive OFF. Both
        // off = fixed count. Derived = max>min AND not learning.
        adaptive: !!(q.max != null && Number(q.max) > Number(q.min != null ? q.min : q.count)) && !q.learning,
        min: q.min != null ? q.min : undefined,
        max: q.max != null ? q.max : undefined,
    };
}

// Source prefix helpers (mirror of the hub/spoke parse_alert_source /
// prefixed_alert_id). The prefix is the ONLY seam between Central and Mist;
// bare/legacy ids default to Central.
function _csQuotaSource(alertId) {
    const a = String(alertId || '').trim();
    if (a.toLowerCase().startsWith('mist:')) return 'mist';
    return 'central';
}
function _csPrefixId(source, bareOrPrefixed) {
    const b = String(bareOrPrefixed || '').trim();
    if (!b) return b;
    const lo = b.toLowerCase();
    if (lo.startsWith('central:') || lo.startsWith('mist:')) return b;  // already prefixed
    return (source === 'mist' ? 'Mist:' : 'Central:') + b;
}

// Site options driven by the Site Links (Config → Sites): each option shows
// the link NAME but its VALUE is the link's wsite — the single key the engine
// routes on (pxmx server assignment, SSID cell, quota site all match on it). A
// currently-saved site with no matching link is still shown so it isn't lost.
function csLinkSiteOptions(sel, placeholder) {
    const links = (window._csSiteLinks || []).filter(l => l && l.wsite);
    let out = `<option value="">${csEscape(placeholder || '— all sites —')}</option>`;
    out += links.map(l => `<option value="${csEscape(l.wsite)}" ${l.wsite === sel ? 'selected' : ''}>${csEscape(l.name || l.wsite)}</option>`).join('');
    if (sel && !links.some(l => l.wsite === sel)) {
        out += `<option value="${csEscape(sel)}" selected>${csEscape(sel)} (unlinked)</option>`;
    }
    return out;
}

// Options for a QUOTA's target: a whole Site (from the links) OR a specific SSID
// cell (from the Pool & SSID matrix, e.g. MIA-PSK). A cell-scoped quota homes its
// clients to that cell's site AND sets their SSID — so MIA-PSK and MIA-ACD are
// separate quota targets that can each hold clients.
function csSsidCellOptions(sel, placeholder) {
    // One combined item per SSID cell, shown as "MIA/PSK" (site/ssid) — the VALUE
    // stays the cell name the engine keys on. Bare sites aren't listed; a quota
    // targets a specific cell. Falls back to the site links only when no cells
    // are defined yet, so the field still works.
    const cells = ((window._csPoolCfg || {}).ssid_matrix || [])
        .filter(c => c && (c.name || (c.site && c.ssid)));
    let out = `<option value="">${csEscape(placeholder || '— all sites —')}</option>`;
    const known = [];
    out += cells.map(c => {
        const val = c.name || `${c.site}-${c.ssid}`;
        known.push(val);
        const label = (c.site && c.ssid) ? `${c.site}/${c.ssid}` : val;
        return `<option value="${csEscape(val)}" ${val === sel ? 'selected' : ''}>${csEscape(label)}</option>`;
    }).join('');
    const links = (window._csSiteLinks || []).filter(l => l && l.wsite);
    if (!cells.length) {
        out += links.map(l =>
            `<option value="${csEscape(l.wsite)}" ${l.wsite === sel ? 'selected' : ''}>${csEscape(l.name || l.wsite)}</option>`).join('');
    }
    if (sel && known.indexOf(sel) < 0 && !links.some(l => l.wsite === sel)) {
        out += `<option value="${csEscape(sel)}" selected>${csEscape(sel)}</option>`;
    }
    return out;
}

// Simulation dropdown options for a quota row: a leading "(Clients Associated)"
// PRESENCE option (value "") — homes N clients to the site, runs no sim — then
// the runnable sim primitives. Selecting presence hides the row's Type / Alert
// ID (a presence quota has no alert) and forces multi-capable (a homed-but-
// sim-less client is still a free runner other sims may stack onto).
function csSimQuotaSimOptions(selected, simIds) {
    const pres = '<option value=""' + (selected === '' ? ' selected' : '') +
        '>Clients Associated (no sim)</option>';
    return pres + simIds.map(it =>
        `<option value="${csEscape(it)}" ${it === selected ? 'selected' : ''}>${csEscape(it)}</option>`).join('');
}

// Alert / Insight ID dropdown options for a row: the monitored checks matching
// the row's alert_type (alert vs insight), labeled "name — id". A saved
// alert_id that's no longer monitored is kept as a trailing option so it isn't
// silently dropped on re-render.
function csSimQuotaAlertIdOptions(alertType, selectedId) {
    const opts = [];
    const seen = new Set();
    // Monitored checks first (the tenant explicitly watches these), then the full
    // Central universe (active + closed) so a quota can link to any reported
    // alert/insight — closed ones are labelled so the operator knows the state.
    (csSimQuotaMonitored || []).forEach(c => {
        if (c.type !== alertType || !c.id || seen.has(c.id)) return;
        seen.add(c.id);
        const label = c.name && c.name !== c.id ? `${c.name} — ${c.id}` : c.id;
        opts.push({ id: c.id, label, selected: c.id === selectedId });
    });
    (csSimQuotaAvailable || []).forEach(c => {
        if (c.type !== alertType || !c.id || seen.has(c.id)) return;
        seen.add(c.id);
        const base = c.name && c.name !== c.id ? `${c.name} — ${c.id}` : c.id;
        const label = c.status === 'cleared' ? `${base} (closed)` : base;
        opts.push({ id: c.id, label, selected: c.id === selectedId });
    });
    if (selectedId && !seen.has(selectedId)) {
        opts.push({ id: selectedId, label: `${selectedId} (not reported)`, selected: true });
    }
    const ph = opts.length ? '— select alert/insight —' : '— no alerts/insights reported yet —';
    return `<option value="">${csEscape(ph)}</option>` +
        opts.map(o => `<option value="${csEscape(o.id)}" ${o.selected ? 'selected' : ''}>${csEscape(o.label)}</option>`).join('');
}

// Learned operating point (floor +20%, capped) the platform has learned for a
// row's alert, or null. Keyed per ALERT ("alert_type:alert_id", no site) — the
// same sharing key the engine uses — and sourced from the catalog's `learned`
// map (max of this tenant's stable learned_op and the global published op).
// Only meaningful for a tied (alert-bound) non-presence row.
function _csLearnedForRow(r) {
    if (!r || !r.alert_id || r.tied === false || !r.sim_id) return null;
    const lm = (csSimQuotaCatalog && csSimQuotaCatalog.learned) || {};
    const t = r.alert_type || 'alert';
    const id = String(r.alert_id || '');
    // Try the prefixed key first (Central:/Mist:/Central On-Prem:), then a
    // prefix-stripped (bare) alias — the backend publishes both so the lookup
    // matches regardless of whether the stored id is prefixed or bare.
    const bare = id.replace(/^(central on-prem|central|mist):/i, '');
    for (const k of [`${t}:${id}`, `${t}:${bare}`]) {
        const v = lm[k];
        if (v && v.op != null) return v;
    }
    return null;
}
function _csLearnedOpForRow(r) {
    const v = _csLearnedForRow(r);
    return v ? Number(v.op) : null;
}

// Published-knob floor for a consumer row that inherits the learned value:
// learned + 20% margin (production runs comfortably past the bare minimum
// that fires), capped at DOUBLE the learned value as a safety rail against a
// disproportionate jump on small integer knobs (e.g. learned=1 -> 1*1.2 ceils
// to 2, which IS already the double-cap; the cap protects the general case,
// not just that edge). Mirrors _learned_knob_floor in sim_quota.py — keep
// both in sync if this formula changes.
function _csKnobFloorFromLearned(v) {
    const n = Number(v);
    if (!isFinite(n) || n <= 0) return n;
    return Math.min(Math.ceil(n * 1.2), n * 2);
}

// Consumer-row (Adaptive, not Learning) knob "Inherit learned values"
// checkbox — sits in the shared Adaptive/Learning/Re-home/Enabled row.
// Default ON. Split from the per-knob value rows (_csKnobInheritRows) below
// so the checkbox can live inline with the row's other toggles while the
// values stay in their own block.
function _csKnobInheritCheckbox(r) {
    const inherit = r.inherit_learned_knobs !== false;   // default ON
    return `<label class="flex items-center gap-1" title="Learned + 20%, capped at double. Uncheck to pin your own value per knob below."><input data-cs-sq="inherit_learned_knobs" type="checkbox" onchange="csSimQuotaOnInheritKnobsChange(this)" ${inherit ? 'checked' : ''}> Inherit learned values (config)</label>`;
}

// One row per declared knob. Inheriting shows the computed floor read-only;
// unchecking exposes an editable override per knob — filled in RED when it
// actually diverges from the computed floor (the visual "you're overriding
// the recommendation" flag the operator asked for), grey/placeholder when
// left blank (falls back to the computed floor for that one key even in
// override mode — see _knob_overrides_for_tenant's per-key fallback).
// Returns just the per-knob rows (no wrapper) — the caller groups this with
// the learned-op footer line into one bottom-of-tile block (see
// csRenderSimQuotaEditor).
function _csKnobInheritRows(r, cat) {
    const lv = _csLearnedForRow(r);
    const knobNames = ((cat.meta[r.sim_id] || {}).knobs || []);
    if (!knobNames.length) return '';
    const learnedKnobs = (lv && lv.knobs) || {};
    const inherit = r.inherit_learned_knobs !== false;   // default ON
    const overrides = r.knob_overrides || {};
    const rowsHtml = knobNames.map(k => {
        const learnedVal = learnedKnobs[k];
        const floorVal = learnedVal != null ? _csKnobFloorFromLearned(learnedVal) : null;
        if (inherit) {
            return `<div class="flex items-center gap-1 text-xs">
                <span class="font-mono text-slate-500 w-32 truncate" title="${csEscape(k)}">${csEscape(k)}</span>
                <span class="text-slate-500">${floorVal != null ? floorVal : '—'}</span>
                ${learnedVal != null ? `<span class="text-slate-500">(learned ${learnedVal} +20%, cap ${learnedVal * 2})</span>` : `<span class="text-slate-500 italic">not yet learned</span>`}
            </div>`;
        }
        const ov = overrides[k];
        const isOverridden = ov != null && String(ov).trim() !== '';
        return `<div class="flex items-center gap-1 text-xs">
            <span class="font-mono text-slate-500 w-32 truncate" title="${csEscape(k)}">${csEscape(k)}</span>
            <input data-cs-sq-knob="${csEscape(k)}" type="number" placeholder="${floorVal != null ? floorVal : 'inherit'}"
                   value="${ov != null ? csEscape(String(ov)) : ''}"
                   class="w-20 border rounded px-1.5 py-0.5 text-xs ${isOverridden ? 'border-red-400 text-red-600 font-semibold' : 'border-slate-300 text-slate-500'}">
            <span class="text-slate-500">${floorVal != null ? `default ${floorVal}` : 'not yet learned'}</span>
        </div>`;
    }).join('');
    return rowsHtml;
}

// Consumer-row (Adaptive, not Learning) count "Inherit learned values"
// checkbox (Min/Max) — same shared-row placement as the knob checkbox above.
// Default ON. The Min/Max VALUES themselves render in their own cell (see
// csRenderSimQuotaEditor's Min/Max block) since that's a distinct grid cell,
// not a block that can move into the flex-wrap toggle row.
function _csCountInheritCheckbox(r) {
    const inherit = r.inherit_learned_count !== false;   // default ON
    return `<label class="flex items-center gap-1" title="Min = learned+20%, Max = double the learned floor, both computed fresh each tick. Uncheck to pin your own Min/Max."><input data-cs-sq="inherit_learned_count" type="checkbox" onchange="csSimQuotaOnInheritCountChange(this)" ${inherit ? 'checked' : ''}> Inherit learned values (count)</label>`;
}

function csRenderSimQuotaEditor() {
    const cat = csSimQuotaCatalog || { sims: [], sites: [], suggested: {}, meta: {} };
    const simIds = (cat.sims || []).map(s => s.sim_id);
    // Sims that expose tunable [simulation] intensity knobs (e.g. dns_fail) — the
    // per-row "Learn" toggle only shows for these (the knob-floor learner).
    const knobSims = new Set((cat.sims || []).filter(s => s.has_knobs).map(s => s.sim_id));
    const sites = cat.sites || [];
    const meta = cat.meta || {};
    const suggested = cat.suggested || {};
    const rowHtml = csSimQuotaRows.map((r, i) => {
        const isPresence = !r.sim_id;
        // A non-presence quota may be UNTETHERED (not tied to an alert/insight):
        // then no alert ID is needed — it just keeps N clients on the sim at the
        // site, like a presence row. tied defaults on for backward compat.
        const tied = !isPresence && r.tied !== false;
        // Learned operating point (floor +20%) the platform has learned for
        // this alert — computed once here so both the Min/Max cell and the
        // shared checkbox row below can reference it without recomputing.
        const _lop = _csLearnedOpForRow(r);
        const _lv = _csLearnedForRow(r);
        const _consumerLearnedCount = r.adaptive && !r.learning && _lv && _lv.floor != null;
        // Learned-op footer line, formerly rendered inline under Min/Max —
        // now grouped with the per-knob fail-rate rows at the bottom of the
        // tile (see the knob-rows block below). Set inside the Min/Max IIFE.
        let _learnedOpFooter = '';
        const simOpts = csSimQuotaSimOptions(r.sim_id, simIds);
        const siteOpts = csSsidCellOptions(r.site, '— all sites —');
        const idOpts = csSimQuotaAlertIdOptions(r.alert_type, r.alert_id);
        // Source badge (Phase 4): Central vs Mist, derived from the row's alert_id
        // prefix (presence / untethered rows default to Central). The prefix is the
        // only seam; picking a Mist: alert makes the row a Mist row.
        const _src = r.source || _csQuotaSource(r.alert_id);
        const _srcBadge = _src === 'mist'
            ? `<span class="inline-block text-xs font-bold px-2 py-0.5 rounded-full border text-violet-700 bg-violet-50 border-violet-200" title="Juniper Mist alert">Mist</span>`
            : `<span class="inline-block text-xs font-bold px-2 py-0.5 rounded-full border text-sky-700 bg-sky-50 border-sky-200" title="Aruba Central alert">Central</span>`;
        // The "Tied to alert/insight" toggle leads the alert section of every sim
        // row so it's obvious it governs the Type / Alert ID fields. Off =
        // untethered (no alert needed). Presence rows have no alert at all.
        const alertCell = isPresence
            ? `<label class="text-xs text-slate-500" data-cs-sq-presence-note>${_srcBadge} Presence
                <div class="text-xs text-slate-500 italic mt-1 leading-tight">Homes N clients to the site — no sim. They stay free for stackable sims.</div>
              </label>`
            : `<div class="text-xs text-slate-500">
                <div class="mb-1">${_srcBadge}</div>
                ${tied
                  ? `<select data-cs-sq="alert_type" onchange="csSimQuotaOnTypeChange(this)" class="w-full h-9 appearance-none bg-white border border-slate-300 rounded-md px-2 py-1.5 text-sm mt-1">
                       <option value="alert" ${r.alert_type === 'alert' ? 'selected' : ''}>Alert</option>
                       <option value="insight" ${r.alert_type === 'insight' ? 'selected' : ''}>Insight</option>
                     </select>`
                  : `<div class="text-xs text-slate-500 italic mt-1 leading-tight">Presence — no alert/insight (keeps N clients on the sim)</div>`}
              </div>`;
        const idCell = isPresence
            ? `<label class="text-xs text-slate-500">Alert / Insight ID
                <div class="text-xs text-slate-500 italic mt-1 leading-tight">— none (presence) —</div>
              </label>`
            : (!tied
              ? `<label class="text-xs text-slate-500">Alert / Insight ID
                <div class="text-xs text-slate-500 italic mt-1 leading-tight">— not required —</div>
              </label>`
              : `<label class="text-xs text-slate-500">Alert / Insight ID
                <select data-cs-sq="alert_id" class="w-full h-9 appearance-none bg-white border border-slate-300 rounded-md px-2 py-1.5 text-sm mt-1">${idOpts}</select>
              </label>`);
        return `<div class="grid grid-cols-1 md:grid-cols-6 gap-2 items-end bg-white border border-slate-200 rounded-md p-2" data-cs-sqrow="${i}">
          ${alertCell}
          ${idCell}
          <label class="text-xs text-slate-500">Simulation
            <select data-cs-sq="sim_id" onchange="csSimQuotaOnSimChange(this)" class="w-full h-9 appearance-none bg-white border border-slate-300 rounded-md px-2 py-1.5 text-sm mt-1">${simOpts}</select>
          </label>
          ${(tied && (r.adaptive || r.learning))
            ? (() => {
                // Consumer row (Adaptive, not Learning) with a published floor:
                // BEHAVIOR CHANGE — min/max are DYNAMICALLY derived from the
                // learned value each controller tick (see adaptive_step's
                // docstring), not the stored min/max, when inherit_learned_count
                // is ON (default). The checkbox itself lives in the shared
                // Adaptive/Learning/Re-home/Enabled row below; this cell just
                // renders the resulting Min/Max values.
                if (_consumerLearnedCount) {
                    const _inheritCount = r.inherit_learned_count !== false;   // default ON
                    const _floorVal = Number(_lv.floor);
                    const _computedMax = _floorVal * 2;
                    const _minVal = _inheritCount ? _lop : (r.min != null ? r.min : (r.count || 1));
                    const _maxVal = _inheritCount ? _computedMax : (r.max != null ? r.max : (r.count || 1));
                    _learnedOpFooter = `<div class="text-xs text-slate-500">Learned op ${_lop} (floor ${_lv.floor}${_lv.source === 'global' ? ' · global' : ''})${_inheritCount ? ` — max auto = floor×2 = ${_computedMax}` : ' — overridden (not inherited)'}</div>`;
                    return `<label class="text-xs text-slate-500" title="Min = keep-alive floor; Max = the hard cap. Inheriting derives both from the learned value each tick (min = learned+20%, max = double the learned floor) instead of a fixed stored number.">Min / Max
            <div class="flex gap-1 mt-1">
              <input data-cs-sq="min" type="number" min="1" value="${csEscape(String(_minVal))}" ${_inheritCount ? 'readonly' : ''}
                     class="w-full h-9 border rounded-md px-2 py-1.5 text-sm ${_inheritCount ? 'bg-slate-50 text-slate-500 border-slate-200' : 'bg-white border-red-400 text-red-600 font-semibold'}">
              <input data-cs-sq="max" type="number" min="1" value="${csEscape(String(_maxVal))}" ${_inheritCount ? 'readonly' : ''}
                     class="w-full h-9 border rounded-md px-2 py-1.5 text-sm ${_inheritCount ? 'bg-slate-50 text-slate-500 border-slate-200' : 'bg-white border-red-400 text-red-600 font-semibold'}">
            </div>
          </label>`;
                }
                // Lab row, or a consumer with nothing learned yet: unchanged —
                // plain editable Min/Max, defaulting Min to the learned op when
                // one exists, warning when Max sits below it.
                const _minVal = r.min != null ? r.min : (_lop != null ? _lop : (r.count || 1));
                const _maxVal = r.max != null ? r.max : (r.count || 1);
                const _maxUnder = _lop != null && Number(_maxVal) < _lop;
                if (_lop != null) {
                    _learnedOpFooter = `<div class="text-xs ${_maxUnder ? 'text-amber-700 font-semibold' : 'text-slate-500'}">Learned: ${_lop}${_lv && _lv.floor != null ? ` <span class="text-slate-500 font-normal">(floor ${_lv.floor})</span>` : ''}${_lv && _lv.source === 'global' ? ' <span class="text-slate-500 font-normal">· global</span>' : ''}${_maxUnder ? ` — ⚠️ Max is below the learned value (${_lop})` : ''}</div>`;
                }
                return `<label class="text-xs text-slate-500" title="Min = keep-alive floor; Max = the hard cap for lab + production (one alert can't exhaust the client pool). Adaptive ramps clients UP to keep the alert firing, capped at Max; Learning ramps up AND down to find the floor.">Min / Max
            <div class="flex gap-1 mt-1">
              <input data-cs-sq="min" type="number" min="1" value="${csEscape(String(_minVal))}" class="w-full h-9 bg-white border border-slate-300 rounded-md px-2 py-1.5 text-sm">
              <input data-cs-sq="max" type="number" min="1" value="${csEscape(String(_maxVal))}" class="w-full h-9 bg-white border ${_maxUnder ? 'border-amber-400' : 'border-slate-300'} rounded-md px-2 py-1.5 text-sm">
            </div>
          </label>`;
              })()
            : `<label class="text-xs text-slate-500">${isPresence ? 'Min (floor)' : 'Clients'}
            <input data-cs-sq="count" type="number" min="1" value="${csEscape(String(r.count))}" class="w-full h-9 bg-white border border-slate-300 rounded-md px-2 py-1.5 text-sm mt-1">
          </label>`}
          <label class="text-xs text-slate-500">Site
            <select data-cs-sq="site" class="w-full h-9 appearance-none bg-white border border-slate-300 rounded-md px-2 py-1.5 text-sm mt-1">${siteOpts}</select>
          </label>
          <label class="text-xs text-slate-500" title="Client tier to harvest: Best = prefer T1 (dedicated PCI, most reliable) then fall back to T2 (USB dongle); T1/T2 = that tier only (underfill rather than degrade).">Tier
            <select data-cs-sq="tier" class="w-full h-9 appearance-none bg-white border border-slate-300 rounded-md px-2 py-1.5 text-sm mt-1">
              <option value="best" ${(r.tier || 'best') === 'best' ? 'selected' : ''}>Best (T1→T2)</option>
              <option value="t1" ${r.tier === 't1' ? 'selected' : ''}>T1 only</option>
              <option value="t2" ${r.tier === 't2' ? 'selected' : ''}>T2 only</option>
            </select>
          </label>
          <button onclick="csSimQuotaDel(${i})" class="text-red-600 hover:text-red-800 text-xs font-bold py-1">Remove</button>
          <div class="text-xs text-slate-500 md:col-span-6 flex flex-wrap gap-x-3 gap-y-1">
            ${!isPresence ? `<label class="flex items-center gap-1 font-semibold text-slate-600"><input data-cs-sq="tied" type="checkbox" onchange="csSimQuotaOnTiedChange(this)" ${tied ? 'checked' : ''}> Tied to alert/insight</label>` : ''}
            ${(!isPresence && tied) ? `<label class="flex items-center gap-1" title="Production consumer: ramps clients UP to trigger + keep the alert alive, seeded from the learned base + config, CAPPED at Max. Hits Max and still not firing → max-hit alert (lab/prod divergence). Mutually exclusive with Learning."><input data-cs-sq="adaptive" type="checkbox" onchange="csSimQuotaOnAdaptiveChange(this)" ${r.adaptive ? 'checked' : ''}> Adaptive (keep firing)</label>` : ''}
            ${(!isPresence && tied) ? `<label class="flex items-center gap-1" title="The lab: ramps up AND down continuously to re-evaluate the floor (what it takes), tunes the sim's config knobs (e.g. dns_fail_rate/duration), and publishes the learned count + knobs so production goes straight to learned + 20%. Mutually exclusive with Adaptive."><input data-cs-sq="learning" type="checkbox" onchange="csSimQuotaOnLearningChange(this)" ${r.learning ? 'checked' : ''}> Learning</label>` : ''}
            ${(r.learning && knobSims.has(r.sim_id)) ? `<span class="text-slate-500 italic" title="The lab ratchets these [simulation] knobs down to the floor that still fires the alert.">tunes ${csEscape(((cat.meta[r.sim_id] || {}).knobs || []).join(', '))}</span>` : ''}
            <label class="flex items-center gap-1"><input data-cs-sq="rehome" type="checkbox" ${r.rehome ? 'checked' : ''}> Re-home</label>
            <label class="flex items-center gap-1"><input data-cs-sq="enabled" type="checkbox" ${r.enabled ? 'checked' : ''}> Enabled</label>
            ${(!isPresence && tied && r.adaptive && !r.learning && knobSims.has(r.sim_id)) ? _csKnobInheritCheckbox(r) : ''}
            ${(!isPresence && tied && _consumerLearnedCount) ? _csCountInheritCheckbox(r) : ''}
          </div>
          ${(() => {
              // Bottom-of-tile block: the learned-op line (moved off Min/Max)
              // grouped with the per-knob fail-rate rows, when either exists.
              const _knobRows = (!isPresence && tied && r.adaptive && !r.learning && knobSims.has(r.sim_id))
                  ? _csKnobInheritRows(r, cat) : '';
              if (!_learnedOpFooter && !_knobRows) return '';
              return `<div class="md:col-span-6 mt-1 border-t border-slate-100 pt-1">
        <div class="flex items-start justify-between gap-6 pl-1">
          <div>${_learnedOpFooter}</div>
          <div class="space-y-0.5">${_knobRows}</div>
        </div>
    </div>`;
          })()}
        </div>`;
    }).join('');
    const suggestHtml = Object.keys(suggested).length ? `
        <details class="text-xs text-slate-500 mt-2">
          <summary class="cursor-pointer">Suggested alert → sim linkage</summary>
          <ul class="mt-1 list-disc list-inside space-y-0.5">
            ${Object.entries(suggested).map(([a, s]) => `<li><span class="font-mono">${csEscape(a)}</span> → <span class="font-mono">${csEscape(s)}</span> <button onclick="csSimQuotaAddSuggested(${csJsArg(a)},${csJsArg(s)})" class="text-primary-text hover:underline ml-1">add</button></li>`).join('')}
          </ul>
        </details>` : '';
    csSet(`<div class="space-y-4">
      <div class="hpe-card rounded-lg p-5 shadow-sm">
        <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
          <h3 class="text-sm font-bold text-slate-500">Engine Config ${helpIcon('cs', null, 'Simulations help')}${helpIcon('alert-generation', null, 'How to generate each alert (negative sims): config + quota settings')}</h3>
          <div class="flex justify-end gap-2">
            ${window._csIgnoreGlobalQuotas
              ? `<button onclick="csToggleIgnoreGlobalQuotas()" title="This tenant ignores the platform-wide Sim Quota defaults — only its own rows apply. Click to use global defaults again." class="bg-amber-50 hover:bg-amber-100 text-amber-700 border border-amber-300 px-4 py-1.5 rounded-full text-sm font-bold shadow-sm">Global Defaults: Ignored</button>`
              : `<button onclick="csToggleIgnoreGlobalQuotas()" title="This tenant inherits the platform-wide Sim Quota defaults, merged with its own rows. Click to ignore them." class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-1.5 rounded-full text-sm font-bold shadow-sm">Global Defaults: On</button>`}
            <button onclick="csSimQuotaAdd()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-1.5 rounded-full text-sm font-bold shadow-sm">+ Add Quota</button>
            <button onclick="csSimQuotaSave()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-1.5 rounded-full text-sm font-bold shadow-sm">Save Quotas</button>
          </div>
        </div>
        <p class="text-xs text-slate-500 mb-2">Link a monitored alert or insight (Central → Alerts/Insights → Monitor) to the simulation that produces it, then set how many online clients the engine keeps running that sim in the chosen site. The engine auto-selects from the online pool and self-heals when a runner dies. <span class="font-semibold">Re-home</span> lets it borrow runners from other sites (re-homing their <span class="font-mono">wsite</span>) when this site's pool can't fill the count. Sims + sites come from this tenant's <span class="font-semibold">Config Editor</span> (simulation.conf) and Central site mappings.</p>
        ${suggestHtml}
        <div class="space-y-2 mt-2" id="cs-sq-rows">${rowHtml || '<div class="text-xs text-slate-500 italic">No quotas defined. Add one or pick a suggested linkage above.</div>'}</div>
      </div>
      ${csPoolConfigCardHtml()}
    </div>`);
}

// ── Pool & SSID config card (design doc §4-5) ────────────────────────────────
// Site source, randomizable-sim set, the SSID matrix (site × auth cells with
// weight + hold-N placement) and per-site random-pool/remainder. Saved into
// central_sites_config alongside the quotas.
// Simulation Distribution (Auto / hub mode). TWO-STEP model:
//  1. LEVEL — "Ambient level" is a true PERCENT: the share of the fleet that is
//     ambient-active (doing benign traffic) at any time. 40 ≈ 40% of clients.
//  2. SPLIT — relative WEIGHTS divide those active clients across sims/sites.
//     A weight of 3 gets 3× the clients of a weight of 1 (same rule as the SSID
//     placement weights). An active client runs exactly ONE randomizable sim,
//     chosen by weighted random pick; a site's weight scales its level.
// Automatic (default): every sim/site weight is 1 → active clients split evenly.
// Weight control: the operator opts in and the per-sim + per-site weight inputs
// appear (weights are relative integers, default 1).
function csAmbientDistHtml() {
    const pc = window._csPoolCfg || {};
    const esc = csEscape;  // shared escaper (escapes &<>"')
    const pct = (pc.ambient_pct != null) ? pc.ambient_pct : 50;
    const control = !!pc.ambient_control;
    const tier = pc.tier_priority || 't1_first';
    const rsims = pc.randomizable_sims || [];
    const w = pc.ambient_weights || {};
    const sw = pc.ambient_site_weights || {};
    // Distinct sites to weight: the sites defined in the SSID matrix (fall back to
    // the Site Links). Only these get a load-weight row.
    const matrix = pc.ssid_matrix || [];
    let sites = matrix.map(c => (c.site || '')).filter(Boolean);
    if (!sites.length) sites = (window._csSiteLinks || []).map(l => (l.wsite || l.site || '')).filter(Boolean);
    sites = Array.from(new Set(sites));
    // Show a site by its Site-Link display name when it has one, else the raw wsite.
    const siteLabel = st => {
        const link = (window._csSiteLinks || []).find(l => l && l.wsite === st);
        return (link && link.name) ? link.name : st;
    };
    // Per-sim weight inputs (relative split — which sims the active clients run).
    const simGrid = !control ? '' : `
          <div class="text-xs font-semibold text-slate-500 mt-2 mb-1">Per-sim — weight <span class="font-normal text-slate-500">(relative · 3 = 3× the clients of 1)</span></div>
          <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2">
            ${rsims.length ? rsims.map(s => `
              <label class="text-xs text-slate-500 flex items-center justify-between gap-2 bg-white border border-slate-200 rounded-md px-2 py-1">
                <span class="truncate">${esc(s)}</span>
                <input data-cs-ambient-w="${esc(s)}" type="number" min="0"
                       value="${esc(w[s] != null ? w[s] : 1)}"
                       class="w-16 bg-white border border-slate-300 rounded-md px-1 py-0.5 text-sm text-right">
              </label>`).join('')
              : '<div class="text-xs text-slate-500 italic">Select randomizable sims above to weight them.</div>'}
          </div>`;
    // Per-site load-weight inputs (relative — how much of the level each site gets).
    const siteGrid = !control ? '' : `
          <div class="text-xs font-semibold text-slate-500 mt-3 mb-1">Per-site — load weight <span class="font-normal text-slate-500">(relative · 3 = 3× the random load of 1)</span></div>
          <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2">
            ${sites.length ? sites.map(st => `
              <label class="text-xs text-slate-500 flex items-center justify-between gap-2 bg-white border border-slate-200 rounded-md px-2 py-1">
                <span class="truncate">${esc(siteLabel(st))}</span>
                <input data-cs-ambient-site="${esc(st)}" type="number" min="0"
                       value="${esc(sw[st] != null ? sw[st] : 1)}"
                       class="w-16 bg-white border border-slate-300 rounded-md px-1 py-0.5 text-sm text-right">
              </label>`).join('')
              : '<div class="text-xs text-slate-500 italic">Define SSIDs (with sites) above to weight sites.</div>'}
          </div>`;
    return `<div class="mb-3">
          <div class="text-xs font-bold text-slate-500 mb-1">Simulation distribution <span class="text-slate-500 normal-case font-normal">(engine / Auto mode)</span></div>
          <p class="text-xs text-slate-500 mb-1 leading-tight"><span class="font-semibold">Ambient level</span> is the % of the fleet doing benign traffic at once (<code>40</code> ≈ 40% of clients). Those active clients are split by relative <span class="font-semibold">weights</span> — a sim or site weighted <code>3</code> gets 3× the clients of one weighted <code>1</code>. By default every weight is 1 (even split). Turn on <span class="font-semibold">weight control</span> to steer the per-sim and per-site split.</p>
          <div class="flex flex-wrap items-center gap-4">
            <label class="text-xs text-slate-500 flex items-center gap-2">Ambient level % <span class="text-slate-500">(of fleet active)</span>
              <input data-cs-ambient="pct" type="number" min="0" max="100" value="${esc(pct)}"
                     class="w-16 bg-white border border-slate-300 rounded-md px-2 py-1 text-sm text-right">
            </label>
            <label class="text-xs text-slate-500 flex items-center gap-2">
              <input data-cs-ambient="control" type="checkbox" ${control ? 'checked' : ''} onchange="csAmbientControlToggle()">
              Control distribution by weight
            </label>
            <label class="text-xs text-slate-500 flex items-center gap-2">Tier priority <span class="text-slate-500">(T1 = PCI radio, T2 = USB dongle)</span>
              <select data-cs-ambient="tier" class="bg-white border border-slate-300 rounded-md px-2 py-1 text-sm">
                ${[['t1_first', 'T1 first, then T2'], ['t2_first', 'T2 first, then T1'],
                   ['t1_only', 'T1 only'], ['t2_only', 'T2 only']].map(([v, lbl]) =>
                     `<option value="${v}" ${tier === v ? 'selected' : ''}>${esc(lbl)}</option>`).join('')}
              </select>
            </label>
          </div>
          <p class="text-xs text-slate-500 mt-1 leading-tight"><span class="font-semibold">Tier priority</span> decides which radio a quota gets. T1 (PCI) clients are the more reliable ones, so by default quotas fill with T1 first and only reach for T2 dongles once the T1s run out — if the T1s cover every quota, no T2 is used for one. <span class="font-semibold">Every spare client still does background work</span>, T1 included; nothing sits idle. When a quota needs a T1 that is running background traffic, it is <span class="font-semibold">harvested into the quota</span> — displacing a T2 already in it if necessary. A quota that pins its own tier always wins over this setting. <code>T1/T2 only</code> makes unpinned quotas use that tier exclusively, underfilling rather than degrading.</p>
          ${simGrid}
          ${siteGrid}
        </div>`;
}

// Toggling weight control re-renders the card so the per-sim weight inputs
// appear/disappear. Sync current edits first so nothing is lost on re-render.
window.csAmbientControlToggle = function () {
    csSimQuotaSyncFromDom();
    csPoolSyncFromDom();
    csRenderSimQuotaEditor();
};

const CS_SSID_AUTH_TYPES = [['1x', '1X'], ['psk', 'PSK'], ['mpsk', 'MPSK'], ['open', 'Open']];

// A cell's auth type. Cells saved before `auth` existed encoded it in the SSID
// itself (ssid "1X" = 802.1X, anything else PSK).
function csCellAuth(c) {
    const a = String((c && c.auth) || '').toLowerCase();
    if (CS_SSID_AUTH_TYPES.some(([v]) => v === a)) return a;
    return String((c && c.ssid) || '').trim().toUpperCase() === '1X' ? '1x' : 'psk';
}

// 1X cell "Account location": where the cs engine JIT-provisions each client's
// 802.1X account via the hub broker (lm core dot1x_jit.py). '' = manual.
const CS_DOT1X_ACCOUNT_LOCATIONS = [
    ['', 'Manual (Simulation config)'],
    ['entra', 'Entra ID (Cloud NAC)'],
    ['ldap', 'LDAP (tenant OU)'],
    ['clearpass', 'ClearPass (local user)'],
];

// Switching auth swaps the 4th column (password ↔ 1X account location ↔ none
// for open) — re-render.
window.csPoolCellAuthChange = function () {
    csSimQuotaSyncFromDom(); csPoolSyncFromDom();
    csRenderSimQuotaEditor();
};

function csPoolConfigCardHtml() {
    const pc = window._csPoolCfg || {};
    const src = pc.site_source || 'pxmx';
    const rsims = pc.randomizable_sims || [];
    const matrix = pc.ssid_matrix || [];
    const placement = pc.ssid_placement || {};
    const randPool = pc.random_pool || {};
    // Client Offline is an end-of-cycle lifecycle sim, not an ambient traffic roll.
    const flags = (typeof CS_CONTROL_FLAGS !== 'undefined' ? CS_CONTROL_FLAGS : [])
        .filter(f => f !== 'client_offline');
    const esc = csEscape;  // shared escaper (escapes &<>"')
    const simChecks = flags.map(f =>
        `<label class="flex items-center gap-1 text-xs"><input type="checkbox" data-cs-rand="${esc(f)}" ${rsims.indexOf(f) >= 0 ? 'checked' : ''}> ${esc(f)}</label>`).join('');
    // SSID matrix = cell DEFINITIONS only: Site, SSID, Auth, then Password
    // (PSK/MPSK), the 1X account location (JIT 802.1X) or nothing (Open).
    const matrixRows = matrix.map((c, i) => {
        const auth = csCellAuth(c);
        const authOpts = CS_SSID_AUTH_TYPES.map(([v, lbl]) =>
            `<option value="${v}" ${auth === v ? 'selected' : ''}>${esc(lbl)}</option>`).join('');
        const fourth = auth === '1x'
            ? `<label class="text-xs text-slate-500" title="Where the engine just-in-time creates each client's 802.1X account (username = client username, random password kept in the vault, rotated every 30 days). Manual = use dot1x_password from the Simulation config.">Account location<select data-cs-cell-k="dot1x_account" class="w-full bg-white border border-slate-300 rounded-md px-2 py-1 text-sm mt-1">${CS_DOT1X_ACCOUNT_LOCATIONS.map(([v, lbl]) =>
                 `<option value="${v}" ${(c.dot1x_account || '') === v ? 'selected' : ''}>${esc(lbl)}</option>`).join('')}</select></label>`
            : auth === 'open'
            ? `<div class="text-xs text-slate-400 italic pb-2">No password (open)</div>`
            : `<label class="text-xs text-slate-500">${auth === 'mpsk' ? 'MPSK password' : 'PSK password'}<input data-cs-cell-k="ssidpw" value="${esc(c.ssidpw)}" class="w-full bg-white border border-slate-300 rounded-md px-2 py-1 text-sm mt-1"></label>`;
        return `<div class="grid grid-cols-2 sm:grid-cols-5 gap-2 items-end bg-white border border-slate-200 rounded-md p-2" data-cs-cell="${i}">
          <label class="text-xs text-slate-500">Site<select data-cs-cell-k="site" class="w-full bg-white border border-slate-300 rounded-md px-2 py-1 text-sm mt-1">${csLinkSiteOptions(c.site, '— site —')}</select></label>
          <label class="text-xs text-slate-500">SSID<input data-cs-cell-k="ssid" value="${esc(c.ssid)}" placeholder="e.g. PSK" class="w-full bg-white border border-slate-300 rounded-md px-2 py-1 text-sm mt-1"></label>
          <label class="text-xs text-slate-500">Auth<select data-cs-cell-k="auth" onchange="csPoolCellAuthChange()" class="w-full bg-white border border-slate-300 rounded-md px-2 py-1 text-sm mt-1">${authOpts}</select></label>
          ${fourth}
          <button onclick="csPoolCellDel(${i})" class="text-red-600 hover:text-red-800 text-xs font-bold py-1">Remove</button>
        </div>`;
    }).join('');
    // Weighted random rules: spread the SPARE (unaccounted) pool across SSID
    // cells. Each rule picks a cell + weight; weight 0 = none; All = soak the
    // balance. The cell name (MIA-PSK) carries its site.
    const cellNames = matrix.map(c => c.name || `${c.site}-${c.ssid}`).filter(Boolean);
    const cellOpts = (sel) => '<option value="">— SSID —</option>' +
        cellNames.map(nm => `<option value="${esc(nm)}" ${nm === sel ? 'selected' : ''}>${esc(nm)}</option>`).join('');
    const weights = pc.ssid_weights || [];
    const weightRows = weights.map((w, i) => {
        return `<div class="grid grid-cols-4 gap-2 items-end bg-white border border-slate-200 rounded-md p-2" data-cs-wt="${i}">
          <label class="text-xs text-slate-500">SSID<select data-cs-wt-k="ssid" class="w-full bg-white border border-slate-300 rounded-md px-2 py-1 text-sm mt-1">${cellOpts(w.ssid || w.cell || '')}</select></label>
          <label class="text-xs text-slate-500">Weight<input data-cs-wt-k="weight" type="number" min="0" value="${esc(w.weight != null ? w.weight : 1)}" class="w-full bg-white border border-slate-300 rounded-md px-2 py-1 text-sm mt-1"></label>
          <label class="flex items-center gap-1 text-xs text-slate-500 pb-2">All<input data-cs-wt-k="all" type="checkbox" ${w.all ? 'checked' : ''}> <span class="text-slate-500">balance</span></label>
          <button onclick="csPoolWeightDel(${i})" class="text-red-600 hover:text-red-800 text-xs font-bold py-1">Remove</button>
        </div>`;
    }).join('');
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
        <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
          <h3 class="text-sm font-bold text-slate-500">Pool &amp; SSID</h3>
          <div class="flex justify-end gap-2">
            <button onclick="csPoolCellAdd()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-1.5 rounded-full text-sm font-bold shadow-sm">+ Add SSID</button>
            <button onclick="csSavePoolConfig()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-1.5 rounded-full text-sm font-bold shadow-sm">Save Pool</button>
          </div>
        </div>
        <p class="text-xs text-slate-500 mb-2"><code>1X</code> auth uses <code>dot1x_eap</code> and <code>dot1x_password</code> from the Simulation config; PEAP falls back to the SSID Ssidpw when the Dot1x Password is empty. <code>Open</code> auth connects with no password (the SSID Incorrect Password sim is skipped on open SSIDs). Set a 1X cell's <span class="font-semibold">Account location</span> to have the engine create each assigned client's account in Entra ID, the tenant LDAP OU or ClearPass with a random vaulted password (see NAC → My Users).</p>
        <p class="text-xs text-slate-500 mb-3">The SSID matrix just <span class="font-semibold">defines</span> your SSIDs (site, SSID, auth, password — none for Open). <span class="font-semibold">Sim Quotas</span> attach an exact (accounted) count of clients to a cell for an alert. The <span class="font-semibold">weighted rules</span> below spread the rest of the pool (random, unaccounted) across a site's SSIDs by weight. Whether a PXMX server is site-bound (RF chamber) or assignable is set in <span class="font-semibold">Config → Sites</span>.</p>
        <div class="mb-3">
          <div class="text-xs font-bold text-slate-500 mb-1">Randomizable (ambient) sims</div>
          <div class="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-x-4 gap-y-1">${simChecks}</div>
        </div>
        ${csAmbientDistHtml()}
        <div class="mb-3">
          <div class="text-xs font-bold text-slate-500 mb-1">SSID matrix</div>
          <div class="space-y-2">${matrixRows || '<div class="text-xs text-slate-500 italic">No SSIDs. Click + Add SSID.</div>'}</div>
        </div>
        <div>
          <div class="flex items-center justify-between mb-1">
            <div class="text-xs font-bold text-slate-500">Weighted random distribution</div>
            <button onclick="csPoolWeightAdd()" class="text-primary-text hover:underline text-xs font-bold">+ Add rule</button>
          </div>
          <p class="text-xs text-slate-500 mb-1 leading-tight">Spreads the spare pool across a site's SSIDs. Weight 5 vs 1 = 5× the clients; weight 0 = none; <span class="font-semibold">All</span> = balance of the pool goes to that SSID.</p>
          <div class="space-y-2">${weightRows || '<div class="text-xs text-slate-500 italic">No weighted rules. Click + Add rule.</div>'}</div>
        </div>
      </div>`;
}

function csPoolSyncFromDom() {
    const pc = window._csPoolCfg || (window._csPoolCfg = {});
    const src = document.querySelector('[data-cs-pool="site_source"]');
    if (src) pc.site_source = src.value;
    pc.randomizable_sims = Array.from(document.querySelectorAll('[data-cs-rand]'))
        .filter(el => el.checked).map(el => el.getAttribute('data-cs-rand'));
    const prevCells = pc.ssid_matrix || [];
    const matrix = [];
    document.querySelectorAll('[data-cs-cell]').forEach(el => {
        const q = k => el.querySelector(`[data-cs-cell-k="${k}"]`);
        const get = k => { const i = q(k); return i ? String(i.value).trim() : ''; };
        const prev = prevCells[parseInt(el.getAttribute('data-cs-cell'), 10)] || {};
        const site = get('site'), ssid = get('ssid');
        if (!site && !ssid) return;
        const auth = get('auth') || csCellAuth(prev);
        // The hidden column keeps its last value so flipping auth back and
        // forth (including to Open) doesn't lose the PSK password or the 1X
        // account location.
        const ssidpw = q('ssidpw') ? get('ssidpw') : (prev.ssidpw || '');
        const dot1xAccount = q('dot1x_account') ? get('dot1x_account') : (prev.dot1x_account || '');
        matrix.push({ name: `${site}-${ssid}`, site, ssid, auth, ssidpw, dot1x_account: dot1xAccount, enabled: true });
    });
    pc.ssid_matrix = matrix;
    // Weighted random rules → {site, ssid(cell), weight, all}. The cell name
    // carries its site (derive it from the matrix). weight 0 = that cell takes
    // none; All = soak the balance. random_pool is derived on for any site with a
    // rule so its spare clients run ambient (randomizable) sims.
    const cellSite = {};
    matrix.forEach(c => { cellSite[c.name] = c.site; });
    const weights = [];
    const randPool = {};
    document.querySelectorAll('[data-cs-wt]').forEach(el => {
        const q = k => el.querySelector(`[data-cs-wt-k="${k}"]`);
        const cell = q('ssid') ? String(q('ssid').value).trim() : '';
        if (!cell) return;
        const site = cellSite[cell] || '';
        weights.push({
            site, ssid: cell,
            weight: parseFloat(q('weight') ? q('weight').value : '1') || 0,
            all: !!(q('all') && q('all').checked),
        });
        if (site) randPool[site] = true;
    });
    pc.ssid_weights = weights;
    pc.random_pool = randPool;
    pc.ssid_placement = {};   // deprecated — weighted rules replace hold-N/remainder
    // Ambient distribution: base %, control toggle, and (when control is on) the
    // per-sim weights. Weights are only collected for sims still checked as
    // randomizable so a de-selected sim doesn't leave a stale weight behind.
    const pctEl = document.querySelector('[data-cs-ambient="pct"]');
    if (pctEl) {
        let p = parseInt(pctEl.value, 10);
        if (isNaN(p)) p = 50;
        pc.ambient_pct = Math.max(0, Math.min(100, p));
    }
    const ctrlEl = document.querySelector('[data-cs-ambient="control"]');
    if (ctrlEl) pc.ambient_control = !!ctrlEl.checked;
    // Tier priority is independent of weight control — it applies in every mode.
    const tierEl = document.querySelector('[data-cs-ambient="tier"]');
    if (tierEl && ['t1_first', 't2_first', 't1_only', 't2_only'].indexOf(tierEl.value) >= 0) {
        pc.tier_priority = tierEl.value;
    }
    if (pc.ambient_control) {
        // Per-sim relative weights (default 1). Keep only non-default entries so a
        // config with an even split stays clean.
        const aw = {};
        (pc.randomizable_sims || []).forEach(s => {
            const el = document.querySelector(`[data-cs-ambient-w="${s}"]`);
            if (!el) return;
            let v = parseInt(el.value, 10);
            if (isNaN(v)) v = 1;
            v = Math.max(0, v);
            if (v !== 1) aw[s] = v;
        });
        pc.ambient_weights = aw;
        // Per-site relative load weights (default 1). Keep only non-default entries.
        const asw = {};
        document.querySelectorAll('[data-cs-ambient-site]').forEach(el => {
            const st = el.getAttribute('data-cs-ambient-site');
            let v = parseInt(el.value, 10);
            if (isNaN(v)) v = 1;
            v = Math.max(0, v);
            if (st && v !== 1) asw[st] = v;
        });
        pc.ambient_site_weights = asw;
    }
    return pc;
}

window.csPoolWeightAdd = function () {
    csSimQuotaSyncFromDom(); csPoolSyncFromDom();
    (window._csPoolCfg.ssid_weights = window._csPoolCfg.ssid_weights || [])
        .push({ site: '', ssid: '', weight: 1, all: false });
    csRenderSimQuotaEditor();
};

window.csPoolWeightDel = function (i) {
    csSimQuotaSyncFromDom(); csPoolSyncFromDom();
    (window._csPoolCfg.ssid_weights || []).splice(i, 1);
    csRenderSimQuotaEditor();
};

window.csPoolCellAdd = function () {
    csSimQuotaSyncFromDom(); csPoolSyncFromDom();
    (window._csPoolCfg.ssid_matrix = window._csPoolCfg.ssid_matrix || [])
        .push({ name: '', site: '', ssid: '', auth: 'psk', ssidpw: '', dot1x_account: '', weight: 1, enabled: true });
    csRenderSimQuotaEditor();
};
window.csPoolCellDel = function (i) {
    csSimQuotaSyncFromDom(); csPoolSyncFromDom();
    (window._csPoolCfg.ssid_matrix || []).splice(i, 1);
    csRenderSimQuotaEditor();
};
window.csSavePoolConfig = async function () {
    csPoolSyncFromDom();
    const pc = window._csPoolCfg || {};
    try {
        const cfg = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`) || {};
        const body = {
            site_mappings: (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {},
            monitored_checks: Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : [],
            hardware_checks: Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : [],
            sim_quotas: Array.isArray(cfg.sim_quotas) ? cfg.sim_quotas : [],
            ignore_global_quotas: !!cfg.ignore_global_quotas,
            site_source: pc.site_source || 'pxmx',
            randomizable_sims: pc.randomizable_sims || [],
            random_pool: pc.random_pool || {},
            ssid_matrix: pc.ssid_matrix || [],
            ssid_placement: pc.ssid_placement || {},
            ssid_weights: pc.ssid_weights || [],
            ambient_pct: (pc.ambient_pct != null ? pc.ambient_pct : 50),
            ambient_control: !!pc.ambient_control,
            ambient_weights: pc.ambient_control ? (pc.ambient_weights || {}) : {},
            ambient_site_weights: pc.ambient_control ? (pc.ambient_site_weights || {}) : {},
            tier_priority: pc.tier_priority || 't1_first',
        };
        await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        showToast('Pool & SSID config saved.', 'success');
    } catch (e) {
        showToast((e && e.message) || 'Save failed', 'error');
    }
};

// Read the working rows back from the DOM so Add/Remove/Suggest keep current
// edits without forcing a save first.
function csSimQuotaSyncFromDom() {
    const rows = [];
    document.querySelectorAll('[data-cs-sqrow]').forEach(el => {
        const g = (k) => el.querySelector(`[data-cs-sq="${k}"]`);
        // A presence row (Clients Associated) has no Type / Alert ID controls
        // (they're replaced by static labels) — nullish-guard so the sync
        // doesn't throw and preserves alert_type/alert_id defaults.
        const sim_id = g('sim_id').value;
        // Adaptive & Learning are alert-consumer modes — they only exist on a
        // tied (alert-bound) row. Read them first, then treat either as implying
        // "tied": this keeps the row tethered even if the Tied checkbox itself
        // reads stale/unchecked for a tick, so toggling Adaptive can never
        // silently untether the row into the "presence — no alert" state.
        const _adaptiveChecked = sim_id ? !!(g('adaptive') || {}).checked : false;
        const _learningChecked = sim_id ? !!(g('learning') || {}).checked : false;
        const tied = sim_id ? (!!(g('tied') || {}).checked || _adaptiveChecked || _learningChecked) : false;
        const adaptive = tied ? _adaptiveChecked : false;
        const learning = tied ? _learningChecked : false;
        const row = {
            alert_type: (g('alert_type') || {}).value || 'alert',
            // An untethered row (not tied) carries no alert_id.
            alert_id: tied ? ((g('alert_id') || {}).value || '').trim() : '',
            sim_id,
            site: g('site').value,
            tier: (g('tier') || {}).value || 'best',
            rehome: !!g('rehome').checked,
            enabled: !!g('enabled').checked,
            tied,
            adaptive,
            learning,
        };
        // Consumer-row knob inherit/override (only rendered for adaptive, non-
        // learning, knob-bearing rows — absent elsewhere, so default ON and an
        // empty override dict there, same as a row that never touched this).
        const inheritEl = g('inherit_learned_knobs');
        row.inherit_learned_knobs = inheritEl ? !!inheritEl.checked : true;
        const knobOverrides = {};
        el.querySelectorAll('[data-cs-sq-knob]').forEach(inp => {
            const v = (inp.value || '').trim();
            if (v !== '') knobOverrides[inp.getAttribute('data-cs-sq-knob')] = v;
        });
        row.knob_overrides = knobOverrides;
        // Consumer-row count inherit (Min/Max) — same absent-elsewhere default.
        const inheritCountEl = g('inherit_learned_count');
        row.inherit_learned_count = inheritCountEl ? !!inheritCountEl.checked : true;
        if (adaptive || learning) {
            // Adaptive/Learning rows use Min/Max; count is the floor the controller
            // ramps from. ONLY read min/max when the fields are actually rendered —
            // when the user just ticked the box they aren't yet, and reading absent
            // fields as 1/1 would make min==max so the row saves as NON-adaptive (the
            // "Adaptive unchecks on save" bug). Leave min/max for the toggle
            // handler's seed (min=count, max=count*2) when the fields are absent.
            const minEl = g('min'), maxEl = g('max');
            if (minEl && maxEl) {
                const mn = parseInt(minEl.value || '1', 10) || 1;
                const mx = parseInt(maxEl.value || String(mn), 10) || mn;
                row.min = mn;
                row.max = Math.max(mn, mx);
                row.count = mn;
            }
        } else {
            row.count = parseInt((g('count') || {}).value || '1', 10) || 1;
            // Fixed count: collapse any leftover min/max so adaptive_is_on is false
            // on reload (max==min → not adaptive). Without this a row toggled off
            // would re-load as Adaptive/Learning because the old max>min persisted.
            row.min = row.count;
            row.max = row.count;
        }
        rows.push(row);
    });
    csSimQuotaRows = rows;
    return rows;
}

// Simulation Sharing (Stacking) moved to Setup → Simulations → Sim Quotas
// (main.js) as a GLOBAL, all-tenant authoritative map — no longer edited here.

// Toggling a row's "Tied to alert/insight" flips whether the Type / Alert ID
// controls show; sync current edits first so nothing is lost on re-render.
window.csSimQuotaOnTiedChange = function (cb) {
    csSimQuotaSyncFromDom();
    const row = cb && cb.closest('[data-cs-sqrow]');
    if (row) {
        const idx = parseInt(row.getAttribute('data-cs-sqrow'), 10);
        if (csSimQuotaRows[idx]) csSimQuotaRows[idx].tied = !!cb.checked;
    }
    csRenderSimQuotaEditor();
};

// Toggling "Adaptive" (the production consumer) swaps Clients for Min/Max and
// is MUTUALLY EXCLUSIVE with Learning (the lab) — checking Adaptive unchecks
// Learning. The hub controller ramps between Min/Max to keep the alert firing,
// capped at Max. Sync first so nothing is lost.
window.csSimQuotaOnAdaptiveChange = function (cb) {
    csSimQuotaSyncFromDom();
    const row = cb && cb.closest('[data-cs-sqrow]');
    if (row) {
        const idx = parseInt(row.getAttribute('data-cs-sqrow'), 10);
        const r = csSimQuotaRows[idx];
        if (r) {
            r.adaptive = !!cb.checked;
            if (r.adaptive) {  // seed min/max so max > min (else it saves non-adaptive)
                r.learning = false;  // mutual exclusivity: Adaptive ⊕ Learning
                // Default Min to the learned operating point when the platform has
                // learned one for this alert; else the row's own count.
                if (r.min == null) r.min = _csLearnedOpForRow(r) || r.count || 1;
                if (r.max == null || r.max <= r.min) r.max = Math.max(r.min + 1, (r.count || 1) * 2);
            }
        }
    }
    csRenderSimQuotaEditor();
};

// Toggling "Learning" (the lab) swaps Clients for Min/Max and is MUTUALLY
// EXCLUSIVE with Adaptive — checking Learning unchecks Adaptive. The lab ramps
// up AND down to find the floor + tunes the sim's config knobs + publishes the
// learned count + knobs. Sync first so nothing is lost.
window.csSimQuotaOnLearningChange = function (cb) {
    csSimQuotaSyncFromDom();
    const row = cb && cb.closest('[data-cs-sqrow]');
    if (row) {
        const idx = parseInt(row.getAttribute('data-cs-sqrow'), 10);
        const r = csSimQuotaRows[idx];
        if (r) {
            r.learning = !!cb.checked;
            if (r.learning) {  // seed min/max so max > min (else it saves non-adaptive)
                r.adaptive = false;  // mutual exclusivity: Learning ⊕ Adaptive
                // Default Min to the learned operating point when the platform has
                // learned one for this alert; else the row's own count.
                if (r.min == null) r.min = _csLearnedOpForRow(r) || r.count || 1;
                if (r.max == null || r.max <= r.min) r.max = Math.max(r.min + 1, (r.count || 1) * 2);
            }
        }
    }
    csRenderSimQuotaEditor();
};

// Toggling "Inherit learned values" (consumer-row knob floor). Sync first so
// the OTHER rows' in-progress edits aren't lost by the re-render.
window.csSimQuotaOnInheritKnobsChange = function (cb) {
    csSimQuotaSyncFromDom();
    const row = cb && cb.closest('[data-cs-sqrow]');
    if (row) {
        const idx = parseInt(row.getAttribute('data-cs-sqrow'), 10);
        const r = csSimQuotaRows[idx];
        if (r) r.inherit_learned_knobs = !!cb.checked;
    }
    csRenderSimQuotaEditor();
};

// Toggling "Inherit learned values" (consumer-row count Min/Max). Sync first
// so the OTHER rows' in-progress edits aren't lost by the re-render.
window.csSimQuotaOnInheritCountChange = function (cb) {
    csSimQuotaSyncFromDom();
    const row = cb && cb.closest('[data-cs-sqrow]');
    if (row) {
        const idx = parseInt(row.getAttribute('data-cs-sqrow'), 10);
        const r = csSimQuotaRows[idx];
        if (r) r.inherit_learned_count = !!cb.checked;
    }
    csRenderSimQuotaEditor();
};

window.csSimQuotaAdd = function (preset) {
    csSimQuotaSyncFromDom();
    const p = preset || {};
    csSimQuotaRows.push({
        alert_type: p.alert_type || 'alert',
        alert_id: p.alert_id || '',
        sim_id: p.sim_id || '',
        count: p.count != null ? p.count : 10,
        site: p.site || '',
        tier: p.tier || 'best',
        multi_capable: p.multi_capable != null ? !!p.multi_capable : false,
        rehome: p.rehome != null ? !!p.rehome : false,
        enabled: p.enabled != null ? !!p.enabled : false,
        tied: p.tied != null ? !!p.tied : true,
        adaptive: p.adaptive != null ? !!p.adaptive : false,
        learning: p.learning != null ? !!p.learning : false,
    });
    csRenderSimQuotaEditor();
};

// Repopulate the Alert / Insight ID dropdown when the row's Type flips between
// alert and insight (the monitored-check list is type-scoped). Preserves the
// current selection if it's still valid for the new type.
window.csSimQuotaOnTypeChange = function (typeSel) {
    const row = typeSel.closest('[data-cs-sqrow]');
    if (!row) return;
    const idSel = row.querySelector('[data-cs-sq="alert_id"]');
    if (!idSel) return;
    const cur = idSel.value;
    idSel.innerHTML = csSimQuotaAlertIdOptions(typeSel.value, cur);
};

// Toggling the Simulation dropdown between a real sim and "(Clients
// Associated)" (presence) flips the row's Type / Alert ID visibility and
// forces multi-capable for presence. Re-renders the editor (current edits are
// synced from the DOM first so nothing is lost).
window.csSimQuotaOnSimChange = function (simSel) {
    csSimQuotaSyncFromDom();
    csRenderSimQuotaEditor();
};

window.csSimQuotaAddSuggested = function (alertId, simId) {
    csSimQuotaAdd({ alert_id: alertId, sim_id: simId, count: 10 });
};

window.csSimQuotaDel = function (i) {
    csSimQuotaSyncFromDom();
    csSimQuotaRows.splice(i, 1);
    csRenderSimQuotaEditor();
};

// Toggle whether this tenant IGNORES the platform-wide Sim Quota defaults.
// Persists ignore_global_quotas on central-sites-config (preserving the other
// fields + current row edits) and re-renders so the button + engine reflect it.
window.csToggleIgnoreGlobalQuotas = async function () {
    const next = !window._csIgnoreGlobalQuotas;
    try {
        // Send ONLY the toggle boolean. The server MERGES this into the existing
        // central_sites_config, so the tenant's sim_quotas (and every other
        // field — site_mappings, monitored_checks, hardware_checks) are preserved
        // untouched. Enabling global defaults then ADDS the platform defaults on
        // top via the effective-quota merge (_effective_sim_quotas unions global
        // defaults with the tenant's own rows — the tenant's rows still apply for
        // alerts it has declared; global fills the rest). Never re-send the
        // editor's sim_quotas here: a load race (empty rows) previously REPLACED
        // the stored table with [] on this toggle, stripping the tenant's
        // settings. Use Save Quotas to edit rows; this toggle only flips the flag.
        const r = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`,
            { method: 'POST', body: JSON.stringify({ ignore_global_quotas: next }) });
        window._csIgnoreGlobalQuotas = next;
        // Anti-blast backstop: even a boolean-only save re-validates the merged
        // sim_quotas, so a stale simulation.conf could still drop them — the
        // server guard refuses that wipe and returns the preserved rows. Re-adopt
        // them so the editor doesn't desync to empty.
        if (r && r.sim_quotas_wipe_blocked && Array.isArray(r.sim_quotas) && r.sim_quotas.length) {
            csSimQuotaRows = r.sim_quotas.map(csSimQuotaRowFromServer);
            csRenderSimQuotaEditor();
            showToast('⚠️ Quota wipe blocked — existing sim quotas preserved '
                + '(stale simulation.conf). Toggle applied; quotas kept.', 'error');
        } else {
            csRenderSimQuotaEditor();
            showToast(next ? 'Now ignoring global quota defaults.' : 'Now using global quota defaults.', 'success');
        }
    } catch (e) {
        showToast((e && e.message) || 'Save failed', 'error');
    }
};

window.csSimQuotaSave = async function () {
    const rows = csSimQuotaSyncFromDom();
    // Source-aware split-save (Phase 4): each row's alert_id carries a Central:/
    // Mist: prefix; dispatch the row to its source's config. Rows with no prefix
    // (presence / untethered) default to Central. Each POST preserves that
    // config's site_mappings / monitored_checks / hardware_checks.
    const centralRows = rows.filter(r => _csQuotaSource(r.alert_id) === 'central');
    const mistRows = rows.filter(r => _csQuotaSource(r.alert_id) === 'mist');
    const allErrs = [];
    const cleanRows = [];
    let wipeBlocked = false;
    try {
        // Consult the stored config even when the editor holds no rows for this
        // source: dropping a source's LAST row must still POST, or the deletion
        // is never sent and the row reappears on the next load.
        const cfg = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`) || {};
        const centralStored = Array.isArray(cfg.sim_quotas) ? cfg.sim_quotas.length : 0;
        if (centralRows.length || centralStored) {
            const body = {
                site_mappings: (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {},
                monitored_checks: Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : [],
                hardware_checks: Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : [],
                sim_quotas: centralRows,
                ignore_global_quotas: !!cfg.ignore_global_quotas,
            };
            // Emptying a source's rows in the editor is a deliberate operator
            // edit, not the stale-simulation.conf blast guard_sim_quota_wipe
            // defends against — opt past the guard so the removal persists.
            if (!centralRows.length) body.force_sim_quotas_clear = true;
            const r = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
            cleanRows.push(...(Array.isArray(r && r.sim_quotas) ? r.sim_quotas : centralRows));
            allErrs.push(...(Array.isArray(r && r.sim_quota_errors) ? r.sim_quota_errors : []));
            if (r && r.sim_quotas_wipe_blocked) wipeBlocked = true;
        }
        const mcfg = await csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`) || {};
        const mistStored = Array.isArray(mcfg.sim_quotas) ? mcfg.sim_quotas.length : 0;
        if (mistRows.length || mistStored) {
            const body = {
                site_mappings: (mcfg.site_mappings && typeof mcfg.site_mappings === 'object') ? mcfg.site_mappings : {},
                monitored_checks: Array.isArray(mcfg.monitored_checks) ? mcfg.monitored_checks : [],
                hardware_checks: Array.isArray(mcfg.hardware_checks) ? mcfg.hardware_checks : [],
                sim_quotas: mistRows,
            };
            if (!mistRows.length) body.force_sim_quotas_clear = true;
            const r = await csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
            cleanRows.push(...(Array.isArray(r && r.sim_quotas) ? r.sim_quotas : mistRows));
            allErrs.push(...(Array.isArray(r && r.sim_quota_errors) ? r.sim_quota_errors : []));
            if (r && r.sim_quotas_wipe_blocked) wipeBlocked = true;
        }
        // Server re-validates + dedups; adopt its cleaned rows so the UI matches.
        csSimQuotaRows = cleanRows.map(csSimQuotaRowFromServer);
        csRenderSimQuotaEditor();
        if (wipeBlocked) {
            // Anti-blast safeguard fired: the server refused to wipe the existing
            // quotas (a stale simulation.conf would have dropped them all) and
            // returned the preserved rows, which we re-adopted above. Surface it
            // so the operator knows the save didn't clear their quotas and can
            // fix the drifted sim catalog (Setup → Simulations) if intended.
            showToast('⚠️ Quota wipe blocked — existing sim quotas preserved '
                + '(likely a stale simulation.conf). Re-checking sims in Setup may be needed.', 'error');
        } else if (allErrs.length) showToast(`Saved with ${allErrs.length} issue(s): ${allErrs.join('; ')}`, 'error');
        else showToast('Sim quotas saved.', 'success');
    } catch (e) {
        console.error('csSimQuotaSave: save failed', e);
        showToast(e.message, 'error');
    }
};

// Reset & Reshuffle: clear the engine ledger + engine-set overrides on every
// bound spoke and reconcile fresh — flushes stale assignments (a client stuck in
// two quotas, an ignored host lingering) after config/engine changes.
window.csResetSimQuota = async function () {
    if (typeof confirm === 'function' &&
        !confirm('Clear ALL engine assignments and re-shuffle every client from scratch?')) return;
    try {
        const r = await csFetch(`/${csTenant()}/sim-quota-reset?tenant_id=${csTenant()}`, { method: 'POST' });
        if (typeof showToast === 'function') showToast(`Reset ${(r && r.reset_spokes) || 0} spoke(s) — reshuffling…`, 'success');
        setTimeout(csRenderSimQuotaState, 2000);
    } catch (e) {
        console.error('csResetSimQuota: reset failed', e);
        if (typeof showToast === 'function') showToast('Reset failed: ' + (e.message || e), 'error');
    }
};

// seconds → compact "Xs" / "Ym" / "Zh Ym" (known-good time_to_stable_s human
// formatter). csFmtDuration renders mm:ss under an hour, which reads oddly for a
// "stable in" phrase, so we use this word form here.
function csDurShort(s) {
    s = Math.max(0, Math.round(Number(s) || 0));
    if (s < 60) return `${s}s`;
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
    if (h > 0) return m > 0 ? `${h}h ${m}m` : `${h}h`;
    return `${m}m`;
}

// Reset to known-good: restore the engine to the last recorded stable operating
// point (client count + config knobs that reliably fired the alert). The backend
// holds that point for hold_seconds, then resumes adaptive learning. alertKey
// omitted / empty → reset ALL alerts with a known-good point. Best-effort:
// surfaces no_known_good / no_match statuses as informative toasts.
window.csResetToKnownGood = async function (alertKey) {
    const ak = alertKey || '';
    const scope = ak ? 'this alert' : 'ALL alerts';
    if (typeof confirm === 'function' &&
        !confirm(`Reset ${scope} to the known-good operating point? The engine holds it for ~1h, then resumes learning.`)) return;
    try {
        const body = JSON.stringify(ak ? { alert_key: ak } : {});
        const r = await csFetch(`/${csTenant()}/sim-quota/reset-to-known-good`, { method: 'POST', body }) || {};
        const status = r.status || '';
        if (status === 'no_known_good') {
            if (typeof showToast === 'function') showToast('No known-good operating point recorded yet.', 'info');
            return;
        }
        if (status === 'no_match') {
            if (typeof showToast === 'function') showToast('No known-good point matches that alert.', 'info');
            return;
        }
        const n = Array.isArray(r.restored_alerts) ? r.restored_alerts.length : 0;
        const hold = r.hold_seconds ? csDurShort(r.hold_seconds) : '1h';
        const label = n ? `Reset ${n} alert${n === 1 ? '' : 's'} to known-good` : 'Reset to known-good';
        if (typeof showToast === 'function') showToast(`${label} — holding ${hold} then resuming learning`, 'success');
        setTimeout(csRenderSimQuotaState, 1500);
    } catch (e) {
        console.error('csResetToKnownGood: reset failed', e);
        if (typeof showToast === 'function') showToast('Reset to known-good failed: ' + (e.message || e), 'error');
    }
};

// ── Engine State: live SimQuotaEngine ledger (Config → Engine State) ────────
// Read-only view of which clients the engine currently has assigned to each
// effective quota, the target vs. assigned count, and the multi_capable /
// rehome flags. Manual-refresh under Config (shares the Config primary's
// no-auto-refresh). Mirrored in both sim-views.js copies (hub + spoke).
async function csRenderSimQuotaState() {
    csSetToolbar('');
    try {
        const st = await csFetch(`/${csTenant()}/sim-quota-state?tenant_id=${csTenant()}`) || {};
        if (st.warning) {
            csSet(`<div class="hpe-card p-5 shadow-sm"><p class="text-xs text-slate-500">${csEscape(st.warning)}</p></div>`);
            return;
        }
        // Known-good operating points, keyed by alert_key = "{alert_type}:{alert_id}".
        // Best-effort — empty object if the backend lacks the route (spoke-local
        // copy) or the fetch fails, so the view degrades gracefully.
        const _kg = await csFetch(`/${csTenant()}/sim-quota/known-good`).catch(() => null);
        const knownGood = (_kg && _kg.known_good && typeof _kg.known_good === 'object') ? _kg.known_good : {};
        const kgCount = Object.keys(knownGood).length;
        const eff = Array.isArray(st.effective) ? st.effective : [];
        const ledger = (st.ledger && typeof st.ledger === 'object') ? st.ledger : {};
        // Mirrors the engine's _quota_key / sim_quota.quota_dedup_key: a
        // presence quota (sim_id empty — "Clients Associated") is keyed by site
        // alone (presence::MIA), not alert_type:alert_id:site, so it joins the
        // ledger's presence entry instead of a phantom alert row.
        // Mirror the engine's _quota_key EXACTLY, including the UNTETHERED sim
        // case (sim set, no alert → sim:<sim>:<site>). Missing that made every
        // untethered sim quota key to alert::<site>, so its row showed 0/N and
        // its real ledger entry landed in "RELEASING" as a phantom.
        const keyOf = (q) => !q.sim_id
            ? `presence::${q.site || ''}`
            : (!q.alert_id
                ? `sim:${q.sim_id}:${q.site || ''}`
                : `${q.alert_type || 'alert'}:${q.alert_id || ''}:${q.site || ''}`);
        // Join alert/insight IDs to their friendly names via the monitored_checks
        // slice the spoke returns alongside the ledger (a quota row stores only
        // the bare id). Falls back to the id when no monitored check matches.
        const mc = Array.isArray(st.monitored_checks) ? st.monitored_checks : [];
        const nameOf = (type, id) => {
            const t = type || 'alert', i = String(id || '');
            const hit = mc.find(c => c && String(c.id) === i && (c.type || 'alert') === t);
            return hit && hit.name ? hit.name : '';
        };
        // Live per-check firing status from the spoke's Central poller, reused
        // from the sim-quota-state payload (NO extra API query). This is the
        // SAME {site: {check_id: {status, message}}} the dashboard Checks table
        // renders — so the indicator here is identical to the dashboard check:
        // csAlertBadge(status). INVERTED semantics: status "ok" == the expected
        // error IS present == the alert/insight IS firing (green OK); "error"
        // == the sim stopped producing it (red FAILED). Empty when Central isn't
        // configured / no poll has run, or for presence / untethered rows.
        const checkStatus = (st.check_status && typeof st.check_status === 'object') ? st.check_status : {};
        const firingOf = (q) => {
            if (!q.alert_id) return '';  // presence / untethered — no alert to fire
            const siteMap = checkStatus[q.site || ''] || {};
            // Compare BARE + case-insensitively: check_status is keyed by the
            // bare check name, but a quota's alert_id may carry the Central:/Mist:
            // picker prefix — matching raw would miss and read a firing check as
            // "not firing" (mirrors the hub _alert_firing bare compare).
            const _bare = v => String(v || '').trim().replace(/^(central|mist):/i, '').trim().toLowerCase();
            const _want = _bare(q.alert_id);
            let info = siteMap[q.alert_id];
            if (info == null) {
                const _k = Object.keys(siteMap).find(c => _bare(c) === _want);
                info = _k != null ? siteMap[_k] : null;
            }
            if (info == null) return '';
            const s = (typeof info === 'object' ? info.status : info) || '';
            return s ? csAlertBadge(s) : '';
        };
        const chips = (hosts) => (hosts || []).map(h =>
            `<span class="inline-block bg-slate-100 text-slate-700 rounded px-1.5 py-0.5 mr-1 mb-1 font-mono text-xs">${csEscape(h)}</span>`).join('');
        // Per-quota candidate diagnostics (engine _quota_diag, keyed by _quota_key)
        // so an underfilled row explains WHY: how many pool clients are free-and-
        // eligible vs blocked, and by what. Keyed the same as keyOf(q).
        const diagByKey = {};
        (Array.isArray(st.diagnostics) ? st.diagnostics : []).forEach(d => {
            if (d && d.key) diagByKey[d.key] = d;
        });
        const REASON_LBL = {
            packed_other_quota: 'already serving another quota',
            exclusive_bucket_default: 'running an exclusive bucket-default sim',
            exclusive_monopolized: 'monopolized by an exclusive sim',
            human_pin: 'human-pinned',
            off_site_pinned: 'pinned to another site (server not tenant-pool)',
            site_claimed_this_sweep: 'claimed by another site this sweep',
            ssid_claimed_other_cell: 'claimed by another SSID cell',
        };
        const diagLine = (q, k) => {
            const d = diagByKey[k];
            if (!d) return '';
            const target = q.count != null ? q.count : 0;
            const blocked = (d.blocked && typeof d.blocked === 'object') ? d.blocked : {};
            const bparts = Object.keys(blocked).sort((a, b) => blocked[b] - blocked[a])
                .map(r => `${blocked[r]} ${REASON_LBL[r] || r}`);
            if (d.assigned >= target && !bparts.length) return '';
            const bits = [`<b>${d.eligible_free || 0}</b> free-eligible`];
            if (bparts.length) bits.push(`blocked: ${csEscape(bparts.join(', '))}`);
            if (d.not_harvestable) bits.push(`${d.not_harvestable} offline`);
            return `<div class="mt-1 text-xs text-amber-700/90">🔎 why: ${bits.join(' · ')}</div>`;
        };
        // Compact "Known-good" line for a quota row that has a recorded stable
        // operating point (matched by alert_key = "{alert_type}:{alert_id}"), plus
        // a per-row "Reset to known-good" button. Empty string when the row has no
        // alert (presence/untethered) or no recorded point.
        const kgLine = (q) => {
            if (!q.alert_id) return '';
            const ak = `${q.alert_type || 'alert'}:${q.alert_id}`;
            const g = knownGood[ak];
            if (!g) return '';
            const knobs = (g.knobs && typeof g.knobs === 'object') ? g.knobs : {};
            const knobStr = Object.keys(knobs).length
                ? Object.entries(knobs).map(([kk, vv]) => `${csEscape(kk)} ${csEscape(String(vv))}`).join(', ')
                : 'no knob changes';
            const n = (g.count != null) ? g.count : '—';
            const stable = csDurShort(g.time_to_stable_s);
            const at = g.achieved_at != null ? csLastSeen(g.achieved_at) : '';
            return `<div class="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-emerald-700"${at ? ` title="Achieved ${csEscape(at)}"` : ''}>
                <span class="font-semibold">✅ known-good:</span>
                <span>${csEscape(String(n))} clients · stable in ${csEscape(stable)} · knobs: ${knobStr}</span>
                <button onclick="csResetToKnownGood(${csEscape(JSON.stringify(ak))})" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-2 py-0.5 rounded-full text-xs font-bold">Reset to known-good</button>
            </div>`;
        };
        const rows = eff.map(q => {
            const k = keyOf(q);
            const e = ledger[k] || {};
            const clients = Array.isArray(e.clients) ? e.clients : [];
            const target = q.count != null ? q.count : 0;
            const _as = (st.adaptive_state || {})[`${q.alert_type || 'alert'}:${q.alert_id || ''}:${q.site || ''}`];
            // Adaptive controller indicator (design §9): 🔄 Learning / ✅ Stable ·
            // floor N / ⚠️ At max / ⚠️ Underfilled. "min" = the learned floor, "max"
            // = the controller's ramp target. A quota BETWEEN floor and target is
            // filling by design — NOT a warning. ⚠️ Underfilled fires ONLY when the
            // engine can't reach the minimum (assigned < floor); ⚠️ At max ONLY
            // when the engine actually filled to the target (assigned >= target)
            // and the controller is parked at its ceiling (mode at_max) yet the
            // alert still isn't firing. The count is amber only below the floor.
            const _fl = _as ? _as.floor : null;
            const _belowFloor = (_fl != null && _fl > 0) && clients.length < _fl;
            let fill = (clients.length >= target || !_belowFloor)
                ? `<span class="text-primary-text font-semibold">${clients.length}/${target}</span>`
                : `<span class="text-amber-600 font-semibold">${clients.length}/${target}</span>`;
            if (_as) {
                const _m = _as.mode || 'learning';
                const _op = _as.learned_op != null ? _as.learned_op : null;
                const _atMaxCount = target > 0 && clients.length >= target;
                fill += ' ' + (_belowFloor
                    ? `<span class="text-xs font-semibold text-amber-700 bg-amber-50 border border-amber-200 px-1.5 py-0.5 rounded-full" title="Underfilled ${clients.length}/${target} — below the learned floor ${_fl}. The engine can't fill to the floor from the online pool, so the alert may not fire reliably.">⚠️ Underfilled</span>`
                    : (_atMaxCount && _m === 'at_max')
                    ? `<span class="text-xs font-semibold text-amber-700 bg-amber-50 border border-amber-200 px-1.5 py-0.5 rounded-full" title="At max, alert not firing">⚠️ At max</span>`
                    : _m === 'stable'
                    ? `<span class="text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 px-1.5 py-0.5 rounded-full" title="Learned the firing floor; holding at floor + 20% (the operating point the admin approves and production sites maintain).">✅ Learned ${_fl != null ? _fl : '—'}${_op != null ? ' · +20% → ' + _op + ' per design' : ''}</span>`
                    : `<span class="text-xs font-semibold text-slate-600 bg-slate-100 border border-slate-200 px-1.5 py-0.5 rounded-full" title="Probing down to find/confirm the minimum count that fires the alert.">🔄 Learning</span>`);
            }
            const fname = nameOf(q.alert_type, q.alert_id);
            const isPresence = !q.sim_id;
            // A sim quota with no alert/insight is untethered — shown as Presence
            // (it just keeps N clients on the sim, no alert trigger).
            const untethered = !isPresence && !q.alert_id;
            const idCell = isPresence
                ? `<span class="text-slate-700 italic">Clients Associated</span>`
                : untethered
                    ? `<span class="italic text-slate-500">— none —</span>`
                    : (fname
                        ? `<span class="text-slate-700">${csEscape(fname)}</span> <span class="font-mono text-slate-500 text-xs">${csEscape(q.alert_id || '')}</span>`
                        : `<span class="font-mono">${csEscape(q.alert_id || '')}</span>`);
            const typeCell = (isPresence || untethered) ? 'presence' : (q.alert_type || 'alert');
            const simCell = isPresence
                ? `<span class="italic text-slate-500">— none —</span>`
                : `<span class="font-mono">${csEscape(q.sim_id || '')}</span>`;
            // Two rows per quota: the data row, then the clients wrapped full-width
            // underneath (the chips can be long, so they get their own line).
            return `<tr class="border-t border-slate-100">
              <td class="px-2 pt-1.5 pb-0.5 text-xs capitalize">${csEscape(typeCell)}</td>
              <td class="px-2 pt-1.5 pb-0.5 text-xs">${idCell}</td>
              <td class="px-2 pt-1.5 pb-0.5 text-xs text-center">${firingOf(q) || '<span class="text-slate-500">—</span>'}</td>
              <td class="px-2 pt-1.5 pb-0.5 text-xs">${simCell}</td>
              <td class="px-2 pt-1.5 pb-0.5 text-xs">${csEscape(q.site || '<all>')}</td>
              <td class="px-2 pt-1.5 pb-0.5 text-xs text-center">${fill}</td>
              <td class="px-2 pt-1.5 pb-0.5 text-xs text-center" title="Shareable (stacks onto other sims) — set globally in Setup → Simulations Sharing">${(diagByKey[k] ? diagByKey[k].multi : q.multi_capable) ? '✓' : '—'}</td>
              <td class="px-2 pt-1.5 pb-0.5 text-xs text-center">${q.rehome ? '✓' : '—'}</td>
            </tr>
            <tr>
              <td class="px-2 pt-0 pb-2 text-xs align-top" colspan="8">
                <span class="text-xs text-slate-500 mr-1.5">Clients</span>${chips(clients) || '<span class="text-slate-500 italic">none</span>'}
                ${kgLine(q)}${diagLine(q, k)}
              </td>
            </tr>`;
        }).join('');
        // Ledger entries no longer in the effective set (quota removed but
        // clients not yet released) — surfaced so they're not invisible.
        const effKeys = new Set(eff.map(keyOf));
        const orphans = Object.entries(ledger).filter(([k]) => !effKeys.has(k));
        const orphanHtml = orphans.length ? `
            <div class="mt-4">
              <p class="text-xs font-bold text-slate-500 mb-2">Releasing (no longer effective)</p>
              ${orphans.map(([k, e]) => {
                  const parts = k.split(':');
                  const on = nameOf(parts[0], parts[1]);
                  const lbl = on ? `${csEscape(on)} <span class="font-mono text-slate-500">(${csEscape(k)})</span>` : `<span class="font-mono">${csEscape(k)}</span>`;
                  return `<p class="text-xs text-slate-500 mb-1">${lbl} → ${chips(e.clients)}</p>`;
              }).join('')}
            </div>` : '';
        // Warnings: adaptive quotas pinned at max + still not firing, and SSID
        // placement cells that couldn't reach their floor (pool too small).
        const _warns = [];
        Object.entries((st.adaptive_state || {})).forEach(([k, v]) => {
            if (!v) return;
            const _lk = ledger[k] || {};
            const assigned = Array.isArray(_lk.clients) ? _lk.clients.length : 0;
            const tgt = (v.target != null) ? v.target : 0;
            const fl = (v.floor != null) ? v.floor : null;
            const atMaxCount = tgt > 0 && assigned >= tgt;
            // ⚠️ Underfilled ONLY when below the learned minimum (floor) — a quota
            // BETWEEN floor and target is filling by design, NOT a warning. ⚠️ At
            // max ONLY when the engine filled to the target (assigned >= target)
            // and the controller is parked at its ceiling (mode at_max) yet still
            // not firing.
            if (fl != null && fl > 0 && assigned < fl) {
                _warns.push(`Adaptive quota <span class="font-mono">${csEscape(k)}</span> is underfilled (${assigned}/${tgt}) — below the learned minimum (floor ${csEscape(String(fl))}); the engine can't reach the minimum from the online pool, so the alert may not fire.`);
            } else if (atMaxCount && v.mode === 'at_max') {
                _warns.push(`Adaptive quota <span class="font-mono">${csEscape(k)}</span> is at max (${csEscape(String(tgt))}) and still not firing.`);
            }
        });
        (Array.isArray(st.placement_warnings) ? st.placement_warnings : []).forEach(w => {
            _warns.push(`SSID <span class="font-mono">${csEscape(w.cell || '')}</span> under min (${csEscape(String(w.have))}/${csEscape(String(w.want))}) — not enough online clients at ${csEscape(w.site || '')}.`);
        });
        (Array.isArray(st.stale_push) ? st.stale_push : []).forEach(s => {
            if (s.missing) {
                _warns.push(`Quota <span class="font-mono">${csEscape(s.key || '')}</span> is <b>missing from the spoke</b> (hub target ${csEscape(String(s.hub_count))}) — the engine never tries to fill it, so it reads 0 with no eligibility explanation. The effective-quota push hasn't landed; Reset &amp; Reshuffle (or the next adaptive push) re-pushes it.`);
            } else {
                _warns.push(`Quota <span class="font-mono">${csEscape(s.key || '')}</span> tenant count (${csEscape(String(s.spoke_count))}) lags hub target (${csEscape(String(s.hub_count))}) — a cs spoke is offline or hasn't adopted its apportioned share of the latest push. The self-heal re-pushes every 45s (Reset &amp; Reshuffle forces it).`);
            }
        });
        const warnBanner = _warns.length
            ? `<div class="bg-amber-50 border border-amber-200 rounded-md p-3 mb-3 text-xs text-amber-800">
                 <div class="font-bold mb-1">⚠️ ${_warns.length} warning${_warns.length === 1 ? '' : 's'}</div>
                 ${_warns.map(w => `<div>• ${w}</div>`).join('')}
               </div>` : '';
        // Adaptive Controllers panel (design §9) — prominent per-quota learning
        // state so it's discoverable even before you look at the row badge.
        const _adEntries = Object.entries(st.adaptive_state || {});
        const _adRow = ([k, v]) => {
            const p = String(k).split(':');  // alert_type:alert_id:site
            const label = `${p[1] || '(sim)'} @ ${p[2] || 'all sites'}`;
            const m = (v && v.mode) || 'learning';
            const tgt = (v && v.target != null) ? v.target : 0;
            const isLab = !!(v && v.learning);
            const phase = (v && v.phase) || '';
            const labTag = isLab
                ? `<span class="text-violet-700" title="Learning lab: runs the full thermostat (ratchets down to find the floor) and records a publishable learned value. Phase: ${csEscape(phase)}">🧪 Lab${phase ? `·${csEscape(phase)}` : ''}</span>`
                : `<span class="text-slate-500" title="Consumer: up-only — seeds/lifts from the learned value, never down-ratchets.">📥 Consumer</span>`;
            // Join the live ledger to show the ACTUAL runner count, not just the
            // controller's target. "At max" means the controller's target hit the
            // configured ceiling — but if the engine only filled 4 of 15 (pool too
            // small / clients claimed by exclusive sims), "at max" is misleading:
            // the alert isn't firing because the engine can't fill, not because max
            // runners are running and still not firing. Surface that honestly.
            const _lk = ledger[k] || {};
            const assigned = Array.isArray(_lk.clients) ? _lk.clients.length : 0;
            const fl = (v && v.floor != null) ? v.floor : null;
            const atMaxCount = tgt > 0 && assigned >= tgt;
            // ⚠️ Underfilled ONLY below the learned minimum (floor); between floor
            // and target is filling by design (no warning); ⚠️ At max ONLY when
            // filled to target AND the controller is parked at its ceiling.
            const underfilled = (fl != null && fl > 0) && assigned < fl;
            const badge = underfilled
                ? `<span class="text-amber-700">⚠️ Underfilled ${assigned}/${tgt}</span>`
                : ((atMaxCount && m === 'at_max')
                    ? '<span class="text-amber-700">⚠️ At max</span>'
                    : m === 'stable' ? '<span class="text-emerald-700">✅ Stable</span>'
                    : '<span class="text-slate-600">🔄 Learning</span>');
            return `<div class="flex flex-wrap items-center gap-3 text-xs py-0.5">
              <span class="w-96 max-w-full font-mono text-slate-600 truncate" title="${csEscape(label)}">${csEscape(label)}</span>
              <span class="font-semibold">${badge}</span>
              ${labTag}
              ${(v && v.floor != null) ? `<span class="text-slate-500">floor ${csEscape(String(v.floor))}</span>` : ''}
              ${(v && v.learned_op != null) ? `<span class="text-slate-500">learned ${csEscape(String(v.learned_op))}</span>` : ''}
              <span class="text-slate-500">target ${csEscape(String((v && v.target != null) ? v.target : '—'))}</span>
            </div>`;
        };
        const adaptivePanel = `<div class="hpe-card rounded-lg p-5 shadow-sm">
            <h3 class="text-sm font-bold text-slate-500 mb-2">Adaptive Controllers</h3>
            ${_adEntries.length
              ? `<p class="text-xs text-slate-500 mb-2">Each adaptive quota ramps its runner count to keep its alert firing, then settles at the learned floor + 20%. 🧪 Lab rows run the full thermostat and record a publishable learned value; 📥 Consumer rows seed/lift from it (up-only, never down-ratchet). 🔄 learning · ✅ stable · ⚠️ at max / underfilled.</p>
                 <div class="space-y-0.5">${_adEntries.map(_adRow).join('')}</div>`
              : `<p class="text-xs text-slate-500 italic">No adaptive quotas yet. In <span class="font-semibold">Config → Engine</span>, tie a quota to an alert/insight and check <span class="font-semibold">Adaptive (keep firing)</span> — its Clients field becomes Min/Max and the learning state shows here.</p>`}
          </div>`;
        // Cheap pool count (no accounting): total harvestable clients, tenant-pool
        // assignable, and per physical site — so you can see the pool size at a glance.
        const _pool = st.pool || {};
        const _bysite = Object.entries(_pool.by_site || {})
            .map(([s, n]) => `${csEscape(s)} ${n}`).join(' · ');
        const poolLine = (_pool.online != null) ? `<div class="text-xs text-slate-600 mb-3 flex flex-wrap gap-x-4 gap-y-1">
              <span><span class="font-semibold text-slate-500">Pool:</span> <b>${_pool.online || 0}</b> online</span>
              ${_pool.tenant_pool ? `<span><b>${_pool.tenant_pool}</b> assignable</span>` : ''}
              ${_bysite ? `<span class="text-slate-500">site-bound: ${_bysite}</span>` : ''}
            </div>` : '';
        csSet(`<div class="space-y-4">
          ${adaptivePanel}
          <div class="hpe-card rounded-lg p-5 shadow-sm">
            ${warnBanner}
            <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
              <h3 class="text-sm font-bold text-slate-500">Engine State ${helpIcon('cs', null, 'Simulations help')}</h3>
              <div class="flex gap-2">
                ${kgCount ? `<button onclick="csResetToKnownGood('')" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-3 py-1.5 rounded-full text-sm font-bold shadow-sm" title="Restore every alert with a recorded known-good operating point, then hold ~1h before resuming learning">✅ Reset ALL to known-good</button>` : ''}
                <button onclick="csResetSimQuota()" class="bg-red-50 hover:bg-red-100 text-red-700 border border-red-300 px-3 py-1.5 rounded-full text-sm font-bold shadow-sm" title="Clear ALL engine assignments and re-shuffle every client from scratch">↻ Reset &amp; Reshuffle</button>
                <button onclick="csRenderSimQuotaState()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-3 py-1.5 rounded-full text-sm font-bold shadow-sm">↻ Refresh</button>
              </div>
            </div>
            <p class="text-xs text-slate-500 mb-3">Live SimQuotaEngine ledger — which clients are currently assigned to each effective quota. The engine tops up to the target count from the online pool each 60s sweep; amber = under-filled.</p>
            ${poolLine}
            ${eff.length ? `<table class="w-full text-left">
              <thead><tr class="text-xs text-slate-500">
                <th class="px-2 py-1">Type</th><th class="px-2 py-1">Alert / Insight ID</th>
                <th class="px-2 py-1 text-center">Alert</th>
                <th class="px-2 py-1">Sim</th><th class="px-2 py-1">SSID</th>
                <th class="px-2 py-1 text-center">Assigned</th><th class="px-2 py-1 text-center">Multi</th>
                <th class="px-2 py-1 text-center">Re-home</th>
              </tr></thead>
              <tbody>${rows}</tbody>
            </table>` : '<p class="text-xs text-slate-500 italic">No effective sim quotas. Define some in Config → Engine.</p>'}
            ${orphanHtml}
          </div>
        </div>`);
    } catch (e) {
        console.error('csRenderSimQuotaState: load failed', e);
        csSet(csErrorBox('Could not load Engine State', e));
    }
}

// ── Engine Diagnostic: WHY quotas fill / under-fill (Config → Engine Diagnostic) ─
// Read-only deep view of the SimQuotaEngine's LAST-sweep candidate analysis: the
// harvestable pool (online / tenant-pool / per-site) plus, per quota, how many
// pool clients are free-and-eligible vs blocked and by what reason. Answers
// "0/N underfilled — why?" without log-diving. Data from the sim-quota-state
// payload (pool + diagnostics). Mirrored in both sim-views.js copies.
window.CS_ENGINE_DIAG_REASONS = {
    packed_other_quota: 'already serving another quota',
    exclusive_bucket_default: 'running an exclusive bucket-default sim',
    exclusive_monopolized: 'monopolized by an exclusive sim',
    human_pin: 'human-pinned',
    off_site_pinned: 'pinned to another site (server not tenant-pool)',
    site_claimed_this_sweep: 'claimed by another site this sweep',
    ssid_claimed_other_cell: 'claimed by another SSID cell',
};
async function csRenderEngineDiag() {
    csSetToolbar('');
    try {
        const st = await csFetch(`/${csTenant()}/sim-quota-state?tenant_id=${csTenant()}`) || {};
        if (st.warning) {
            csSet(`<div class="hpe-card p-5 shadow-sm"><p class="text-xs text-slate-500">${csEscape(st.warning)}</p></div>`);
            return;
        }
        const pool = (st.pool && typeof st.pool === 'object') ? st.pool : {};
        const diag = Array.isArray(st.diagnostics) ? st.diagnostics : [];
        const LBL = window.CS_ENGINE_DIAG_REASONS;
        const bySite = (pool.by_site && typeof pool.by_site === 'object') ? pool.by_site : {};
        const siteChips = Object.keys(bySite).sort().map(s =>
            `<span class="inline-block bg-slate-100 text-slate-700 rounded px-2 py-0.5 mr-1 text-xs">${csEscape(s)}: <b>${bySite[s]}</b></span>`).join('')
            || '<span class="text-slate-500 text-xs">none site-pinned</span>';
        const rows = diag.slice()
            .sort((a, b) => ((a.assigned || 0) - (a.target || 0)) - ((b.assigned || 0) - (b.target || 0)))
            .map(d => {
                const blocked = (d.blocked && typeof d.blocked === 'object') ? d.blocked : {};
                const bparts = Object.keys(blocked).sort((a, b) => blocked[b] - blocked[a]).map(r =>
                    `<span class="inline-block bg-amber-50 text-amber-700 border border-amber-200 rounded px-1.5 py-0.5 mr-1 mb-1 text-xs">${blocked[r]} × ${csEscape(LBL[r] || r)}</span>`).join('');
                const label = !d.sim_id
                    ? '<span class="italic text-slate-500">Clients Associated (presence)</span>'
                    : `<span class="font-mono text-slate-700">${csEscape(d.sim_id)}</span>`;
                const under = (d.assigned || 0) < (d.target || 0);
                const fill = `<span class="${under ? 'text-amber-600' : 'text-primary-text'} font-semibold">${d.assigned || 0}/${d.target || 0}</span>`;
                const free = d.eligible_free || 0;
                const freeCell = (under && free > 0)
                    ? `<span class="text-red-600 font-bold" title="Underfilled but ${free} eligible client(s) available — a real placement bug">${free} ⚠</span>`
                    : `<span class="${free > 0 ? 'text-slate-700' : 'text-slate-500'}">${free}</span>`;
                const kind = d.multi ? '<span class="text-slate-500">multi</span>' : '<span class="text-purple-700 font-semibold">exclusive</span>';
                return `<tr class="border-t border-slate-100 align-top">
                  <td class="px-2 py-1.5 text-xs">${label}</td>
                  <td class="px-2 py-1.5 text-xs">${csEscape(d.site || '<all>')}</td>
                  <td class="px-2 py-1.5 text-xs">${kind}</td>
                  <td class="px-2 py-1.5 text-xs text-center">${fill}</td>
                  <td class="px-2 py-1.5 text-xs text-center">${freeCell}</td>
                  <td class="px-2 py-1.5 text-xs text-center text-slate-500">${d.not_harvestable || 0}</td>
                  <td class="px-2 py-1.5 text-xs">${bparts || '<span class="text-slate-500">—</span>'}</td>
                </tr>`;
            }).join('');
        csSet(`<div class="space-y-4">
          <div class="hpe-card rounded-lg p-5 shadow-sm">
            <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
              <h3 class="text-sm font-bold text-slate-500">Engine Diagnostic ${helpIcon('cs', null, 'Simulations help')}</h3>
              <button onclick="csRenderEngineDiag()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-3 py-1.5 rounded-full text-sm font-bold shadow-sm">↻ Refresh</button>
            </div>
            <p class="text-xs text-slate-500 mb-3">Why each quota fills or under-fills, from the engine's LAST 60s sweep. <b>Free-eligible</b> = pool clients this quota could still take (non-zero on an underfilled quota = a real placement bug, flagged red); <b>Blocked</b> = clients excluded this quota, by reason. Refresh after a sweep.</p>
            <div class="mb-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
              <span><b class="text-sm text-slate-700">${pool.online || 0}</b> harvestable</span>
              <span><b class="text-sm text-slate-700">${pool.tenant_pool || 0}</b> tenant-pool (re-homable anywhere)</span>
              <span class="text-slate-500">site-pinned:</span> ${siteChips}
            </div>
            ${diag.length ? `<div class="overflow-x-auto"><table class="w-full text-left">
              <thead><tr class="text-xs text-slate-500">
                <th class="px-2 py-1">Sim / Quota</th><th class="px-2 py-1">Site</th><th class="px-2 py-1">Kind</th>
                <th class="px-2 py-1 text-center">Assigned</th><th class="px-2 py-1 text-center">Free-eligible</th>
                <th class="px-2 py-1 text-center">Offline</th><th class="px-2 py-1">Blocked (why)</th>
              </tr></thead>
              <tbody>${rows}</tbody>
            </table></div>` : '<p class="text-xs text-slate-500 italic">No diagnostics yet — the engine records these on each 60s sweep. If Central/quotas aren\'t configured there\'s nothing to fill.</p>'}
          </div>
        </div>`);
    } catch (e) {
        console.error('csRenderEngineDiag: load failed', e);
        csSet(csErrorBox('Could not load Engine Diagnostic', e));
    }
}


// ── Sim DHCP (Kea) health ────────────────────────────────────────────────────
// Answers "why is the sim network not handing out IPs" without ssh. Built from
// a live incident where the config was valid and the NIC correct, but AppArmor
// denied Kea its runtime files so it crash-looped with no lease file — five
// round trips, because each signal lived somewhere different (systemctl, the
// journal, dmesg, the conf, ip addr). All of them are here, per cs spoke.
// ── sim-tag health ───────────────────────────────────────────────────────────
// "Why does this Proxmox server show no / stale / wrong sim- tags." Three field
// faults look IDENTICAL in Proxmox and are only separable here: the host was
// never dispatched to (its agent didn't resolve), the tags froze at an old
// assignment, or a still-producing client had its tags stripped. Per VM it shows
// DESIRED vs ACTUAL plus the exclusion reason.
window.csRenderSimTagHealth = async function () {
    const el = document.getElementById('cs-sim-tag-health');
    if (!el) return;
    el.innerHTML = '<p class="text-slate-500 italic text-xs">Loading…</p>';
    let d;
    try { d = await csFetch(`/${csTenant()}/sim-tag-health?tenant_id=${csTenant()}`); }
    catch (e) {
        el.innerHTML = csErrorBox('Sim-tag health unavailable', e);
        csDiagSummary('cs-sim-tag-health', 'bad', 'unavailable');
        return;
    }
    const spokes = (d && d.spokes) || [];
    if (!spokes.length) {
        el.innerHTML = '<p class="text-xs text-slate-500 italic">No Client-Sim spokes connected.</p>';
        csDiagSummary('cs-sim-tag-health', 'idle', 'no Client-Sim spokes connected');
        return;
    }
    const esc = csEscape;
    window._csSimTagHealth = d;
    (window._csDiagData = window._csDiagData || {}).tagHealth = d;   // page-level Copy
    // Verdict: an unreachable spoke outranks tag drift — you can't trust a drift
    // count from a spoke that didn't answer.
    const _unreach = spokes.filter(s => s.unreachable).length;
    const _sum = k => spokes.reduce((n, s) => n + (s.hosts || [])
        .reduce((m, h) => m + Number(h[k] || 0), 0), 0);
    const _drift = _sum('drift_count');
    // UNLABELED is not drift: the VM matches no live client, so no tags were
    // ever computed and desired==actual==[] reads as "in sync". Counting only
    // drift reported a host full of untagged VMs as perfectly healthy.
    const _unlab = _sum('unlabeled_count');
    csDiagSummary('cs-sim-tag-health',
        _unreach ? 'bad' : ((_drift || _unlab) ? 'warn' : 'ok'),
        (_unreach ? `${_unreach} spoke(s) unreachable · ` : '')
        + ((_drift || _unlab)
            ? [_drift ? `${_drift} with tag drift` : '',
               _unlab ? `${_unlab} unlabeled (no client match)` : ''].filter(Boolean).join(' · ')
            : 'all tags in sync')
        + ` · ${spokes.length} spoke(s)`);
    el.innerHTML = spokes.map(sp => {
        const title = esc(String(sp.spoke_name || sp.spoke_id || 'spoke').toUpperCase());
        if (sp.unreachable) {
            return `<div class="border border-slate-200 rounded-md p-3 mb-2">
                <div class="text-xs font-bold text-slate-600">${title}</div>
                <div class="text-xs text-red-600 mt-1">unreachable — ${esc(sp.message || 'no answer')}</div></div>`;
        }
        const hosts = sp.hosts || [];
        if (!hosts.length) {
            return `<div class="border border-slate-200 rounded-md p-3 mb-2">
                <div class="text-xs font-bold text-slate-600">${title}</div>
                <div class="text-xs text-slate-500 mt-1 italic">no Proxmox hosts reporting telemetry</div></div>`;
        }
        const rows = hosts.map(h => {
            const bad = (h.vms || []).filter(v => !v.in_sync);
            const agentBadge = h.agent_connected
                ? '<span class="text-emerald-700 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded-full text-xs font-bold">agent connected</span>'
                : `<span class="text-red-700 bg-red-50 border border-red-200 px-2 py-0.5 rounded-full text-xs font-bold">NOT TAGGED — ${esc(h.skip_reason || 'agent not connected')}</span>`;
            // A GHOST host: retained in proxmox_states from an old registration
            // (rebuild / rename / clone) and never aged out, so its stale VM list
            // still enters the tag map. Called out explicitly because a ghost is
            // otherwise indistinguishable from a live host that is merely down —
            // and the fix is different (purge it, don't chase its agent).
            const ageTxt = h.telemetry_age_s == null ? 'never reported'
                : h.telemetry_age_s < 90 ? `${Math.round(h.telemetry_age_s)}s ago`
                : h.telemetry_age_s < 5400 ? `${Math.round(h.telemetry_age_s / 60)}m ago`
                : `${(h.telemetry_age_s / 3600).toFixed(1)}h ago`;
            const staleBadge = (h.stale || h.telemetry_age_s == null)
                ? `<span class="text-amber-700 bg-amber-50 border border-amber-200 px-2 py-0.5 rounded-full text-xs font-bold" title="No telemetry for a long time — likely a ghost entry left by a rebuild/rename. Its VM list is stale and should not be trusted.">STALE — last telemetry ${esc(ageTxt)}</span>`
                : `<span class="text-xs text-slate-500">telemetry ${esc(ageTxt)}</span>`;
            const detail = !bad.length
                ? '<div class="text-xs text-emerald-700 mt-1">all VMs in sync</div>'
                : `<div class="overflow-x-auto mt-2"><table class="w-full text-xs">
                     <thead class="text-slate-500"><tr>
                       <th class="text-left py-1">VM</th><th class="text-left">Desired</th>
                       <th class="text-left">Actual</th><th class="text-left">Why</th></tr></thead>
                     <tbody class="divide-y divide-slate-100">${bad.map(v => `<tr>
                       <td class="py-1">${esc(v.name || v.vmid)}</td>
                       <td class="font-mono">${esc((v.desired || []).join(' ') || '—')}</td>
                       <td class="font-mono">${esc((v.actual || []).join(' ') || '—')}</td>
                       <td class="text-slate-500">${esc(v.excluded || 'tag not applied')}${
                         v.client_last_seen_age_s != null ? ` · client seen ${Math.round(v.client_last_seen_age_s)}s ago` : ''}</td>
                     </tr>`).join('')}</tbody></table></div>`;
            return `<div class="border border-slate-200 rounded-md p-3 mb-2">
                <div class="flex items-center justify-between gap-2">
                  <span class="text-xs font-bold text-slate-600">${esc(h.hostname)}</span>
                  <span class="flex flex-wrap items-center gap-2 justify-end">${agentBadge}${staleBadge}
                    ${h.agent_points_at ? `<span class="text-xs text-slate-500" title="Where this host's agent is configured to dial. It should be THIS spoke — telemetry landing on another spoke is what makes a host look untagged.">points at ${esc(h.agent_points_at)}</span>` : ''}
                    <span class="text-xs text-slate-500">${esc(String(h.drift_count))}/${esc(String(h.vm_count))} out of sync</span></span>
                </div>${detail}</div>`;
        }).join('');
        const self_ = sp.spoke_self || {};
        const selfTxt = self_.hostname
            ? `<span class="font-normal normal-case text-slate-500">· ${esc(self_.hostname)}${self_.hub_url ? ' → hub ' + esc(self_.hub_url) : ''}</span>` : '';
        return `<div class="mb-3"><div class="text-xs font-bold text-slate-500 mb-1">${title} ${selfTxt}</div>${rows}</div>`;
    }).join('');
};

// Flatten the sim-tag panel to plain text. Extracted from csCopySimTagHealth so
// the page-level "Copy all diagnostics" can reuse it verbatim rather than
// duplicating the format (two formats drift, and the pasted report is the thing
// people actually read).
function _csSimTagHealthText(d) {
    if (!d) return 'SIM LABEL (TAG) HEALTH: no data';
    const lines = ['SIM LABEL (TAG) HEALTH'];
    (d.spokes || []).forEach(sp => {
        const _s = sp.spoke_self || {};
        lines.push(`SPOKE ${sp.spoke_name || sp.spoke_id}` +
                   `${_s.hostname ? ' host=' + _s.hostname : ''}${_s.hub_url ? ' hub=' + _s.hub_url : ''}` +
                   `${sp.unreachable ? ' — UNREACHABLE: ' + (sp.message || '') : ''}`);
        (sp.hosts || []).forEach(h => {
            lines.push(`  HOST ${h.hostname} agent_connected=${h.agent_connected}` +
                       `${h.skip_reason ? ' skip=' + h.skip_reason : ''} drift=${h.drift_count}/${h.vm_count}` +
                       `${h.unlabeled_count ? ' unlabeled=' + h.unlabeled_count : ''}` +
                       ` telemetry_age_s=${h.telemetry_age_s == null ? 'never' : Math.round(h.telemetry_age_s)}` +
                       `${h.stale ? ' STALE' : ''}${h.agent_points_at ? ' points_at=' + h.agent_points_at : ''}`);
            // Drift AND unlabeled: a VM with no client match gets desired=[]
            // and, if it also carries no tags, desired==actual so in_sync is
            // TRUE — it would silently vanish from a !in_sync filter, which is
            // exactly the "no label in Proxmox" case this panel must explain.
            const _isSim = v => Number(v.vmid) > 90000;   // matches the spoke's unlabeled filter
            (h.vms || []).filter(v => !v.in_sync || (_isSim(v) && v.excluded && !(v.actual || []).length)).forEach(v => {
                lines.push(`    ${v.vmid} ${v.name}: desired=[${(v.desired || []).join(' ')}] ` +
                           `actual=[${(v.actual || []).join(' ')}]${v.excluded ? ' why=' + v.excluded : ''}` +
                           `${v.excluded && !(v.actual || []).length ? ' UNLABELED' : ''}`);
            });
        });
    });
    return lines.join('\n');
}

window.csCopySimTagHealth = function (btn) {
    csCopyText(_csSimTagHealthText(window._csSimTagHealth), btn);
};


async function csRenderDhcpHealth() {
    const el = document.getElementById('cs-dhcp-health');
    if (!el) return;
    try {
        const d = await csFetch(`/${csTenant()}/dhcp-health?tenant_id=${csTenant()}`);
        // Stamp the fetch. Copy reads the LAST payload, so without a visible
        // timestamp a stale panel gets pasted into a ticket as if it were live —
        // which happened: a spoke that had already been fixed was reported as
        // still failing because the panel had not been refreshed.
        d._fetched_at = new Date().toLocaleTimeString();
        window._csDhcpLast = d;
        el.innerHTML = _csDhcpHealthHtml(d);
        // Verdict for the collapsed header. "Serving" needs the unit active AND
        // the NIC present AND a lease DB, so any of those failing is a fault —
        // a crash-looping Kea must not read as healthy just because the spoke is.
        const _sp = (d && d.spokes) || [];
        const _bad = _sp.filter(s => s.unreachable
            || String((((s.units || {})['kea-dhcp4-sim']) || {}).ActiveState || '') !== 'active'
            || (s.interface_missing || []).length
            || !((s.lease_db || {}).exists)
            || ((s.config_test || {}).ok === false)).length;
        csDiagSummary('cs-dhcp-health', _bad ? 'bad' : (_sp.length ? 'ok' : 'idle'),
            _sp.length ? (_bad ? `${_bad} of ${_sp.length} spoke(s) not serving`
                               : `${_sp.length} spoke(s) serving`)
                       : 'no spokes reported');
    } catch (e) {
        el.innerHTML = csErrorBox('Could not load sim DHCP health', e);
        csDiagSummary('cs-dhcp-health', 'bad', 'unavailable');
    }
}
window.csRenderDhcpHealth = csRenderDhcpHealth;

// Card header identity: the spoke NAME, with a short guid hint for correlation
// (same shape as the hub's _spoke_label, e.g. "cs-svr-03 (59f79003)"). Spokes are
// keyed by guid internally, but a wall of UUIDs is unreadable when the question
// is "which box is broken". Falls back to the bare guid when no name is known.
// Flatten the panel to plain text for the Copy button — the same facts in a
// pasteable form (ticket, chat, email). Deliberately includes the notes and the
// last-errors block: those are the lines that actually identify the fault.
function _csDhcpHealthText(d) {
    const spokes = [...((d && d.spokes) || [])].sort((a, b) =>
        String(a.spoke_name || a.spoke_id || '').localeCompare(
            String(b.spoke_name || b.spoke_id || ''), undefined, { numeric: true }));
    const L = [`Sim DHCP (Kea) health — ${spokes.length} spoke(s)`
               + (d && d._fetched_at ? `  (as of ${d._fetched_at} — press Refresh for live data)` : ''), ''];
    spokes.forEach(s => {
        const who = `${s.spoke_name || '(unnamed)'} [${s.spoke_id || ''}]`;
        if (s.unreachable) { L.push(`${who}: UNREACHABLE — ${s.error || ''}`, ''); return; }
        const u4 = (s.units || {})['kea-dhcp4-sim'] || {};
        const uca = (s.units || {})['kea-ctrl-agent-sim'] || {};
        const lease = s.lease_db || {};
        const leaseTxt = !lease.exists ? 'MISSING'
            : (lease.leases === null || lease.readable === false) ? 'count unreadable'
            : `${lease.leases} active lease(s)`  // rows/addresses expose a stalled kea-lfc: a healthy memfile has rows ~= addresses
              + (lease.rows != null && lease.addresses != null && lease.rows > lease.addresses
                 ? ` (${lease.addresses} address(es) across ${lease.rows} file rows)` : '');
        L.push(who);
        L.push(`  dhcp4        : ${u4.ActiveState || '?'}/${u4.SubState || '?'}`
               + (parseInt(u4.NRestarts || '0', 10) ? `  (${u4.NRestarts} restarts)` : ''));
        L.push(`  ctrl-agent   : ${uca.ActiveState || '?'}/${uca.SubState || '?'}`);
        L.push(`  subnet/pool  : ${s.subnet || '?'}  ${s.pool || '?'}`);
        L.push(`  interface    : ${(s.interfaces_configured || []).join(',') || '?'}`
               + ((s.interface_missing || []).length ? `  MISSING (present: ${Object.keys(s.interfaces_present || {}).join(',')})` : ''));
        L.push(`  lease db     : ${leaseTxt}  ${s.lease_file || ''}`);
        L.push(`  config test  : ${(s.config_test || {}).ok ? 'valid' : 'INVALID — ' + ((s.config_test || {}).detail || '')}`);
        const _dr = s.apparmor_denial_rows
            || (s.apparmor_denials || []).map(l => ({ line: l, age_s: null }));
        _dr.forEach(r => L.push(`  apparmor     : ${r.age_s != null ? '(' + r.age_s + 's ago) ' : ''}${r.line}`));
        if (_dr.length && !s.apparmor_recent) L.push('  apparmor     : ^ historical — none in the last 15 min');
        const _lbl = s.last_errors_are_fatal ? 'error' : 'log  ';
        (s.last_errors || []).forEach(x => L.push(`  ${_lbl}        : ${x}`));
        (s.notes || []).forEach(x => L.push(`  note         : ${x}`));
        L.push('');
    });
    return L.join('\n');
}

function csCopyDhcpHealth(btn) {
    csCopyText(_csDhcpHealthText(window._csDhcpLast || {}), btn);
}
window.csCopyDhcpHealth = csCopyDhcpHealth;

function _csDhcpWho(s) {
    const id = String(s.spoke_id || '');
    const nm = String(s.spoke_name || '').trim();
    return nm
        ? `<span class="text-xs font-bold text-slate-700">${escapeHtml(nm.toUpperCase())}</span>`
          + `<span class="text-xs font-mono text-slate-500 ml-1.5">${escapeHtml(id.slice(0, 8))}</span>`
        : `<span class="font-mono text-xs text-slate-700">${escapeHtml(id)}</span>`;
}

function _csDhcpPill(txt, tone) {
    const map = { ok: 'bg-green-100 text-green-700', bad: 'bg-red-100 text-red-700',
                  warn: 'bg-amber-100 text-amber-700', dim: 'bg-slate-200 text-slate-600' };
    return `<span class="px-1.5 py-0.5 rounded text-xs font-bold ${map[tone] || map.dim}">${escapeHtml(txt)}</span>`;
}

function _csDhcpHealthHtml(d) {
    const stamp = (d && d._fetched_at)
        ? `<p class="text-xs text-slate-500 mb-2">Data as of <b>${escapeHtml(d._fetched_at)}</b></p>` : '';
    // Sort by NAME so the fleet reads in a stable, predictable order
    // (cs-svr-01..04) instead of whatever order the fan-out happened to
    // complete in — which changes every refresh and makes it hard to see that
    // the same box is still broken. Nameless spokes sort last, by guid.
    const spokes = [...((d && d.spokes) || [])].sort((a, b) => {
        const an = (a.spoke_name || '').trim(), bn = (b.spoke_name || '').trim();
        if (an && bn) return an.localeCompare(bn, undefined, { numeric: true });
        if (an) return -1;
        if (bn) return 1;
        return String(a.spoke_id || '').localeCompare(String(b.spoke_id || ''));
    });
    if (!spokes.length) {
        return `<p class="text-xs text-slate-500 italic">${escapeHtml((d && d.warning) || 'No Client-Sim spoke reported.')}</p>`;
    }
    return stamp + spokes.map(s => {
        if (s.unreachable) {
            return `<div class="p-3 rounded border border-slate-200 bg-slate-50 mb-2">
                ${_csDhcpWho(s)}
                ${_csDhcpPill('unreachable', 'bad')}
                <span class="text-xs text-slate-500"> ${escapeHtml(s.error || '')}</span></div>`;
        }
        const u4 = (s.units || {})['kea-dhcp4-sim'] || {};
        const uca = (s.units || {})['kea-ctrl-agent-sim'] || {};
        const active = u4.ActiveState === 'active';
        const restarts = parseInt(u4.NRestarts || '0', 10) || 0;
        const lease = s.lease_db || {};
        // The verdict line: what an operator needs before reading anything else.
        let verdict, tone;
        const leaseKnown = lease.exists && lease.leases !== null && lease.readable !== false;
        if (active && leaseKnown) { verdict = `serving — ${lease.leases} lease(s)`; tone = 'ok'; }
        else if (active && lease.exists) { verdict = 'serving — lease count unreadable'; tone = 'ok'; }
        else if (active && !lease.exists) { verdict = 'running, no leases yet'; tone = 'warn'; }
        else if ((s.interface_missing || []).length) { verdict = 'NOT serving — configured NIC is gone'; tone = 'bad'; }
        else if ((s.apparmor_denials || []).length) { verdict = 'NOT serving — blocked by AppArmor'; tone = 'bad'; }
        else { verdict = 'NOT serving'; tone = 'bad'; }

        const rows = [];
        rows.push(['DHCP4 service', `${escapeHtml(u4.ActiveState || '?')}/${escapeHtml(u4.SubState || '?')}`
            + (restarts ? ` ${_csDhcpPill(restarts + ' restarts', restarts > 5 ? 'bad' : 'warn')}` : '')]);
        rows.push(['Control agent', `${escapeHtml(uca.ActiveState || '?')}/${escapeHtml(uca.SubState || '?')}`]);
        rows.push(['Subnet / pool', `${escapeHtml(s.subnet || '?')} &nbsp; ${escapeHtml(s.pool || '?')}`]);
        const ifWant = (s.interfaces_configured || []).join(', ') || '?';
        if ((s.interface_missing || []).length) {
            rows.push(['Interface', `${_csDhcpPill('MISSING', 'bad')} config says <span class="font-mono">${escapeHtml(ifWant)}</span>`
                + (s.interface_suggested
                    ? ` — this box has <span class="font-mono">${escapeHtml(s.interface_suggested)}</span>. Re-run the installer with <span class="font-mono">--dhcp-iface ${escapeHtml(s.interface_suggested)}</span>.`
                    : '')]);
        } else {
            rows.push(['Interface', `${_csDhcpPill('ok', 'ok')} <span class="font-mono">${escapeHtml(ifWant)}</span>`
                + ((s.interface_holding_gateway || []).length ? '' : ` ${_csDhcpPill('no server IP on it', 'warn')}`)]);
        }
        // leases === null means the spoke could not READ the file — say so.
        // Rendering 0 there reads as "running, nobody has leased yet", which is
        // a much weaker claim than "I cannot tell".
        const leaseTxt = !lease.exists
            ? `${_csDhcpPill('missing', 'bad')} <span class="font-mono">${escapeHtml(String(s.lease_file || ''))}</span>`
            : (lease.leases === null || lease.readable === false)
                ? `${_csDhcpPill('count unreadable', 'warn')} <span class="font-mono">${escapeHtml(String(s.lease_file || ''))}</span>`
                : `${lease.leases} lease(s) · ${escapeHtml(String(s.lease_file || ''))}`;
        rows.push(['Lease DB', leaseTxt]);
        rows.push(['Config test', (s.config_test || {}).ok
            ? _csDhcpPill('valid', 'ok')
            : `${_csDhcpPill('INVALID', 'bad')} <span class="text-xs">${escapeHtml(((s.config_test || {}).detail || '').slice(-300))}</span>`]);

        // dmesg is a ring buffer, so old denials persist and read as current.
        // Show the age, and only colour the block red when something denied in
        // the last 15 minutes — otherwise it is history from before the fix.
        const _drows = s.apparmor_denial_rows
            || (s.apparmor_denials || []).map(l => ({ line: l, age_s: null }));
        const _age = a => a == null ? '' : (a < 90 ? `${a}s ago` : a < 5400 ? `${Math.round(a / 60)}m ago` : `${Math.round(a / 3600)}h ago`);
        const denials = _drows.length
            ? `<div class="mt-2"><p class="text-xs ${s.apparmor_recent ? 'text-red-500' : 'text-slate-500'} font-bold mb-1">AppArmor denials ${s.apparmor_recent ? '' : '<span class="normal-case font-normal">(historical — none in the last 15 min)</span>'}</p>
                 <pre class="text-xs ${s.apparmor_recent ? 'bg-red-50 border-red-200' : 'bg-slate-50 border-slate-200'} border rounded p-2 overflow-x-auto whitespace-pre-wrap">${_drows.map(r => escapeHtml((_age(r.age_s) ? `(${_age(r.age_s)}) ` : '') + r.line)).join('\n')}</pre>
                 <p class="text-xs text-slate-500 mt-1">Kea names its runtime files after the config file, so the <span class="font-mono">-sim</span> instance falls outside Debian's stock profiles. Re-running the installer grants them${s.apparmor_recent ? '' : ' — these are from before that was applied'}.</p></div>` : '';
        const errs = (s.last_errors || []).length
            ? `<div class="mt-2"><p class="text-xs text-slate-500 font-bold mb-1">${s.last_errors_are_fatal ? 'Last errors' : 'Recent log'} <span class="normal-case font-normal text-slate-500">(may predate the current start — check the timestamps)</span></p>
                 <pre class="text-xs bg-slate-50 border border-slate-200 rounded p-2 overflow-x-auto whitespace-pre-wrap">${escapeHtml((s.last_errors || []).join('\n'))}</pre></div>` : '';
        const notes = (s.notes || []).length
            ? `<p class="text-xs text-slate-500 mt-2">${(s.notes || []).map(escapeHtml).join(' · ')}</p>` : '';

        return `<div class="p-3 rounded border ${tone === 'ok' ? 'border-slate-200' : 'border-red-200 bg-red-50/30'} mb-3">
            <div class="flex items-center justify-between mb-2">
                ${_csDhcpWho(s)}
                ${_csDhcpPill(verdict, tone)}
            </div>
            <table class="w-full text-xs"><tbody>${rows.map(r =>
                `<tr><td class="py-0.5 pr-3 text-slate-500 whitespace-nowrap align-top w-32">${r[0]}</td>
                     <td class="py-0.5 text-slate-600">${r[1]}</td></tr>`).join('')}</tbody></table>
            ${denials}${errs}${notes}
        </div>`;
    }).join('');
}

// ── Sites: assign each connected pxmx server (agent host) to a site ───────────
// The SimQuotaEngine resolves a client's site via its hosting server's entry
// here (after a per-client wsite override, before the bucket-default wsite), so
// a site-specific quota ("10 DNS-fail in MIA") fills from clients whose hosting
// server is in MIA. Mirrored in both sim-views.js copies (hub + spoke).
let csPxmxSiteMap = {};
let csPxmxAgents = [];
let csSites = [];

let csSiteLinks = [];        // [{name, wsite, central_site}] — wsite↔Central links
let csCentralSitesList = []; // Central site names for the link editor dropdown
async function csRenderPxmxSiteMap() {
    csSetToolbar('');
    try {
        const [mapRes, cat, cfg, browse] = await Promise.all([
            csFetch(`/${csTenant()}/pxmx-site-map?tenant_id=${csTenant()}`).catch(() => null),
            csFetch(`/${csTenant()}/sim-quota-catalog?tenant_id=${csTenant()}`).catch(() => null),
            csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`).catch(() => ({})),
            (typeof csCentralBrowse === 'function' ? csCentralBrowse() : Promise.resolve(null)).catch(() => null),
        ]);
        csPxmxSiteMap = (mapRes && mapRes.pxmx_site_map) || {};
        csPxmxAgents = Array.isArray(mapRes && mapRes.agents) ? mapRes.agents : [];
        csSites = (cat && cat.sites) || [];
        csSiteLinks = Array.isArray(cfg && cfg.site_links) ? cfg.site_links.map(l => ({ ...l })) : [];
        // Central site names: from browse (sites/alerts) + the configured mappings.
        const cs = new Set();
        ((browse && browse.sites) || []).forEach(s => { const n = (s && (s.name || s.site)) || s; if (n) cs.add(String(n)); });
        Object.values((cfg && cfg.site_mappings) || {}).forEach(v => { if (v) cs.add(String(v)); });
        csCentralSitesList = [...cs].sort();
        csRenderPxmxSiteMapEditor();
    } catch (e) {
        console.error('csRenderPxmxSiteMap: load failed', e);
        csSet(csErrorBox('Could not load PXMX site assignments', e));
    }
}

function csRenderPxmxSiteMapEditor() {
    // Rows = every connected agent (so the operator can assign a newly-joined
    // server) PLUS any mapped host not currently connected (so a temporarily-
    // offline server keeps its assignment and is flagged).
    const seen = new Set();
    const rows = [];
    csPxmxAgents.forEach(a => {
        const h = a.agent_id || a.hostname;
        if (!h || seen.has(h)) return;
        seen.add(h);
        // status==='offline' = a host the spoke still knows from telemetry but
        // whose agent is down (CS_GET_PXMX_SITE_MAP unions those in so it can be
        // assigned a site while offline). Anything else is a live agent.
        rows.push({ host: h, connected: a.status !== 'offline', last_seen: a.last_seen || 0 });
    });
    Object.keys(csPxmxSiteMap).forEach(h => {
        if (!seen.has(h)) rows.push({ host: h, connected: false, last_seen: 0 });
    });
    rows.sort((a, b) => a.host.localeCompare(b.host));
    // Dropdown = the Tenant-Wide Pool + each Site Link (shown by its NAME, value =
    // its wsite so the engine's site match still works). Only the links defined
    // above are offered — not the raw simulation.conf / Central site lists. A
    // currently-assigned value with no matching link is still shown so it isn't
    // silently lost.
    const linked = new Set(csSiteLinks.filter(l => l.wsite).map(l => l.wsite));
    const siteOpts = (sel) =>
        `<option value="" ${(!sel) ? 'selected' : ''}>— choose a pool —</option>` +
        `<option value="Tenant-Wide Pool" ${sel === 'Tenant-Wide Pool' ? 'selected' : ''}>Tenant-Wide Pool (site-based SSID)</option>` +
        csSiteLinks.filter(l => l.wsite).map(l =>
            `<option value="${csEscape(l.wsite)}" ${l.wsite === sel ? 'selected' : ''}>${csEscape(l.name || l.wsite)} (site pool)</option>`).join('') +
        ((sel && sel !== 'Tenant-Wide Pool' && !linked.has(sel))
            ? `<option value="${csEscape(sel)}" selected>${csEscape(sel)} (unlinked)</option>` : '');
    const rowHtml = rows.map((r, i) => {
        const sel = csPxmxSiteMap[r.host] || '';
        const badge = r.connected
            ? '<span class="text-emerald-600 text-xs font-bold">connected</span>'
            : '<span class="text-amber-600 text-xs font-bold">offline</span>';
        return `<div class="grid grid-cols-1 md:grid-cols-3 gap-2 items-center bg-white border border-slate-200 rounded-md p-2" data-cs-pxrow="${i}">
          <label class="text-xs text-slate-600 font-mono">${csEscape(r.host)} ${badge}</label>
          <select data-cs-px="site" class="w-full bg-white border border-slate-300 rounded-md px-2 py-1.5 text-sm">${siteOpts(sel)}</select>
          <div class="flex gap-3 justify-self-end">
            <button onclick="csPxmxSiteClear(${csJsArg(r.host)})" class="text-red-600 hover:text-red-800 text-xs font-bold py-1">Clear</button>
            ${r.connected ? '' : `<button onclick="csPxmxSiteDelete(${csJsArg(r.host)})" title="Remove this stale server record (e.g. a server moved to another tenant)" class="text-red-700 hover:text-red-900 text-xs font-bold py-1">Delete</button>`}
          </div>
        </div>`;
    }).join('');
    csSet(`<div class="space-y-4">
      ${csSiteLinksCardHtml()}
      <div class="hpe-card rounded-lg p-5 shadow-sm">
        <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
          <h3 class="text-sm font-bold text-slate-500">Server to Site Assignments ${helpIcon('cs', null, 'Simulations help')}</h3>
          <button onclick="csPxmxSiteSave()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-1.5 rounded-full text-sm font-bold shadow-sm">Save Assignments</button>
        </div>
        <p class="text-xs text-slate-500 mb-2">Assign <span class="font-semibold">every</span> pxmx server to a pool: a <span class="font-semibold">Site Pool</span> (RF chamber — its clients are physically at that site and only run that site's SSID) or the <span class="font-semibold">Tenant-Wide Pool</span> (site-based SSID — its clients are assignable to any site/SSID by the Pool &amp; SSID placement). A deployment can mix both. Pools are always per-tenant. A client's own wsite override still wins; the bucket-default wsite is the fallback.</p>
        <div class="space-y-2 mt-2" id="cs-px-rows">${rowHtml || '<div class="text-xs text-slate-500 italic">No pxmx servers connected and no assignments saved. A server appears here once its agent connects to this spoke.</div>'}</div>
      </div>
    </div>`);
}

// ── Site Links (wsite ↔ Central site) — Config → Sites ───────────────────────
// Tie a simulation wsite (the SSID prefix, e.g. MIA) to its Central site name
// (e.g. Miami). The link's Name shows in the PXMX assignment dropdown; the link
// lets alert-driven quotas match where the alert actually fires in Central.
function csSiteLinksCardHtml() {
    const esc = csEscape;  // shared escaper (escapes &<>"')
    // wsite is DEFINED here (typed, e.g. "MIA") — the Site Links are the source of
    // truth for wsites. It used to be a dropdown sourced from the sim-quota catalog
    // sites list, which merged simulation.conf wsites WITH Central site names; once
    // simulation.conf's wsite entries went away that list held only Central names
    // (Miami), so links/SSID cells came out as "Miami-PSK" instead of "MIA-PSK".
    const centralOpts = (sel) => {
        const list = csCentralSitesList.slice();
        if (sel && list.indexOf(sel) < 0) list.push(sel);
        return `<option value="">— Central site —</option>` +
            list.map(s => `<option value="${esc(s)}" ${s === sel ? 'selected' : ''}>${esc(s)}</option>`).join('');
    };
    const rows = csSiteLinks.map((l, i) =>
        `<div class="grid grid-cols-1 sm:grid-cols-4 gap-2 items-end bg-white border border-slate-200 rounded-md p-2" data-cs-link="${i}">
          <label class="text-xs text-slate-500">Name<input data-cs-link-k="name" value="${esc(l.name)}" placeholder="Miami" class="w-full bg-white border border-slate-300 rounded-md px-2 py-1 text-sm mt-1"></label>
          <label class="text-xs text-slate-500">wsite (SSID prefix)<input data-cs-link-k="wsite" value="${esc(l.wsite)}" placeholder="MIA" class="w-full bg-white border border-slate-300 rounded-md px-2 py-1 text-sm mt-1"></label>
          <label class="text-xs text-slate-500">Central site<select data-cs-link-k="central_site" class="w-full bg-white border border-slate-300 rounded-md px-2 py-1 text-sm mt-1">${centralOpts(l.central_site)}</select></label>
          <button onclick="csSiteLinkDel(${i})" class="text-red-600 hover:text-red-800 text-xs font-bold py-1 justify-self-end">Remove</button>
        </div>`).join('');
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
        <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
          <h3 class="text-sm font-bold text-slate-500">Site Links (wsite ↔ Central)</h3>
          <div class="flex justify-end gap-2">
            <button onclick="csSiteLinkAdd()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-1.5 rounded-full text-sm font-bold shadow-sm">+ Add Link</button>
            <button onclick="csSiteLinkSave()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-1.5 rounded-full text-sm font-bold shadow-sm">Save Links</button>
          </div>
        </div>
        <p class="text-xs text-slate-500 mb-3">Tie a simulation <b>wsite</b> (the SSID prefix, e.g. <span class="font-mono">MIA</span>) to its <b>Central site</b> (e.g. <span class="font-mono">Miami</span>). The link <b>Name</b> is what shows in the assignment dropdown below, and it lets an alert-driven quota at that site match where the alert fires in Central.</p>
        <div class="space-y-2">${rows || '<div class="text-xs text-slate-500 italic">No links. Add one to name your sites.</div>'}</div>
      </div>`;
}

function csSiteLinksSyncFromDom() {
    const out = [];
    document.querySelectorAll('[data-cs-link]').forEach(el => {
        const g = k => { const i = el.querySelector(`[data-cs-link-k="${k}"]`); return i ? String(i.value).trim() : ''; };
        const name = g('name'), wsite = g('wsite'), central_site = g('central_site');
        if (name || wsite || central_site) out.push({ name, wsite, central_site });
    });
    csSiteLinks = out;
    return out;
}
window.csSiteLinkAdd = function () { csSiteLinksSyncFromDom(); csSiteLinks.push({ name: '', wsite: '', central_site: '' }); csRenderPxmxSiteMapEditor(); };
window.csSiteLinkDel = function (i) { csSiteLinksSyncFromDom(); csSiteLinks.splice(i, 1); csRenderPxmxSiteMapEditor(); };
window.csSiteLinkSave = async function () {
    csSiteLinksSyncFromDom();
    try {
        const cfg = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`) || {};
        const body = {
            site_mappings: (cfg.site_mappings && typeof cfg.site_mappings === 'object') ? cfg.site_mappings : {},
            monitored_checks: Array.isArray(cfg.monitored_checks) ? cfg.monitored_checks : [],
            hardware_checks: Array.isArray(cfg.hardware_checks) ? cfg.hardware_checks : [],
            sim_quotas: Array.isArray(cfg.sim_quotas) ? cfg.sim_quotas : [],
            site_links: csSiteLinks,
        };
        await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        showToast('Site links saved.', 'success');
        csRenderPxmxSiteMapEditor();
    } catch (e) {
        showToast((e && e.message) || 'Save failed', 'error');
    }
};

window.csPxmxSiteClear = function (host) {
    // Reflect the clear in the DOM select so the subsequent save picks it up.
    document.querySelectorAll('[data-cs-pxrow]').forEach(el => {
        const lbl = el.querySelector('label');
        if (lbl && lbl.textContent.trim().startsWith(host)) {
            const sel = el.querySelector('[data-cs-px="site"]');
            if (sel) sel.value = '';
        }
    });
};

// Delete a stale (offline) server row: the hub drops it from its cache and every
// tenant cs spoke forgets it (proxmox_states + its site assignment). A server
// that is still alive in this tenant re-appears on its next telemetry frame.
window.csPxmxSiteDelete = async function (host) {
    if (!host) return;
    if (!confirm(`Delete stale server '${host}'?\n\nThis removes its site assignment and cached record from this tenant (use it for a server that was decommissioned or moved to another tenant). If it is still connected to this tenant it will re-appear.`))
        return;
    try {
        await csFetch(`/proxmox/host/${encodeURIComponent(host)}?tenant_id=${csTenant()}`, { method: 'DELETE' });
        delete csPxmxSiteMap[host];
        csPxmxAgents = csPxmxAgents.filter(a => (a.agent_id || a.hostname) !== host);
        csRenderPxmxSiteMapEditor();
        showToast(`Removed ${host}.`, 'success');
    } catch (e) {
        console.error('csPxmxSiteDelete: delete failed', e);
        showToast('Delete failed: ' + ((e && e.message) || e), 'error');
    }
};

window.csPxmxSiteSave = async function () {
    const map = {};
    document.querySelectorAll('[data-cs-pxrow]').forEach(el => {
        const lbl = el.querySelector('label');
        const sel = el.querySelector('[data-cs-px="site"]');
        if (!lbl || !sel) return;
        // The host is the label's leading text (before the badge span).
        const host = lbl.textContent.trim().split(/\s+/)[0];
        const site = sel.value.trim();
        if (host) map[host] = site;
    });
    try {
        const r = await csFetch(`/${csTenant()}/pxmx-site-map?tenant_id=${csTenant()}`, {
            method: 'POST', body: JSON.stringify({ pxmx_site_map: map }),
        });
        csPxmxSiteMap = (r && r.pxmx_site_map) || map;
        const errs = Array.isArray(r && r.errors) ? r.errors : [];
        csRenderPxmxSiteMapEditor();
        if (errs.length) showToast(`Saved with ${errs.length} issue(s): ${errs.join('; ')}`, 'error');
        else showToast('PXMX site assignments saved.', 'success');
    } catch (e) {
        console.error('csPxmxSiteSave: save failed', e);
        showToast(e.message, 'error');
    }
};

// Source of Truth toggle card (top of the Config screen).
function csConfigSourceCard(source, cfg) {
    cfg = cfg || {};
    const isHub = source === 'hub';
    const hasToken = !!cfg.has_token;
    const repo = cfg.repo_url || '';
    const branch = cfg.repo_branch || 'main';
    const btn = (val, label, active) =>
        `<button onclick="csSetConfigSource(${csJsArg(val)})" class="px-3 py-1.5 rounded-full text-sm font-bold border transition-colors ${active ? 'bg-brand/10 text-primary-text border-brand' : 'bg-white text-slate-600 border-slate-300 hover:bg-slate-50'}">${label}</button>`;
    let status;
    if (isHub) {
        status = '<span class="text-emerald-700">Hub-owned — the GitHub sync is ignored; your edits are authoritative and are never reverted by a repo pull.</span>';
    } else if (hasToken) {
        status = `<span class="text-slate-500">GitHub-managed — edits commit + push to <span class="font-mono">${csEscape(repo || 'the configured repo')}</span> @ <span class="font-mono">${csEscape(branch)}</span>.</span>`;
    } else {
        status = '<span class="text-amber-700 font-semibold">GitHub-managed, no API key — the config is READ-ONLY. Add a key (Setup → GitHub) or switch to Hub.</span>';
    }
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <div class="flex flex-wrap items-center gap-3">
        <h3 class="text-sm font-bold text-slate-500">Source of Truth</h3>
        <div class="flex gap-2">${btn('hub', 'Hub', isHub)}${btn('github', 'GitHub', !isHub)}</div>
      </div>
      <p class="text-xs mt-2">${status}</p>
    </div>`;
}
window.csSetConfigSource = async function (val) {
    try {
        await csFetch(`/${csTenant()}/config/source`, { method: 'POST', body: JSON.stringify({ source: val }) });
        if (typeof showToast === 'function') showToast(`Source of Truth: ${val === 'hub' ? 'Hub' : 'GitHub'}`, 'success');
        csRenderConfigSimulation();
    } catch (e) {
        if (typeof showToast === 'function') showToast('Failed to set source: ' + (e.message || e), 'error');
    }
};

// Serialize the labeled sim-conf inputs (+ extra-section textareas) back into
// INI text. Walk [data-cs-section]/[data-cs-key] inputs; empty values are
// skipped so clearing a field drops it from the override (revert to repo base).
// Then [data-cs-ini-section] raw textareas (extra sections) are appended verbatim.
function csSerializeSimConf() {
    const bySection = {};
    document.querySelectorAll('[data-cs-section][data-cs-key]').forEach(el => {
        const s = el.getAttribute('data-cs-section');
        const k = el.getAttribute('data-cs-key');
        let v = el.value;
        // A list textarea (one-per-line) serializes back to a space-separated value.
        if (el.hasAttribute('data-cs-list')) {
            v = String(v).split(/[\s,]+/).map(x => x.trim()).filter(Boolean).join(' ');
        }
        if (v === '' || v === null || v === undefined) return;  // empty → revert
        bySection[s] = bySection[s] || {};
        bySection[s][k] = v;
    });
    const extras = [];
    document.querySelectorAll('[data-cs-ini-section]').forEach(ta => {
        const s = ta.getAttribute('data-cs-ini-section');
        if (!s) return;
        extras.push([s, ta.value]);
    });
    const order = ['simulation', 'server', 'address', ...CS_SIM_BUCKETS];
    const emitted = new Set();
    let out = '';
    for (const s of order) {
        if (bySection[s] && Object.keys(bySection[s]).length) {
            emitted.add(s);
            out += `[${s}]\n`;
            for (const [k, v] of Object.entries(bySection[s])) out += `${k}=${v}\n`;
            out += '\n';
        }
    }
    for (const s of Object.keys(bySection)) {
        if (emitted.has(s) || order.includes(s)) continue;
        out += `[${s}]\n`;
        for (const [k, v] of Object.entries(bySection[s])) out += `${k}=${v}\n`;
        out += '\n';
    }
    for (const [s, body] of extras) {
        out += `[${s}]\n${String(body).replace(/^\s*\n+/, '').replace(/\s+$/, '')}\n\n`;
    }
    return out.trim();
}

window.csSaveSimConfStructured = async function () {
    try {
        const content = csSerializeSimConf();
        const r = await csFetch(`/${csTenant()}/config/simulation-conf`,
            { method: 'PUT', body: JSON.stringify({ content }) });
        showToast('Saved (' + ((r && r.synced_spokes) != null ? r.synced_spokes + ' spokes' : 'ok') + ').', 'success');
        // Re-load the merged view so the UI reflects the now-effective config.
        csRenderConfigSimulation();
    } catch (e) {
        console.error('csSaveSimConfStructured: save failed', e);
        showToast(e.message, 'error');
    }
};

// ── User overrides editor ────────────────────────────────────────────────────
// Per-user simulation override sections ([username] in user-overrides.conf).
// State is the source of truth (csUserOverridesState = {user: {key: value}});
// field inputs update it live, add/remove re-render from it, save serializes it.
let csUserOverridesState = {};
let csUserOverridesFetched = '—';

// Label map for known sim keys (so user-override fields get the same labels as
// the sim-conf editor). Built once from the section + bucket schemas.
const CS_SIM_LABELS = (() => {
    const m = {};
    for (const fields of Object.values(CS_SIM_SECTION_FIELDS))
        for (const [k, lbl] of fields) m[k] = lbl;
    for (const [k, lbl] of CS_SIM_BUCKET_FIELDS) m[k] = lbl;
    return m;
})();

function csUOField(user, key, value) {
    const label = CS_SIM_LABELS[key] || key;
    const v = (value === undefined || value === null) ? '' : String(value);
    const attrs = `data-cs-uo-user="${csEscape(user)}" data-cs-uo-key="${csEscape(key)}"`;
    if (CS_ONOFF_KEYS.has(key)) {
        const lc = v.toLowerCase();
        const on = ['on', 'true', '1'].includes(lc), off = ['off', 'false', '0'].includes(lc);
        return `<div class="flex flex-col gap-1">
          <label class="text-xs text-slate-500 font-bold">${csEscape(label)}</label>
          <select ${attrs} onchange="csUOSet(this)"
                  class="border border-slate-200 rounded-md px-2 py-1.5 text-sm ${on ? 'text-emerald-700 font-semibold' : 'text-slate-600'}">
            <option value="" ${(!on && !off) ? 'selected' : ''}>— default —</option>
            <option value="on" ${on ? 'selected' : ''}>on</option>
            <option value="off" ${off ? 'selected' : ''}>off</option>
          </select></div>`;
    }
    return `<div class="flex flex-col gap-1">
      <label class="text-xs text-slate-500 font-bold">${csEscape(label)}</label>
      <input ${attrs} value="${csEscape(v)}" oninput="csUOSet(this)"
             class="border border-slate-200 rounded-md px-2 py-1.5 text-sm font-mono">
    </div>`;
}

// Render all per-user cards from csUserOverridesState.
function csUORenderCards() {
    const users = Object.keys(csUserOverridesState);
    if (!users.length) {
        return '<p class="text-xs text-slate-500 italic">No per-user overrides. Click ＋ Add User to pin a hostname to a custom sim profile.</p>';
    }
    return users.map(u => {
        const kv = csUserOverridesState[u] || {};
        const fields = Object.keys(kv).map(k => csUOField(u, k, kv[k])).join('');
        const cnt = Object.keys(kv).length;
        // Collapsible per-user card (the list gets long) — click the header to
        // expand/collapse; default collapsed so the page stays compact. The
        // action buttons stopPropagation so clicking them doesn't toggle.
        return `<div class="border border-slate-200 rounded-lg mb-3">
          <div class="flex items-center justify-between p-3 cursor-pointer select-none" onclick="csUOToggle(this)">
            <span class="text-sm font-bold text-slate-700 flex items-center gap-1.5">
              <span class="cs-uo-chev text-slate-500 inline-block w-3">▸</span>👤 ${csEscape(u)}
              <span class="text-xs font-normal text-slate-500">(${cnt} override${cnt === 1 ? '' : 's'})</span>
            </span>
            <div class="flex gap-2" onclick="event.stopPropagation()">
              <button data-uo-user="${csEscape(u)}" onclick="csUODownload(this)"
                      class="bg-slate-100 hover:bg-slate-200 text-slate-600 px-2 py-1 rounded-full text-xs font-bold">Download</button>
              <button data-uo-user="${csEscape(u)}" onclick="csUORemove(this)"
                      class="bg-red-100 hover:bg-red-200 text-red-700 px-2 py-1 rounded-full text-xs font-bold">✕ Remove</button>
            </div>
          </div>
          <div class="cs-uo-body hidden px-3 pb-3">
            <div class="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-3">${fields || '<p class="text-xs text-slate-500 italic col-span-full">No fields found in this override.</p>'}</div>
          </div>
        </div>`;
    }).join('');
}

// Toggle a per-user override card open/closed (collapsible list).
window.csUOToggle = function (headerEl) {
    const body = headerEl.nextElementSibling;
    if (!body) return;
    body.classList.toggle('hidden');
    const chev = headerEl.querySelector('.cs-uo-chev');
    if (chev) chev.textContent = body.classList.contains('hidden') ? '▸' : '▾';
};

function csRenderUserOverridesCard(uo, uoErr) {
    if (uoErr) {
        return `<div class="hpe-card rounded-lg p-5 shadow-sm">${csErrorBox('User Overrides', uoErr).replace('py-10', 'py-6')}</div>`;
    }
    const content = (uo && uo.content) || '';
    csUserOverridesState = csParseIni(content);
    csUserOverridesFetched = (uo && uo.fetched_at) ? csFmtFetched(uo.fetched_at) : '—';
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <div class="flex flex-wrap justify-between items-center mb-2 gap-2">
        <h3 class="text-sm font-bold text-slate-500">User Overrides ${helpIcon('cs', null, 'Simulations help')}</h3>
        <span class="text-xs text-slate-500">Last fetched: ${csEscape(csUserOverridesFetched)}</span>
      </div>
      <p class="text-xs text-slate-500 mb-3">Per-user simulation overrides — pin a hostname to specific sim settings (a <code>[username]</code> section overrides the simulation profile for that user).</p>
      <div class="flex justify-end items-center gap-3 mb-3">
        <button onclick="csUOAdd()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-1.5 rounded-full text-sm font-bold">＋ Add User</button>
        <button onclick="csUOSave()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-1.5 rounded-full text-sm font-bold">Save</button>
      </div>
      <div id="cs-uo-cards">${csUORenderCards()}</div>
      <div class="flex justify-end mt-3">
        <button onclick="csRenderConfigSimulation()" class="bg-slate-100 hover:bg-slate-200 text-slate-600 px-3 py-1.5 rounded-full text-sm font-bold">Refresh</button>
      </div>
    </div>`;
}

window.csUOSet = function (el) {
    const u = el.dataset.csUoUser, k = el.dataset.csUoKey;
    if (!u || !k) return;
    csUserOverridesState[u] = csUserOverridesState[u] || {};
    csUserOverridesState[u][k] = el.value;
};

// Build the default field template for a newly-added user override, mirroring
// the legacy getSpokeUserOverrideTemplate: union of keys across existing
// sections (so a new card shows the same fields siblings already track), with
// boolean flags defaulted to 'off' and sim_load to '100'. Falls back to a
// sensible default set when no sections exist yet.
function csUOTemplate() {
    const seen = new Set();
    const order = [];
    const sample = {};
    for (const kv of Object.values(csUserOverridesState)) {
        for (const k of Object.keys(kv)) {
            if (seen.has(k)) continue;
            seen.add(k); order.push(k); sample[k] = kv[k];
        }
    }
    if (!order.length) {
        for (const k of ['wsite', 'ssid', 'ssidpw', 'dhcp_fail', 'kill_switch', 'sim_load']) {
            seen.add(k); order.push(k);
        }
        sample.dhcp_fail = 'off'; sample.kill_switch = 'off'; sample.sim_load = '100';
    }
    const values = {};
    for (const k of order) {
        const s = sample[k];
        if (csIsBoolVal(s) || k === 'dhcp_fail' || k === 'kill_switch' || CS_ONOFF_KEYS.has(k)) values[k] = 'off';
        else if (k === 'sim_load') values[k] = s ? String(s) : '100';
        else values[k] = '';
    }
    return values;
}

// True for values the legacy treated as boolean toggles (on/off/true/false).
function csIsBoolVal(v) {
    if (v === true || v === false) return true;
    const s = String(v == null ? '' : v).trim().toLowerCase();
    return s === 'on' || s === 'off';
}

window.csUOAdd = function () {
    const u = prompt('Username to pin (hostname prefix, e.g. jsmith):');
    if (!u) return;
    const user = u.trim();
    if (!user || /[\r\n\[\]]/.test(user)) { if (typeof showToast === 'function') showToast('Invalid username.', 'error'); return; }
    if (csUserOverridesState[user]) { if (typeof showToast === 'function') showToast('User already exists.', 'error'); return; }
    csUserOverridesState[user] = csUOTemplate();
    const c = csEl('cs-uo-cards');
    if (c) c.innerHTML = csUORenderCards();
};

window.csUORemove = function (btn) {
    const u = btn.dataset.uoUser;
    if (!u) return;
    if (!confirm(`Remove override for ${u}?`)) return;
    delete csUserOverridesState[u];
    const c = csEl('cs-uo-cards');
    if (c) c.innerHTML = csUORenderCards();
};

window.csUODownload = function (btn) {
    const u = btn.dataset.uoUser;
    const kv = csUserOverridesState[u] || {};
    let text = `[${u}]\n`;
    for (const [k, v] of Object.entries(kv)) text += `${k}=${v}\n`;
    const blob = new Blob([text], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${u}.conf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(a.href);
};

window.csUOSave = async function () {
    let text = '';
    for (const [u, kv] of Object.entries(csUserOverridesState)) {
        text += `[${u}]\n`;
        for (const [k, v] of Object.entries(kv)) {
            if (v === '' || v === null || v === undefined) continue;  // empty → drop
            text += `${k}=${v}\n`;
        }
        text += '\n';
    }
    try {
        const r = await csFetch(`/${csTenant()}/config/user-overrides-conf`,
            { method: 'PUT', body: JSON.stringify({ content: text.trim() }) });
        showToast('Saved (' + ((r && r.synced_spokes) != null ? r.synced_spokes + ' spokes' : 'ok') + ').', 'success');
    } catch (e) {
        console.error('csUOSave: save failed', e);
        showToast(e.message, 'error');
    }
};

// Human-readable "Last fetched" stamp from the hub's ISO-8601 fetched_at.
function csFmtFetched(iso) {
    if (!iso) return '—';
    try {
        const d = new Date(iso);
        if (isNaN(d.getTime())) return iso;
        return d.toLocaleString();
    } catch (e) { return iso; }
}

// Config has no sub-tabs now (the former "Simulation" tab is the Config root,
// rendered by `case 'Config'` → csRenderConfigSimulation; the "API" tab was
// dropped). csRenderConfig (the old API-tab content) is retained but no longer
// registered as a child renderer.

/* Shared hub-config card used by Config → Simulation + Setup → Proxmox.
 * Mirrors webui-hub's HUB_CONFIG_FIELDS panel (app.js:16485 + templates/index.html:954):
 * the hub IS the source of truth, so the remaining owned knobs (schedules, VLANs,
 * watchdog group, VID/PID lists, VMID range, use_all_dongles) are exposed here.
 * The provisioning-behavior / template / threshold / protected-VMID knobs live in
 * the structured VM Auto-Provisioning card (CS_AUTOPROV_FIELDS). Because
 * store.set_hub_config REPLACES (not merges), csSaveHubConfig does GET-merge-PUT
 * so saving this card does not wipe the Auto-Provisioning card's keys (and vice
 * versa). Each save sends only the field that changed; a blank value is not saved (see
 * _csHcSnapshot). */
const CS_HUB_CONFIG_FIELDS = [
    { key: 'repo_branch',                 label: 'Repo Branch',                type: 'branch', repo: 'pxmx' },
    { key: 'reclone_schedule_enabled',    label: 'Reclone Schedule',           type: 'onoff' },
    { key: 'reclone_schedule_cron',       label: 'Reclone Cron',               type: 'text',   ph: 'sunday 02:00' },
    // NOTE: the provisioning-behavior knobs (usb_auto_provision, usb_missing_timeout,
    // usb_max_slots, reclone_concurrency), the clone-source templates
    // (vm_image_1/2_template_id, vm_image_1_pct), the resource thresholds, and
    // protected_vmids are owned by the structured "VM Auto-Provisioning" card
    // (CS_AUTOPROV_FIELDS / csSetupAutoProvConfigCard) — NOT this flat grid — so
    // they render grouped + with help text and don't collide here.
    // VMID allocation range for NEW sim VMs. The clone-source templates (owned by
    // the VM Auto-Provisioning card) are excluded from this pool by the agent —
    // keep them OUTSIDE the range (the agent enforces it regardless, but
    // configuring them outside avoids wasted scans). Defaults 90000-99999
    // (Proxmox's high VMID band), cluster-consistent. The cs speak emits these as
    // usb_config vmid_start/vmid_end (flat), which the agent reads.
    { key: 'vmid_start',                  label: 'VMID Range Start',           type: 'number', ph: '90000', min: 100 },
    { key: 'vmid_end',                    label: 'VMID Range End',             type: 'number', ph: '99999', min: 100 },
    { key: 'use_all_dongles',             label: 'Use All Dongles',            type: 'onoff' },
    { key: 'vm_silent_timeout',           label: 'VM Silent Timeout (h)',      type: 'number', ph: '24' },
    { key: 'l1_vlan_start',               label: 'L1 VLAN Start',              type: 'text',   ph: '100' },
    { key: 'l1_vlan_end',                 label: 'L1 VLAN End',                type: 'text',   ph: '199' },
    // ── Guest-agent watchdog (hub-owned; cs spoke → agent usb_config). Ported
    // from the original solutions-hpe/client-sim Setup/Proxmox (HUB_CONFIG_OWNED_KEYS:
    // guest_agent_* + watchdog_reboot_enabled). The agent (watchdogs.py) reads
    // these from the cs-speak usb_config blob; env vars still override.
    { key: 'guest_agent_watchdog_enabled',          label: 'Guest-Agent Watchdog',     type: 'onoff' },
    { key: 'guest_agent_grace_minutes',             label: 'GA Grace (min)',          type: 'number', ph: '20', min: 1 },
    { key: 'guest_agent_check_interval_minutes',    label: 'GA Check Interval (min)', type: 'number', ph: '10', min: 1 },
    { key: 'guest_agent_reboot_after_minutes',      label: 'GA Reboot After (min)',   type: 'number', ph: '10', min: 1 },
    { key: 'guest_agent_reclone_after_minutes',     label: 'GA Reclone After (min)',  type: 'number', ph: '30', min: 1 },
    { key: 'watchdog_reboot_enabled',               label: 'Watchdog Reboot',         type: 'onoff' },
    // ── List fields: comma- or space-delimited in the UI; the hub normalizes
    // to a list before storing/pushing (see normalize_hub_config_lists in
    // core/src/simulations/routes.py). No raw JSON to paste. usb_vidpids is a
    // list of {vidpid,type,label}; only the vidpid is needed here — type/label
    // already stored for a vidpid are preserved on save.
    { key: 'usb_vidpids',                 label: 'USB Certified VID:PIDs',  type: 'list', obj: true, ph: '1a2b:3c4d, 5678:9abc  (comma or space separated)', full: true },
    { key: 'usb_ignored_vidpids',         label: 'USB Ignored VID:PIDs', type: 'list', ph: '1a2b:3c4d, 5678:9abc  (comma or space separated)', full: true },
    { key: 't1_pci_vidpids',              label: 'T1 PCI VID:PIDs (VM whose PCI passthrough matches → T1)', type: 'list', ph: '1912:0015, 168c:0034  (comma or space separated)', full: true },
    { key: 't3_pci_vidpids',              label: 'T3 PCI VID:PIDs (VM whose PCI passthrough matches → T3)', type: 'list', ph: '168c:0034  (comma or space separated)', full: true },
    { key: 't1_exclude_hosts',            label: 'T1 Exclude Hosts (hub mode — these hosts do NOT PCI-pass their T1 card; its dongles run as USB/T2 clients)', type: 'hostpick', what: 'T1', full: true },
    { key: 't3_exclude_hosts',            label: 'T3 Exclude Hosts (hub mode — these hosts do NOT PCI-pass their T3 card; its dongles run as USB/T2 clients)', type: 'hostpick', what: 'T3', full: true },
    { key: 'ignored_hostnames',           label: 'Ignored Hostnames', type: 'list', ph: 'sim-rpi-0000, sim-rpi-0001  (comma or space separated)', full: true },
];

// The change handler receives the select itself, so the save knows which field changed.
function _csHcOnOff(id, val, onChangeFn) {
    const on = String(val || 'off').toLowerCase() === 'on' || val === true;
    const onchange = onChangeFn ? ` onchange="${onChangeFn}(this)"` : '';
    return `<select id="${id}"${onchange} class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
      <option value="off" ${!on ? 'selected' : ''}>Off</option>
      <option value="on"  ${on ? 'selected' : ''}>On</option>
    </select>`;
}

// Fetch the branch list for a repo (module key like 'pxmx'/'cs', an
// "owner/name", or a full git URL) from the hub's git-ls-remote endpoint.
// Returns an array of branch names, or null on any failure — the caller then
// falls back to a plain text input so a branch can still be typed (and so the
// cs standalone dashboard, which has no hub /setup route, degrades cleanly).
async function csFetchBranches(repo) {
    if (!repo) return null;
    // Client-side timeout so a slow/unreachable remote can't block the card
    // render for the backend's full git-ls-remote budget — fall back to a text
    // input quickly instead.
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 9000);
    try {
        const res = await fetch('/setup/repo-branches?repo=' + encodeURIComponent(repo),
                                { headers: { 'Content-Type': 'application/json' }, signal: ctrl.signal });
        if (!res.ok) return null;
        const data = await res.json();
        return Array.isArray(data.branches) && data.branches.length ? data.branches : null;
    } catch (e) {
        console.warn('csFetchBranches: could not list branches for', repo, e);
        return null;
    } finally {
        clearTimeout(t);
    }
}

// Render a branch picker: a <select> of the fetched branches when available,
// else a plain text input (so nothing is lost when GitHub/the remote is
// unreachable). The current value is always preserved as a selectable option
// even if it isn't in the fetched list (a custom/feature branch, or a typo the
// admin still wants to see) so saving never silently drops it.
function _csBranchSelect(id, currentVal, branches, onChangeFn) {
    const cur = currentVal != null ? String(currentVal) : '';
    // onChangeFn is optional: cards that auto-save (Hub Config) pass their save
    // fn; cards with an explicit Save button (GitHub) omit it so the picker
    // just holds its value until the user clicks Save.
    if (!branches) {
        const attr = onChangeFn ? ` onchange="${onChangeFn}(this)"` : '';
        return `<input id="${id}" type="text" value="${csEscape(cur)}" placeholder="main"${attr} class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">`;
    }
    const onchange = onChangeFn ? ` onchange="${onChangeFn}(this)"` : '';
    const list = branches.includes(cur) || !cur ? branches.slice() : [cur, ...branches];
    const opts = list.map(b =>
        `<option value="${csEscape(b)}" ${b === cur ? 'selected' : ''}>${csEscape(b)}</option>`).join('');
    return `<select id="${id}"${onchange} class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">${opts}</select>`;
}

// Render a stored list field (array OR JSON-array string OR legacy delimited
// string) as a comma-separated display string for the Setup/Proxmox list inputs.
// usb_vidpids (obj=true) is a list of {vidpid,type,label} — only vidpid is shown
// (type/label are preserved on save by the backend). The user edits the
// comma/space-delimited text; the hub normalizes it back to a list.
function _csListDisplay(valRaw, isObj) {
    let arr = valRaw;
    if (typeof valRaw === 'string') {
        const s = valRaw.trim();
        if (!s) return '';
        if (s.startsWith('[')) {
            try { arr = JSON.parse(s); } catch (e) { arr = null; }
        } else {
            return s;   // already a delimited string
        }
    }
    if (!Array.isArray(arr) || !arr.length) return '';
    if (isObj) {
        return arr.map(it => (it && typeof it === 'object') ? (it.vidpid || '') : String(it))
                   .filter(Boolean).join(', ');
    }
    return arr.map(it => String(it)).join(', ');
}

/* ── Host picker for the exclusion lists (t1/t3_exclude_hosts) ────────────────
 * A saved exclusion can only be ADDED by picking a host from this tenant's
 * Proxmox inventory (/aggregate/proxmox), so a typo cannot create an exclusion
 * that matches nothing. Saved entries missing from the inventory (offline host,
 * legacy prefix) are kept and annotated, never dropped. The selection lives on
 * the placeholder's data-selected attribute (JSON array), so csSaveHubConfig
 * reads it without a window global. */
const CS_HOST_PICK_MAX = 50;

// Trimmed string, or '' for anything that is not a string (only non-empty strings count).
function _csStr(v) { return typeof v === 'string' ? v.trim() : ''; }

// Parse a saved exclusion value: a JSON array string, a real array, or comma/space
// delimited text. Keeps saved spelling, case and legacy prefixes; drops only blanks
// and exact duplicates.
function _csParseHostList(valRaw) {
    let arr = valRaw;
    if (typeof valRaw === 'string') {
        const s = valRaw.trim();
        if (!s) return [];
        if (s.startsWith('[')) {
            try { arr = JSON.parse(s); } catch (e) { arr = s.split(/[\s,]+/); }
        } else {
            arr = s.split(/[\s,]+/);
        }
    }
    if (!Array.isArray(arr)) return [];
    const out = [];
    arr.forEach(x => {
        const v = typeof x === 'number' ? String(x) : _csStr(x);
        if (v && !out.includes(v)) out.push(v);
    });
    return out;
}

// Hostnames offered by the picker: the node hostname, else the top-level hostname.
// Nothing else (no spoke IDs, no CS spoke names). Deduped case-insensitively, naturally sorted.
function _csHostCandidates(hosts) {
    const byKey = new Map();
    (Array.isArray(hosts) ? hosts : []).forEach(h => {
        const name = _csStr(h && h.proxmox && h.proxmox.node && h.proxmox.node.hostname) || _csStr(h && h.hostname);
        if (name && !byKey.has(name.toLowerCase())) byKey.set(name.toLowerCase(), name);
    });
    return [...byKey.values()].sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }));
}

// Placeholder div in the hub-config grid (not a <label>: buttons are not valid inside one).
// csInitHostPickers fills it in after the card is mounted.
function _csHostPickPlaceholder(col, valRaw) {
    const saved = _csParseHostList(valRaw);
    return `<div class="md:col-span-3">
      <div class="text-xs text-slate-500 mb-1">${csEscape(col.label)}</div>
      <div id="cs-hc-${csEscape(col.key)}" data-cs-hostpick="${csEscape(col.key)}" data-cs-hostpick-what="${csEscape(col.what || col.key)}" data-selected="${csEscape(JSON.stringify(saved))}" class="space-y-2">
        <p class="text-xs text-slate-400">Loading host inventory…</p>
      </div></div>`;
}

// Read the picker-owned serialized selection using the same legacy-compatible parser.
function _csHostPickSelected(el) {
    return _csParseHostList(el.dataset.selected || '[]');
}

// Fill every host picker on the page from ONE inventory read. The tenant is captured
// before the await; if the tenant switched or the picker was re-rendered meanwhile,
// the result is dropped (stale-render guard).
async function csInitHostPickers() {
    const roots = [...document.querySelectorAll('[data-cs-hostpick]')];
    if (!roots.length) return;
    const tenant = csTenant();
    let hosts = [], loadErr = null;
    try {
        // Standalone can return hosts: [] on relay failure (cs#308); either way,
        // saved exclusions remain intact. Fixing that older API behavior is separate.
        const r = await csFetch('/aggregate/proxmox?tenant_id=' + tenant);
        hosts = _csHostCandidates(r && r.hosts);
    } catch (e) {
        console.error('csInitHostPickers: host inventory load failed', e);
        loadErr = e;
    }
    if (csTenant() !== tenant) return;
    roots.forEach(root => { if (root.isConnected) _csRenderHostPicker(root, hosts, loadErr); });
}

// Render one picker: saved chips with remove buttons, plus a native <select> of matching
// inventory hosts (max CS_HOST_PICK_MAX). Choosing a host adds it at once, then clears the
// search. Built with DOM APIs; listeners are bound after the elements exist.
function _csRenderHostPicker(root, inv, loadErr) {
    const key = root.dataset.csHostpick;
    const what = root.dataset.csHostpickWhat || key;
    let sel = _csHostPickSelected(root);
    root.replaceChildren();

    const chips = document.createElement('div');
    chips.className = 'flex flex-wrap gap-1';
    const search = document.createElement('input');
    search.type = 'search';
    search.id = 'cs-hc-' + key + '-search';
    search.className = 'w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm';
    search.placeholder = 'Search hostnames…';
    search.setAttribute('aria-label', 'Search hosts to exclude from ' + what);
    search.title = 'Type part of a hostname to narrow the ' + what + ' host list';
    const pick = document.createElement('select');
    pick.id = 'cs-hc-' + key + '-select';
    pick.className = 'w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm';
    pick.setAttribute('aria-label', 'Add a host to ' + what + ' exclusions');
    pick.title = 'Choose a host to exclude from ' + what + '; it is added immediately';
    const status = document.createElement('p');
    status.className = 'text-xs text-slate-500';
    status.setAttribute('aria-live', 'polite');
    root.append(chips, search, pick, status);

    if (loadErr) {
        const err = document.createElement('p');
        err.className = 'text-xs text-red-600';
        err.setAttribute('role', 'alert');
        err.textContent = 'Could not load host inventory: ' + (loadErr.message || loadErr) + '. Saved exclusions can still be removed.';
        root.append(err);
        search.disabled = true;
        pick.disabled = true;
    }

    // Redraw chips, the dropdown options and the result count from the current selection.
    const draw = () => {
        chips.replaceChildren();
        sel.forEach(name => {
            const chip = document.createElement('span');
            chip.className = 'inline-flex items-center gap-1 rounded-full bg-slate-100 text-slate-700 px-2 py-0.5 text-xs';
            const txt = document.createElement('span');
            txt.textContent = name;
            chip.append(txt);
            if (!loadErr && !inv.some(h => h.toLowerCase() === name.toLowerCase())) {
                const note = document.createElement('span');
                note.className = 'text-amber-700';
                note.textContent = ' (not in inventory)';
                chip.append(note);
            }
            const rm = document.createElement('button');
            rm.type = 'button';
            rm.textContent = '×';
            rm.title = 'Remove ' + name + ' from ' + what + ' exclusions';
            rm.setAttribute('aria-label', rm.title);
            rm.addEventListener('click', () => commit(sel.filter(s => s !== name)));
            chip.append(rm);
            chips.append(chip);
        });

        const q = search.value.trim().toLowerCase();
        const taken = new Set(sel.map(s => s.toLowerCase()));
        const avail = loadErr ? [] : inv.filter(h => !taken.has(h.toLowerCase()) && (!q || h.toLowerCase().includes(q)));
        pick.replaceChildren();
        const ph = document.createElement('option');
        ph.value = '';
        ph.textContent = loadErr ? 'Inventory unavailable' : 'Add a host…';
        pick.append(ph);
        avail.slice(0, CS_HOST_PICK_MAX).forEach(h => {
            const o = document.createElement('option');
            o.value = h;
            o.textContent = h;
            pick.append(o);
        });

        if (loadErr) status.textContent = '';
        else if (!inv.length) status.textContent = 'No Proxmox hosts found in this tenant’s inventory.';
        else if (!avail.length) status.textContent = q ? 'No matching hosts.' : 'Every inventory host is already excluded.';
        else if (avail.length > CS_HOST_PICK_MAX) status.textContent = 'Showing first ' + CS_HOST_PICK_MAX + ' of ' + avail.length + ' matching hosts. Type more of the name to narrow the list.';
        else status.textContent = avail.length + ' matching host' + (avail.length === 1 ? '' : 's') + '.';
    };

    // Store the new selection on the placeholder, redraw, then autosave the card.
    const commit = next => {
        sel = next;
        root.dataset.selected = JSON.stringify(sel);
        draw();
        csSaveHubConfig(root);
    };

    search.addEventListener('input', draw);
    pick.addEventListener('change', () => {
        const v = pick.value;
        if (!v) return;
        search.value = '';
        commit(sel.concat([v]));
    });
    draw();
}

async function csHubConfigCard(path) {
    const data = await csFetch(path);
    const enabled = !!(data && data.hub_config_enabled);
    const hc = (data && data.hub_config) || {};
    // Pre-fetch branch lists once per distinct repo for any 'branch' fields, so
    // the synchronous field map below can build a populated <select> (falls
    // back to a text input per-field when a repo's branches can't be listed).
    const branchRepos = [...new Set(CS_HUB_CONFIG_FIELDS
        .filter(c => c.type === 'branch').map(c => c.repo))];
    const branchMap = {};
    await Promise.all(branchRepos.map(async r => { branchMap[r] = await csFetchBranches(r); }));
    const fields = CS_HUB_CONFIG_FIELDS.map(col => {
        const valRaw = hc[col.key];
        if (col.type === 'hostpick') return _csHostPickPlaceholder(col, valRaw);
        const valStr = (valRaw != null && typeof valRaw !== 'object') ? String(valRaw)
                     : (typeof valRaw === 'object' && valRaw != null) ? JSON.stringify(valRaw) : '';
        const label = `<label class="text-xs text-slate-500 ${col.full ? 'md:col-span-3' : ''}">${csEscape(col.label)}`;
        let input;
        if (col.type === 'onoff') input = _csHcOnOff('cs-hc-' + col.key, valRaw, 'csSaveHubConfig');
        else if (col.type === 'branch') input = _csBranchSelect('cs-hc-' + col.key, valStr, branchMap[col.repo], 'csSaveHubConfig');
        else if (col.type === 'number') input = `<input id="cs-hc-${col.key}" type="number" value="${csEscape(valStr)}" ${col.min != null ? `min="${col.min}"` : ''} ${col.max != null ? `max="${col.max}"` : ''} placeholder="${csEscape(col.ph || '')}" onchange="csSaveHubConfig(this)" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">`;
        else if (col.type === 'list') {
            // Comma/space-delimited text; backend normalize_hub_config_lists converts to a list.
            const disp = _csListDisplay(valRaw, !!col.obj);
            input = `<input id="cs-hc-${col.key}" type="text" value="${csEscape(disp)}" placeholder="${csEscape(col.ph || '')}" onchange="csSaveHubConfig(this)" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">`;
        } else input = `<input id="cs-hc-${col.key}" type="text" value="${csEscape(valStr)}" placeholder="${csEscape(col.ph || '')}" onchange="csSaveHubConfig(this)" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">`;
        return `${label}${input}</label>`;
    }).join('');
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">Hub Config ${helpIcon('cs', null, 'Simulations help')}</h3>
      <p class="text-xs text-slate-500 mb-3">Changes save automatically — a select/checkbox saves on change, a text/number field saves when you click or tab away from it.</p>
      <label class="flex items-center gap-2 text-xs text-slate-600 mb-3"><input id="cs-hc-enabled" type="checkbox" ${enabled ? 'checked' : ''} onchange="csHcToggleEnabled(this)"> Enable hub as source of truth</label>
      <div id="cs-hc-fields" class="${enabled ? '' : 'hidden'} grid grid-cols-1 md:grid-cols-3 gap-3">
        ${fields}
      </div>
    </div>`;
}

// The master checkbox is the source: its own checked state is the enable flag, and the
// fields are shown or hidden to match. It sends that flag only, never the other fields.
window.csHcToggleEnabled = function (el) {
    const fields = csEl('cs-hc-fields');
    if (fields) fields.classList.toggle('hidden', !el.checked);
    return csSaveHubConfig(el);
};

// Autosaves run one at a time. Each save is a GET-merge-PUT, so two overlapping saves
// could overwrite each other's rapid selections. The chain never rejects: _csHcPutSnapshot
// reports its own errors, so one failed save does not stop the next.
let csHcSaveChain = Promise.resolve();

// Maps a save source id to the field this card owns, or null. Only ids the cards render
// qualify: the hub schema keys, the auto-provision schema keys, the VM image count, and image
// rows 1-20 (the regex rejects 0 and 21+). Section rows and the vm_images placeholder have no key.
function _csHcFieldFor(id, autoProvision) {
    if (!autoProvision) {
        const col = id.startsWith('cs-hc-') ? CS_HUB_CONFIG_FIELDS.find(c => 'cs-hc-' + c.key === id) : null;
        return col ? { key: col.key, col, label: col.label } : null;
    }
    if (!id.startsWith('cs-ap-')) return null;
    const key = id.slice('cs-ap-'.length);
    if (key === 'vm_image_count') return { key, col: null, label: 'VM Images' };
    if (/^vm_image_([1-9]|1\d|20)_(template_id|pct)$/.test(key)) return { key, col: null, label: key };
    const col = CS_AUTOPROV_FIELDS.find(c => c.key === key);
    return col ? { key, col, label: col.label } : null;
}

// Snapshot ONE field now, not when the queued save runs: the user may keep editing, or the
// tenant may switch, while the save waits its turn. `source` is the element the user changed.
// Only that field is sent, so a value the card rendered earlier can never be written back over
// another editor's change. Returns null (after a log and a toast, with no GET or PUT) for an
// unknown source or a blank value. The hub master checkbox sends its enable flag and no fields.
function _csHcSnapshot(source, autoProvision) {
    const tenant = csTenant();
    const id = source && typeof source.id === 'string' ? source.id : '';
    if (!autoProvision && id === 'cs-hc-enabled') {
        return { tenant, enabled: !!source.checked, config: {}, autoProvision: false, label: 'Enable hub as source of truth' };
    }
    const field = _csHcFieldFor(id, autoProvision);
    if (!field) {
        // Refuse rather than fall back to the whole card: an unknown source must write nothing.
        console.error((autoProvision ? 'csSaveAutoProvConfig' : 'csSaveHubConfig') + ': unknown save source', id);
        showToast('Save skipped: this field is not part of the card. Reload the page and try again.', 'error');
        return null;
    }
    const col = field.col;
    const config = {};
    if (col && col.type === 'hostpick') {
        // The picker's placeholder holds the selection; [] is valid and clears the list.
        config[field.key] = _csHostPickSelected(source);
    } else if (field.key === 'vm_image_count') {
        // Clamp here and show the clamped value, so the input matches what is stored.
        let n = parseInt(source.value, 10);
        if (!Number.isFinite(n) || n < 1) n = 1;
        if (n > 20) n = 20;
        source.value = String(n);
        config[field.key] = String(n);
    } else {
        const v = (source.value || '').trim();
        // Only a schema field with allowEmpty (sim_pool) may be cleared to ''. Any other blank is
        // not saved, and the user is told so; it is never silently dropped.
        if (!v && !(col && col.allowEmpty)) {
            showToast('Blank value was not saved; edit this field to retry', 'info');
            return null;
        }
        config[field.key] = v;
    }
    return { tenant, enabled: undefined, config, autoProvision, label: field.label };
}

// One GET-merge-PUT for a snapshot. Uses only the snapshot's tenant, never a fresh csTenant().
async function _csHcPutSnapshot(snap) {
    try {
        // store.set_hub_config REPLACES (not merges), so two cards that each own a
        // subset of hub_config keys would wipe each other on save. GET the current
        // snapshot, merge our collected fields over it, then PUT the full merged
        // hub_config — the VM Auto-Provisioning card's keys are preserved.
        const base = '/tenant/' + snap.tenant + '/hub-config?tenant_id=' + snap.tenant;
        const cur = await csFetch(base, { cache: 'no-store' });
        const merged = Object.assign({}, (cur && cur.hub_config) || {}, snap.config);
        // Always send the enable flag explicitly. The standalone setter treats an omitted
        // hub_config_enabled as False, so a save that does not own the flag echoes the flag it read.
        // Only AP On (sets true) and the hub enable checkbox (its own value) change it.
        const body = { hub_config: merged, hub_config_enabled: !!(cur && cur.hub_config_enabled) };
        if (snap.autoProvision) {
            // Only a save that itself sets Auto-Provision On enables the hub push (mirrors the Overview
            // toggle in routes.py). An unrelated Auto-Provision edit cannot re-enable a hub disabled
            // elsewhere. Off PRESERVES the fetched flag (sent above), so it cannot disable the hub.
            if (String(snap.config.usb_auto_provision || '').toLowerCase() === 'on') body.hub_config_enabled = true;
        } else if (snap.enabled !== undefined) {
            body.hub_config_enabled = snap.enabled;
        }
        const r = await csFetch(base, { method: 'PUT', body: JSON.stringify(body) });
        // A write counts only when the reply says saved:true. HTTP 200 alone is not enough:
        // the standalone route answers saved:false with HTTP 200 when the command fails.
        if (!r || r.saved !== true) {
            const why = r && (r.detail || r.message || r.error);
            throw new Error(typeof why === 'string' && why ? why : 'Configuration was not saved');
        }
        csPushToast(r, 'Saved');
        return true;
    } catch (e) {
        console.error((snap.autoProvision ? 'csSaveAutoProvConfig' : 'csSaveHubConfig') + ': hub-config push failed', e);
        showToast(e.message + '. Edit ' + snap.label + ' again to retry.', 'error');
        return false;
    }
}

// Every GET-merge-PUT on hub_config (both cards) runs through this one chain.
// Resolves true only when the PUT succeeded. The chain never rejects.
function _csHcQueueSnapshot(snap) {
    csHcSaveChain = csHcSaveChain.then(() => _csHcPutSnapshot(snap));
    return csHcSaveChain;
}

// Hub Config autosave for one changed element (a field or the master checkbox). Resolves true
// only when the PUT is saved; a missing or unknown source resolves false with no request.
window.csSaveHubConfig = function (source) {
    const snap = _csHcSnapshot(source, false);
    return snap ? _csHcQueueSnapshot(snap) : Promise.resolve(false);
};

/* ===========================================================================
 * 6. Setup — hub-config + processing-modes + notifications
 *    (Onboarding PSK lives in Spoke Management now — removed from here to
 *    avoid the duplicate copy.)
 * ========================================================================= */

/* Structured "VM Auto-Provisioning" card — the grouped, source-repo-faithful
 * port of the original solutions-hpe/client-sim Setup/Proxmox panel
 * (.scratch-shpe/cs-webui/templates/index.html:490, ts-proxmox), extended with
 * Resource Thresholds + Protected VMIDs (the original card's siblings the user
 * surfaced). Owns the provisioning-behavior / template / threshold /
 * protected-VMID knobs; the rest stay in the flat Hub Config card. A `section`
 * row renders a divider (+ optional help text); every other row is a field.
 * Element ids use the cs-ap- prefix (distinct from the Hub Config card's
 * cs-hc-) so the two cards' saves never cross-read. Save is GET-merge-PUT — see
 * csSaveHubConfig for why (store.set_hub_config REPLACES, not merges). */
const CS_AUTOPROV_FIELDS = [
    { section: 'Provisioning Behavior' },
    { key: 'usb_auto_provision',   label: 'Auto-Provision VMs',            type: 'onoff' },
    { key: 'usb_missing_timeout',  label: 'Destroy after missing (minutes)', type: 'number', ph: '60', min: 1 },
    { key: 'usb_max_slots',        label: 'Max VMs per host',              type: 'number', ph: '24', min: 1, max: 256 },
    // Proxmox resource pool new sim clients are cloned into (qm clone --pool).
    // Options come from the hosts themselves — a pool that doesn't exist makes
    // every clone fail, so this is a dropdown, never free text. allowEmpty so
    // "— none —" can actually CLEAR it (the save loop skips blank values).
    { key: 'sim_pool',             label: 'Proxmox Pool (new sim clients)', type: 'pool', allowEmpty: true, full: true },
    // Resource thresholds act on the 1-hour rolling average (pxmx agent records
    // cpu_samples/mem_samples rings). Above the provision threshold → no new
    // VMs; above the delete threshold → newest sim VM is removed (one/cycle).
    // Stored as % (0-100); the cs speak clamps + threads them into usb_config.
    { section: 'Resource Thresholds (1-hour average)',
      help: 'When the 1-hour rolling average exceeds the provision threshold no new VMs are spun up. When it exceeds the delete threshold the newest sim VM is removed (one per cycle). Values apply only after a full hour of telemetry data is available.' },
    { key: 'cpu_provision_threshold', label: 'CPU — Block provisioning above (%)', type: 'number', ph: '80', min: 0, max: 100 },
    { key: 'cpu_delete_threshold',    label: 'CPU — Delete VM above (%)',        type: 'number', ph: '90', min: 0, max: 100 },
    { key: 'mem_provision_threshold', label: 'Memory — Block provisioning above (%)', type: 'number', ph: '80', min: 0, max: 100 },
    { key: 'mem_delete_threshold',    label: 'Memory — Delete VM above (%)',        type: 'number', ph: '90', min: 0, max: 100 },
    // Clone-source templates (clone FROM these). Accept EITHER a VMID (numeric,
    // e.g. 100) OR a template NAME (text, e.g. debian-12-template) — the pxmx
    // agent resolves a name to its vmid via `qm list` (must be unique on the
    // host; multiple/no matches log an error and skip cloning). The agent
    // excludes clone sources from the VMID allocation pool; keep them OUTSIDE
    // vmid_start/vmid_end and cluster-consistent. Hub key vm_image_* is remapped
    // to image*_template_id by the cs speak (_HUB_KEY_REMAP) before landing in
    // settings + usb_config.
    { section: 'VM Templates' },
    // Dynamic VM Images section: a count (vm_image_count) then N rows of
    // (vm_image_{i}_template_id = VMID or name) + (vm_image_{i}_pct). Rendered by
    // csApVmImagesHtml and saved one field at a time by csSaveAutoProvConfig.
    { type: 'vm_images', full: true },
    { section: 'Parallel Provisioning' },
    { key: 'reclone_concurrency', label: 'Max parallel operations', type: 'number', ph: '1', min: 1, max: 20 },
    // Comma-separated ints AND ranges ("9000, 9005-9007"). VM 1001 is always
    // protected regardless — the cs speak merges it into the emitted list.
    { section: 'Protected VMIDs',
      help: 'Comma-separated VMIDs that cannot be started, stopped, recloned, or deleted. VM 1001 is always protected.' },
    { key: 'protected_vmids', label: 'Protected VMIDs', type: 'text', ph: '9000, 9005-9007', full: true },
];

// Dynamic "VM Images" section for the VM Auto-Provisioning card: a count
// (vm_image_count) then one row per image — a VMID/name (vm_image_{i}_template_id)
// and a % target (vm_image_{i}_pct). The pxmx clone engine fills the fleet to
// these proportions. Values come from hub_config (hc); inputs use the cs-ap-
// prefix; csSaveAutoProvConfig saves each one when it changes.
function csApVmImageRowsHtml(hc, count) {
    let out = '';
    for (let i = 1; i <= count; i++) {
        const tid = hc['vm_image_' + i + '_template_id'];
        const pct = hc['vm_image_' + i + '_pct'];
        out += `<div class="flex items-center gap-2">
          <span class="text-xs text-slate-500 w-16 shrink-0">Image ${i}</span>
          <input id="cs-ap-vm_image_${i}_template_id" type="text" value="${csEscape(tid != null ? String(tid) : '')}" placeholder="VMID or template name" onchange="csSaveAutoProvConfig(this)" class="flex-1 bg-white border border-slate-300 rounded-md px-3 py-2 text-sm">
          <input id="cs-ap-vm_image_${i}_pct" type="number" min="0" max="100" value="${csEscape(pct != null ? String(pct) : '')}" placeholder="%" onchange="csSaveAutoProvConfig(this)" class="w-20 bg-white border border-slate-300 rounded-md px-3 py-2 text-sm">
          <span class="text-xs text-slate-500">%</span>
        </div>`;
    }
    return out;
}

function csApVmImagesHtml(hc) {
    let count = parseInt(hc.vm_image_count, 10);
    if (!Number.isFinite(count) || count < 1) count = 1;
    if (count > 20) count = 20;
    return `<div class="md:col-span-3">
      <label class="text-xs text-slate-500">VM Images (number of clone-source images)
        <input id="cs-ap-vm_image_count" type="number" min="1" max="20" value="${count}" onchange="csApVmImagesRebuild()" class="w-32 bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1 block">
      </label>
      <p class="text-xs text-slate-500 mt-1 mb-1 leading-snug">Set how many images, then a VMID or template name and a % for each. The %s should total 100.</p>
      <div id="cs-ap-vm-images-rows" class="space-y-2 mt-1">${csApVmImageRowsHtml(hc, count)}</div>
    </div>`;
}

// Re-render the image rows when the count changes, preserving values already
// typed (read them back out of the current inputs before rebuilding).
window.csApVmImagesRebuild = function () {
    const countEl = csEl('cs-ap-vm_image_count');
    const rowsEl = csEl('cs-ap-vm-images-rows');
    if (!countEl || !rowsEl) return;
    let count = parseInt(countEl.value, 10);
    if (!Number.isFinite(count) || count < 1) count = 1;
    if (count > 20) count = 20;
    const hc = {};
    rowsEl.querySelectorAll('input').forEach(inp => {
        const m = String(inp.id || '').match(/^cs-ap-(vm_image_\d+_(?:template_id|pct))$/);
        if (m) hc[m[1]] = inp.value;
    });
    rowsEl.innerHTML = csApVmImageRowsHtml(hc, count);
    // The count is the only field this change saves; the rows above are local until edited.
    return csSaveAutoProvConfig(countEl);
};

async function csSetupAutoProvConfigCard() {
    let hc = {}, enabled = false;
    try {
        const data = await csFetch('/tenant/' + csTenant() + '/hub-config');
        enabled = !!(data && data.hub_config_enabled);
        hc = (data && data.hub_config) || {};
    } catch (e) { console.error('csSetupAutoProvConfigCard: hub-config fetch failed', e); }
    const rows = CS_AUTOPROV_FIELDS.map(col => {
        if (col.section) {
            const help = col.help ? `<p class="text-xs text-slate-500 mt-1 mb-1 leading-snug">${csEscape(col.help)}</p>` : '';
            return `<div class="md:col-span-3 mt-2"><p class="text-xs font-bold text-slate-500 mb-1">${csEscape(col.section)}</p>${help}</div>`;
        }
        if (col.type === 'vm_images') return csApVmImagesHtml(hc);
        const valRaw = hc[col.key];
        const valStr = (valRaw != null && typeof valRaw !== 'object') ? String(valRaw)
                     : (typeof valRaw === 'object' && valRaw != null) ? JSON.stringify(valRaw) : '';
        const label = `<label class="text-xs text-slate-500 ${col.full ? 'md:col-span-3' : ''}">${csEscape(col.label)}`;
        let input;
        if (col.type === 'onoff') input = _csHcOnOff('cs-ap-' + col.key, valRaw, 'csSaveAutoProvConfig');
        else if (col.type === 'pool') { input = csPoolSelectHtml(valStr); csPoolOptionsAsync(valStr); }
        else if (col.type === 'number') input = `<input id="cs-ap-${col.key}" type="number" value="${csEscape(valStr)}" ${col.min != null ? `min="${col.min}"` : ''} ${col.max != null ? `max="${col.max}"` : ''} placeholder="${csEscape(col.ph || '')}" onchange="csSaveAutoProvConfig(this)" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">`;
        else input = `<input id="cs-ap-${col.key}" type="text" value="${csEscape(valStr)}" placeholder="${csEscape(col.ph || '')}" onchange="csSaveAutoProvConfig(this)" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">`;
        return `${label}${input}</label>`;
    }).join('');
    const note = enabled ? '<span class="text-slate-500">Hub-owned knobs; saved automatically as you edit (a select/checkbox on change, a text/number field when you click or tab away). Turning Auto-Provision VMs On also enables hub config (mirrors the Overview/USB toggle).</span>'
        : '<span class="text-amber-600">Hub config is not enabled — auto-save pushes to spokes only when Auto-Provision VMs is On (which enables hub config) or after you enable it in the Hub Config card below.</span>';
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">VM Auto-Provisioning ${helpIcon('cs', null, 'Simulations help')}</h3>
      <p class="text-xs text-slate-500 mb-3">${note}</p>
      <div class="grid grid-cols-1 md:grid-cols-3 gap-3">${rows}</div>
    </div>`;
}

// ── Proxmox pool picker ──────────────────────────────────────────────────────
// Options are pulled from the pxmx hosts (never free text): a pool that does not
// exist on a host makes every clone there FAIL, so the operator picks from what
// the fleet actually reports. A pool present on only SOME hosts is still offered
// but flagged, because that is exactly the case that would half-work.
function csPoolSelectHtml(selected) {
    return `<div class="mt-1 flex flex-wrap items-center gap-2">
        <select id="cs-ap-sim_pool" onchange="csSaveAutoProvConfig(this)"
                class="bg-white border border-slate-300 rounded-md px-3 py-2 text-sm min-w-[16rem]">
          <option value="">— none —</option>
          ${selected ? `<option value="${csEscape(selected)}" selected>${csEscape(selected)}</option>` : ''}
        </select>
        <span id="cs-ap-pool-note" class="text-xs text-slate-500">loading pools…</span>
        <button onclick="csPoolAddExisting()" title="Add sim VMs that were provisioned BEFORE a pool was set. New clones join automatically."
                class="bg-white hover:bg-slate-50 text-slate-600 border border-slate-300 px-2.5 py-1 rounded-full text-xs font-bold">Add existing VMs</button>
      </div>`;
}

async function csPoolOptionsAsync(selected) {
    let d = {};
    try { d = await csFetch(`/${csTenant()}/pools?tenant_id=${csTenant()}`) || {}; }
    catch (e) {
        const n = csEl('cs-ap-pool-note');
        if (n) { n.textContent = 'could not load pools — keeping the current value'; n.className = 'text-xs text-amber-600'; }
        return;
    }
    const sel = csEl('cs-ap-sim_pool'); if (!sel) return;
    const pools = d.pools || [];
    const byPool = d.by_pool || {};
    const hosts = d.hosts || [];
    sel.innerHTML = `<option value="">— none —</option>` + pools.map(p => {
        const on = byPool[p] || [];
        const partial = hosts.length && on.length && on.length < hosts.length;
        const lbl = partial ? `${p} (only ${on.length}/${hosts.length} hosts)` : p;
        return `<option value="${csEscape(p)}" ${p === selected ? 'selected' : ''}>${csEscape(lbl)}</option>`;
    }).join('');
    // A previously-saved pool that no host reports any more must stay selectable,
    // otherwise re-rendering the card would silently clear a working config.
    if (selected && pools.indexOf(selected) < 0) {
        sel.insertAdjacentHTML('beforeend',
            `<option value="${csEscape(selected)}" selected>${csEscape(selected)} (not found on any host)</option>`);
    }
    const note = csEl('cs-ap-pool-note');
    if (note) {
        const errs = Object.keys(d.errors || {});
        if (!pools.length) { note.textContent = 'no pools defined on any host'; note.className = 'text-xs text-slate-500'; }
        else if (errs.length) { note.textContent = `${pools.length} pool(s) · could not read: ${errs.join(', ')}`; note.className = 'text-xs text-amber-600'; }
        else { note.textContent = `${pools.length} pool(s) across ${hosts.length} host(s)`; note.className = 'text-xs text-slate-500'; }
    }
}

window.csPoolAddExisting = async function () {
    const sel = csEl('cs-ap-sim_pool');
    const pool = sel ? (sel.value || '').trim() : '';
    if (!pool) { showToast('Pick a pool first.', 'info'); return; }
    if (!confirm(`Add existing sim VMs to pool '${pool}'?\n\nOnly VMs in the sim VMID range are touched. A VM already in another pool is reported, not moved.`)) return;
    try {
        const r = await csFetch(`/${csTenant()}/pools/add-existing?tenant_id=${csTenant()}`, {
            method: 'POST', body: JSON.stringify({ pool }) });
        const errs = Object.entries((r && r.errors) || {});
        if (errs.length) showToast(`Added ${r.added || 0} VM(s) to '${pool}' — failed: ${errs.map(([h, m]) => h + ': ' + m).join('; ')}`, 'error');
        else showToast(`Added ${r.added || 0} VM(s) to pool '${pool}'.`, 'success');
    } catch (e) { showToast('Add to pool failed: ' + ((e && e.message) || e), 'error'); }
};

// Auto-Provisioning autosave for one changed element. Saves only that field (see _csHcSnapshot).
window.csSaveAutoProvConfig = async function (source) {
    // Snapshot the one changed field now, before any await.
    const snap = _csHcSnapshot(source, true);
    if (!snap) return false;
    // Same queue as csSaveHubConfig: each GET-merge-PUT replaces hub_config, so the two cards
    // must not interleave.
    const saved = await _csHcQueueSnapshot(snap);
    if (saved) await _csRefreshApStatusAfterSave();
    return saved;
};

// Keeps the Overview/USB auto-provision checkbox + status in sync after a successful save (same
// underlying key). It runs outside the config-write queue, so a slow refresh cannot stall later
// saves. A refresh failure is logged and toasted as a refresh failure: the config write succeeded.
async function _csRefreshApStatusAfterSave() {
    if (typeof csRefreshAutoProvStatus !== 'function') return;
    // csRefreshAutoProvStatus reports its own HTTP/status failures by returning false (it logs them).
    // Only an unexpected thrown error lands in the catch. Neither path is reported as a failed save.
    let refreshed = false;
    try {
        refreshed = await csRefreshAutoProvStatus(true);
    } catch (e) {
        console.error('csSaveAutoProvConfig: auto-provision status refresh threw unexpectedly', e);
    }
    if (!refreshed) {
        showToast('Config saved, but the auto-provision status did not refresh; the status shown may be stale.', 'error');
    }
}

async function csRenderSetup() {
    csSetToolbar('');
    let modesCard = '';
    try { modesCard = await csProcessingModesCard(); } catch (e) { console.error('csRenderSetup: processing-modes card load failed', e); modesCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">${csErrorBox('Processing Modes', e).replace('py-10', 'py-6')}</div>`; }
    let l1Card = '';
    try { l1Card = await csL1SwitchesCard(); } catch (e) { console.error('csRenderSetup: L1 switches card load failed', e); l1Card = `<div class="hpe-card rounded-lg p-5 shadow-sm">${csErrorBox('L1 Switches', e).replace('py-10', 'py-6')}</div>`; }
    csSet(`<div class="space-y-4">${modesCard}${l1Card}</div>`);
    // Wire the L1 toggle after render — the ratchet forbids new inline on*=
    // handlers, so addEventListener on the fresh node is the wired shape.
    _csWireL1Toggle();
}

// CS → Setup: the per-tenant "Configure L1 Switches" gate. When on, the
// Simulations nav exposes the L1 Switches (Virtual Switch Board) submenu for
// this tenant. The flag lives in the tenant's hub-config and is hub-side only
// (never pushed to the cs spoke — the VSB runs on the nw spoke), so saving it
// is a plain toggle POST, not a config push.
async function csL1SwitchesCard() {
    const data = await csFetch('/' + csTenant() + '/l1-config');
    const on = !!(data && data.configure_l1_switches);
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">L1 Switches ${helpIcon('cs', null, 'Simulations help')}</h3>
      <p class="text-xs text-slate-500 mb-3">Exposes the <b>L1 Switches</b> tab for this tenant: connect or disconnect 2+ switch ports on the tenant's L1 switches (Virtual Switch Board — SVLANs from 1, an optional tap port, OOBM management, no ISL) and view <code>show virtual-switchboard</code> status through the tenant's Network Devices (nw) spoke.</p>
      <label class="flex items-center gap-2 text-sm text-slate-600 cursor-pointer" title="Show the L1 Switches (Virtual Switch Board) tab for this tenant">
        <input id="cs-l1-toggle" type="checkbox" ${on ? 'checked' : ''}>
        Configure L1 Switches
      </label>
    </div>`;
}

// Wire the toggle after the card renders (idempotent across re-renders via the
// dataset flag; the save handler lives in csSaveL1Config below).
function _csWireL1Toggle() {
    const cb = csEl('cs-l1-toggle');
    if (!cb || cb.dataset.lmL1Wired) return;
    cb.dataset.lmL1Wired = '1';
    cb.addEventListener('change', () => { csSaveL1Config(cb); });
}

// Save the gate (POST toggle-l1-config), revert the checkbox on failure, and
// nudge the nav-side flag (main.js _refreshCsL1Flag) so the L1 Switches tab
// appears/disappears without a reload.
async function csSaveL1Config(cb) {
    const want = !!cb.checked;
    cb.disabled = true;
    try {
        await csFetch('/' + csTenant() + '/toggle-l1-config', { method: 'POST', body: JSON.stringify({ enabled: want }) });
        showToast(want ? 'L1 Switches enabled — the tab is now in the Simulations nav.' : 'L1 Switches disabled.', 'success');
        // Refresh the nav flag so the submenu follows the save (forced: the
        // server value just changed; not quiet: this caller owns no re-render).
        if (typeof _refreshCsL1Flag === 'function') _refreshCsL1Flag(true);
    } catch (e) {
        console.error('csSaveL1Config: save failed', e);
        cb.checked = !want;   // revert — the save did not apply
        showToast(e.message || 'Could not save the L1 Switches setting.', 'error');
    } finally {
        cb.disabled = false;
    }
}

async function csProcessingModesCard() {
    const data = await csFetch('/' + csTenant() + '/settings');
    const modes = (data && data.processing_modes) || {};
    const features = [['central_api', 'Central API'], ['teams', 'Teams'], ['email', 'Email']];
    // Unset == CENTRALIZED at runtime (store.central_api_is_centralized: only an
    // explicit 'distributed' opts out). The hub polls Central itself and shows its
    // checks with no spoke assigned, so an unconfigured tenant defaults to
    // centralized here to match the backend.
    const opts = (cur) => {
        if (!cur) cur = 'centralized';
        return ['centralized', 'distributed'].map(v =>
            `<option value="${v}" ${cur === v ? 'selected' : ''}>${v.charAt(0).toUpperCase() + v.slice(1)}</option>`).join('');
    };
    const fields = features.map(([k, label]) => `<label class="text-xs text-slate-500">${csEscape(label)}
      <select id="cs-pm-${k}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">${opts(modes[k])}</select>
    </label>`).join('');
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">Processing Modes ${helpIcon('cs', null, 'Simulations help')}</h3>
      <div class="grid grid-cols-1 md:grid-cols-3 gap-3">${fields}</div>
      <div class="flex justify-end mt-4"><button onclick="csSaveProcessingModes()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-5 py-2 rounded-full text-sm font-bold shadow-sm">Save Modes</button></div>
    </div>`;
}

window.csSaveProcessingModes = async function () {
    const features = ['central_api', 'teams', 'email'];
    try {
        for (const k of features) {
            const v = csEl('cs-pm-' + k) && csEl('cs-pm-' + k).value;
            if (v) await csFetch('/hub/tenants/' + csTenant() + '/processing-modes', { method: 'PATCH', body: JSON.stringify({ [k]: v }) });
        }
        showToast('Saved.', 'success');
    } catch (e) { console.error('csSaveProcessingModes: save failed', e); showToast(e.message, 'error'); }
};

async function csNotificationsCard() {
    const data = await csFetch('/' + csTenant() + '/settings');
    const n = (data && data.notifications) || {};
    const f = (id, label, val) => `<label class="text-xs text-slate-500">${csEscape(label)}
      <input id="${id}" value="${csEscape(val != null ? val : '')}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
    </label>`;
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">Notifications ${helpIcon('cs', null, 'Simulations help')}</h3>
      <p class="text-xs text-slate-500 mb-3">The hub sends this tenant's spoke out-of-contact alerts using the hub's configured email provider (Hub → Setup → Notifications). Just enter where this tenant's alerts should go.</p>
      <div class="grid grid-cols-1 gap-3">
        ${f('cs-notif-emails', 'To Emails (comma-separated)', Array.isArray(n.to_emails) ? n.to_emails.join(', ') : (n.to_emails || ''))}
      </div>
      <div class="mt-4 flex justify-end"><button onclick="csSaveNotifications()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-5 py-2 rounded-full text-sm font-bold shadow-sm">Save Notifications</button></div>
    </div>`;
}

window.csSaveNotifications = async function () {
    const body = {
        to_emails: csEl('cs-notif-emails') && csEl('cs-notif-emails').value
    };
    try {
        await csFetch('/' + csTenant() + '/settings/notifications', { method: 'POST', body: JSON.stringify(body) });
        showToast('Saved.', 'success');
    } catch (e) { console.error('csSaveNotifications: save failed', e); showToast(e.message, 'error'); }
};

/* ===========================================================================
 * 6b. Setup sub-tabs (Wave 2) — Central API / Proxmox / GitHub / Security /
 *     Notifications. The 'General' overview child is
 *     csRenderSetup above; the rest are registered below.
 * ========================================================================= */

async function csSetupAutoProvCard() {
    let on = false, present = 0, unknown = 0;
    try {
        const s = await csFetch(`/${csTenant()}/usb-provisioning-status?tenant_id=${csTenant()}`);
        on = String(s.usb_auto_provision || 'off').toLowerCase() === 'on';
    } catch (e) { console.error('csSetupAutoProvCard: usb-provisioning-status fetch failed, defaulting to off', e); }
    // Present/Unknown USB come from the SAME source the VM Server Overview and
    // USB views use (csVmLoad → per-host proxmox.present_usb/unknown_usb arrays,
    // summed across the fleet), so the Setup counts always match Overview/USB
    // instead of reading 0 from a separate endpoint's spoke-level field when the
    // shape differs or a spoke isn't relaying.
    try {
        const hosts = await csVmLoad();
        present = (hosts || []).reduce((n, h) => n + csPresentUsbCount(h), 0);
        unknown = (hosts || []).reduce((n, h) => n + csUnknownUsbCount(h), 0);
    } catch (e) { console.error('csSetupAutoProvCard: vm load for USB counts failed, defaulting to 0', e); }
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">Dongle / Auto-Provisioning ${helpIcon('cs', null, 'Simulations help')}</h3>
      <div class="grid grid-cols-3 gap-3 mb-3">${csStat('Auto-Provision', on ? 'On' : 'Off')}${csStat('Present USB', present)}${csStat('Unknown USB', unknown)}</div>
      <label class="flex items-center gap-2 text-sm text-slate-600">
        <input id="cs-setup-autoprov" type="checkbox" ${on ? 'checked' : ''} onchange="csToggleAutoProvision(this.checked)"/>
        Provision unassigned dongles automatically
      </label>
    </div>`;
}

// ── Central API ─────────────────────────────────────────────────────────────
async function csRenderSetupCentralApi() {
    csSetToolbar('');
    // Connection creds + mode live in central_config (surfaced via the
    // central-status aggregate); sites/checks live in central_sites_config.
    let conn = {}, sites = {};
    try { conn = await csFetch(`/aggregate/central-status?tenant_id=${csTenant()}`); } catch (e) { console.error('csRenderSetupCentralApi: central-status fetch failed, defaulting to {}', e); conn = {}; }
    try { sites = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`); } catch (e) { console.error('csRenderSetupCentralApi: central-sites-config fetch failed, defaulting to {}', e); sites = {}; }
    conn = conn || {}; sites = sites || {};
    const hc = conn.hub_central_config || {};
    const mode = conn.mode || (hc.api_version === 'new_central' ? 'central' : 'classic');
    const sm = (sites.site_mappings && typeof sites.site_mappings === 'object') ? sites.site_mappings : {};
    const mc = Array.isArray(sites.monitored_checks) ? sites.monitored_checks : [];
    const hw = Array.isArray(sites.hardware_checks) ? sites.hardware_checks : [];
    // Site-mapping <select>s seed SYNCHRONOUSLY from the existing mappings so the
    // form renders instantly (no blocking on the slow Central browse). The full
    // option lists (discovered Central sites + simulated wireless sites) are
    // refreshed in place AFTER render by _csRefreshSiteSelects — no re-render,
    // so an open dropdown doesn't flash/close and each row keeps its selection.
    const _wirelessSites = Object.keys(sm);
    const _discoveredSites = Array.from(new Set(Object.values(sm).filter(Boolean)));
    window._csWirelessSites = _wirelessSites.slice();
    window._csCentralSites = _discoveredSites.slice();
    window._csCscMonitoredChecks = mc.map(c => ({ type: c.type || 'alert', id: c.id, name: c.name || c.id }));
    window._csCscCatalog = null;

    const val = id => (csEl(id) && csEl(id).value) || '';
    const f = (id, label, v, type) => `<label class="text-xs text-slate-500">${csEscape(label)}
      <input id="${id}" ${type === 'password' ? 'type="password"' : 'type="text"'} value="${csEscape(v != null ? v : '')}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1"></label>`;
    // Render credential state without ever placing a stored secret in the DOM.
    const secretField = (id, label, isSet, clearId) => `<div>
      ${f(id, label, '', 'password')}
      <div class="mt-1 flex items-center justify-between gap-2 text-xs text-slate-500">
        <span>${isSet ? 'Credential saved; leave blank to keep it.' : 'No credential saved; Clear also removes a stale spoke copy.'}</span>
        <label class="inline-flex items-center gap-1"><input id="${clearId}" type="checkbox"> Clear</label>
      </div>
    </div>`;
    const modeSel = `<select id="cs-csc-mode" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
      <option value="classic" ${mode === 'classic' ? 'selected' : ''}>Classic (access token)</option>
      <option value="central" ${mode === 'central' ? 'selected' : ''}>Central (OAuth client)</option>
    </select>`;

    // Known Aruba Central API regional gateways (new Central platform). Rendered as a
    // <datalist> so Cluster URL is a dropdown of known clusters AND still accepts a typed
    // custom URL (private clusters, classic /oauth2/token hosts, future regions).
    // Source: developer.arubanetworks.com new-central docs "Making API Calls".
    const CENTRAL_CLUSTERS = [
        ['US-1 (prod)', 'https://us1.api.central.arubanetworks.com'],
        ['US-2', 'https://us2.api.central.arubanetworks.com'],
        ['US-West-4', 'https://us4.api.central.arubanetworks.com'],
        ['US-West-5', 'https://us5.api.central.arubanetworks.com'],
        ['US-East-1', 'https://us6.api.central.arubanetworks.com'],
        ['Canada-1', 'https://ca1.api.central.arubanetworks.com'],
        ['EU-1', 'https://de1.api.central.arubanetworks.com'],
        ['EU-Central-2', 'https://de2.api.central.arubanetworks.com'],
        ['EU-Central-3', 'https://de3.api.central.arubanetworks.com'],
        ['UK', 'https://gb1.api.central.arubanetworks.com'],
        ['APAC-1 (India)', 'https://in1.api.central.arubanetworks.com'],
        ['APAC-East-1 (Japan)', 'https://jp1.api.central.arubanetworks.com'],
        ['APAC-South-1 (Australia)', 'https://au1.api.central.arubanetworks.com'],
        ['UAE-North-1', 'https://ae1.api.central.arubanetworks.com'],
        ['China', 'https://cn1.api.central.arubanetworks.com.cn'],
        ['Internal', 'https://internal.api.central.arubanetworks.com'],
        // Dev clusters: third element is the cluster's own SSO token URL.
        ['Dev - Cordelia', 'https://cnx-apigw-cordelia.arubadev.cloud.hpe.com', 'https://pavo-sso.common.cloud.hpe.com/as/token.oauth2'],
    ];
    _csCentralClusters = CENTRAL_CLUSTERS;
    const clusterField = `<label class="text-xs text-slate-500">Cluster URL
      <input id="cs-csc-cluster" list="cs-central-clusters" value="${csEscape(hc.cluster_url || '')}" data-cs-central-pick="cs-csc" placeholder="select a known cluster or type a custom URL" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
      <datalist id="cs-central-clusters">${CENTRAL_CLUSTERS.map(([region, url]) => `<option value="${url}" label="${csEscape(region)}">`).join('')}</datalist>
    </label>
    <div class="md:col-span-2">
      <label class="text-xs text-slate-500 inline-flex items-center gap-2">
        <input id="cs-csc-ssoovr" type="checkbox" ${hc.token_url ? 'checked' : ''} data-cs-central-sso="cs-csc"> Override SSO token URL (dev / private clusters)
      </label>
      <input id="cs-csc-tokenurl" value="${csEscape(hc.token_url || '')}" placeholder="https://…/as/token.oauth2" class="${hc.token_url ? '' : 'hidden '}w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
      <span class="block text-xs text-slate-500 mt-1">Unticked: the default HPE SSO (or GreenLake when a workspace is set) is used.</span>
    </div>`;

    const connCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">Central API Connection ${helpIcon('cs', null, 'Simulations help')}</h3>
      <p class="text-xs text-slate-500 mb-3">Aruba Central cluster credentials are never returned by the status API. Leave secret fields blank to keep saved credentials, or select Clear to remove one.</p>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        <label class="text-xs text-slate-500">Mode${modeSel}</label>
        ${clusterField}
        ${f('cs-csc-clientid', 'Client ID', hc.client_id)}
        ${f('cs-csc-customerid', 'Customer ID', hc.customer_id)}
        ${secretField('cs-csc-clientsecret', 'Client Secret', hc.client_secret_set, 'cs-csc-clientsecret-clear')}
        ${secretField('cs-csc-accesstoken', 'Access Token (classic)', hc.access_token_set, 'cs-csc-accesstoken-clear')}
        ${secretField('cs-csc-refreshtoken', 'Refresh Token (classic)', hc.refresh_token_set, 'cs-csc-refreshtoken-clear')}
        <label class="text-xs text-slate-500">Poll interval (minutes)
          <input id="cs-csc-pollmin" type="number" min="1" step="1" value="${Math.max(1, Math.round((Number(hc.poll_interval_s) || 300) / 60))}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">How often the hub polls Aruba Central for this tenant (default 5, minimum 1).</span>
        </label>
        <div class="md:col-span-2 mt-1 pt-3 border-t border-slate-200">
          <p class="text-xs font-bold text-slate-500 mb-1">Client-count check thresholds</p>
          <p class="text-xs text-slate-500 mb-2">Controls how the <b>Steady Client Count</b> dashboard check colours a site. Two independent rules: a drop vs the recent hourly average, and a sustained fall below the site's historical peak.</p>
        </div>
        <label class="text-xs text-slate-500">Warning — drop vs recent average (%)
          <input id="cs-csc-cc-warn" type="number" min="0" max="100" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.warn_pct != null) ? hc.cc_thresholds.warn_pct : 20}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Amber when a site's count is this % below its last-hour average (default 20).</span>
        </label>
        <label class="text-xs text-slate-500">Error — drop vs recent average (%)
          <input id="cs-csc-cc-error" type="number" min="0" max="100" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.error_pct != null) ? hc.cc_thresholds.error_pct : 50}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Red when the drop reaches this % (default 50; kept ≥ warning).</span>
        </label>
        <label class="text-xs text-slate-500">Sustained die-off — % of peak
          <input id="cs-csc-cc-dieoff" type="number" min="0" max="100" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.die_off_pct != null) ? hc.cc_thresholds.die_off_pct : 20}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Red when the hourly average falls below this % of the 7/30-day peak, even without a fresh drop (default 20). <b>Set 0 to disable</b> — this is the rule that reddens sites sitting well below their peak.</span>
        </label>
        <label class="text-xs text-slate-500">Die-off — minimum peak (clients)
          <input id="cs-csc-cc-minpeak" type="number" min="1" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.min_peak != null) ? hc.cc_thresholds.min_peak : 5}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Only arm die-off when the peak is at least this many clients, so a quiet site can't false-trigger (default 5).</span>
        </label>
      </div>
      <div class="flex justify-end gap-2 mt-4">
        <button onclick="csSaveCentralConn()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-2 rounded-full text-sm font-bold">Save Connection</button>
        <button onclick="csTestCentral()" class="bg-slate-200 text-slate-700 px-4 py-2 rounded-full text-sm font-bold">Test Central</button>
      </div>
      <div id="cs-csc-test" class="mt-3 text-xs text-slate-500"></div>
    </div>`;

    const smRows = Object.keys(sm).map(w => csCscSmRow(w, sm[w])).join('');
    const hwRows = hw.map(h => csCscHwRow(h.id, h.name, h.device_type)).join('');
    const mcList = (mc && mc.length) ? mc.map(c => `<div class="text-xs text-slate-600">• ${csEscape(c.name || c.id)} <span class="text-slate-500 font-mono">(${csEscape(c.type || 'alert')}/${csEscape(c.id)})</span></div>`).join('')
        : '<p class="text-xs text-slate-500 italic">None configured. Load the available-checks catalog to pick Aruba Central alerts/insights.</p>';

    const sitesCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">Sites &amp; Checks ${helpIcon('cs', null, 'Simulations help')}</h3>
      <p class="text-xs text-slate-500 mb-3">Hub-owned site mappings + Aruba Central sim/hardware monitors. Pushed to the spoke as <code>central_sites_config</code> and applied to the spoke's runtime monitoring when hub-managed.</p>

      <div class="flex items-center gap-2 mb-2">
        <button onclick="csLoadCentralAvailable()" class="bg-slate-200 text-slate-700 px-3 py-1.5 rounded-full text-xs font-bold">Load available checks</button>
        <span id="cs-csc-catalog-msg" class="text-xs text-slate-500"></span>
      </div>

      <p class="text-xs font-bold text-slate-500 mt-4 mb-1">Site Mappings (wireless site → Central site)</p>
      ${_discoveredSites.length ? `<p class="text-xs text-slate-500 mb-1">${_discoveredSites.length} Central site(s) discovered — pick from the dropdown (refreshes as more are found).</p>` : '<p class="text-xs text-slate-500 mb-1">No Central sites discovered yet (check the connection); the dropdown lists discovered sites once loaded.</p>'}
      <div id="cs-csc-sm-rows" class="space-y-2">${smRows || '<p class="text-xs text-slate-500 italic">No site mappings.</p>'}</div>
      <button onclick="csCscAddSm()" class="mt-2 text-xs text-primary-text font-bold hover:underline">+ Add mapping</button>

      <p class="text-xs font-bold text-slate-500 mt-4 mb-1">Monitored Checks</p>
      <div id="cs-csc-monitored">${mcList}</div>

      <p class="text-xs font-bold text-slate-500 mt-4 mb-1">Hardware Checks</p>
      <div id="cs-csc-hw-rows" class="space-y-2">${hwRows || '<p class="text-xs text-slate-500 italic">No hardware checks.</p>'}</div>
      <button onclick="csCscAddHw()" class="mt-2 text-xs text-primary-text font-bold hover:underline">+ Add hardware check</button>

      <div class="flex justify-end gap-2 mt-4">
        <button onclick="csSaveCentralSites()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-2 rounded-full text-sm font-bold">Save Sites &amp; Checks</button>
      </div>
    </div>`;

    csSet(`<div class="max-w-4xl space-y-4">${connCard}${sitesCard}</div>`);
    // Refresh the site-mapping <select> options AFTER the form is on screen —
    // rewrites each row's options in place (no re-render), so a dropdown stays
    // open and each row keeps its selection. Fire-and-forget; the slow Central
    // browse can't block the tab.
    _csRefreshSiteSelects();
}

// Build <option> markup for a site <select>: a blank "— select —" first, then
// every known site, with `current` always present and selected (so an existing
// mapping to a site not in the discovered list still shows). Sorted for stable
// display.
function _csSiteOptions(list, current) {
    const set = new Set((list || []).filter(Boolean));
    if (current) set.add(current);
    const opts = Array.from(set).sort();
    const cur = current || '';
    return [`<option value=""${cur === '' ? ' selected' : ''}>— select —</option>`]
        .concat(opts.map(o => `<option value="${csEscape(o)}"${o === cur ? ' selected' : ''}>${csEscape(o)}</option>`))
        .join('');
}

// Refresh the site-mapping <select> options AFTER render: fetch the full
// wireless + Central site lists, merge into the window globals, then rewrite
// each row's <select> options in place (preserving its current selection). No
// re-render, so an open dropdown doesn't flash/close.
async function _csRefreshSiteSelects() {
    // Wireless sites (fast, local): connected clients' config.wsite.
    try {
        const cl = await csFetch(`/aggregate/clients?tenant_id=${csTenant()}`) || {};
        const rows = cl.clients || cl.rows || [];
        const found = rows.map(c => (c.config && c.config.wsite) || c.wsite).filter(Boolean);
        window._csWirelessSites = Array.from(new Set((window._csWirelessSites || []).concat(found))).sort();
    } catch (e) { /* clients optional */ }
    // Central sites (slower: forwards to the spoke's Central browse).
    try {
        const b = await csCentralBrowse();
        const found = ((b && b.sites) || []).map(s => s && s.name).filter(Boolean);
        window._csCentralSites = Array.from(new Set((window._csCentralSites || []).concat(found))).sort();
    } catch (e) { /* browse optional */ }
    document.querySelectorAll('#cs-csc-sm-rows .cs-csc-sm-row').forEach(row => {
        const wSel = row.querySelector('[data-cs-sm-w]');
        const cSel = row.querySelector('[data-cs-sm-c]');
        if (wSel) { const cur = wSel.value; wSel.innerHTML = _csSiteOptions(window._csWirelessSites, cur); wSel.value = cur; }
        if (cSel) { const cur = cSel.value; cSel.innerHTML = _csSiteOptions(window._csCentralSites, cur); cSel.value = cur; }
    });
}

function csCscSmRow(w, c) {
    const selCls = 'flex-1 bg-white border border-slate-300 rounded-md px-2 py-1.5 text-xs text-slate-700 outline-none focus:ring-2 focus:ring-green-500';
    return `<div class="cs-csc-sm-row flex gap-2 items-center">
      <select data-cs-sm-w class="${selCls}">${_csSiteOptions(window._csWirelessSites, w)}</select>
      <span class="text-slate-500">→</span>
      <select data-cs-sm-c class="${selCls}">${_csSiteOptions(window._csCentralSites, c)}</select>
      <button onclick="csCscRemoveRow(this)" class="text-red-500 text-xs px-2" title="Remove">✕</button>
    </div>`;
}

function csCscHwRow(id, name, dt) {
    return `<div class="cs-csc-hw-row flex gap-2 items-center">
      <input data-cs-hw-id value="${csEscape(id != null ? id : '')}" placeholder="id (AP_DOWN)" class="w-36 bg-white border border-slate-300 rounded-md px-3 py-1.5 text-xs font-mono">
      <input data-cs-hw-name value="${csEscape(name != null ? name : '')}" placeholder="name" class="flex-1 bg-white border border-slate-300 rounded-md px-3 py-1.5 text-xs">
      <input data-cs-hw-dt value="${csEscape(dt != null ? dt : '')}" placeholder="device type (ap/gateway/switch)" class="flex-1 bg-white border border-slate-300 rounded-md px-3 py-1.5 text-xs">
      <button onclick="csCscRemoveRow(this)" class="text-red-500 text-xs px-2" title="Remove">✕</button>
    </div>`;
}

window.csCscRemoveRow = function (btn) {
    const row = btn && btn.closest('.cs-csc-sm-row, .cs-csc-hw-row');
    if (row) row.remove();
};

window.csCscAddSm = function () {
    const c = csEl('cs-csc-sm-rows'); if (!c) return;
    const empty = c.querySelector('p.italic'); if (empty) empty.remove();
    const wrap = document.createElement('div'); wrap.innerHTML = csCscSmRow('', '');
    c.appendChild(wrap.firstElementChild);
};

window.csCscAddHw = function () {
    const c = csEl('cs-csc-hw-rows'); if (!c) return;
    const empty = c.querySelector('p.italic'); if (empty) empty.remove();
    const wrap = document.createElement('div'); wrap.innerHTML = csCscHwRow('', '', '');
    c.appendChild(wrap.firstElementChild);
};

window.csLoadCentralAvailable = async function () {
    const msg = csEl('cs-csc-catalog-msg');
    if (msg) { msg.textContent = 'Loading…'; msg.className = 'text-xs text-slate-500'; }
    try {
        const cat = await csFetch(`/${csTenant()}/central/available?tenant_id=${csTenant()}`) || {};
        window._csCscCatalog = cat;
        const alerts = cat.alerts || [], insights = cat.insights || [];
        const ids = new Set((window._csCscMonitoredChecks || []).map(c => c.id));
        const toggle = (c, type) => `<label class="flex items-center gap-2 text-xs text-slate-600 py-0.5">
          <input type="checkbox" data-cs-mon-type="${csEscape(type)}" data-cs-mon-id="${csEscape(c.id)}" data-cs-mon-name="${csEscape(c.name || c.id)}" ${ids.has(c.id) ? 'checked' : ''} onchange="csCscMonToggle()">
          <span>${csEscape(c.name || c.id)}</span><span class="text-slate-500 font-mono">(${csEscape(c.id)})</span>
        </label>`;
        csEl('cs-csc-monitored').innerHTML = `<div class="grid grid-cols-1 md:grid-cols-2 gap-x-4 gap-y-1">
          <div><p class="text-xs font-bold text-slate-500 mb-1">Alerts</p>${alerts.map(a => toggle(a, 'alert')).join('') || '<p class="text-xs text-slate-500 italic">None.</p>'}</div>
          <div><p class="text-xs font-bold text-slate-500 mb-1">Insights</p>${insights.map(a => toggle(a, 'insight')).join('') || '<p class="text-xs text-slate-500 italic">None.</p>'}</div>
        </div>`;
        csCscMonSync();
        if (msg) { msg.textContent = (alerts.length + insights.length) + ' checks loaded' + (cat.warning ? ' — ' + cat.warning : ''); }
    } catch (e) {
        console.error('csLoadCentralAvailable: available-checks catalog load failed', e);
        if (msg) { msg.textContent = 'Failed: ' + (e.message || e); msg.className = 'text-xs text-red-500'; }
    }
};

window.csCscMonToggle = function () { csCscMonSync(); };
window.csCscMonSync = function () {
    const checks = [];
    document.querySelectorAll('#cs-csc-monitored input[type=checkbox]').forEach(cb => {
        if (cb.checked) checks.push({ type: cb.getAttribute('data-cs-mon-type'), id: cb.getAttribute('data-cs-mon-id'), name: cb.getAttribute('data-cs-mon-name') });
    });
    window._csCscMonitoredChecks = checks;
};

// Picking a known cluster that has its own SSO fills + ticks the override;
// picking a standard cluster clears it. Typed custom URLs leave it alone.
let _csCentralClusters = [];
function csCentralClusterPick(pre) {
    const url = ((csEl(pre + '-cluster') || {}).value || '').trim().replace(/\/+$/, '');
    const hit = _csCentralClusters.find(c => c[1] === url);
    if (!hit) return;
    const box = csEl(pre + '-ssoovr'), tok = csEl(pre + '-tokenurl');
    if (!box || !tok) return;
    box.checked = !!hit[2];
    tok.value = hit[2] || '';
    csCentralSsoToggle(pre);
}
function csCentralSsoToggle(pre) {
    const box = csEl(pre + '-ssoovr'), tok = csEl(pre + '-tokenurl');
    if (box && tok) tok.classList.toggle('hidden', !box.checked);
}
document.addEventListener('input', e => {
    const pre = e.target.closest && e.target.closest('[data-cs-central-pick]');
    if (pre) csCentralClusterPick(pre.getAttribute('data-cs-central-pick'));
});
document.addEventListener('change', e => {
    const pre = e.target.closest && e.target.closest('[data-cs-central-sso]');
    if (pre) csCentralSsoToggle(pre.getAttribute('data-cs-central-sso'));
});

window.csSaveCentralConn = async function () {
    const v = id => (csEl(id) && csEl(id).value) || '';
    const mode = v('cs-csc-mode');
    const hub_central_config = {
        cluster_url: v('cs-csc-cluster'),
        token_url: (csEl('cs-csc-ssoovr') && csEl('cs-csc-ssoovr').checked) ? v('cs-csc-tokenurl').trim() : '',
        client_id: v('cs-csc-clientid'),
        customer_id: v('cs-csc-customerid'),
        api_version: mode === 'central' ? 'new_central' : 'classic',
    };
    // Send only supplied rotations or explicit clears; blank inputs preserve stored secrets.
    for (const [field, id] of [['client_secret', 'cs-csc-clientsecret'], ['access_token', 'cs-csc-accesstoken'], ['refresh_token', 'cs-csc-refreshtoken']]) {
        const value = v(id), clear = csEl(id + '-clear');
        if (clear && clear.checked && value.trim()) { showToast('Enter a new secret or clear the saved one, not both.', 'error'); return; }
        if (clear && clear.checked) hub_central_config[field + '_clear'] = true;
        else if (value) hub_central_config[field] = value;
    }
    // Central poll interval (minutes in the UI → seconds stored; the hub floors at 60s).
    const _pm = parseInt(v('cs-csc-pollmin'), 10);
    if (!isNaN(_pm) && _pm > 0) hub_central_config.poll_interval_s = Math.max(60, _pm * 60);
    // Client-count check thresholds → central_config.cc_thresholds. Sent as-is;
    // the hub coerces + clamps (warn/error 0-100, error≥warn, die-off 0-100, peak≥1).
    const _ccNum = (id, dflt) => { const n = parseFloat(v(id)); return isNaN(n) ? dflt : n; };
    hub_central_config.cc_thresholds = {
        warn_pct: _ccNum('cs-csc-cc-warn', 20),
        error_pct: _ccNum('cs-csc-cc-error', 50),
        die_off_pct: _ccNum('cs-csc-cc-dieoff', 20),
        min_peak: _ccNum('cs-csc-cc-minpeak', 5),
    };
    try {
        const r = await csFetch('/aggregate/central', { method: 'POST', body: JSON.stringify({ mode, hub_central_config }) });
        csPushToast(r, 'Saved');
    } catch (e) { console.error('csSaveCentralConn: central connection save failed', e); showToast(e.message, 'error'); }
};

window.csSaveCentralSites = async function () {
    const site_mappings = {};
    document.querySelectorAll('#cs-csc-sm-rows .cs-csc-sm-row').forEach(row => {
        const w = (row.querySelector('[data-cs-sm-w]').value || '').trim();
        const c = (row.querySelector('[data-cs-sm-c]').value || '').trim();
        if (w) site_mappings[w] = c;
    });
    const hardware_checks = [];
    document.querySelectorAll('#cs-csc-hw-rows .cs-csc-hw-row').forEach(row => {
        const id = (row.querySelector('[data-cs-hw-id]').value || '').trim();
        if (!id) return;
        hardware_checks.push({ id, name: (row.querySelector('[data-cs-hw-name]').value || '').trim() || id, device_type: (row.querySelector('[data-cs-hw-dt]').value || '').trim() });
    });
    const cfg = { site_mappings, monitored_checks: window._csCscMonitoredChecks || [], hardware_checks };
    try {
        const r = await csFetch(`/${csTenant()}/central-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(cfg) });
        csPushToast(r, 'Saved');
    } catch (e) { console.error('csSaveCentralSites: central sites save failed', e); showToast(e.message, 'error'); }
};

window.csTestCentral = async function () {
    const out = csEl('cs-csc-test');
    try {
        const r = await csFetch(`/${csTenant()}/test-central?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify({}) });
        const rows = (r.spokes || []).map(s => `<div>${csEscape(String(s.spoke_name || '').toUpperCase())}: token=${csEscape(s.token_state || '—')} valid=${csEscape(s.token_valid)} status=${csEscape(s.status || '—')}</div>`).join('');
        if (out) out.innerHTML = rows || '<i>No spokes reporting central state.</i>';
    } catch (e) { console.error('csTestCentral: test-central failed', e); if (out) out.textContent = 'Test failed: ' + (e.message || e); }
};

// ── Central On-Prem API ─────────────────────────────────────────────────────────────
async function csRenderSetupCentralOnPremApi() {
    csSetToolbar('');
    // Connection creds + mode live in central_config (surfaced via the
    // central-status aggregate); sites/checks live in central_sites_config.
    let conn = {}, sites = {};
    try { conn = await csFetch(`/aggregate/central-on-prem-status?tenant_id=${csTenant()}`); } catch (e) { console.error('csRenderSetupCentralOnPremApi: central-status fetch failed, defaulting to {}', e); conn = {}; }
    try { sites = await csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`); } catch (e) { console.error('csRenderSetupCentralOnPremApi: central-on-prem-sites-config fetch failed, defaulting to {}', e); sites = {}; }
    conn = conn || {}; sites = sites || {};
    const hc = conn.hub_central_on_prem_config || {};
    const mode = conn.mode || (hc.api_version === 'new_central' ? 'central' : 'classic');
    const sm = (sites.site_mappings && typeof sites.site_mappings === 'object') ? sites.site_mappings : {};
    const mc = Array.isArray(sites.monitored_checks) ? sites.monitored_checks : [];
    const hw = Array.isArray(sites.hardware_checks) ? sites.hardware_checks : [];
    // Site-mapping <select>s seed SYNCHRONOUSLY from the existing mappings so the
    // form renders instantly (no blocking on the slow Central browse). The full
    // option lists (discovered Central sites + simulated wireless sites) are
    // refreshed in place AFTER render by _csRefreshCentralOnPremSiteSelects — no re-render,
    // so an open dropdown doesn't flash/close and each row keeps its selection.
    const _wirelessSites = Object.keys(sm);
    const _discoveredSites = Array.from(new Set(Object.values(sm).filter(Boolean)));
    window._csWirelessSites = _wirelessSites.slice();
    window._csCentralOnPremSites = _discoveredSites.slice();
    window._csCopCscMonitoredChecks = mc.map(c => ({ type: c.type || 'alert', id: c.id, name: c.name || c.id }));
    window._csCopCscCatalog = null;

    const val = id => (csEl(id) && csEl(id).value) || '';
    const f = (id, label, v, type) => `<label class="text-xs text-slate-500">${csEscape(label)}
      <input id="${id}" ${type === 'password' ? 'type="password"' : 'type="text"'} value="${csEscape(v != null ? v : '')}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1"></label>`;
    // Render credential state without ever placing a stored secret in the DOM.
    const secretField = (id, label, isSet, clearId) => `<div>
      ${f(id, label, '', 'password')}
      <div class="mt-1 flex items-center justify-between gap-2 text-xs text-slate-500">
        <span>${isSet ? 'Credential saved; leave blank to keep it.' : 'No credential saved; Clear also removes a stale spoke copy.'}</span>
        <label class="inline-flex items-center gap-1"><input id="${clearId}" type="checkbox"> Clear</label>
      </div>
    </div>`;
    const modeSel = `<select id="cs-cop-csc-mode" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
      <option value="classic" ${mode === 'classic' ? 'selected' : ''}>Classic (access token)</option>
      <option value="central" ${mode === 'central' ? 'selected' : ''}>Central (OAuth client)</option>
    </select>`;

    // Known Aruba Central API regional gateways (new Central platform). Rendered as a
    // <datalist> so Cluster URL is a dropdown of known clusters AND still accepts a typed
    // custom URL (private clusters, classic /oauth2/token hosts, future regions).
    // Source: developer.arubanetworks.com new-central docs "Making API Calls".
    const CENTRAL_CLUSTERS = [
        ['US-1 (prod)', 'https://us1.api.central.arubanetworks.com'],
        ['US-2', 'https://us2.api.central.arubanetworks.com'],
        ['US-West-4', 'https://us4.api.central.arubanetworks.com'],
        ['US-West-5', 'https://us5.api.central.arubanetworks.com'],
        ['US-East-1', 'https://us6.api.central.arubanetworks.com'],
        ['Canada-1', 'https://ca1.api.central.arubanetworks.com'],
        ['EU-1', 'https://de1.api.central.arubanetworks.com'],
        ['EU-Central-2', 'https://de2.api.central.arubanetworks.com'],
        ['EU-Central-3', 'https://de3.api.central.arubanetworks.com'],
        ['UK', 'https://gb1.api.central.arubanetworks.com'],
        ['APAC-1 (India)', 'https://in1.api.central.arubanetworks.com'],
        ['APAC-East-1 (Japan)', 'https://jp1.api.central.arubanetworks.com'],
        ['APAC-South-1 (Australia)', 'https://au1.api.central.arubanetworks.com'],
        ['UAE-North-1', 'https://ae1.api.central.arubanetworks.com'],
        ['China', 'https://cn1.api.central.arubanetworks.com.cn'],
        ['Internal', 'https://internal.api.central.arubanetworks.com'],
        // Dev clusters: third element is the cluster's own SSO token URL.
        ['Dev - Cordelia', 'https://cnx-apigw-cordelia.arubadev.cloud.hpe.com', 'https://pavo-sso.common.cloud.hpe.com/as/token.oauth2'],
    ];
    _csCentralClusters = CENTRAL_CLUSTERS;
    const clusterField = `<label class="text-xs text-slate-500">Cluster URL
      <input id="cs-cop-csc-cluster" list="cs-central-clusters" value="${csEscape(hc.cluster_url || '')}" data-cs-central-pick="cs-cop-csc" placeholder="select a known cluster or type a custom URL" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
      <datalist id="cs-central-clusters">${CENTRAL_CLUSTERS.map(([region, url]) => `<option value="${url}" label="${csEscape(region)}">`).join('')}</datalist>
    </label>
    <div class="md:col-span-2">
      <label class="text-xs text-slate-500 inline-flex items-center gap-2">
        <input id="cs-cop-csc-ssoovr" type="checkbox" ${hc.token_url ? 'checked' : ''} data-cs-central-sso="cs-cop-csc"> Override SSO token URL (dev / private clusters)
      </label>
      <input id="cs-cop-csc-tokenurl" value="${csEscape(hc.token_url || '')}" placeholder="https://…/as/token.oauth2" class="${hc.token_url ? '' : 'hidden '}w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
      <span class="block text-xs text-slate-500 mt-1">Unticked: the default HPE SSO (or GreenLake when a workspace is set) is used.</span>
    </div>`;

    const connCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">Central On-Prem API Connection ${helpIcon('central-on-prem', null, 'Central On-Prem help')}</h3>
      <p class="text-xs text-slate-500 mb-3">Aruba Central On-Prem credentials are never returned by the status API. Leave secret fields blank to keep saved credentials, or select Clear to remove one.</p>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        <label class="text-xs text-slate-500">Mode${modeSel}</label>
        ${clusterField}
        ${f('cs-cop-csc-clientid', 'Client ID', hc.client_id)}
        ${f('cs-cop-csc-customerid', 'Customer ID', hc.customer_id)}
        ${secretField('cs-cop-csc-clientsecret', 'Client Secret', hc.client_secret_set, 'cs-cop-csc-clientsecret-clear')}
        ${secretField('cs-cop-csc-accesstoken', 'Access Token (classic)', hc.access_token_set, 'cs-cop-csc-accesstoken-clear')}
        ${secretField('cs-cop-csc-refreshtoken', 'Refresh Token (classic)', hc.refresh_token_set, 'cs-cop-csc-refreshtoken-clear')}
        <label class="text-xs text-slate-500">Poll interval (minutes)
          <input id="cs-cop-csc-pollmin" type="number" min="1" step="1" value="${Math.max(1, Math.round((Number(hc.poll_interval_s) || 300) / 60))}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">How often the hub polls Aruba Central for this tenant (default 5, minimum 1).</span>
        </label>
        <div class="md:col-span-2 mt-1 pt-3 border-t border-slate-200">
          <p class="text-xs font-bold text-slate-500 mb-1">Client-count check thresholds</p>
          <p class="text-xs text-slate-500 mb-2">Controls how the <b>Steady Client Count</b> dashboard check colours a site. Two independent rules: a drop vs the recent hourly average, and a sustained fall below the site's historical peak.</p>
        </div>
        <label class="text-xs text-slate-500">Warning — drop vs recent average (%)
          <input id="cs-cop-csc-cc-warn" type="number" min="0" max="100" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.warn_pct != null) ? hc.cc_thresholds.warn_pct : 20}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Amber when a site's count is this % below its last-hour average (default 20).</span>
        </label>
        <label class="text-xs text-slate-500">Error — drop vs recent average (%)
          <input id="cs-cop-csc-cc-error" type="number" min="0" max="100" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.error_pct != null) ? hc.cc_thresholds.error_pct : 50}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Red when the drop reaches this % (default 50; kept ≥ warning).</span>
        </label>
        <label class="text-xs text-slate-500">Sustained die-off — % of peak
          <input id="cs-cop-csc-cc-dieoff" type="number" min="0" max="100" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.die_off_pct != null) ? hc.cc_thresholds.die_off_pct : 20}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Red when the hourly average falls below this % of the 7/30-day peak, even without a fresh drop (default 20). <b>Set 0 to disable</b> — this is the rule that reddens sites sitting well below their peak.</span>
        </label>
        <label class="text-xs text-slate-500">Die-off — minimum peak (clients)
          <input id="cs-cop-csc-cc-minpeak" type="number" min="1" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.min_peak != null) ? hc.cc_thresholds.min_peak : 5}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Only arm die-off when the peak is at least this many clients, so a quiet site can't false-trigger (default 5).</span>
        </label>
      </div>
      <div class="flex justify-end gap-2 mt-4">
        <button onclick="csSaveCentralOnPremConn()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-2 rounded-full text-sm font-bold">Save Connection</button>
        <button onclick="csTestCentralOnPrem()" class="bg-slate-200 text-slate-700 px-4 py-2 rounded-full text-sm font-bold">Test Central On-Prem</button>
      </div>
      <div id="cs-cop-csc-test" class="mt-3 text-xs text-slate-500"></div>
    </div>`;

    const smRows = Object.keys(sm).map(w => csCopCscSmRow(w, sm[w])).join('');
    const hwRows = hw.map(h => csCopCscHwRow(h.id, h.name, h.device_type)).join('');
    const mcList = (mc && mc.length) ? mc.map(c => `<div class="text-xs text-slate-600">• ${csEscape(c.name || c.id)} <span class="text-slate-500 font-mono">(${csEscape(c.type || 'alert')}/${csEscape(c.id)})</span></div>`).join('')
        : '<p class="text-xs text-slate-500 italic">None configured. Load the available-checks catalog to pick Aruba Central alerts/insights.</p>';

    const sitesCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">Sites &amp; Checks ${helpIcon('central-on-prem', null, 'Central On-Prem help')}</h3>
      <p class="text-xs text-slate-500 mb-3">Hub-owned site mappings + Aruba Central sim/hardware monitors. Pushed to the spoke as <code>central_on_prem_sites_config</code> and applied to the spoke's runtime monitoring when hub-managed.</p>

      <div class="flex items-center gap-2 mb-2">
        <button onclick="csLoadCentralOnPremAvailable()" class="bg-slate-200 text-slate-700 px-3 py-1.5 rounded-full text-xs font-bold">Load available checks</button>
        <span id="cs-cop-csc-catalog-msg" class="text-xs text-slate-500"></span>
      </div>

      <p class="text-xs font-bold text-slate-500 mt-4 mb-1">Site Mappings (wireless site → Central site)</p>
      ${_discoveredSites.length ? `<p class="text-xs text-slate-500 mb-1">${_discoveredSites.length} Central site(s) discovered — pick from the dropdown (refreshes as more are found).</p>` : '<p class="text-xs text-slate-500 mb-1">No Central sites discovered yet (check the connection); the dropdown lists discovered sites once loaded.</p>'}
      <div id="cs-cop-csc-sm-rows" class="space-y-2">${smRows || '<p class="text-xs text-slate-500 italic">No site mappings.</p>'}</div>
      <button onclick="csCopCscAddSm()" class="mt-2 text-xs text-primary-text font-bold hover:underline">+ Add mapping</button>

      <p class="text-xs font-bold text-slate-500 mt-4 mb-1">Monitored Checks</p>
      <div id="cs-cop-csc-monitored">${mcList}</div>

      <p class="text-xs font-bold text-slate-500 mt-4 mb-1">Hardware Checks</p>
      <div id="cs-cop-csc-hw-rows" class="space-y-2">${hwRows || '<p class="text-xs text-slate-500 italic">No hardware checks.</p>'}</div>
      <button onclick="csCopCscAddHw()" class="mt-2 text-xs text-primary-text font-bold hover:underline">+ Add hardware check</button>

      <div class="flex justify-end gap-2 mt-4">
        <button onclick="csSaveCentralOnPremSites()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-2 rounded-full text-sm font-bold">Save Sites &amp; Checks</button>
      </div>
    </div>`;

    csSet(`<div class="max-w-4xl space-y-4">${connCard}${sitesCard}</div>`);
    // Refresh the site-mapping <select> options AFTER the form is on screen —
    // rewrites each row's options in place (no re-render), so a dropdown stays
    // open and each row keeps its selection. Fire-and-forget; the slow Central
    // browse can't block the tab.
    _csRefreshCentralOnPremSiteSelects();
}

// Build <option> markup for a site <select>: a blank "— select —" first, then
// every known site, with `current` always present and selected (so an existing
// mapping to a site not in the discovered list still shows). Sorted for stable
// display.
function _csSiteOptions(list, current) {
    const set = new Set((list || []).filter(Boolean));
    if (current) set.add(current);
    const opts = Array.from(set).sort();
    const cur = current || '';
    return [`<option value=""${cur === '' ? ' selected' : ''}>— select —</option>`]
        .concat(opts.map(o => `<option value="${csEscape(o)}"${o === cur ? ' selected' : ''}>${csEscape(o)}</option>`))
        .join('');
}

// Refresh the site-mapping <select> options AFTER render: fetch the full
// wireless + Central site lists, merge into the window globals, then rewrite
// each row's <select> options in place (preserving its current selection). No
// re-render, so an open dropdown doesn't flash/close.
async function _csRefreshCentralOnPremSiteSelects() {
    // Wireless sites (fast, local): connected clients' config.wsite.
    try {
        const cl = await csFetch(`/aggregate/clients?tenant_id=${csTenant()}`) || {};
        const rows = cl.clients || cl.rows || [];
        const found = rows.map(c => (c.config && c.config.wsite) || c.wsite).filter(Boolean);
        window._csWirelessSites = Array.from(new Set((window._csWirelessSites || []).concat(found))).sort();
    } catch (e) { /* clients optional */ }
    // Central sites (slower: forwards to the spoke's Central browse).
    try {
        const b = await csCentralOnPremBrowse();
        const found = ((b && b.sites) || []).map(s => s && s.name).filter(Boolean);
        window._csCentralOnPremSites = Array.from(new Set((window._csCentralOnPremSites || []).concat(found))).sort();
    } catch (e) { /* browse optional */ }
    document.querySelectorAll('#cs-cop-csc-sm-rows .cs-cop-csc-sm-row').forEach(row => {
        const wSel = row.querySelector('[data-cs-sm-w]');
        const cSel = row.querySelector('[data-cs-sm-c]');
        if (wSel) { const cur = wSel.value; wSel.innerHTML = _csSiteOptions(window._csWirelessSites, cur); wSel.value = cur; }
        if (cSel) { const cur = cSel.value; cSel.innerHTML = _csSiteOptions(window._csCentralOnPremSites, cur); cSel.value = cur; }
    });
}

function csCopCscSmRow(w, c) {
    const selCls = 'flex-1 bg-white border border-slate-300 rounded-md px-2 py-1.5 text-xs text-slate-700 outline-none focus:ring-2 focus:ring-green-500';
    return `<div class="cs-cop-csc-sm-row flex gap-2 items-center">
      <select data-cs-sm-w class="${selCls}">${_csSiteOptions(window._csWirelessSites, w)}</select>
      <span class="text-slate-500">→</span>
      <select data-cs-sm-c class="${selCls}">${_csSiteOptions(window._csCentralOnPremSites, c)}</select>
      <button onclick="csCopCscRemoveRow(this)" class="text-red-500 text-xs px-2" title="Remove">✕</button>
    </div>`;
}

function csCopCscHwRow(id, name, dt) {
    return `<div class="cs-cop-csc-hw-row flex gap-2 items-center">
      <input data-cs-hw-id value="${csEscape(id != null ? id : '')}" placeholder="id (AP_DOWN)" class="w-36 bg-white border border-slate-300 rounded-md px-3 py-1.5 text-xs font-mono">
      <input data-cs-hw-name value="${csEscape(name != null ? name : '')}" placeholder="name" class="flex-1 bg-white border border-slate-300 rounded-md px-3 py-1.5 text-xs">
      <input data-cs-hw-dt value="${csEscape(dt != null ? dt : '')}" placeholder="device type (ap/gateway/switch)" class="flex-1 bg-white border border-slate-300 rounded-md px-3 py-1.5 text-xs">
      <button onclick="csCopCscRemoveRow(this)" class="text-red-500 text-xs px-2" title="Remove">✕</button>
    </div>`;
}

window.csCopCscRemoveRow = function (btn) {
    const row = btn && btn.closest('.cs-cop-csc-sm-row, .cs-cop-csc-hw-row');
    if (row) row.remove();
};

window.csCopCscAddSm = function () {
    const c = csEl('cs-cop-csc-sm-rows'); if (!c) return;
    const empty = c.querySelector('p.italic'); if (empty) empty.remove();
    const wrap = document.createElement('div'); wrap.innerHTML = csCopCscSmRow('', '');
    c.appendChild(wrap.firstElementChild);
};

window.csCopCscAddHw = function () {
    const c = csEl('cs-cop-csc-hw-rows'); if (!c) return;
    const empty = c.querySelector('p.italic'); if (empty) empty.remove();
    const wrap = document.createElement('div'); wrap.innerHTML = csCopCscHwRow('', '', '');
    c.appendChild(wrap.firstElementChild);
};

window.csLoadCentralOnPremAvailable = async function () {
    const msg = csEl('cs-cop-csc-catalog-msg');
    if (msg) { msg.textContent = 'Loading…'; msg.className = 'text-xs text-slate-500'; }
    try {
        const cat = await csFetch(`/${csTenant()}/central-on-prem/available?tenant_id=${csTenant()}`) || {};
        window._csCopCscCatalog = cat;
        const alerts = cat.alerts || [], insights = cat.insights || [];
        const ids = new Set((window._csCopCscMonitoredChecks || []).map(c => c.id));
        const toggle = (c, type) => `<label class="flex items-center gap-2 text-xs text-slate-600 py-0.5">
          <input type="checkbox" data-cs-mon-type="${csEscape(type)}" data-cs-mon-id="${csEscape(c.id)}" data-cs-mon-name="${csEscape(c.name || c.id)}" ${ids.has(c.id) ? 'checked' : ''} onchange="csCopCscMonToggle()">
          <span>${csEscape(c.name || c.id)}</span><span class="text-slate-500 font-mono">(${csEscape(c.id)})</span>
        </label>`;
        csEl('cs-cop-csc-monitored').innerHTML = `<div class="grid grid-cols-1 md:grid-cols-2 gap-x-4 gap-y-1">
          <div><p class="text-xs font-bold text-slate-500 mb-1">Alerts</p>${alerts.map(a => toggle(a, 'alert')).join('') || '<p class="text-xs text-slate-500 italic">None.</p>'}</div>
          <div><p class="text-xs font-bold text-slate-500 mb-1">Insights</p>${insights.map(a => toggle(a, 'insight')).join('') || '<p class="text-xs text-slate-500 italic">None.</p>'}</div>
        </div>`;
        csCopCscMonSync();
        if (msg) { msg.textContent = (alerts.length + insights.length) + ' checks loaded' + (cat.warning ? ' — ' + cat.warning : ''); }
    } catch (e) {
        console.error('csLoadCentralOnPremAvailable: available-checks catalog load failed', e);
        if (msg) { msg.textContent = 'Failed: ' + (e.message || e); msg.className = 'text-xs text-red-500'; }
    }
};

window.csCopCscMonToggle = function () { csCopCscMonSync(); };
window.csCopCscMonSync = function () {
    const checks = [];
    document.querySelectorAll('#cs-cop-csc-monitored input[type=checkbox]').forEach(cb => {
        if (cb.checked) checks.push({ type: cb.getAttribute('data-cs-mon-type'), id: cb.getAttribute('data-cs-mon-id'), name: cb.getAttribute('data-cs-mon-name') });
    });
    window._csCopCscMonitoredChecks = checks;
};

window.csSaveCentralOnPremConn = async function () {
    const v = id => (csEl(id) && csEl(id).value) || '';
    const mode = v('cs-cop-csc-mode');
    const hub_central_on_prem_config = {
        cluster_url: v('cs-cop-csc-cluster'),
        token_url: (csEl('cs-cop-csc-ssoovr') && csEl('cs-cop-csc-ssoovr').checked) ? v('cs-cop-csc-tokenurl').trim() : '',
        client_id: v('cs-cop-csc-clientid'),
        customer_id: v('cs-cop-csc-customerid'),
        api_version: mode === 'central' ? 'new_central' : 'classic',
    };
    // Send only supplied rotations or explicit clears; blank inputs preserve stored secrets.
    for (const [field, id] of [['client_secret', 'cs-cop-csc-clientsecret'], ['access_token', 'cs-cop-csc-accesstoken'], ['refresh_token', 'cs-cop-csc-refreshtoken']]) {
        const value = v(id), clear = csEl(id + '-clear');
        if (clear && clear.checked && value.trim()) { showToast('Enter a new secret or clear the saved one, not both.', 'error'); return; }
        if (clear && clear.checked) hub_central_on_prem_config[field + '_clear'] = true;
        else if (value) hub_central_on_prem_config[field] = value;
    }
    // Central poll interval (minutes in the UI → seconds stored; the hub floors at 60s).
    const _pm = parseInt(v('cs-cop-csc-pollmin'), 10);
    if (!isNaN(_pm) && _pm > 0) hub_central_on_prem_config.poll_interval_s = Math.max(60, _pm * 60);
    // Client-count check thresholds → central_config.cc_thresholds. Sent as-is;
    // the hub coerces + clamps (warn/error 0-100, error≥warn, die-off 0-100, peak≥1).
    const _ccNum = (id, dflt) => { const n = parseFloat(v(id)); return isNaN(n) ? dflt : n; };
    hub_central_on_prem_config.cc_thresholds = {
        warn_pct: _ccNum('cs-cop-csc-cc-warn', 20),
        error_pct: _ccNum('cs-cop-csc-cc-error', 50),
        die_off_pct: _ccNum('cs-cop-csc-cc-dieoff', 20),
        min_peak: _ccNum('cs-cop-csc-cc-minpeak', 5),
    };
    try {
        const r = await csFetch('/aggregate/central-on-prem', { method: 'POST', body: JSON.stringify({ mode, hub_central_on_prem_config }) });
        csPushToast(r, 'Saved');
    } catch (e) { console.error('csSaveCentralOnPremConn: central connection save failed', e); showToast(e.message, 'error'); }
};

window.csSaveCentralOnPremSites = async function () {
    const site_mappings = {};
    document.querySelectorAll('#cs-cop-csc-sm-rows .cs-cop-csc-sm-row').forEach(row => {
        const w = (row.querySelector('[data-cs-sm-w]').value || '').trim();
        const c = (row.querySelector('[data-cs-sm-c]').value || '').trim();
        if (w) site_mappings[w] = c;
    });
    const hardware_checks = [];
    document.querySelectorAll('#cs-cop-csc-hw-rows .cs-cop-csc-hw-row').forEach(row => {
        const id = (row.querySelector('[data-cs-hw-id]').value || '').trim();
        if (!id) return;
        hardware_checks.push({ id, name: (row.querySelector('[data-cs-hw-name]').value || '').trim() || id, device_type: (row.querySelector('[data-cs-hw-dt]').value || '').trim() });
    });
    const cfg = { site_mappings, monitored_checks: window._csCopCscMonitoredChecks || [], hardware_checks };
    try {
        const r = await csFetch(`/${csTenant()}/central-on-prem-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(cfg) });
        csPushToast(r, 'Saved');
    } catch (e) { console.error('csSaveCentralOnPremSites: central sites save failed', e); showToast(e.message, 'error'); }
};

window.csTestCentralOnPrem = async function () {
    const out = csEl('cs-cop-csc-test');
    try {
        const r = await csFetch(`/${csTenant()}/test-central-on-prem?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify({}) });
        const rows = (r.spokes || []).map(s => `<div>${csEscape(String(s.spoke_name || '').toUpperCase())}: token=${csEscape(s.token_state || '—')} valid=${csEscape(s.token_valid)} status=${csEscape(s.status || '—')}</div>`).join('');
        if (out) out.innerHTML = rows || '<i>No spokes reporting central state.</i>';
    } catch (e) { console.error('csTestCentralOnPrem: test-central-on-prem failed', e); if (out) out.textContent = 'Test failed: ' + (e.message || e); }
};

// ── Setup → Mist API (MIRROR of Setup → Central API; separate product) ────────
// Juniper Mist uses a static API token + org_id + region host — NOT Aruba's
// OAuth client_id/secret/cluster_url. Creds live in mist_config (surfaced via
// the mist-status aggregate); sites/checks live in mist_sites_config. Pushed to
// the spoke as mist_config / mist_sites_config. DOM ids are Mist-namespaced
// (cs-msc-*) so the Central and Mist Setup forms never collide.
async function csRenderSetupMistApi() {
    csSetToolbar('');
    let conn = {}, sites = {};
    try { conn = await csFetch(`/aggregate/mist-status?tenant_id=${csTenant()}`); } catch (e) { console.error('csRenderSetupMistApi: mist-status fetch failed, defaulting to {}', e); conn = {}; }
    try { sites = await csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`); } catch (e) { console.error('csRenderSetupMistApi: mist-sites-config fetch failed, defaulting to {}', e); sites = {}; }
    conn = conn || {}; sites = sites || {};
    const hc = conn.hub_mist_config || {};
    const sm = (sites.site_mappings && typeof sites.site_mappings === 'object') ? sites.site_mappings : {};
    const mc = Array.isArray(sites.monitored_checks) ? sites.monitored_checks : [];
    const hw = Array.isArray(sites.hardware_checks) ? sites.hardware_checks : [];
    const _wirelessSites = Object.keys(sm);
    const _discoveredSites = Array.from(new Set(Object.values(sm).filter(Boolean)));
    window._csWirelessSites = _wirelessSites.slice();
    window._csMistSites = _discoveredSites.slice();
    window._csMscMonitoredChecks = mc.map(c => ({ type: c.type || 'alert', id: c.id, name: c.name || c.id }));
    window._csMscCatalog = null;

    const f = (id, label, v, type) => `<label class="text-xs text-slate-500">${csEscape(label)}
      <input id="${id}" ${type === 'password' ? 'type="password"' : 'type="text"'} value="${csEscape(v != null ? v : '')}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1"></label>`;

    // Known Mist API regional hosts (constrained server-side to _KNOWN_MIST_HOSTS).
    const MIST_HOSTS = [
        ['Global (US)', 'api.mist.com'],
        ['Europe', 'api.eu.mist.com'],
        ['Global Cloud 1', 'api.gc1.mist.com'],
        ['APAC East 2', 'api.ac2.mist.com'],
        ['APAC Northeast 5', 'api.ac5.mist.com'],
    ];
    const curHost = hc.host || hc.api_host || 'api.mist.com';
    const hostSel = `<select id="cs-msc-host" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
      ${MIST_HOSTS.map(([region, url]) => `<option value="${url}" ${url === curHost ? 'selected' : ''}>${csEscape(region)} — ${csEscape(url)}</option>`).join('')}
    </select>`;

    const connCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">Mist API Connection ${helpIcon('mist', null, 'Mist help')}</h3>
      <p class="text-xs text-slate-500 mb-3">Juniper Mist org credentials. Pushed to the spoke as <code>mist_config</code>; the spoke sentinel-merges them — the token only overwrites when non-empty.</p>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        ${f('cs-msc-token', 'API Token', hc.api_token, 'password')}
        ${f('cs-msc-orgid', 'Org ID', hc.org_id)}
        <label class="text-xs text-slate-500">Region / API host${hostSel}</label>
        <label class="text-xs text-slate-500">Poll interval (minutes)
          <input id="cs-msc-pollmin" type="number" min="1" step="1" value="${Math.max(1, Math.round((Number(hc.poll_interval_s) || 300) / 60))}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">How often the hub polls Mist for this tenant (default 5, minimum 1).</span>
        </label>
        <div class="md:col-span-2 mt-1 pt-3 border-t border-slate-200">
          <p class="text-xs font-bold text-slate-500 mb-1">Client-count check thresholds</p>
          <p class="text-xs text-slate-500 mb-2">Controls how the <b>Steady Client Count</b> dashboard check colours a site. Two independent rules: a drop vs the recent hourly average, and a sustained fall below the site's historical peak.</p>
        </div>
        <label class="text-xs text-slate-500">Warning — drop vs recent average (%)
          <input id="cs-msc-cc-warn" type="number" min="0" max="100" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.warn_pct != null) ? hc.cc_thresholds.warn_pct : 20}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Amber when a site's count is this % below its last-hour average (default 20).</span>
        </label>
        <label class="text-xs text-slate-500">Error — drop vs recent average (%)
          <input id="cs-msc-cc-error" type="number" min="0" max="100" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.error_pct != null) ? hc.cc_thresholds.error_pct : 50}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Red when the drop reaches this % (default 50; kept ≥ warning).</span>
        </label>
        <label class="text-xs text-slate-500">Sustained die-off — % of peak
          <input id="cs-msc-cc-dieoff" type="number" min="0" max="100" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.die_off_pct != null) ? hc.cc_thresholds.die_off_pct : 20}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Red when the hourly average falls below this % of the 7/30-day peak (default 20). <b>Set 0 to disable.</b></span>
        </label>
        <label class="text-xs text-slate-500">Die-off — minimum peak (clients)
          <input id="cs-msc-cc-minpeak" type="number" min="1" step="1" value="${(hc.cc_thresholds && hc.cc_thresholds.min_peak != null) ? hc.cc_thresholds.min_peak : 5}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1">
          <span class="block text-xs text-slate-500 mt-1">Only arm die-off when the peak is at least this many clients (default 5).</span>
        </label>
      </div>
      <div class="flex justify-end gap-2 mt-4">
        <button onclick="csSaveMistConn()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-2 rounded-full text-sm font-bold">Save Connection</button>
        <button onclick="csTestMist()" class="bg-slate-200 text-slate-700 px-4 py-2 rounded-full text-sm font-bold">Test Mist</button>
      </div>
      <div id="cs-msc-test" class="mt-3 text-xs text-slate-500"></div>
    </div>`;

    const smRows = Object.keys(sm).map(w => csMscSmRow(w, sm[w])).join('');
    const hwRows = hw.map(h => csMscHwRow(h.id, h.name, h.device_type)).join('');
    const mcList = (mc && mc.length) ? mc.map(c => `<div class="text-xs text-slate-600">• ${csEscape(c.name || c.id)} <span class="text-slate-500 font-mono">(${csEscape(c.type || 'alert')}/${csEscape(c.id)})</span></div>`).join('')
        : '<p class="text-xs text-slate-500 italic">None configured. Load the available-checks catalog to pick Mist alerts/insights.</p>';

    const sitesCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">Sites &amp; Checks ${helpIcon('mist', null, 'Mist help')}</h3>
      <p class="text-xs text-slate-500 mb-3">Hub-owned site mappings + Mist sim/hardware monitors. Pushed to the spoke as <code>mist_sites_config</code> and applied to the spoke's runtime monitoring when hub-managed.</p>

      <div class="flex items-center gap-2 mb-2">
        <button onclick="csLoadMistAvailable()" class="bg-slate-200 text-slate-700 px-3 py-1.5 rounded-full text-xs font-bold">Load available checks</button>
        <span id="cs-msc-catalog-msg" class="text-xs text-slate-500"></span>
      </div>

      <p class="text-xs font-bold text-slate-500 mt-4 mb-1">Site Mappings (wireless site → Mist site)</p>
      ${_discoveredSites.length ? `<p class="text-xs text-slate-500 mb-1">${_discoveredSites.length} Mist site(s) discovered — pick from the dropdown (refreshes as more are found).</p>` : '<p class="text-xs text-slate-500 mb-1">No Mist sites discovered yet (check the connection); the dropdown lists discovered sites once loaded.</p>'}
      <div id="cs-msc-sm-rows" class="space-y-2">${smRows || '<p class="text-xs text-slate-500 italic">No site mappings.</p>'}</div>
      <button onclick="csMscAddSm()" class="mt-2 text-xs text-primary-text font-bold hover:underline">+ Add mapping</button>

      <p class="text-xs font-bold text-slate-500 mt-4 mb-1">Monitored Checks</p>
      <div id="cs-msc-monitored">${mcList}</div>

      <p class="text-xs font-bold text-slate-500 mt-4 mb-1">Hardware Checks</p>
      <div id="cs-msc-hw-rows" class="space-y-2">${hwRows || '<p class="text-xs text-slate-500 italic">No hardware checks.</p>'}</div>
      <button onclick="csMscAddHw()" class="mt-2 text-xs text-primary-text font-bold hover:underline">+ Add hardware check</button>

      <div class="flex justify-end gap-2 mt-4">
        <button onclick="csSaveMistSites()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-2 rounded-full text-sm font-bold">Save Sites &amp; Checks</button>
      </div>
    </div>`;

    csSet(`<div class="max-w-4xl space-y-4">${connCard}${sitesCard}</div>`);
    _csRefreshMistSiteSelects();
}

// Mist site-mapping / hardware row builders (MIRROR of csCscSmRow/csCscHwRow;
// right-hand select draws from window._csMistSites, containers are cs-msc-*).
function csMscSmRow(w, c) {
    const selCls = 'flex-1 bg-white border border-slate-300 rounded-md px-2 py-1.5 text-xs text-slate-700 outline-none focus:ring-2 focus:ring-green-500';
    return `<div class="cs-msc-sm-row flex gap-2 items-center">
      <select data-cs-sm-w class="${selCls}">${_csSiteOptions(window._csWirelessSites, w)}</select>
      <span class="text-slate-500">→</span>
      <select data-cs-sm-c class="${selCls}">${_csSiteOptions(window._csMistSites, c)}</select>
      <button onclick="csMscRemoveRow(this)" class="text-red-500 text-xs px-2" title="Remove">✕</button>
    </div>`;
}
function csMscHwRow(id, name, dt) {
    return `<div class="cs-msc-hw-row flex gap-2 items-center">
      <input data-cs-hw-id value="${csEscape(id != null ? id : '')}" placeholder="id (AP_DOWN)" class="w-36 bg-white border border-slate-300 rounded-md px-3 py-1.5 text-xs font-mono">
      <input data-cs-hw-name value="${csEscape(name != null ? name : '')}" placeholder="name" class="flex-1 bg-white border border-slate-300 rounded-md px-3 py-1.5 text-xs">
      <input data-cs-hw-dt value="${csEscape(dt != null ? dt : '')}" placeholder="device type (ap/gateway/switch)" class="flex-1 bg-white border border-slate-300 rounded-md px-3 py-1.5 text-xs">
      <button onclick="csMscRemoveRow(this)" class="text-red-500 text-xs px-2" title="Remove">✕</button>
    </div>`;
}
window.csMscRemoveRow = function (btn) {
    const row = btn && btn.closest('.cs-msc-sm-row, .cs-msc-hw-row');
    if (row) row.remove();
};
window.csMscAddSm = function () {
    const c = csEl('cs-msc-sm-rows'); if (!c) return;
    const empty = c.querySelector('p.italic'); if (empty) empty.remove();
    const wrap = document.createElement('div'); wrap.innerHTML = csMscSmRow('', '');
    c.appendChild(wrap.firstElementChild);
};
window.csMscAddHw = function () {
    const c = csEl('cs-msc-hw-rows'); if (!c) return;
    const empty = c.querySelector('p.italic'); if (empty) empty.remove();
    const wrap = document.createElement('div'); wrap.innerHTML = csMscHwRow('', '', '');
    c.appendChild(wrap.firstElementChild);
};

// Refresh the Mist site-mapping <select> options AFTER render (MIRROR of
// _csRefreshSiteSelects): wireless sites from /aggregate/clients, Mist sites
// from csMistBrowse(). Rewrites each row's options in place.
async function _csRefreshMistSiteSelects() {
    try {
        const cl = await csFetch(`/aggregate/clients?tenant_id=${csTenant()}`) || {};
        const rows = cl.clients || cl.rows || [];
        const found = rows.map(c => (c.config && c.config.wsite) || c.wsite).filter(Boolean);
        window._csWirelessSites = Array.from(new Set((window._csWirelessSites || []).concat(found))).sort();
    } catch (e) { /* clients optional */ }
    try {
        const b = await csMistBrowse();
        const found = ((b && b.sites) || []).map(s => s && s.name).filter(Boolean);
        window._csMistSites = Array.from(new Set((window._csMistSites || []).concat(found))).sort();
    } catch (e) { /* browse optional */ }
    document.querySelectorAll('#cs-msc-sm-rows .cs-msc-sm-row').forEach(row => {
        const wSel = row.querySelector('[data-cs-sm-w]');
        const cSel = row.querySelector('[data-cs-sm-c]');
        if (wSel) { const cur = wSel.value; wSel.innerHTML = _csSiteOptions(window._csWirelessSites, cur); wSel.value = cur; }
        if (cSel) { const cur = cSel.value; cSel.innerHTML = _csSiteOptions(window._csMistSites, cur); cSel.value = cur; }
    });
}

window.csLoadMistAvailable = async function () {
    const msg = csEl('cs-msc-catalog-msg');
    if (msg) { msg.textContent = 'Loading…'; msg.className = 'text-xs text-slate-500'; }
    try {
        const cat = await csFetch(`/${csTenant()}/mist/available?tenant_id=${csTenant()}`) || {};
        window._csMscCatalog = cat;
        const alerts = cat.alerts || [], insights = cat.insights || [];
        const ids = new Set((window._csMscMonitoredChecks || []).map(c => c.id));
        const toggle = (c, type) => `<label class="flex items-center gap-2 text-xs text-slate-600 py-0.5">
          <input type="checkbox" data-cs-mon-type="${csEscape(type)}" data-cs-mon-id="${csEscape(c.id)}" data-cs-mon-name="${csEscape(c.name || c.id)}" ${ids.has(c.id) ? 'checked' : ''} onchange="csMscMonToggle()">
          <span>${csEscape(c.name || c.id)}</span><span class="text-slate-500 font-mono">(${csEscape(c.id)})</span>
        </label>`;
        csEl('cs-msc-monitored').innerHTML = `<div class="grid grid-cols-1 md:grid-cols-2 gap-x-4 gap-y-1">
          <div><p class="text-xs font-bold text-slate-500 mb-1">Alerts</p>${alerts.map(a => toggle(a, 'alert')).join('') || '<p class="text-xs text-slate-500 italic">None.</p>'}</div>
          <div><p class="text-xs font-bold text-slate-500 mb-1">Insights</p>${insights.map(a => toggle(a, 'insight')).join('') || '<p class="text-xs text-slate-500 italic">None.</p>'}</div>
        </div>`;
        csMscMonSync();
        if (msg) { msg.textContent = (alerts.length + insights.length) + ' checks loaded' + (cat.warning ? ' — ' + cat.warning : ''); }
    } catch (e) {
        console.error('csLoadMistAvailable: available-checks catalog load failed', e);
        if (msg) { msg.textContent = 'Failed: ' + (e.message || e); msg.className = 'text-xs text-red-500'; }
    }
};
window.csMscMonToggle = function () { csMscMonSync(); };
window.csMscMonSync = function () {
    const checks = [];
    document.querySelectorAll('#cs-msc-monitored input[type=checkbox]').forEach(cb => {
        if (cb.checked) checks.push({ type: cb.getAttribute('data-cs-mon-type'), id: cb.getAttribute('data-cs-mon-id'), name: cb.getAttribute('data-cs-mon-name') });
    });
    window._csMscMonitoredChecks = checks;
};

window.csSaveMistConn = async function () {
    const v = id => (csEl(id) && csEl(id).value) || '';
    const hub_mist_config = {
        org_id: v('cs-msc-orgid'),
        host: v('cs-msc-host'),
    };
    // Token: include only when non-empty so the spoke's sentinel merge doesn't
    // wipe an existing token with a blank field.
    if (v('cs-msc-token')) hub_mist_config.api_token = v('cs-msc-token');
    const _pm = parseInt(v('cs-msc-pollmin'), 10);
    if (!isNaN(_pm) && _pm > 0) hub_mist_config.poll_interval_s = Math.max(60, _pm * 60);
    const _ccNum = (id, dflt) => { const n = parseFloat(v(id)); return isNaN(n) ? dflt : n; };
    hub_mist_config.cc_thresholds = {
        warn_pct: _ccNum('cs-msc-cc-warn', 20),
        error_pct: _ccNum('cs-msc-cc-error', 50),
        die_off_pct: _ccNum('cs-msc-cc-dieoff', 20),
        min_peak: _ccNum('cs-msc-cc-minpeak', 5),
    };
    try {
        const r = await csFetch('/aggregate/mist', { method: 'POST', body: JSON.stringify({ hub_mist_config }) });
        csPushToast(r, 'Saved');
    } catch (e) { console.error('csSaveMistConn: mist connection save failed', e); showToast(e.message, 'error'); }
};

window.csSaveMistSites = async function () {
    const site_mappings = {};
    document.querySelectorAll('#cs-msc-sm-rows .cs-msc-sm-row').forEach(row => {
        const w = (row.querySelector('[data-cs-sm-w]').value || '').trim();
        const c = (row.querySelector('[data-cs-sm-c]').value || '').trim();
        if (w) site_mappings[w] = c;
    });
    const hardware_checks = [];
    document.querySelectorAll('#cs-msc-hw-rows .cs-msc-hw-row').forEach(row => {
        const id = (row.querySelector('[data-cs-hw-id]').value || '').trim();
        if (!id) return;
        hardware_checks.push({ id, name: (row.querySelector('[data-cs-hw-name]').value || '').trim() || id, device_type: (row.querySelector('[data-cs-hw-dt]').value || '').trim() });
    });
    const cfg = { site_mappings, monitored_checks: window._csMscMonitoredChecks || [], hardware_checks };
    try {
        const r = await csFetch(`/${csTenant()}/mist-sites-config?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(cfg) });
        csPushToast(r, 'Saved');
    } catch (e) { console.error('csSaveMistSites: mist sites save failed', e); showToast(e.message, 'error'); }
};

window.csTestMist = async function () {
    const out = csEl('cs-msc-test');
    try {
        const r = await csFetch(`/${csTenant()}/test-mist?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify({}) });
        const rows = (r.spokes || []).map(s => `<div>${csEscape(String(s.spoke_name || '').toUpperCase())}: token=${csEscape(s.token_state || '—')} valid=${csEscape(s.token_valid)} status=${csEscape(s.status || '—')}</div>`).join('');
        if (out) out.innerHTML = rows || '<i>No spokes reporting mist state.</i>';
    } catch (e) { console.error('csTestMist: test-mist failed', e); if (out) out.textContent = 'Test failed: ' + (e.message || e); }
};

// ── Proxmox (full HUB_CONFIG editor) ────────────────────────────────────────
async function csRenderSetupProxmox() {
    csSetToolbar('');
    try {
        // VM Auto-Provisioning (structured config, at top) → Hub Config (remaining
        // knobs). The old "Dongle / Auto-Provisioning" status card that used to
        // sit here was removed — it duplicated the new structured card's
        // Auto-Provision on/off (now the "Auto-Provision VMs" select, saved with
        // the rest of the knobs via GET-merge-PUT). Live dongle counts + the
        // provision-loop status live on the Overview/USB page card
        // (cs-autoprov-toggle / csRefreshAutoProvStatus), unchanged. Both Setup
        // cards save via GET-merge-PUT against the same /tenant/{t}/hub-config,
        // so neither wipes the other's keys.
        let autoProv = '';
        try { autoProv = await csSetupAutoProvConfigCard(); } catch (e) { console.error('csRenderSetupProxmox: auto-prov card load failed', e); autoProv = `<div class="hpe-card rounded-lg p-5 shadow-sm">${csErrorBox('VM Auto-Provisioning', e).replace('py-10', 'py-6')}</div>`; }
        const card = await csHubConfigCard('/tenant/' + csTenant() + '/hub-config');
        const resetBar = `<div class="hpe-card rounded-lg p-5 shadow-sm flex items-center justify-between gap-3">
          <p class="text-xs text-slate-500">Reset every knob on this page to factory defaults. Certified/ignored USB devices + ignored hostnames are preserved (manage those on the USB page).</p>
          <button onclick="csResetHubConfig()" class="shrink-0 bg-red-100 hover:bg-red-200 text-red-700 px-4 py-2 rounded-full text-sm font-bold">Reset to Default</button>
        </div>`;
        csSet(`<div class="space-y-4">${autoProv}<div class="hpe-card rounded-lg p-5 shadow-sm">
          <h3 class="text-sm font-bold text-slate-500 mb-2">Hub Config ${helpIcon('cs', null, 'Simulations help')}</h3>
          <p class="text-xs text-slate-500 mb-3">Remaining hub-owned knobs (reclone schedule, VMID range, VLANs, USB VID/PID lists, watchdog group). Pushed to the spoke on save.</p>
        </div>${card}${resetBar}</div>`);
        csInitHostPickers();
    } catch (e) { console.error('csRenderSetupProxmox: proxmox config load failed', e); csSet(csErrorBox('Could not load Proxmox config', e)); }
}

window.csResetHubConfig = async function () {
    if (!confirm('Reset all Simulations/Setup/Proxmox knobs to factory defaults for this tenant? Certified/ignored USB devices are preserved. This pushes the reset config to the spoke.')) return;
    try {
        const r = await csFetch('/tenant/' + csTenant() + '/hub-config/reset', { method: 'POST', body: JSON.stringify({}) });
        // Re-render so both cards reflect the reset values (csSetupAutoProvConfigCard
        // + csHubConfigCard reload from /hub-config, which now returns the defaults).
        await csRenderSetupProxmox();
        csPushToast(r, 'Reset to defaults');
    } catch (e) {
        console.error('csResetHubConfig: reset failed', e);
        if (typeof showToast === 'function') showToast('Reset failed: ' + (e.message || e), 'error');
    }
};

// ── GitHub ──────────────────────────────────────────────────────────────────
async function csRenderSetupGithub() {
    csSetToolbar('');
    let cfg = {};
    try { cfg = await csFetch(`/${csTenant()}/settings/github?tenant_id=${csTenant()}`); }
    catch (e) { console.error('csRenderSetupGithub: github config load failed', e); csSet(csErrorBox('Could not load GitHub config', e)); return; }
    cfg = cfg || {};
    const f = (id, label, val, type) => `<label class="text-xs text-slate-500">${csEscape(label)}
      <input id="${id}" ${type === 'password' ? 'type="password"' : `value="${csEscape(val != null ? val : '')}"`} class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1"></label>`;
    // List branches for the actually-configured repo URL (falls back to the
    // 'cs' module key when no URL is set yet), so the Repo Branch field is a
    // dropdown; degrades to a text field when the remote can't be listed.
    const branches = await csFetchBranches(cfg.repo_url || 'cs');
    const branchField = `<label class="text-xs text-slate-500">Repo Branch${
        _csBranchSelect('cs-gh-branch', cfg.repo_branch, branches, null)}</label>`;
    csSet(`<div class="max-w-2xl space-y-4">
      <div class="hpe-card rounded-lg p-5 shadow-sm">
        <h3 class="text-sm font-bold text-slate-500 mb-2">GitHub ${helpIcon('cs', null, 'Simulations help')}</h3>
        <div class="grid grid-cols-1 gap-3">
          ${f('cs-gh-url', 'Repo URL', cfg.repo_url)}${branchField}
          ${f('cs-gh-token', 'GitHub Token ' + (cfg.has_token ? '(set — leave blank to keep)' : '(new)'), '', 'password')}
        </div>
        <div class="flex justify-end gap-2 mt-4">
          <button onclick="csSaveGithub()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-2 rounded-full text-sm font-bold">Save</button>
          <button onclick="csClearGithub()" class="bg-red-100 text-red-700 px-4 py-2 rounded-full text-sm font-bold">Clear</button>
        </div>
      </div></div>`);
}

window.csSaveGithub = async function () {
    const body = {
        repo_url: csEl('cs-gh-url') && csEl('cs-gh-url').value,
        repo_branch: csEl('cs-gh-branch') && csEl('cs-gh-branch').value,
    };
    const tok = csEl('cs-gh-token') && csEl('cs-gh-token').value;
    if (tok) body.github_token = tok;
    try {
        await csFetch(`/${csTenant()}/settings/github?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        showToast('Saved.', 'success');
        csRenderSetupGithub();
    } catch (e) { console.error('csSaveGithub: save failed', e); showToast(e.message, 'error'); }
};

window.csClearGithub = async function () {
    if (!confirm('Clear GitHub config (removes repo + token from the spoke)?')) return;
    try { await csFetch(`/${csTenant()}/settings/github?tenant_id=${csTenant()}`, { method: 'DELETE' }); csRenderSetupGithub(); }
    catch (e) { console.error('csClearGithub: clear failed', e); if (typeof showToast === 'function') showToast('Clear failed: ' + (e.message || e), 'error'); }
};

// ── Security ─────────────────────────────────────────────────────────────────
async function csRenderSetupSecurity() {
    csSetToolbar('');
    let cfg = {};
    try { cfg = await csFetch(`/${csTenant()}/settings/security?tenant_id=${csTenant()}`); }
    catch (e) { console.error('csRenderSetupSecurity: security config load failed', e); csSet(csErrorBox('Could not load Security config', e)); return; }
    cfg = cfg || {};
    const f = (id, label, val) => `<label class="text-xs text-slate-500">${csEscape(label)}
      <input id="${id}" value="${csEscape(val != null ? val : '')}" class="w-full bg-white border border-slate-300 rounded-md px-3 py-2 text-sm mt-1"></label>`;
    csSet(`<div class="max-w-2xl space-y-4">
      <div class="hpe-card rounded-lg p-5 shadow-sm">
        <h3 class="text-sm font-bold text-slate-500 mb-2">Security ${helpIcon('cs', null, 'Simulations help')}</h3>
        <p class="text-xs text-slate-500 mb-3">Governs the spoke's local dashboard auth. LM hub auth is managed separately in LM settings.</p>
        <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
          ${f('cs-sec-timeout', 'Session Timeout (minutes)', cfg.session_timeout_minutes)}
          ${f('cs-sec-provider', 'Auth Provider', cfg.auth_provider)}
        </div>
        <div class="mt-4 flex justify-end"><button onclick="csSaveSecurity()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-2 rounded-full text-sm font-bold">Save</button></div>
      </div></div>`);
}

window.csSaveSecurity = async function () {
    const body = {
        session_timeout_minutes: csEl('cs-sec-timeout') && csEl('cs-sec-timeout').value,
        auth_provider: csEl('cs-sec-provider') && csEl('cs-sec-provider').value,
    };
    try {
        await csFetch(`/${csTenant()}/settings/security?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        showToast('Saved.', 'success');
    } catch (e) { console.error('csSaveSecurity: save failed', e); showToast(e.message, 'error'); }
};

// ── Notifications (reuses the existing card) ─────────────────────────────────
async function csRenderSetupNotifications() {
    csSetToolbar('');
    try { csSet(`<div class="space-y-4">${await csNotificationsCard()}</div>`); }
    catch (e) { console.error('csRenderSetupNotifications: notifications load failed', e); csSet(csErrorBox('Could not load Notifications', e)); }
}

// ── Register Config children ───────────────────────────────────────────────
// Config is now two sub-tabs: "Sim Quotas" (alert→sim linkage + per-site
// client quotas the engine keeps filled) and "Config Editor" (the former flat
// Config view — Source of Truth + simulation.conf + user-overrides + hub
// config). VIEW_CHILDREN.cs.Config (main.js) lists both; the existing
// case 'Config' dispatch is the no-children fallback and stays as a safety net.
window.CS_CHILD_RENDERERS['Config::Engine']        = csRenderConfigSimQuotas;
window.CS_CHILD_RENDERERS['Config::Sites']         = csRenderPxmxSiteMap;
window.CS_CHILD_RENDERERS['Config::Engine State']  = csRenderSimQuotaState;
window.CS_CHILD_RENDERERS['Config::Engine Diagnostic'] = csRenderEngineDiag;
window.CS_CHILD_RENDERERS['Config::Config Editor']    = csRenderConfigSimulation;

// Expose the child renderers that their OWN inline onclick handlers (Refresh
// buttons etc.) call by bare name. This file is wrapped, so a bare `function`
// is private and only reachable via CS_CHILD_RENDERERS — without these aliases
// clicking Refresh throws "Can't find variable: csRenderEngineDiag".
window.csRenderEngineDiag       = csRenderEngineDiag;
window.csRenderConfigSimulation = csRenderConfigSimulation;
window.csRenderSimQuotaState    = csRenderSimQuotaState;
window.csRenderSpokeManagement  = csRenderSpokeManagement;
window.csVmShellReconnect       = csVmShellReconnect;

// ── Register Setup children ────────────────────────────────────────────────
window.CS_CHILD_RENDERERS['Setup::General']        = csRenderSetup;
// Backward-compat alias: a client with stale localStorage may still request
// the old "Setup" child label before it re-persists as "General".
window.CS_CHILD_RENDERERS['Setup::Setup']           = csRenderSetup;
window.CS_CHILD_RENDERERS['Setup::Central API']    = csRenderSetupCentralApi;
window.CS_CHILD_RENDERERS['Setup::Central On-Prem API'] = csRenderSetupCentralOnPremApi;
window.CS_CHILD_RENDERERS['Setup::Mist API']       = csRenderSetupMistApi;
window.CS_CHILD_RENDERERS['Setup::Proxmox']        = csRenderSetupProxmox;
window.CS_CHILD_RENDERERS['Setup::GitHub']         = csRenderSetupGithub;
window.CS_CHILD_RENDERERS['Setup::Security']       = csRenderSetupSecurity;
window.CS_CHILD_RENDERERS['Setup::Notifications']  = csRenderSetupNotifications;
window.CS_CHILD_RENDERERS['Setup::Diagnostics']    = csRenderSetupDiagnostics;
// Belt-and-braces global. The declaration is already top-level in a CLASSIC
// script, so it is a global by language rule — but a reported
// "Can't find variable: csRenderSetupDiagnostics" from the page's inline
// "↻ Refresh all" onclick means something (a stale cached copy of this file, or
// a load-order edge) broke that assumption in practice. The explicit assignment
// costs nothing and matches how every other handler on this page is exported.
window.csRenderSetupDiagnostics = csRenderSetupDiagnostics;

/* ===========================================================================
 * 1. VM Server — fleet overview + per-spoke drill-in children
 *    GET/DELETE /sim/api/{T}/proxmx/commands          (command queue)
 *    POST /sim/api/{T}/usb-vidpids                    (certify/ignore USB)
 * ========================================================================= */

let csVmHosts = [];
// Auto-Provisioning on/off mirror of the hub flag (set by
// csRefreshAutoProvStatus from usb-provisioning-status). Drives the ENABLE
// button label/state on the Auto-Provisioning tile.
let csAutoProvOn = false;
// Optimistic auto-prov toggle. The per-host "auto-provision on" chip is
// TELEMETRY-driven (the agent's actually-applied state), so it lags a toggle by
// a relay cycle — the operator sees VMs spin up before the chip flips, or a
// stale on/off right after flipping. On toggle we record the DESIRED state and
// show it on the telemetry chips until a telemetry frame CONFIRMS it (agent's
// auto_provision_on matches) or a 90s hard timeout. The hub-config ENABLE button
// is already instant (the toggle persists synchronously), so it isn't overridden.
let _autoProvInflight = null;            // { enabled: bool, ts: ms } | null
const _AUTOPROV_INFLIGHT_MS = 90000;
function _autoProvReported(v) {          // agent telemetry → tri-state true/false/null
    if (v === true) return true;
    if (v === false) return false;
    const s = String(v == null ? '' : v).toLowerCase();
    if (s === 'on' || s === 'true') return true;
    if (s === 'off' || s === 'false') return false;
    return null;                         // unknown / missing (no data this frame)
}
function _autoProvEffective(rawReported) {
    const reported = _autoProvReported(rawReported);
    if (!_autoProvInflight) return reported;
    if (Date.now() - _autoProvInflight.ts > _AUTOPROV_INFLIGHT_MS) { _autoProvInflight = null; return reported; }
    if (reported === _autoProvInflight.enabled) { _autoProvInflight = null; return reported; }  // telemetry confirmed
    return _autoProvInflight.enabled;    // still pending → show the DESIRED state
}
let csVmSelectedSpoke = '';       // spoke_id of the FIRST in-scope host (single-host children)
let csVmSelectedHostId = '';      // FIRST in-scope host id (single-host children)
// Multi-host selection for VMS + Command Queue. Empty array = ALL hosts. The
// searchable panel (csVmHostBanner) toggles entries here; single-host children
// (USB / API / Console / Auto-prov) fall back to the first via csVmSelectedHost().
let csVmSelectedHostIds = [];
let _csHostPanelOpen = false;
// Unique id for a host ROW/pill. Several pxmx agents relayed by ONE cs spoke
// share the same spoke_id, so selecting by spoke_id always resolved to the
// first host (Overview link + Host pills appeared dead / stuck on one host).
// Key on the agent hostname instead (falls back to spoke_id for the legacy
// single-host-per-spoke shape, where spoke_id is already unique).
function csVmHostId(h) {
    return (h && (h.hostname || h.spoke_hostname || h.spoke_id)) || '';
}

async function csVmLoad() {
    const data = await csFetch(`/aggregate/proxmox?tenant_id=${csTenant()}`);
    csVmHosts = (data && data.hosts) || [];
    // Admin-only sidecar from the hub describing where USB data lives in each
    // cached cs spoke payload (keys + lengths, no values). Surfaced in the USB
    // tab when no dongles are found, so a missing USB count can be diagnosed
    // in-place instead of hunting logs.
    window._csUsbDebug = (data && data._usb_debug) || null;
    return csVmHosts;
}

// Hosts currently in scope: the multi-selection, or ALL hosts when empty.
// Numeric-aware sort so pxmx-cs-svr-02/-03/-04 order naturally.
function csVmSelectedHosts() {
    const _hn = h => (h.spoke_name || h.spoke_hostname || h.spoke_id || '');
    const all = csVmHosts.slice().sort((a, b) =>
        _hn(a).localeCompare(_hn(b), undefined, { numeric: true, sensitivity: 'base' }));
    if (!csVmSelectedHostIds.length) return all;               // empty = ALL
    const sel = new Set(csVmSelectedHostIds);
    const picked = all.filter(h => sel.has(csVmHostId(h)));
    return picked.length ? picked : all;                       // stale ids → all
}

// First in-scope host — for single-host children (USB / API / Console / Auto-
// prov) that still operate on one host. Keeps csVmSelectedHostId/Spoke in sync.
function csVmSelectedHost() {
    const hosts = csVmSelectedHosts();
    let h = hosts.find(x => csVmHostId(x) === csVmSelectedHostId)
         || hosts.find(x => x.spoke_online) || hosts[0] || null;
    if (h) { csVmSelectedHostId = csVmHostId(h); csVmSelectedSpoke = h.spoke_id; }
    return h;
}

// Owning host's command-routing target (hostname) + spoke for a tagged VM.
function csVmKey(v) { return (v._spoke || '') + '|' + (v._host || '') + '|' + v.vmid; }

/** Searchable multi-select host filter shown atop every VM Server child.
 * Replaces the old pill row (which didn't scale past ~15 hosts). Empty
 * selection = All hosts; pick one or many. Scales via search + scroll. */
function csVmHostBanner(opts) {
    if (!csVmHosts.length) return '';
    // SINGLE mode: for children that render exactly ONE host (Details). There,
    // multi-select is not just useless but actively wrong — csVmSelectedHost()
    // resolves the sticky csVmSelectedHostId FIRST, so ticking a second host
    // left the page still rendering the first one and the new pick appeared to
    // do nothing. Single mode REPLACES the selection, so picking a host always
    // switches to it.
    const single = !!(opts && opts.single);
    const _hname = h => (h.spoke_name || h.spoke_hostname || h.spoke_id || '');
    const sorted = csVmHosts.slice().sort((a, b) =>
        _hname(a).localeCompare(_hname(b), undefined, { numeric: true, sensitivity: 'base' }));
    const sel = new Set(csVmSelectedHostIds);
    const nSel = csVmSelectedHostIds.length;
    // In single mode the effective host is whatever csVmSelectedHost() resolves
    // to (it falls back to the first online host), so the button reflects what
    // is actually ON SCREEN rather than an empty selection.
    const curId = single ? csVmHostId(csVmSelectedHost() || {}) : null;
    const summary = single
        ? (_hname(sorted.find(h => csVmHostId(h) === curId) || {}) || 'Select a host')
        : nSel === 0 ? `All hosts (${sorted.length})`
        : nSel === 1 ? (_hname(sorted.find(h => sel.has(csVmHostId(h))) || {}) || '1 host')
        : `${nSel} hosts selected`;
    const rows = sorted.map(h => {
        const id = csVmHostId(h);
        const on = single ? (id === curId) : sel.has(id);
        return `<label data-cs-host-name="${csEscape(_hname(h).toLowerCase())}"
             class="flex items-center gap-2 px-3 py-1.5 text-xs cursor-pointer hover:bg-slate-50 ${on ? 'bg-green-50' : ''}">
             <input type="${single ? 'radio" name="cs-host-pick' : 'checkbox'}" ${on ? 'checked' : ''}
                    onchange="${single ? `csVmHostPick(${csJsArg(id)})` : `csVmHostToggle(${csJsArg(id)})`}"/>
             ${csOnlineDot(h.spoke_online)}<span class="flex-1">${csEscape(_hname(h))}</span>
             <span class="text-slate-500">${csHostVms(h).length} VM</span></label>`;
    }).join('');
    return `<div class="mb-4 relative" style="max-width:28rem">
      <div class="flex items-center gap-2">
        <span class="text-xs font-bold text-slate-500">Host</span>
        <button onclick="csVmHostPanelToggle()" class="flex-1 text-left px-3 py-1.5 rounded-full border border-slate-200 bg-white text-xs font-semibold text-slate-700 hover:bg-slate-50 flex items-center justify-between">
          <span>${csEscape(summary)}</span><span class="text-slate-500">▾</span></button>
        ${(!single && nSel) ? `<button onclick="csVmHostAll()" class="text-xs text-slate-500 hover:text-slate-600 underline">clear</button>` : ''}
      </div>
      <div id="cs-host-panel" class="${_csHostPanelOpen ? '' : 'hidden'} absolute z-20 mt-1 w-full bg-white border border-slate-200 rounded-md shadow-lg">
        <div class="p-2 border-b border-slate-100">
          <input id="cs-host-search" type="text" placeholder="Search hosts…" oninput="csVmHostSearch(this.value)"
                 class="w-full px-2 py-1 text-xs border border-slate-200 rounded"/></div>
        ${single ? '' : `<label class="flex items-center gap-2 px-3 py-1.5 text-xs cursor-pointer hover:bg-slate-50 border-b border-slate-100 font-semibold">
          <input type="checkbox" ${nSel === 0 ? 'checked' : ''} onchange="csVmHostAll()"/>All hosts</label>`}
        <div class="max-h-64 overflow-y-auto">${rows}</div>
      </div>
    </div>`;
}

// Host-filter interactions. A toggle re-renders the view (VM list depends on the
// selection); we blur first so csRenderVmServerVms' csUserIsEditing() guard —
// which blocks background telemetry re-renders — doesn't also block THIS
// explicit re-render. _csHostPanelOpen persists so the panel stays open across it.
window.csVmHostPanelToggle = function () {
    _csHostPanelOpen = !_csHostPanelOpen;
    const p = document.getElementById('cs-host-panel');
    if (p) p.classList.toggle('hidden', !_csHostPanelOpen);
    if (_csHostPanelOpen) { const s = document.getElementById('cs-host-search'); if (s) s.focus(); }
};
window.csVmHostSearch = function (term) {
    const t = (term || '').trim().toLowerCase();
    document.querySelectorAll('#cs-host-panel [data-cs-host-name]').forEach(el => {
        el.classList.toggle('hidden', !!t && !el.getAttribute('data-cs-host-name').includes(t));
    });
};
window.csVmHostToggle = function (id) {
    const i = csVmSelectedHostIds.indexOf(id);
    if (i >= 0) csVmSelectedHostIds.splice(i, 1); else csVmSelectedHostIds.push(id);
    _csHostPanelOpen = true;
    if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
    loadCSData('VM Server', currentSubChild || 'VMs', true);
};
// Single-select pick (Details). REPLACES the selection and re-pins the sticky
// csVmSelectedHostId — csVmSelectedHost() resolves that id first, so without
// re-pinning it the page would keep rendering the previously-selected host.
// Closes the panel: unlike the multi-select there is nothing more to tick.
window.csVmHostPick = function (id) {
    csVmSelectedHostIds = [id];
    csVmSelectedHostId = id;
    const h = csVmHosts.find(x => csVmHostId(x) === id);
    if (h) csVmSelectedSpoke = h.spoke_id;
    _csHostPanelOpen = false;
    if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
    loadCSData('VM Server', currentSubChild || 'VMs', true);
};
window.csVmHostAll = function () {
    csVmSelectedHostIds = [];
    _csHostPanelOpen = false;
    if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
    loadCSData('VM Server', currentSubChild || 'VMs', true);
};

// Dismiss the host panel on an outside click. It is a MULTI-select — ticking a
// host (csVmHostToggle) deliberately keeps it open so you can pick several — so
// clicking anywhere outside it is the clear way to close it (there was none:
// no ✕, and only re-clicking the Host button or "All hosts" closed it). Bound
// once at module load; keys off #cs-host-panel so it survives re-renders.
if (!window._csHostPanelOutsideBound) {
    window._csHostPanelOutsideBound = true;
    document.addEventListener('click', function (e) {
        if (!_csHostPanelOpen) return;
        const panel = document.getElementById('cs-host-panel');
        const wrap = panel && panel.closest('.relative');
        // Clicks on the toggle button, the search box, or a host row live inside
        // the wrapper and manage their own state; only an OUTSIDE click closes.
        if (wrap && !wrap.contains(e.target)) {
            _csHostPanelOpen = false;
            panel.classList.add('hidden');
        }
    });
}

function csOnlineDot(online) {
    return online ? '<span class="w-1.5 h-1.5 rounded-full bg-green-500 inline-block mr-1.5 align-middle"></span>'
                  : '<span class="w-1.5 h-1.5 rounded-full bg-slate-300 inline-block mr-1.5 align-middle"></span>';
}

// ── Overview (fleet) ────────────────────────────────────────────────────────
// Rolling 1h CPU/Mem average cell (px.cpu_1h_avg / px.mem_1h_avg) — mirrors the
// original webui server list: value.toFixed(1)% or "—" before samples exist.
// Colored red past 90% / amber past 75% so a loaded host reads at a glance.
function csPctCell(v) {
    if (v == null || v === '') return '<span class="text-slate-500">—</span>';
    const n = Number(v);
    if (!isFinite(n)) return '<span class="text-slate-500">—</span>';
    const cls = n >= 90 ? 'text-red-600 font-semibold'
              : n >= 75 ? 'text-amber-600 font-medium' : 'text-slate-600';
    return `<span class="${cls}" style="font-variant-numeric:tabular-nums">${n.toFixed(1)}%</span>`;
}

// Auto-provisioning status badge for a host, from px.provision (the pxmx agent's
// diagnostic). Shows the throttle + WHAT throttled it (provision_halt.reason +
// the cpu/mem pct vs threshold, or CPU pacing) — copied from the original
// webui's provision_halt badge — else Active / Off.
function csProvThrottleBadge(px) {
    const prov = (px && px.provision) || {};
    const halt = prov.halt || {};
    const pill = (cls, txt, title) =>
        `<span title="${csEscape(title || '')}" class="px-2 py-0.5 rounded text-xs font-bold ${cls}">${csEscape(txt)}</span>`;
    // No provision telemetry (a row with no proxmox/agent data) → neutral "—",
    // not a misleading "Active". Active/Off/throttled are only meaningful
    // once the pxmx agent has actually reported a provision block.
    if (!prov || Object.keys(prov).length === 0)
        return '<span class="text-slate-500">—</span>';
    if (halt.halted) {
        const r = String(halt.reason || '').toLowerCase();
        const n = v => (v == null ? '?' : Number(v).toFixed(0));
        let detail;
        if (r === 'cpu') detail = `CPU ${n(halt.cpu_pct)}% ≥ ${n(halt.cpu_threshold)}%`;
        else if (r === 'mem') detail = `Mem ${n(halt.mem_pct)}% ≥ ${n(halt.mem_threshold)}%`;
        else if (r === 'pacing') detail = `CPU pacing ${n(halt.cpu_pct)}% ≥ ${n(halt.cpu_threshold)}%`;
        else detail = r || 'throttled';
        return pill('bg-red-100 text-red-700', `⏸ ${detail}`, 'Auto-provisioning throttled: ' + detail);
    }
    if (_autoProvEffective(prov.auto_provision_on) === false)
        return pill('bg-slate-200 text-slate-500', 'Off', 'Auto-provisioning disabled');
    if (prov.cs_enabled === false)
        return pill('bg-slate-200 text-slate-500', 'No sim', 'Client-simulation mode not enabled on this agent');
    return pill('bg-green-100 text-green-700', 'Active', prov.reason || 'Provisioning active');
}

async function csRenderVmServer() {
    csSetToolbar('');
    let hosts;
    try { hosts = await csVmLoad(); }
    catch (e) { console.error('csRenderVmServer: fleet load failed', e); csSet(csErrorBox('Could not load VM Server fleet', e)); return; }
    if (!hosts.length) { csSet(csEmpty('No VM servers reporting yet.')); return; }
    // Online = hosts whose OWN agent frame is fresh (host_online), not merely
    // whose parent spoke's socket is up — so a shut-down agent drops out of the
    // count. Falls back to spoke_online when host_online is absent (old cache).
    const online = hosts.filter(h => (h.host_online != null ? h.host_online : h.spoke_online)).length;
    const vms = hosts.reduce((n, h) => n + csSimVmCount(h), 0);
    const usbs = hosts.reduce((n, h) => n + csUsbCount(h), 0);
    // Count VMs the agents report as actively recloning (prov_status stamped
    // from reclone_vmids) — the reclone_state placeholder was always empty.
    const recloneRunning = hosts.reduce((n, h) =>
        n + (csHostVms(h).filter(v => String(v.prov_status || '').toLowerCase() === 'recloning').length), 0);
    // Staleness notice (upper-right): hosts whose own agent frame has gone stale
    // (host_stale) — a shut-down/hung agent OR a >5-min-old cache. host_stale is
    // recomputed per request hub-side, so this advances even with no new frame.
    const staleHosts = hosts.filter(h => h.host_stale || (!h.spoke_online && h.cache_stale));
    // Remember we're showing stale cache so the /sim/ws telemetry handler can
    // force a one-shot refresh the moment the spoke/agent reconnect.
    window._csVmHadStale = staleHosts.length > 0;
    const staleNotice = staleHosts.length
        ? `<span class="ml-auto inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-amber-100 text-amber-800 border border-amber-300 text-xs font-bold" title="${csEscape(staleHosts.map(h => (h.spoke_name || h.spoke_hostname || h.spoke_id) + (h.cache_age_s != null ? ' · ' + Math.floor(h.cache_age_s / 60) + 'm old' : '')).join('; '))}"><span class="w-1.5 h-1.5 rounded-full bg-amber-500 animate-pulse"></span>Showing cached data (&gt;5 min old) — check Spoke &amp; Agent</span>`
        : '';
    const summary = `<div class="flex flex-wrap items-center gap-x-4 gap-y-1 mb-3 text-xs text-slate-500">
      <span><b class="text-sm text-slate-700">${hosts.length}</b> Hosts</span>
      <span><b class="text-sm text-slate-700">${online}</b> Online</span>
      <span><b class="text-sm text-slate-700">${recloneRunning}</b> Recloning</span>
      <span><b class="text-sm text-slate-700">${usbs}</b> USB</span>
      <span><b class="text-sm text-slate-700">${vms}</b> VMs</span>
      ${staleNotice}
    </div>`;

    const fleetCards = `<div class="grid grid-cols-1 md:grid-cols-2 gap-4 mb-5">
      <div class="hpe-card rounded-lg p-5 shadow-sm">
        <p class="text-xs font-bold text-slate-500 mb-2">Fleet Reclone</p>
        <div class="flex items-center gap-2">
          <button onclick="csFleetReclone()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-3 py-1.5 rounded-full text-xs font-bold" title="Destroy and re-clone every VM in the fleet from its template — all in-VM state is lost">Reclone All</button>
          <button id="cs-fleet-reclone-stop" onclick="csFleetRecloneStop()" class="hidden bg-red-50 hover:bg-red-100 text-red-700 border border-red-300 px-3 py-1.5 rounded-full text-xs font-bold" title="Stop the running fleet reclone — VMs already in progress finish, the rest are skipped">Stop</button>
          <button id="cs-fleet-reclone-clear" onclick="csFleetRecloneClear()" class="hidden bg-white hover:bg-slate-50 text-slate-600 border border-slate-300 px-3 py-1.5 rounded-full text-xs font-bold" title="Clear the finished reclone's errors and per-VM log. Refused while a batch is running — stop it first.">Clear errors</button>
        </div>
        <div id="cs-fleet-reclone-progress" class="mt-2 text-xs text-slate-500 space-y-1">No reclone in progress.</div>
      </div>
      <div class="hpe-card rounded-lg p-5 shadow-sm flex flex-col">
        <div class="flex items-center justify-between mb-2">
          <p class="text-xs font-bold text-slate-500">Auto-Provisioning</p>
          <button id="cs-autoprov-enable-btn" onclick="csToggleAutoProvision()" class="px-3 py-1 rounded-full text-xs font-bold border">Enable</button>
        </div>
        <div class="text-xs font-bold text-slate-500 mb-1">Provisioning now</div>
        <div id="cs-autoprov-live" class="text-xs text-slate-500 grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1 content-start flex-1 min-h-0 overflow-y-auto">loading…</div>
        <div id="cs-autoprov-status" class="text-xs text-slate-500 space-y-1 mt-2 pt-2 border-t border-slate-100">Status: loading…</div>
      </div>
    </div>`;

    // Per-server rows as a table — mirrors the pxmx Nodes page (border-b
    // border-slate-100, clickable, hover:bg-slate-50, selected row highlighted
    // with bg-green-50 ring-1 ring-green-300). A table also aligns the stat
    // columns vertically across rows.
    const sel = csVmSelectedHostId;
    // Sort hosts by display name (numeric-aware so …svr-02/-03/-10 order
    // naturally, not lexically). Copy first — don't mutate the loaded array.
    const _hname = h => (h.spoke_name || h.spoke_hostname || h.spoke_id || '');
    const rows = hosts.slice()
        .sort((a, b) => _hname(a).localeCompare(_hname(b), undefined, { numeric: true, sensitivity: 'base' }))
        .map(h => {
        const px = h.proxmox || {};
        const vmN = csSimVmCount(h);
        const usbN = csUsbCount(h);
        // Quarantined-dongle pill for the USB cell: surfaces dmesg-quarantined
        // dongles at the fleet level (count + tooltip of bus-id: reason). The
        // per-dongle live-recovery badges live on the USB detail card.
        const qtList = (px.quarantine || []).filter(q => q && q.bus_path);
        const qtPill = qtList.length ? `<span class="ml-1 inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-red-100 text-red-700 text-xs font-bold" title="${csEscape(qtList.map(q => q.bus_path + ': ' + (q.reason || '')).join('; '))}">🚫 ${qtList.length} QT</span>` : '';
        const selCls = csVmHostId(h) === sel ? 'bg-green-50 ring-1 ring-green-300' : 'hover:bg-slate-50';
        return `<tr class="border-b border-slate-100 cursor-pointer ${selCls}" onclick="csVmSelectHost(${csJsArg(csVmHostId(h))},'VMs')">
          <td class="px-4 py-2 text-center" onclick="event.stopPropagation()"><input type="checkbox" class="cs-host-sel" data-host="${csEscape((px.node && px.node.hostname) || csVmHostId(h))}" data-spoke="${csEscape(h.spoke_id || '')}" data-name="${csEscape(h.spoke_name || h.spoke_hostname || h.spoke_id || '')}"></td>
          <td class="px-4 py-2"><span class="font-medium text-slate-700">${csEscape(String(h.spoke_name || h.spoke_hostname || h.spoke_id || '').toUpperCase())}</span>${csClusterBadge(csHostClustered(h))}</td>
          <td class="px-4 py-2 text-center">${csHostStateBadge(h)}</td>
          <td class="px-4 py-2 text-center">${vmN}</td>
          <td class="px-4 py-2 text-center">${usbN}${qtPill}</td>
          <td class="px-4 py-2 text-center">${csDongleTriplet(csDongleCounts(h))}</td>
          <td class="px-4 py-2 text-center">${csTierTriplet(csTierCounts(h))}</td>
          <td class="px-4 py-2 text-center text-xs">${csPctCell(px.cpu_1h_avg)}</td>
          <td class="px-4 py-2 text-center text-xs">${csPctCell(px.mem_1h_avg)}</td>
          <td class="px-4 py-2 text-center">${csProvThrottleBadge(px)}</td>
        </tr>`;
    }).join('');
    // Header alignment: Host is left-aligned, every remaining column (Online…
    // Auto-Prov = indices 1..7) is centred. The Agent + PVE version columns were
    // dropped from this table — both are per-host detail rather than fleet
    // scanning signal, and they still show on VM Server → Details.
    // Class = T1 / T2 / T3 sim-VM counts, sat next to Dongles because the two
    // answer adjacent questions (what hardware is deployed vs what class of
    // client is running on it). Centred span now runs Online…Auto-Prov = 1..8.
    const _thTitle = { 'Dongles': 'in use / available / quarantined (+ excluded when nonzero)',
                       'Class': 'T1 / T2 / T3 simulation VMs (+ unclassified when nonzero)' };
    const ths = ['Host', 'Online', 'VMs', 'USB', 'Dongles', 'Class', 'CPU 1h', 'Mem 1h', 'Auto-Prov']
        .map((c, i) => `<th class="px-4 py-2 ${i >= 1 && i <= 8 ? 'text-center' : 'text-left'} font-medium"${_thTitle[c] ? ` title="${_thTitle[c]}"` : ''}>${c}</th>`).join('');
    const selTh = `<th class="px-4 py-2 text-center"><input type="checkbox" onclick="csFleetSelectAll(this)" title="Select all hosts"></th>`;
    const table = `<div class="overflow-x-auto"><table class="w-full text-sm">
      <thead class="bg-slate-50 text-xs text-slate-500"><tr>${selTh}${ths}</tr></thead>
      <tbody>${rows}</tbody>
    </table></div>`;

    // Fleet template refresh — SEED-AND-DISTRIBUTE: push a hub Template Repo
    // backup (the seed) onto the selected target hosts. Tenant-admin (own
    // hosts) + Global Admin.
    const _canRefresh = (typeof isAdmin === 'function' && isAdmin())
        || (typeof isTenantAdmin === 'function' && isTenantAdmin());
    const bulkBar = _canRefresh
        ? `<div class="flex items-center gap-2 flex-wrap">
             <button onclick="csFleetRefreshTemplates()" class="bg-amber-100 hover:bg-amber-200 text-amber-800 border border-amber-300 px-3 py-1.5 rounded-full text-xs font-bold" title="Distribute a seed template backup from the hub onto the selected host(s): pause auto-provisioning, delete each host's sim VMs + template, qmrestore the seed backup, then resume auto-provisioning.">↻ Refresh Template(s)</button>
             <button onclick="csUploadTemplate()" class="bg-slate-100 hover:bg-slate-200 text-slate-600 border border-slate-200 px-3 py-1.5 rounded-full text-xs font-bold" title="Upload a vzdump template archive (.vma.zst) from your browser straight into the hub Template Repo — for when the source Proxmox host is offline or you only have the archive as a file. Stamped to the current tenant.">⬆ Upload template</button>
             <span class="text-xs text-slate-500">Select target host(s), then push a seed template backup from the hub onto them. This wipes each target's sim VMs.</span>
             <span id="cs-refresh-status-chip" class="hidden text-xs font-bold px-2 py-1 rounded-full border"></span>
           </div>`
        : '';

    csSet(`<div class="space-y-4">${summary}<div id="cs-live-ops"></div>${fleetCards}${bulkBar}${_canRefresh ? '<div id="cs-my-templates"></div>' : ''}${table}</div>`);
    csRenderLiveOps();
    // populate auto-provision status + the live panels (host data from csVmLoad).
    csRefreshAutoProvStatus();
    csAutoProvLivePanel();
    csFleetRecloneProgress();
    csRefreshStatusTick();   // template-refresh status chip (polls refresh_status)
    if (_canRefresh && (typeof window.csRenderMyTemplates === 'function' || typeof csRenderMyTemplates === 'function')) {
        (window.csRenderMyTemplates || csRenderMyTemplates)();
    }
}

// ── Fleet Reclone / Auto-Provisioning live progress panels ───────────────────
// Modeled on the first-version webui-spoke ``renderRecloneStatus`` +
// ``renderAutoProvisionStatus``: a per-host progress bar (done/total VMs) for an
// active fleet reclone, and an in-flight VM list for auto-provisioning. Both
// read data that already rides the per-host relay payload (reclone_state /
// usb_devices[].prov_status), so they refresh with the VM Server auto-refresh.

// Template-refresh status chip — polls the hub's per-host refresh registry
// (/tenant/templates/refresh-status) and shows, per target host: the current
// step (pausing/killing/downloading/restoring/resuming → complete/failed) +
// download progress (bytes/total). The agent reports host/agent_id/vmid/bytes/
// total in each progress post, so the chip names WHICH host is at WHICH step
// (the old template-scoped refresh_status was shared across concurrent hosts
// and couldn't).
let _csRefreshStatusTimer = null;
const _CS_REFRESH_ACTIVE = new Set(['pending', 'pausing', 'killing', 'downloading', 'restoring', 'resuming']);
const _CS_REFRESH_LABEL = {
    pending: 'Queued', pausing: 'Pausing auto-prov', killing: 'Wiping sim VMs',
    downloading: 'Downloading', restoring: 'Restoring template',
    resuming: 'Resuming auto-prov', complete: 'Complete', failed: 'Failed'
};
function _csFmtBytes(n) {
    n = Number(n) || 0;
    if (n >= 1073741824) return (n / 1073741824).toFixed(1) + ' GB';
    if (n >= 1048576) return (n / 1048576).toFixed(0) + ' MB';
    return Math.round(n / 1024) + ' KB';
}
async function csRefreshStatusTick() {
    if (_csRefreshStatusTimer) { clearTimeout(_csRefreshStatusTimer); _csRefreshStatusTimer = null; }
    const chip = document.getElementById('cs-refresh-status-chip');
    if (!chip) { return; }
    let hosts = [];
    try {
        const r = await fetch('/tenant/templates/refresh-status?tenant=' + csTenant(), { credentials: 'same-origin' });
        const d = await r.json().catch(() => ({}));
        hosts = (d && d.hosts) || [];
    } catch (e) { /* keep last chip state; retry next tick */ }

    const active = hosts.filter(h => _CS_REFRESH_ACTIVE.has(String(h.status || '').toLowerCase()));
    const failed = hosts.filter(h => String(h.status || '').toLowerCase() === 'failed');

    if (active.length) {
        const lines = active.map(h => {
            const st = String(h.status || '').toLowerCase();
            const label = _CS_REFRESH_LABEL[st] || st;
            const who = csEscape(h.host || h.agent_id || 'host') + (h.vmid != null ? ' · vmid ' + csEscape(String(h.vmid)) : '');
            const prog = (h.total && h.bytes != null) ? ' · ' + _csFmtBytes(h.bytes) + ' / ' + _csFmtBytes(h.total) : '';
            return `${who} — ${csEscape(label)}${prog}`;
        }).join('  |  ');
        chip.className = 'text-xs font-bold px-2 py-1 rounded-full border bg-amber-50 text-amber-700 border-amber-300';
        chip.innerHTML = `<span class="animate-spin inline-block w-3 h-3 rounded-full border-2 border-amber-500 border-t-transparent align-middle mr-1"></span>${lines}`;
        chip.title = '';
        chip.classList.remove('hidden');
    } else if (failed.length) {
        const lines = failed.map(h => csEscape(h.host || 'host') + ': ' + csEscape(h.error || 'failed')).join('; ');
        chip.className = 'text-xs font-bold px-2 py-1 rounded-full border bg-red-50 text-red-700 border-red-300';
        chip.title = lines;
        chip.textContent = '↻ Refresh failed on ' + (failed.length > 1 ? failed.length + ' hosts' : (failed[0].host || 'host')) + ' — see Template Repo';
        chip.classList.remove('hidden');
    } else {
        chip.classList.add('hidden');
        chip.innerHTML = '';
    }
    // Poll 4s while anything is active; 15s when idle (a refresh started
    // elsewhere still surfaces). Stop if the chip left the DOM (view changed).
    const stillActive = !!(active.length || failed.length);
    _csRefreshStatusTimer = setTimeout(csRefreshStatusTick, stillActive ? 4000 : 15000);
}

function csFleetRecloneProgress() {
    const el = csEl('cs-fleet-reclone-progress');
    if (!el) return;
    // Per-host reclone_state; only hosts with a non-idle/non-empty state are "running".
    const active = (csVmHosts || []).map(h => ({ h, rs: h.reclone_state || {} }))
        .filter(x => x.rs.status === 'running' || (x.rs.status && x.rs.status !== 'idle' && Object.keys(x.rs).length));
    // Show the Stop button only while a batch is actually running on some server.
    const stopBtn = csEl('cs-fleet-reclone-stop');
    const running = active.some(x => x.rs.status === 'running');
    if (stopBtn) stopBtn.classList.toggle('hidden', !running);
    // "Clear errors" appears only when a FINISHED batch left something to clear —
    // failures or a per-VM log. Hidden while running: clearing then would blank
    // the progress view and lose the record of what just failed (the agent
    // refuses it too, this just keeps the button honest).
    const clearBtn = csEl('cs-fleet-reclone-clear');
    if (clearBtn) {
        const clearable = !running && (csVmHosts || []).some(h => {
            const rs = h.reclone_state || {};
            return Number(rs.failed || 0) > 0 || (rs.log || []).length > 0;
        });
        clearBtn.classList.toggle('hidden', !clearable);
    }
    if (!active.length) { el.textContent = 'No reclone in progress.'; return; }
    el.innerHTML = active.map(({ h, rs }) => {
        const total = Number(rs.total || 0);
        const done = Number(rs.completed || 0) + Number(rs.failed || 0);
        const pct = total ? Math.min(100, Math.round((done / total) * 100)) : 0;
        const host = csEscape(String(h.spoke_name || h.spoke_hostname || h.spoke_id || '').toUpperCase());
        const cur = rs.current_vm ? ` · recloning VM ${csEscape(String(rs.current_vm))}` : '';
        const ph = rs.phase ? ` (${csEscape(rs.phase)})` : '';
        const bar = total
            ? `<div class="w-full bg-slate-100 rounded-full h-1.5 my-1"><div class="bg-primary h-1.5 rounded-full" style="width:${pct}%"></div></div>
               <div class="text-xs text-slate-500">${done} / ${total} VMs (${pct}%)${cur}${ph}</div>`
            : `<div class="text-xs text-slate-500">starting${cur}${ph}</div>`;
        const log = (rs.log || []).slice(-4).reverse().map(e => {
            const ic = e.status === 'completed' ? '✅' : e.status === 'failed' ? '❌'
                : e.status === 'in_progress' ? '⏳' : '🕐';
            return `<div class="text-xs text-slate-500">${ic} VM ${csEscape(String(e.vmid ?? '—'))} · ${csEscape(e.status || '')}</div>`;
        }).join('');
        return `<div class="border-t border-slate-100 pt-1 first:border-0 first:pt-0">
            <div class="text-xs font-bold text-slate-600">${host}</div>${bar}${log}</div>`;
    }).join('');
}

function csAutoProvLivePanel() {
    const el = csEl('cs-autoprov-live');
    if (!el) return;
    if (!csAutoProvOn) {
        el.innerHTML = `<div class="col-span-full text-slate-500">Auto-Provisioning is off.</div>`;
        return;
    }
    // Aggregate the fleet's in-flight VMs. Prefer the authoritative per-host
    // prov_run (vmid + vm_name + phase) via csAutoProvRunState, then add VMs the
    // fleet is tearing down or recloning (per-VM prov_status markers). These are
    // the same sources the per-host "VM Auto-Provisioning" panel uses, so the
    // labels/colors stay consistent — this covers clone/configure/check-in,
    // delete and reclone, not just the USB-driven flow.
    const flight = [];
    (csVmHosts || []).forEach(h => {
        const host = String(h.spoke_name || h.spoke_hostname || h.spoke_id || '').toUpperCase();
        const px = (h && h.proxmox) || {};
        const vms = csHostVms(h);
        csAutoProvRunState(px, vms).items
            .filter(it => it.status !== 'done')
            .forEach(it => flight.push({ host, vmid: it.vmid, name: it.vm_name, status: it.status }));
        vms.forEach(v => {
            const ps = String(v.prov_status || '').toLowerCase();
            if (ps === 'tearing_down') flight.push({ host, vmid: v.vmid, name: v.name, status: 'deleting' });
            else if (ps === 'recloning') flight.push({ host, vmid: v.vmid, name: v.name, status: 'recloning' });
        });
    });
    // Dedup by host+vmid — a VM can surface in both prov_run and prov_status.
    const seen = new Set();
    const uniq = flight.filter(f => {
        const k = f.host + '|' + (f.vmid ?? '');
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
    });
    if (!uniq.length) {
        el.innerHTML = `<div class="col-span-full text-slate-500">No active provisioning work.</div>`;
        return;
    }
    el.innerHTML = uniq.map(f => {
        const st = String(f.status || '').toLowerCase();
        const ic = st === 'deleting' ? '🗑️' : st === 'recloning' ? '🔄'
            : st === 'pending_checkin' ? '⌛' : st === 'configuring' ? '⚙️'
            : st === 'failed' ? '❌' : '⏳';
        const meta = st === 'deleting' ? { label: 'Deleting' }
            : st === 'recloning' ? { label: 'Recloning' }
            : csAutoProvPhaseMeta(st);
        const name = f.name || (f.vmid != null ? `VM ${f.vmid}` : '—');
        return `<div class="truncate min-w-0"><span>${ic}</span> <b>${csEscape(name)}</b>
            <span class="text-slate-500">${csEscape(meta.label)}</span>
            <span class="text-slate-500">${csEscape(f.host)}</span></div>`;
    }).join('');
}

window.csFleetSelectAll = function (cb) {
    document.querySelectorAll('.cs-host-sel').forEach(x => { x.checked = cb.checked; });
};

// Fleet template refresh — SEED-AND-DISTRIBUTE. One PXMX host is the seed (its
// template is prepped + backed up to the hub Template Repo); the operator selects
// the OTHER target hosts here and a seed backup is pushed onto each: pause
// auto-prov → wipe the target's sim VMs + template → qmrestore the seed backup at
// the target's VMID → re-mark template → resume auto-prov. Destructive.
window.csFleetRefreshTemplates = async function () {
    const boxes = Array.from(document.querySelectorAll('.cs-host-sel:checked'));
    // Key on the per-HOST id (agent OS hostname), NOT the shared spoke_id —
    // several pxmx hosts share one cs spoke.
    const hostIds = boxes.map(b => b.getAttribute('data-host')).filter(Boolean);
    const names = boxes.map(b => b.getAttribute('data-name') || b.getAttribute('data-host'));
    if (!hostIds.length) { if (typeof showToast === 'function') showToast('Select one or more hosts first', 'error'); return; }

    // One modal at a time.
    const existing = document.getElementById('cs-refresh-tpl-modal');
    if (existing) { existing.remove(); return; }

    // Load the caller's COMPLETE template backups (the seed candidates).
    let templates = [];
    try {
        const r = await fetch('/tenant/templates', { credentials: 'same-origin' });
        const d = await r.json().catch(() => ({}));
        templates = (d.templates || []).filter(t => (t.status || '').toLowerCase() === 'complete')
            .sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));
    } catch (e) { /* leave empty; modal explains */ }

    const esc = csEscape;  // shared escaper (escapes &<>"')
    const fmtWhen = s => s ? new Date(s).toLocaleString() : '';
    const srcOpt = t => `<option value="${esc(t.id)}">${esc(t.name || t.id)} · ${esc(t.source_node || '—')} · vmid ${esc(String(t.source_vmid == null ? '—' : t.source_vmid))} · ${esc(fmtWhen(t.created_at))}</option>`;
    const none = !templates.length;
    const srcOpts = none ? `<option value="" disabled>(no completed backups — back one up first)</option>` : templates.map(srcOpt).join('');

    const modal = document.createElement('div');
    modal.id = 'cs-refresh-tpl-modal';
    modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50 backdrop-blur-sm p-4';
    modal.innerHTML = `
        <div class="bg-white rounded-xl shadow-2xl w-full max-w-lg overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-200 flex justify-between items-center bg-slate-50">
                <h3 class="text-lg font-bold text-navy">↻ Refresh Template(s) — distribute seed</h3>
                <button onclick="this.closest('#cs-refresh-tpl-modal').remove()" class="text-slate-500 hover:text-slate-600 transition-colors">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg>
                </button>
            </div>
            <div class="p-6 space-y-4">
                <div class="space-y-2">
                    <label class="text-xs text-slate-500 font-bold">Seed backup (from Template Repo)</label>
                    <select id="cs-refresh-src" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">${srcOpts}</select>
                    <p class="text-xs text-slate-500 leading-relaxed">The selected backup is restored onto every target host below. Default = newest completed backup.</p>
                </div>
                <div class="space-y-2">
                    <label class="text-xs text-slate-500 font-bold">Target VMID <span class="font-normal normal-case text-slate-500">(optional)</span></label>
                    <input id="cs-refresh-vmid" type="number" min="1" placeholder="blank = each host's configured template VMID (VM Image 1)" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">
                    <p class="text-xs text-slate-500 leading-relaxed">Override the VMID the backup is restored to on each host (e.g. backup is vmid 100, restore to 200). Leave blank to use each host's own configured template VMID.</p>
                </div>
                <div class="space-y-2">
                    <label class="text-xs text-slate-500 font-bold">Destination storage <span class="font-normal normal-case text-slate-500">(optional)</span></label>
                    <select id="cs-refresh-storage" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">
                        <option value="">— keep the backup's original storage —</option>
                    </select>
                    <p class="text-xs text-slate-500 leading-relaxed">Where the restored disks land on each target host (<code>qmrestore --storage</code>). Options are read from the first selected host. Leave as-is when every target already has the backup's original storage; set it when the target's storage id differs (which otherwise makes the restore fail).</p>
                </div>
                <div class="space-y-1">
                    <label class="text-xs text-slate-500 font-bold">Target host(s) — ${hostIds.length}</label>
                    <div class="bg-slate-50 border border-slate-200 rounded-md p-2 text-xs text-slate-600 max-h-24 overflow-y-auto">${esc(names.join(', '))}</div>
                </div>
                <p class="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-md p-2 leading-relaxed">⚠ Destructive: this PAUSES auto-provisioning, DELETES each target host's sim VMs + template, restores the seed backup, then resumes. Existing sim clients on the targets are wiped.</p>
                <div id="cs-refresh-status" class="text-xs text-slate-500 hidden"></div>
                <div class="pt-2 flex justify-end gap-3">
                    <button onclick="this.closest('#cs-refresh-tpl-modal').remove()" class="px-4 py-2 text-sm font-medium text-slate-600 hover:text-slate-800">Cancel</button>
                    <button id="cs-refresh-go" class="bg-amber-100 hover:bg-amber-200 text-amber-800 border border-amber-300 px-6 py-2 rounded-full text-sm font-bold transition-all shadow-sm ${none ? 'opacity-50 cursor-not-allowed' : ''}" ${none ? 'disabled' : ''}>Refresh</button>
                </div>
            </div>
        </div>`;
    document.body.appendChild(modal);

    if (none) {
        if (typeof showToast === 'function') showToast('No completed backups in the Template Repo — back one up first with “⬆ Back up to Hub” on a template VM (VMs → Templates tab), or “⬆ Upload template”.', 'error');
        return;
    }

    // Populate the destination-storage dropdown from the FIRST selected host's
    // image-capable storages (the qmrestore --storage targets). Primary source
    // is the cached pxmx node telemetry (proxmox.node.storages) already loaded
    // for the VM Server table — no per-open round-trip, and it works even when
    // there is no dedicated hypervisor spoke for the live /api/pxmx/storages
    // endpoint. Falls back to that live endpoint only when telemetry carries no
    // storages. Best-effort: on any failure the field keeps only "keep original".
    (async () => {
        const firstHost = hostIds[0];
        if (!firstHost) return;
        const sel = document.getElementById('cs-refresh-storage');
        if (!sel) return;
        const addOpt = (s) => {
            const id = (s && (s.storage || s.name)) || s;
            if (!id) return false;
            const opt = document.createElement('option');
            opt.value = id;
            opt.textContent = (s && s.type) ? `${id} (${s.type})` : String(id);
            sel.appendChild(opt);
            return true;
        };
        // 1) Cached telemetry: match the host row by its Proxmox node hostname.
        const row = (csVmHosts || []).find(h => {
            const node = (h && h.proxmox && h.proxmox.node) || {};
            return node.hostname === firstHost || csVmHostId(h) === firstHost;
        });
        const fromTelemetry = ((row && row.proxmox && row.proxmox.node
            && row.proxmox.node.storages) || []);
        let added = 0;
        if (Array.isArray(fromTelemetry)) {
            fromTelemetry.forEach(s => { if (addOpt(s)) added++; });
        }
        if (added) return;
        // 2) Fallback: live per-node lookup via the hypervisor spoke.
        try {
            const rs = await fetch(`/api/pxmx/storages?node=${encodeURIComponent(firstHost)}&content=images`, { credentials: 'same-origin' });
            const ds = await rs.json().catch(() => ({}));
            if (!Array.isArray(ds.storages)) return;
            ds.storages.forEach(addOpt);
        } catch (e) { /* keep the default option only */ }
    })();

    modal.querySelector('#cs-refresh-go').addEventListener('click', async () => {
        const template_id = (document.getElementById('cs-refresh-src') || {}).value || '';
        const rawVmid = ((document.getElementById('cs-refresh-vmid') || {}).value || '').trim();
        const target_vmid = rawVmid ? parseInt(rawVmid, 10) : null;
        if (rawVmid && (!Number.isFinite(target_vmid) || target_vmid <= 0)) { if (typeof showToast === 'function') showToast('Target VMID must be a positive integer', 'error'); return; }
        const target_storage = ((document.getElementById('cs-refresh-storage') || {}).value || '').trim();
        if (!template_id) { if (typeof showToast === 'function') showToast('Pick a seed backup first', 'error'); return; }
        const goBtn = document.getElementById('cs-refresh-go');
        const statusEl = document.getElementById('cs-refresh-status');
        if (goBtn) { goBtn.disabled = true; goBtn.classList.add('opacity-50', 'cursor-not-allowed'); }
        if (statusEl) { statusEl.textContent = 'Queuing refresh…'; statusEl.classList.remove('hidden'); }
        try {
            const body = { host_ids: hostIds, template_id };
            if (target_vmid != null) body.target_vmid = target_vmid;
            if (target_storage) body.target_storage = target_storage;
            const r = await fetch('/tenant/templates/refresh-hosts', {
                method: 'POST', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body)
            });
            const d = await r.json().catch(() => ({}));
            if (!r.ok) { if (typeof showToast === 'function') showToast(d.detail || 'Refresh failed', 'error'); if (goBtn) { goBtn.disabled = false; goBtn.classList.remove('opacity-50', 'cursor-not-allowed'); } if (statusEl) statusEl.classList.add('hidden'); return; }
            // Surface per-host skips/errors, then a summary.
            (d.results || []).filter(x => x.status !== 'SUCCESS').forEach(x => {
                if (typeof showToast === 'function') showToast(`${x.host || x.name || x.spoke_id}: ${x.message || x.status}`, 'error');
            });
            const ok = d.refreshed || 0, total = d.total || hostIds.length;
            if (typeof showToast === 'function') showToast(`Refresh queued on ${ok}/${total} host(s).`, ok ? 'success' : 'error');
            modal.remove();
            if (typeof csRenderVmServer === 'function') csRenderVmServer();
        } catch (e) {
            if (typeof showToast === 'function') showToast('Refresh failed: ' + (e.message || e), 'error');
            if (goBtn) { goBtn.disabled = false; goBtn.classList.remove('opacity-50', 'cursor-not-allowed'); }
            if (statusEl) statusEl.classList.add('hidden');
        }
    });
};

// ── Manual template upload (tenant-admin / admin) ────────────────────────────
// Two-step: POST /tenant/templates/upload-init (session-authed, stamped to the
// current sim tenant, mints a pending record + one-time upload token) → PUT the
// raw File to the returned upload_url with the x-upload-token header (that route
// is token-authed / middleware-exempt, so NO session goes on the PUT). Uses
// XMLHttpRequest for the PUT so it can surface upload progress % — the archives
// are large. Mirrors csFleetRefreshTemplates' modal pattern.
window.csUploadTemplate = async function () {
    const _canRefresh = (typeof isAdmin === 'function' && isAdmin())
        || (typeof isTenantAdmin === 'function' && isTenantAdmin());
    if (!_canRefresh) { if (typeof showToast === 'function') showToast('Not permitted', 'error'); return; }

    // One modal at a time.
    const existing = document.getElementById('cs-upload-tpl-modal');
    if (existing) { existing.remove(); return; }

    const esc = csEscape;  // shared escaper (escapes &<>"')
    const modal = document.createElement('div');
    modal.id = 'cs-upload-tpl-modal';
    modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50 backdrop-blur-sm p-4';
    modal.innerHTML = `
        <div class="bg-white rounded-xl shadow-2xl w-full max-w-lg overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-200 flex justify-between items-center bg-slate-50">
                <h3 class="text-lg font-bold text-navy">⬆ Upload template to hub</h3>
                <button onclick="this.closest('#cs-upload-tpl-modal').remove()" class="text-slate-500 hover:text-slate-600 transition-colors">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg>
                </button>
            </div>
            <div class="p-6 space-y-4">
                <p class="text-xs text-slate-500 leading-relaxed">Upload a vzdump archive (.vma.zst / .vma / .gz / .lzo) straight into the hub Template Repo — the offline alternative to “⬆ Back up to Hub” (VMs → Templates tab) when the source Proxmox host is unavailable. Stamped to tenant <span class="font-mono text-slate-500">${esc(csTenant())}</span>.</p>
                <div class="space-y-2">
                    <label class="text-xs text-slate-500 font-bold">Archive file</label>
                    <input id="cs-up-file" type="file" accept=".zst,.vma,.vma.zst,.gz,.lzo" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">
                </div>
                <div class="space-y-2">
                    <label class="text-xs text-slate-500 font-bold">Name <span class="text-red-500">*</span></label>
                    <input id="cs-up-name" placeholder="t2-golden…" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">
                </div>
                <div class="grid grid-cols-2 gap-3">
                    <div class="space-y-2">
                        <label class="text-xs text-slate-500 font-bold">OS</label>
                        <input id="cs-up-os" placeholder="Debian 12, Windows 11…" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">
                    </div>
                    <div class="space-y-2">
                        <label class="text-xs text-slate-500 font-bold">Version</label>
                        <input id="cs-up-version" placeholder="v3, 2026-07 golden…" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500">
                    </div>
                </div>
                <div class="space-y-2">
                    <label class="text-xs text-slate-500 font-bold">Purpose</label>
                    <textarea id="cs-up-purpose" rows="2" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"></textarea>
                </div>
                <div id="cs-up-status" class="text-xs text-slate-500 font-mono hidden"></div>
                <div class="pt-2 flex justify-end gap-3">
                    <button onclick="this.closest('#cs-upload-tpl-modal').remove()" class="px-4 py-2 text-sm font-medium text-slate-600 hover:text-slate-800">Cancel</button>
                    <button id="cs-up-go" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-6 py-2 rounded-full text-sm font-bold transition-all shadow-sm">Upload</button>
                </div>
            </div>
        </div>`;
    document.body.appendChild(modal);

    modal.querySelector('#cs-up-go').addEventListener('click', async () => {
        const g = i => (document.getElementById(i) || {}).value || '';
        const fileEl = document.getElementById('cs-up-file');
        const file = fileEl && fileEl.files && fileEl.files[0];
        const name = g('cs-up-name').trim();
        if (!file) { if (typeof showToast === 'function') showToast('Choose an archive file first', 'error'); return; }
        if (!name) { if (typeof showToast === 'function') showToast('A template name is required', 'error'); return; }
        const goBtn = document.getElementById('cs-up-go');
        const statusEl = document.getElementById('cs-up-status');
        const setBusy = b => { if (goBtn) { goBtn.disabled = b; goBtn.classList.toggle('opacity-50', b); goBtn.classList.toggle('cursor-not-allowed', b); } };
        setBusy(true);
        if (statusEl) { statusEl.classList.remove('hidden'); statusEl.textContent = 'Registering upload…'; }
        // Step 1 — mint a pending record + one-time upload token, stamped to the
        // caller's current sim tenant (session-authed).
        let init;
        try {
            const r = await fetch('/tenant/templates/upload-init', {
                method: 'POST', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    name, tenant_id: csTenant(),
                    os: g('cs-up-os'), version: g('cs-up-version'), purpose: g('cs-up-purpose')
                })
            });
            init = await r.json().catch(() => ({}));
            if (!r.ok || init.status !== 'SUCCESS') {
                if (typeof showToast === 'function') showToast(init.detail || init.message || 'Could not start upload', 'error');
                setBusy(false); if (statusEl) statusEl.classList.add('hidden'); return;
            }
        } catch (e) {
            if (typeof showToast === 'function') showToast('Could not start upload: ' + (e.message || e), 'error');
            setBusy(false); if (statusEl) statusEl.classList.add('hidden'); return;
        }
        // Step 2 — PUT the raw File to the token-authed upload endpoint. Plain XHR
        // (NOT csFetch) so this stays session-less and can report progress %.
        try {
            await new Promise((resolve, reject) => {
                const xhr = new XMLHttpRequest();
                xhr.open('PUT', init.upload_url, true);
                xhr.setRequestHeader('x-upload-token', init.upload_token);
                xhr.upload.onprogress = e => {
                    if (statusEl && e.lengthComputable) {
                        const pct = Math.floor((e.loaded / e.total) * 100);
                        statusEl.textContent = `Uploading… ${pct}%`;
                    }
                };
                xhr.onload = () => {
                    if (xhr.status >= 200 && xhr.status < 300) resolve();
                    else {
                        let msg = `upload failed (HTTP ${xhr.status})`;
                        try { const j = JSON.parse(xhr.responseText || '{}'); if (j.detail) msg = j.detail; } catch (_e) { }
                        reject(new Error(msg));
                    }
                };
                xhr.onerror = () => reject(new Error('network error during upload'));
                xhr.send(file);
            });
        } catch (e) {
            if (typeof showToast === 'function') showToast('Upload failed: ' + (e.message || e), 'error');
            setBusy(false); if (statusEl) statusEl.textContent = 'Upload failed.'; return;
        }
        if (typeof showToast === 'function') showToast('Template uploaded', 'success');
        modal.remove();
        if (typeof csRenderVmServer === 'function') csRenderVmServer();
    });
};

// Shared gate for the tenant-admin template controls in this module (matches the
// bulkBar _canRefresh check): Global Admin OR tenant-admin. A tenant admin has
// no Setup/Hypervisors/Template-Repo nav, so these in-module controls are their
// only window into templates.
function csCanManageTemplates() {
    return (typeof isAdmin === 'function' && isAdmin())
        || (typeof isTenantAdmin === 'function' && isTenantAdmin());
}

// Status→badge mapping for the "My Templates" list — mirrors main.js
// _tplStatusBadge semantics (complete = green, failed = red w/ error tooltip,
// otherwise an in-progress dumping/uploading/pending badge with %). Kept local
// per LM's per-view status-badge convention (no central status registry).
function csTplStatusBadge(t) {
    const s = String((t && t.status) || '').toLowerCase();
    if (s === 'complete') return '<span class="px-2 py-0.5 rounded-full text-xs font-bold bg-green-100 text-green-700">Complete</span>';
    if (s === 'failed') return `<span class="px-2 py-0.5 rounded-full text-xs font-bold bg-red-100 text-red-700" title="${csEscape((t && t.error) || '')}">Failed</span>`;
    const label = s === 'dumping' ? 'Dumping' : (s === 'uploading' ? 'Uploading' : 'Pending');
    const pct = Math.max(0, Math.min(100, Number(t && t.progress) || 0));
    return `<span class="px-2 py-0.5 rounded-full text-xs font-bold bg-sky-100 text-sky-700"><span class="animate-spin inline-block w-2.5 h-2.5 rounded-full border-2 border-sky-500 border-t-transparent align-middle mr-1"></span>${label} ${pct}%</span>`;
}

function csTplBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    const u = ['KB', 'MB', 'GB', 'TB']; let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return n.toFixed(1) + ' ' + u[i];
}

// ── "My Templates" read-only panel (tenant-admin / admin) ────────────────────
// A plain, visible list of the caller's templates on the VM Server Overview, so
// a tenant admin (who can't reach the admin Template Repo nav) can actually SEE
// their templates instead of only finding them buried in the Refresh dropdown.
// Read-only: NO edit/delete here — those are Global-Admin-only (Template Repo).
async function csRenderMyTemplates() {
    const host = csEl('cs-my-templates');
    if (!host) return;
    let templates = [];
    try {
        const r = await fetch('/tenant/templates', { credentials: 'same-origin' });
        const d = await r.json().catch(() => ({}));
        templates = (d.templates || []).slice().sort((a, b) =>
            String(a.source_node || '').localeCompare(String(b.source_node || '')) ||
            String(a.name || '').localeCompare(String(b.name || '')));
    } catch (e) {
        host.innerHTML = `<div class="text-xs text-red-600">Could not load templates: ${csEscape(String((e && e.message) || e))}</div>`;
        return;
    }
    const esc = csEscape;
    let rows;
    if (!templates.length) {
        rows = `<tr><td colspan="7" class="px-4 py-4 text-center text-xs text-slate-500 italic">No templates yet — back up a template VM with “⬆ Back up to Hub” (VMs → Templates tab) or “⬆ Upload template”.</td></tr>`;
    } else {
        rows = templates.map(t => {
            const src = `${esc(t.source_node || '—')} · vmid ${esc(String(t.source_vmid == null ? '—' : t.source_vmid))}`;
            const when = t.created_at ? new Date(t.created_at).toLocaleString() : '';
            return `<tr class="border-t border-slate-100 hover:bg-slate-50">
              <td class="px-4 py-2 font-medium text-slate-700">${esc(t.name || '—')}<div class="text-xs text-slate-500">${esc(when)}</div></td>
              <td class="px-4 py-2 text-slate-600">${esc(t.os || '—')}</td>
              <td class="px-4 py-2 text-slate-600">${esc(t.version || '—')}</td>
              <td class="px-4 py-2 text-slate-600">${esc(t.purpose || '—')}</td>
              <td class="px-4 py-2 text-xs text-slate-500">${src}</td>
              <td class="px-4 py-2 text-right text-slate-600">${t.size ? csTplBytes(t.size) : '—'}</td>
              <td class="px-4 py-2">${csTplStatusBadge(t)}</td>
            </tr>`;
        }).join('');
    }
    host.innerHTML = `
      <div class="hpe-card rounded-lg overflow-hidden border border-slate-200">
        <div class="flex items-center justify-between px-4 py-2 bg-slate-50 border-b border-slate-200">
          <h3 class="text-sm font-bold text-navy">My Templates <span class="text-slate-500 font-normal">(${templates.length})</span></h3>
          <button onclick="window.csRenderMyTemplates ? window.csRenderMyTemplates() : csRenderMyTemplates()" class="px-2 py-1 rounded-full text-xs font-bold bg-slate-100 hover:bg-slate-200 text-slate-600 border border-slate-200" title="Reload the list of templates backed up to the hub for your tenant.">↻ Refresh</button>
        </div>
        <div class="overflow-x-auto"><table class="w-full text-sm">
          <thead class="bg-white text-xs text-slate-500"><tr>
            <th class="px-4 py-2 text-left font-medium">Name</th>
            <th class="px-4 py-2 text-left font-medium">OS</th>
            <th class="px-4 py-2 text-left font-medium">Version</th>
            <th class="px-4 py-2 text-left font-medium">Purpose</th>
            <th class="px-4 py-2 text-left font-medium">Source (host · vmid)</th>
            <th class="px-4 py-2 text-right font-medium">Size</th>
            <th class="px-4 py-2 text-left font-medium">Status</th>
          </tr></thead>
          <tbody>${rows}</tbody>
        </table></div>
      </div>`;
}
window.csRenderMyTemplates = csRenderMyTemplates;

// ── "⬆ Back up to Hub" for a template VM (tenant-admin / admin) ──────────────
// Mirrors main.js pxmxBackupToHub, but posts to the NEW tenant-gated
// /tenant/templates/backup (the admin /setup/templates/backup is Global-Admin
// only). The row already carries _host (node hostname) + vmid; the hub resolves
// the owning agent from the node hostname and enforces tenant ownership. The
// storage list is loaded from the tenant-reachable hypervisor-storages endpoint
// (same as main.js); storage is OPTIONAL server-side (blank → tempdir fallback),
// so if storages don't load we still allow submitting with a blank storage.
window.csBackupTemplateToHub = async function (key) {
    if (!csCanManageTemplates()) { if (typeof showToast === 'function') showToast('Not permitted', 'error'); return; }
    const v = (window._csVmByKey && window._csVmByKey[key])
           || (window._csVmByVmid && window._csVmByVmid[key]) || {};
    if (v.vmid == null) { if (typeof showToast === 'function') showToast('VM not found', 'error'); return; }
    const node = v._host || '';
    const vmid = v.vmid;
    const name = v.name || '';

    // One modal at a time.
    const existing = document.getElementById('cs-backup-tpl-modal');
    if (existing) { existing.remove(); return; }

    const esc = csEscape;
    const modal = document.createElement('div');
    modal.id = 'cs-backup-tpl-modal';
    modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50 backdrop-blur-sm p-4';
    modal.innerHTML = `
        <div class="bg-white rounded-xl shadow-2xl w-full max-w-lg overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-200 flex justify-between items-center bg-slate-50">
                <h3 class="text-lg font-bold text-navy">⬆ Back up to Hub</h3>
                <button onclick="this.closest('#cs-backup-tpl-modal').remove()" class="text-slate-500 hover:text-slate-600 transition-colors">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg>
                </button>
            </div>
            <div class="p-6 space-y-4">
                <p class="text-xs text-slate-500 leading-relaxed">Run vzdump on template <span class="font-mono text-slate-500">${esc(name || ('vmid ' + vmid))}</span> (vmid ${esc(String(vmid))} on <span class="font-mono text-slate-500">${esc(node || '—')}</span>) and stream a copy into the hub Template Repo. The archive is deleted from the chosen storage after streaming. This can take several minutes for a large template.</p>
                <div class="space-y-2">
                    <label class="text-xs text-slate-500 font-bold">vzdump storage <span class="font-normal normal-case text-slate-500">(optional — file-based only; blank = hub tempdir fallback)</span></label>
                    <select id="cs-backup-storage" class="w-full bg-white border border-slate-300 rounded-md px-4 py-2 text-sm outline-none focus:ring-2 focus:ring-green-500"><option value="">Loading storages…</option></select>
                    <p id="cs-backup-storage-note" class="text-xs text-slate-500 leading-relaxed"></p>
                </div>
                <div id="cs-backup-status" class="text-xs text-slate-500 hidden"></div>
                <div class="pt-2 flex justify-end gap-3">
                    <button onclick="this.closest('#cs-backup-tpl-modal').remove()" class="px-4 py-2 text-sm font-medium text-slate-600 hover:text-slate-800">Cancel</button>
                    <button id="cs-backup-go" class="bg-sky-100 hover:bg-sky-200 text-sky-700 border border-sky-300 px-6 py-2 rounded-full text-sm font-bold transition-all shadow-sm">Back up</button>
                </div>
            </div>
        </div>`;
    document.body.appendChild(modal);

    // Load the host's file-based storages (best-effort). If this fails or the
    // host has none, we keep a "(no storage — hub tempdir)" option so the
    // operator can still queue the backup with blank storage.
    (async () => {
        const sel = document.getElementById('cs-backup-storage');
        const note = document.getElementById('cs-backup-storage-note');
        const fallbackOnly = () => {
            if (sel) sel.innerHTML = '<option value="">(no storage — hub tempdir fallback)</option>';
        };
        if (!node) { fallbackOnly(); if (note) note.textContent = 'No node recorded for this VM — will use the hub tempdir fallback.'; return; }
        try {
            const sdata = await csFetch(`/tenant/${csTenant()}/hypervisor-storages`) || { hosts: [] };
            const hostRec = (sdata.hosts || []).find(h =>
                String(h.hostname || '').toLowerCase() === String(node).toLowerCase());
            const types = (hostRec && hostRec.storage_types) || {};
            const all = (hostRec && hostRec.storages) || [];
            const fileBased = all.filter(s => types[s] !== 'pbs');
            if (!fileBased.length) {
                fallbackOnly();
                if (note) note.textContent = `No file-based backup storage found on ${node} — will use the hub tempdir fallback.`;
                return;
            }
            const opts = fileBased.map(s => `<option value="${esc(s)}">${esc(s)}${types[s] ? ' (' + esc(types[s]) + ')' : ''}</option>`).join('');
            if (sel) sel.innerHTML = `<option value="">— hub tempdir fallback —</option>${opts}`;
            if (note) note.textContent = 'Pick a file-based storage (PBS excluded), or leave blank to stream via the hub tempdir.';
        } catch (e) {
            fallbackOnly();
            if (note) note.textContent = 'Could not load storages — will use the hub tempdir fallback.';
        }
    })();

    modal.querySelector('#cs-backup-go').addEventListener('click', async () => {
        const sel = document.getElementById('cs-backup-storage');
        const storage = sel ? String(sel.value || '').trim() : '';
        const goBtn = document.getElementById('cs-backup-go');
        const statusEl = document.getElementById('cs-backup-status');
        if (goBtn) { goBtn.disabled = true; goBtn.classList.add('opacity-50', 'cursor-not-allowed'); }
        if (statusEl) { statusEl.classList.remove('hidden'); statusEl.textContent = `Queuing backup${storage ? ' (' + storage + ')' : ''}…`; }
        try {
            const r = await fetch('/tenant/templates/backup', {
                method: 'POST', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ vmid: Number(vmid), node, name, storage })
            });
            const d = await r.json().catch(() => ({}));
            if (r.ok && d && d.status === 'SUCCESS') {
                if (typeof showToast === 'function') showToast(d.message || 'Backup queued — check My Templates in a few minutes.', 'success');
                modal.remove();
                if (typeof csRenderMyTemplates === 'function') { const p = csEl('cs-my-templates'); if (p) csRenderMyTemplates(); }
            } else {
                if (typeof showToast === 'function') showToast(`Backup failed: ${(d && (d.message || d.detail)) || r.status}`, 'error');
                if (goBtn) { goBtn.disabled = false; goBtn.classList.remove('opacity-50', 'cursor-not-allowed'); }
                if (statusEl) statusEl.textContent = 'Backup failed.';
            }
        } catch (e) {
            if (typeof showToast === 'function') showToast('Backup failed: ' + ((e && e.message) || e), 'error');
            if (goBtn) { goBtn.disabled = false; goBtn.classList.remove('opacity-50', 'cursor-not-allowed'); }
            if (statusEl) statusEl.textContent = 'Backup failed.';
        }
    });
};

// Refreshes were already fire-and-forget before the shared save queue.
// Stale/out-of-order status rendering is tracked separately in cs#309.
async function csRefreshAutoProvStatus(requireFresh = false) {
    const st = csEl('cs-autoprov-status');
    try {
        const s = await csFetch(`/${csTenant()}/usb-provisioning-status?tenant_id=${csTenant()}`, requireFresh ? { cache: 'no-store' } : {});
        const on = String(s.usb_auto_provision || 'off').toLowerCase() === 'on';
        csAutoProvOn = on;
        // Button reflects STATE (green "Enabled" when on, grey "Disabled" when
        // off); still clickable when off to enable.
        const btn = csEl('cs-autoprov-enable-btn');
        if (btn) {
            btn.textContent = on ? 'Enabled' : 'Disabled';
            btn.className = on
                ? 'px-3 py-1 rounded-md text-xs font-bold border bg-brand/10 text-primary-text border-brand'
                : 'px-3 py-1 rounded-md text-xs font-bold border bg-slate-100 text-slate-500 border-slate-300';
        }
        if (!st) return true;
        const csCount = Number(s.cs_enabled_agent_count || 0);
        let html = '';
        // Most common cause of "I enabled Auto-Provisioning but nothing happens":
        // the per-agent Client Simulation flag was never set, so the provision
        // loop never spawns. Surface it explicitly.
        if (on && csCount === 0) {
            html += `<div class="text-amber-600 font-semibold">⚠ Auto-Provisioning is on but no hypervisor agent has Client Simulation mode enabled — enable it on the Hypervisors page (host → "Enable Client Simulation mode on this host").</div>`;
        }
        st.innerHTML = html;
        // csAutoProvOn is now fresh → re-render the live in-flight panel.
        csAutoProvLivePanel();
        return true;
    } catch (e) {
        console.error('csRefreshAutoProvStatus: usb-provisioning-status fetch failed (best-effort)', e);
        if (st) st.textContent = 'Status: unavailable';
        return false;
    }
}

window.csVmSelectHost = function (hostId, child) {
    // Overview → VMs link / legacy single-host pick: narrow the multi-selection
    // to just this host (empty = all; [hostId] = only it).
    csVmSelectedHostIds = hostId ? [hostId] : [];
    csVmSelectedHostId = hostId;
    const h = csVmHosts.find(x => csVmHostId(x) === hostId);
    if (h) csVmSelectedSpoke = h.spoke_id;
    if (child) { setSubChild(child); }
    else loadCSData('VM Server', currentSubChild || 'VMs', true);
};

window.csFleetReclone = async function () {
    const conc = csEl('cs-fleet-conc') ? parseInt(csEl('cs-fleet-conc').value, 10) || 1 : 1;
    try {
        await csFetch(`/${csTenant()}/fleet-reclone?tenant_id=${csTenant()}`, {
            method: 'POST', body: JSON.stringify({ concurrency: conc }) });
        if (typeof showToast === 'function') showToast('Fleet reclone started.', 'success');
        csRenderVmServer();
    } catch (e) { console.error('csFleetReclone: fleet reclone failed', e); if (typeof showToast === 'function') showToast('Fleet reclone failed: ' + (e.message || e), 'error'); }
};

window.csFleetRecloneClear = async function () {
    try {
        // csApi() never existed — this called a helper that was never written,
        // so "Clear errors" threw ReferenceError on every click. Its route IS
        // registered (csFleetRecloneClear in the table above); use csFetch the
        // way csFleetReclone and csFleetRecloneStop do.
        const d = await csFetch(`/${csTenant()}/fleet-reclone-clear?tenant_id=${csTenant()}`,
                                { method: 'POST' });
        const msg = (d && d.refused)
            ? `Cleared ${d.cleared}/${d.servers} — ${d.refused} still running (stop first)`
            : `Cleared reclone errors on ${(d && d.cleared) || 0} server(s)`;
        if (typeof showToast === 'function') showToast(msg, d && d.refused ? 'error' : 'success');
        if (typeof loadCSData === 'function') loadCSData(true);
    } catch (e) {
        console.error('csFleetRecloneClear: clear failed', e);
        if (typeof showToast === 'function') showToast('Clear failed: ' + (e.message || e), 'error');
    }
};

window.csFleetRecloneStop = async function () {
    try {
        await csFetch(`/${csTenant()}/fleet-reclone-stop?tenant_id=${csTenant()}`, { method: 'POST' });
        if (typeof showToast === 'function') showToast('Stopping fleet reclone — in-flight VMs finish, the rest are skipped.', 'success');
        csRenderVmServer();
    } catch (e) { console.error('csFleetRecloneStop: stop failed', e); if (typeof showToast === 'function') showToast('Stop failed: ' + (e.message || e), 'error'); }
};

window.csToggleAutoProvision = async function (enabled) {
    // The ENABLE button calls with no arg (inline onclick can't see the lexical
    // ``csAutoProvOn`` — ``let`` isn't on window — so it can't pass ``!csAutoProvOn``).
    // Default to the opposite of the current state, which the function's closure
    // CAN read.
    if (enabled === undefined) enabled = !csAutoProvOn;
    // Optimistic: reflect the DESIRED state on the telemetry-driven chips right
    // away (they otherwise lag a relay cycle behind), held until a telemetry frame
    // confirms it (_autoProvEffective) or times out.
    _autoProvInflight = { enabled: !!enabled, ts: Date.now() };
    csAutoProvOn = !!enabled;
    try {
        const r = await csFetch(`/${csTenant()}/toggle-auto-provision?tenant_id=${csTenant()}`, {
            method: 'POST', body: JSON.stringify({ enabled }) });
        csPushToast(r, enabled ? 'Auto-provisioning enabled' : 'Auto-provisioning disabled');
        csRefreshAutoProvStatus();
    } catch (e) { _autoProvInflight = null; console.error('csToggleAutoProvision: toggle failed', e); if (typeof showToast === 'function') showToast('Toggle failed: ' + (e.message || e), 'error'); }
};

window.csUpdateAll = async function () {
    try {
        await csFetch(`/${csTenant()}/update-all?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify({}) });
        if (typeof showToast === 'function') showToast('Agent update queued.', 'success');
    } catch (e) { console.error('csUpdateAll: update-all failed', e); if (typeof showToast === 'function') showToast('Update All failed: ' + (e.message || e), 'error'); }
};

// ── VMs (per-host) ──────────────────────────────────────────────────────────
function csVmCategory(v) {
    // The agent stamps is_template (Proxmox ``template: 1`` flag / name / tag
    // heuristics) on every VM; a template's ``type`` is still ``qemu``, so
    // checking type alone misfiles templates as 'Other'. Honor the flag first.
    if (v.is_template) return 'Templates';
    const t = String(v.type || '').toLowerCase();
    const name = String(v.name || '').toLowerCase();
    if (t === 'template' || name.includes('template')) return 'Templates';
    if (t === 'lxc' || t === 'container') return 'Containers';
    // Prefer VMID over the display name: the auto-provisioning "realistic
    // hostname" feature (vm_names.json, e.g. vmid 90025 -> "kbell") means a
    // sim-managed VM's name often does NOT start with "sim-" or contain
    // "client" at all, so a name-only check misfiled every custom-named sim
    // client into 'Other'. 90000 is the sim-managed floor used everywhere
    // else in the stack (pxmx cs_guard.SIM_VMIN / assert_sim_vm), so treat
    // it as the primary signal and keep the name check only as a fallback
    // for anything below that floor.
    const vmid = parseInt(v.vmid, 10);
    if ((!isNaN(vmid) && vmid >= 90000) || name.startsWith('sim-') || name.includes('client')) {
        return 'Simulation Clients';
    }
    return 'Other';
}

// Count only simulation-client VMs for a host — the same bucket the VMs tab's
// 'Simulation Clients' category shows (vmid >= 90000 / sim-* / *client*,
// excluding templates and LXC containers). The overview's VMs column and the
// fleet table used h.vm_count, which includes templates + containers. Falls
// back to vm_count only when the full VM list isn't present (best-effort).
// VMs scoped to THIS host's own Proxmox node. A clustered agent reports the
// WHOLE cluster's VMs in proxmox_vms (Proxmox's cluster API is cluster-wide), so
// without scoping every node row shows every node's VMs (and inflates the count
// to the cluster total). Each VM is stamped with v.node (its owning node); scope
// to this host's node (px.node.hostname). Only filters when the list genuinely
// spans MULTIPLE nodes (a clustered agent's cluster-wide report); standalone
// hosts and unstamped VMs return the list unchanged. NOTE: a node with zero VMs
// of its own correctly scopes to an EMPTY list here — that is the whole point
// (the reported bug was empty cluster nodes showing every other node's VMs).
function csHostVms(h) {
    const all = (h && h.proxmox_vms) || [];
    const nodeName = h && h.proxmox && h.proxmox.node && h.proxmox.node.hostname;
    if (!nodeName) return all;
    const nodes = new Set(all.filter(v => v && v.node).map(v => v.node));
    if (nodes.size <= 1) return all;
    return all.filter(v => v && v.node === nodeName);
}

// Is this host part of a MULTI-NODE Proxmox cluster? The agent reports
// cluster_name (== the hostname when standalone) + a nodes list, and each VM
// carries v.cluster / v.node. Clustered when: a nodes list has >1 entry, OR the
// cluster name differs from this node's hostname, OR its VMs show cluster!=node.
function csHostClustered(h) {
    const px = (h && h.proxmox) || {};
    const nodeName = (px.node && px.node.hostname) || (h && h.hostname) || '';
    const nodes = px.nodes || (px.node && px.node.nodes);
    if (Array.isArray(nodes) && nodes.length > 1) return true;
    const cluster = px.cluster || px.cluster_name || (px.node && px.node.cluster) || '';
    if (cluster && nodeName && String(cluster) !== String(nodeName)) return true;
    return ((h && h.proxmox_vms) || []).some(v => v && v.cluster && v.node && String(v.cluster) !== String(v.node));
}

// Cluster vs standalone badge beside a Proxmox node name: clustered → icon 101
// (Server Stack), standalone → icon 121 (Server).
function csClusterBadge(clustered) {
    const title = clustered ? 'Clustered Proxmox' : 'Standalone Proxmox';
    const d = clustered
        ? 'M5.25 14.25h13.5m-13.5 0a3 3 0 01-3-3m3 3a3 3 0 100 6h13.5a3 3 0 100-6m-16.5-3a3 3 0 013-3h13.5a3 3 0 013 3m-19.5 0a4.5 4.5 0 01.9-2.7L5.737 5.1a3.375 3.375 0 012.7-1.35h7.126c1.062 0 2.062.5 2.7 1.35l2.587 3.45a4.5 4.5 0 01.9 2.7m0 0a3 3 0 01-3 3m0 3h.008v.008h-.008v-.008zm0-6h.008v.008h-.008V8.25zm-3 6h.008v.008h-.008v-.008zm0-6h.008v.008h-.008V8.25z'
        : 'M21.75 17.25v-.228a4.5 4.5 0 00-.12-1.03l-2.268-9.64a3.375 3.375 0 00-3.285-2.602H7.923a3.375 3.375 0 00-3.285 2.602l-2.268 9.64a4.5 4.5 0 00-.12 1.03v.228m19.5 0a3 3 0 01-3 3H5.25a3 3 0 01-3-3m19.5 0a3 3 0 00-3-3H5.25a3 3 0 00-3 3m16.5 0h.008v.008h-.008v-.008zm-3 0h.008v.008h-.008v-.008z';
    return `<span title="${title}" class="inline-flex align-text-bottom text-slate-500 ml-1"><svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.6" d="${d}"></path></svg></span>`;
}

function csSimVmCount(h) {
    if (Array.isArray(h && h.proxmox_vms)) return csHostVms(h).filter(v => csVmCategory(v) === 'Simulation Clients').length;
    return (h && h.vm_count) || 0;
}

async function csRenderVmServerVms() {
    csSetToolbar('');
    let hosts;
    try { hosts = await csVmLoad(); }
    catch (e) { console.error('csRenderVmServerVms: vm load failed', e); csSet(csErrorBox('Could not load VMs', e)); return; }
    // csVmLoad() above is the slow part of a refresh cycle. csWsRefresh's own
    // csUserIsEditing() guard only runs BEFORE this fetch starts, so a
    // checkbox checked WHILE it's in flight still slips through and gets
    // wiped when the table below replaces the DOM. Re-check right after the
    // await, before touching anything, so a race here bails out the same way
    // the pre-fetch guard does — the next telemetry pulse retries once the
    // user is done (matches csWsRefresh's own comment).
    if (csUserIsEditing()) return;
    const scope = csVmSelectedHosts();
    if (!scope.length) { csSet(csEmpty('No hosts.')); return; }
    const single = scope.length === 1 ? scope[0] : null;
    csVmSelectedHost();   // keep csVmSelectedHostId/Spoke in sync for children
    // Flatten VMs across the selected hosts, tagging each with its owning
    // spoke/host so actions route correctly (VMIDs can collide across hosts).
    // Join the per-host missing-dongle shed deadline (usb_state[].shed_at).
    const vms = [];
    // Per-host frame-generation age (seconds since the agent BUILT the frame,
    // computed hub-side per request). The reconcile compares this against each
    // in-flight action's timestamp so a STALE (pre-action) frame can't revert an
    // optimistic badge — the "deleted VMs snap back to running" bug during a slow
    // mass-delete, where telemetry froze on the pre-delete snapshot for minutes.
    window._csHostFrameAge = {};
    scope.forEach(hh => {
        const hn = hh.hostname || hh.spoke_hostname || hh.spoke_id;
        const f = hh.freshness || {};
        const age = (f.agent_gen_age_s != null) ? f.agent_gen_age_s : hh.host_age_s;
        window._csHostFrameAge[hn] = (age != null && isFinite(age)) ? Number(age) : null;
        const usb = (hh.proxmox && hh.proxmox.usb_state) || hh.usb_state || [];
        const shed = {};
        const reboot = {};
        usb.forEach(u => {
            if (!u || u.vmid == null) return;
            if (u.shed_at) shed[String(u.vmid)] = u.shed_at;
            if (u.reboot_at) reboot[String(u.vmid)] = u.reboot_at;
        });
        csHostVms(hh).forEach(v => {
            const vv = Object.assign({}, v);
            vv._spoke = hh.spoke_id;
            vv._host = hn;
            vv._hostlabel = String(hh.spoke_name || hn).toUpperCase();
            vv._shed_at = shed[String(v.vmid)] || null;
            vv._reboot_at = reboot[String(v.vmid)] || null;
            vv._key = csVmKey(vv);
            vms.push(vv);
        });
    });
    csStartShedTicker();
    // Reconcile optimistic click-driven in-flight badges against this fresh
    // telemetry list BEFORE building rows or injecting placeholders (uses real
    // VMs only): drop confirmed deletes, clear settled ops, time out stale keys.
    csReconcileVmInflight(vms);
    // Part 2 — auto-prov prediction: surface VMs the run is still provisioning
    // that haven't appeared in telemetry yet as placeholder rows (deduped by vmid
    // against the real list, so the real row replaces the placeholder later). Also
    // tally how many more the run has queued beyond what we can show.
    const presentVmids = new Set(vms.map(v => String(v.vmid)));
    let moreQueued = 0;
    scope.forEach(hh => {
        const run = hh && hh.proxmox && hh.proxmox.prov_run;
        if (!run || !Array.isArray(run.items)) return;
        const hn = hh.hostname || hh.spoke_hostname || hh.spoke_id;
        run.items.forEach(it => {
            if (!it || it.vmid == null) return;
            const stt = String(it.status || '').toLowerCase();
            if (!(stt === 'provisioning' || stt === 'cloning' || stt === 'configuring' ||
                  stt === 'queued' || stt === 'pending' || stt === 'pending_checkin')) return;
            if (presentVmids.has(String(it.vmid))) return;   // real VM exists → dedupe
            presentVmids.add(String(it.vmid));
            const pv = {
                vmid: it.vmid, name: it.vm_name || '', prov_status: 'provisioning', status: '',
                _placeholder: true, _spoke: hh.spoke_id, _host: hn,
                _hostlabel: String(hh.spoke_name || hn).toUpperCase(), _vidpid: it.vidpid || it.bus || '',
            };
            pv._key = csVmKey(pv);
            vms.push(pv);
        });
        if (run.running) {
            const known = (Number(run.completed) || 0) + (Number(run.failed) || 0) +
                          (Array.isArray(run.items) ? run.items.length : 0);
            const total = Number(run.total) || 0;
            if (total > known) moreQueued += (total - known);
        }
    });
    window._csVmActiveTab = 'Simulation Clients';   // full render always lands here
    const cats = ['Simulation Clients', 'Other', 'Containers', 'Templates'];
    const grouped = {};
    cats.forEach(c => grouped[c] = vms.filter(v => csVmCategory(v) === c));
    const tabs = cats.map((c, i) => `<button onclick="csVmVmsTab(${csJsArg(c)})" id="cs-vmtab-${csEscape(c)}" class="px-3 py-1.5 rounded-full text-xs font-bold ${i === 0 ? 'bg-brand/10 text-primary-text border border-brand' : 'bg-white text-slate-600 border border-slate-200 hover:bg-slate-50'}">${csEscape(c)} <span class="opacity-60">(${grouped[c].length})</span></button>`).join('');
    csVmPage = 1;
    const _initList = grouped['Simulation Clients'] || [];
    const rows = csVmRenderRows(_initList);
    // Auto-prov panel is per-host — only when exactly one host is in scope.
    const apPanel = single ? csAutoProvPanel(single) : '';
    csSet(`<div>${csVmHostBanner()}${apPanel}${tabs}
      <div class="flex items-center gap-2 my-3 text-xs text-slate-500">
        <button onclick="csVmBulk('start_vm')" class="bg-green-100 text-green-700 px-2 py-1 rounded-full font-bold">Start</button>
        <button onclick="csVmBulk('stop_vm')" class="bg-amber-100 text-amber-700 px-2 py-1 rounded-full font-bold">Stop</button>
        <button onclick="csVmBulk('reboot_vm')" class="bg-slate-200 text-slate-700 px-2 py-1 rounded-full font-bold">Reboot</button>
        <button onclick="csVmBulk('reclone_vm')" class="bg-blue-100 text-blue-700 px-2 py-1 rounded-full font-bold" title="Wipe and re-clone the selected VMs from template (discards current disk state)">Reclone</button>
        <button onclick="csVmBulk('delete_vm')" class="bg-red-100 text-red-700 px-2 py-1 rounded-full font-bold" title="Permanently delete the selected VMs from Proxmox">Delete</button>
        ${moreQueued > 0 ? `<span class="text-slate-500" title="Auto-provisioning has more VMs queued than are shown yet">· ${moreQueued} more queued</span>` : ''}
      </div>
      <div id="cs-vm-list">${csVmTable(rows)}${csVmPager(_initList.length)}</div>
      ${csVmStatusLegend()}
    </div>`);
    window._csVmGrouped = grouped;
    window._csVmByKey = {};
    window._csVmByVmid = {};
    vms.forEach(v => { window._csVmByKey[v._key] = v; window._csVmByVmid[v.vmid] = v; });
}

const CS_VM_TABLE_HEADERS = ['VMID', 'Name', 'OS', 'Status', 'Host', 'Actions'];

// Friendly OS label from the agent's cached Proxmox ostype (l26 → Linux, win* →
// Windows, etc.); falls back to the qemu/lxc type when ostype is unknown.
function csVmOs(v) {
    const t = String(v.ostype || v.os || '').toLowerCase();
    if (!t) return v.is_template ? 'template' : (v.type === 'lxc' ? 'Linux (CT)' : '—');
    if (t.startsWith('win')) return 'Windows';
    if (t === 'l26' || t === 'l24' || t.startsWith('linux')) return 'Linux';
    if (t.includes('solaris')) return 'Solaris';
    if (t.includes('other')) return 'Other';
    return v.ostype || v.os;
}
const CS_VM_TABLE_HEADER_HTML = [
    '<label class="inline-flex items-center gap-1.5 cursor-pointer"><input type="checkbox" id="cs-vm-selectall" onchange="csVmSelectAll(this.checked)"/> VMID</label>',
];
function csVmTable(rows) {
    return csTable(CS_VM_TABLE_HEADERS, rows, {id: 'cs-vm-table', headerHtml: CS_VM_TABLE_HEADER_HTML});
}

// Legend for the VM STATUS column — explains each transient-operation + steady
// badge so an operator can read the list at a glance. Keep the swatch colors in
// sync with csVmStatusBadge / csStatusBadge / csShedBadge.
function csVmStatusLegend() {
    const item = (cls, label, desc) =>
        `<span class="inline-flex items-center gap-1.5" title="${csEscape(desc)}">
           <span class="w-2.5 h-2.5 rounded-full ${cls}"></span>
           <span class="text-slate-600">${csEscape(label)}</span>
           <span class="text-slate-500">— ${csEscape(desc)}</span>
         </span>`;
    const items = [
        ['bg-green-500', 'Running', 'VM is powered on'],
        ['bg-slate-400', 'Stopped', 'VM is powered off'],
        ['bg-indigo-500', 'Recloning', 'being destroyed + re-cloned from template (in progress)'],
        ['bg-sky-500', 'Provisioning / Configuring', 'auto-provision: cloning then configuring a new sim VM'],
        ['bg-amber-500', 'Shedding', 'countdown to teardown — its USB dongle is missing'],
        ['bg-red-500', 'Deleting', 'being torn down (destroy in progress)'],
        ['bg-blue-500', 'Reboots in', 'post-clone settle reboot countdown — restarts after settle + engine config + update.sh'],
    ];
    return `<div class="mt-3 px-1">
      <p class="text-xs font-bold text-slate-500 mb-1">Status legend</p>
      <div class="flex flex-wrap gap-x-4 gap-y-1 text-xs">${items.map(i => item(i[0], i[1], i[2])).join('')}</div>
    </div>`;
}

// Toggles every visible row checkbox (the current category tab only — matches
// what the bulk actions above already operate on) and keeps its own state in
// sync when a row is (de)selected individually.
window.csVmSelectAll = function (checked) {
    document.querySelectorAll('.cs-vm-sel').forEach(cb => { cb.checked = checked; });
};
window.csVmSelUpdateHeader = function () {
    const boxes = Array.from(document.querySelectorAll('.cs-vm-sel'));
    const header = csEl('cs-vm-selectall');
    if (header) header.checked = boxes.length > 0 && boxes.every(cb => cb.checked);
};

// ── Live auto-provisioning status (ported from solutions-hpe/cs-webui) ───────
// Per-VM transient state for the VM list: the pxmx agent stamps prov_status
// ('provisioning'/'tearing_down') + pending_checkin onto each VM (relayed via
// the cs spoke ingest). 🔴 deleting wins over 🔵 provisioning wins over the
// steady running/paused/stopped state.
// Format a seconds duration as "Hh Mm" (>=1h) or "M:SS" for the shed countdown.
function csFmtDuration(s) {
    s = Math.max(0, Math.round(Number(s) || 0));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
    return h > 0 ? `${h}h ${m}m` : `${m}:${String(sec).padStart(2, '0')}`;
}

// Single 1s ticker that updates every .cs-shed-countdown span from its absolute
// data-shed-at (agent epoch; assumes NTP-synced clocks). Idempotent — the VM
// list re-renders on each telemetry pulse with fresh spans; the ticker keeps
// counting them down between pulses so the timer is live, not stepwise.
function csStartShedTicker() {
    if (window._csShedTicker) return;
    window._csShedTicker = pollManager.register(() => {
        const now = Date.now() / 1000;
        document.querySelectorAll('.cs-shed-countdown').forEach(el => {
            const at = Number(el.getAttribute('data-shed-at'));
            const secs = at - now;
            el.textContent = secs <= 0 ? 'now' : csFmtDuration(secs);
        });
        // Quarantine-recovery countdown — same absolute-epoch pattern as the
        // shed countdown (data-qt-at = agent since + 1h QUARANTINE_RECOVERY_S).
        document.querySelectorAll('.cs-qt-countdown').forEach(el => {
            const at = Number(el.getAttribute('data-qt-at'));
            const secs = at - now;
            el.textContent = secs <= 0 ? 'now' : csFmtDuration(secs);
        });
        // Post-clone settle-reboot countdown (data-reboot-at = cloned_at + 15m,
        // stamped by the agent's set_assignment). Live, not stepwise.
        document.querySelectorAll('.cs-reboot-countdown').forEach(el => {
            const at = Number(el.getAttribute('data-reboot-at'));
            const secs = at - now;
            el.textContent = secs <= 0 ? 'now' : csFmtDuration(secs);
        });
    }, 1000);
}

// Badge for a VM whose dongle was removed and is counting down to teardown.
function csShedBadge(v) {
    if (!v || !v._shed_at) return '';
    const secs = Number(v._shed_at) - Date.now() / 1000;
    if (secs <= 0) return '';
    return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-red-100 text-red-700" title="Dongle removed — VM will be shed when the missing-dongle timer expires">`
        + `<span class="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse"></span>🗑️ Sheds in `
        + `<span class="cs-shed-countdown" data-shed-at="${Number(v._shed_at)}">${csFmtDuration(secs)}</span></span>`;
}

// Badge for a freshly-cloned VM counting down to its +15-min post-clone settle
// reboot. Rendered ALONGSIDE the steady status (the box keeps running until
// reboot_at), not in place of it — see csVmStatusBadge's steady branch. The
// agent stamps post_prov_reboot[vmid].reboot_at in set_assignment (the choke
// point both first-clone and reclone hit); _run_post_prov_reboot_queue fires
// a graceful QGA reboot when due. Two reboots are intentional: the immediate
// post-clone reboot only applies hostname + first-boot bits (the box doesn't
// stay up long enough to pull engine config); this later one restarts it
// AFTER it has settled, pulled engine config, and run update.sh.
function csRebootBadge(v) {
    if (!v || !v._reboot_at) return '';
    const secs = Number(v._reboot_at) - Date.now() / 1000;
    if (secs <= 0) return '';
    return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-blue-100 text-blue-700" title="Post-clone settle reboot — the VM will gracefully restart once it has settled, pulled engine config, and run update.sh (the immediate post-clone reboot only set the hostname/first-boot bits; this one finalizes after the settle window)">`
        + `<span class="w-1.5 h-1.5 rounded-full bg-blue-500 animate-pulse"></span>🔄 Reboots in `
        + `<span class="cs-reboot-countdown" data-reboot-at="${Number(v._reboot_at)}">${csFmtDuration(secs)}</span></span>`;
}


// Badge for a dongle quarantined by kernel USB (dmesg) errors — the ONLY
// quarantine path. Shows the bus-id + reason + a live countdown to the 1h
// auto-recovery that clears it (a still-plugged dongle gets retried; if the
// kernel errors persist it re-quarantines next pass). A failed clone NEVER
// quarantines the dongle, so this is the sole "sidelined dongle" signal.
// Physical location chip for a PROBLEM dongle (quarantined / recovering /
// excluded). The agent stamps `location` only on those, falling back to the
// position recorded while the dongle was still present -- a sidelined dongle is
// often absent, which is exactly when you need to know which slot to go to.
// Renders nothing for older agents that don't send the field.
function _csLoc(x) {
    const l = (x && x.location) || '';
    return l ? ` · <span class="font-bold not-italic">${csEscape(l)}</span>` : '';
}

function csQtBadge(q) {
    if (!q || !q.bus_path) return '';
    const at = Number(q.recovers_at);
    const secs = isFinite(at) ? at - Date.now() / 1000 : NaN;
    const reason = String(q.reason || 'quarantined');
    const present = q.present === false ? ' (absent)' : '';
    const title = `Quarantined — ${reason}${present}. Auto-recovers after 1h; re-quarantines if kernel USB errors persist.`;
    const cnt = (isFinite(secs) && secs > 0)
        ? `<span class="cs-qt-countdown" data-qt-at="${at}">${csFmtDuration(secs)}</span>`
        : 'now';
    return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-red-100 text-red-700" title="${csEscape(title)}">`
        + `<span class="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse"></span>🚫 QT ${csEscape(q.bus_path)}${_csLoc(q)} · ${csEscape(reason)} · clears in ${cnt}</span>`;
}

// Badge for a dongle the agent is actively RECOVERING (usb_state[].recovery) —
// climbing the ladder before it would quarantine. Surfaces bus + VM + current
// stage/attempts + the reason so an operator sees WHY a VM is recloning and
// WHICH dongle is at fault (guest_blind = attached but guest can't see it;
// detached = passthrough keeps dropping).
function csRecoveryBadge(e) {
    if (!e || !e.recovery) return '';
    const r = e.recovery;
    const stage = String(r.stage || r.state || '');
    const ladder = r.state === 'guest_blind'
        ? 'usb_reset → reattach → reboot → reclone → quarantine'
        : 'reclone → quarantine';
    const title = `${String(r.reason || 'recovering')}. Ladder: ${ladder}.`;
    const vm = (e.vmid != null && e.vmid !== '') ? ` · VM ${csEscape(String(e.vmid))}` : '';
    return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-amber-100 text-amber-800" title="${csEscape(title)}">`
        + `<span class="w-1.5 h-1.5 rounded-full bg-amber-500 animate-pulse"></span>🔧 ${csEscape(e.bus_path || '')}${_csLoc(e)} · ${csEscape(e.name || e.vidpid || '')}${vm}`
        + ` · <span class="">${csEscape(stage)}</span> ${Number(r.attempts || 0)}/${Number(r.max || 0)}</span>`;
}

// ── Optimistic in-flight VM state (click-driven) ─────────────────────────────
// Telemetry can MISS a fast transition (a VM deleted between two telemetry frames
// never gets a "tearing_down" frame — it just goes present→gone). The operator's
// click IS the signal: the moment an action is dispatched we mark the VM in-flight
// so its row shows the operation immediately, then telemetry reconciles it on the
// next refresh. Keyed by the composite _key (spoke|host|vmid — VMIDs collide
// across hosts); falls back to unique_id/vmid. Overrides the steady + prov_status
// badge since it fires EARLIER than the agent's own prov_status stamp.
const _vmInflight = new Map();   // key -> {op, ts, host}
const _CS_ACTION_OP = { delete_vm: 'deleting', stop_vm: 'stopping', start_vm: 'starting', reboot_vm: 'rebooting', reclone_vm: 'recloning', clone_lxc: 'cloning' };
// Normal timeout once a FRESH (post-action) frame has had a chance to confirm.
const _CS_INFLIGHT_TIMEOUT_MS = 120000;
// Absolute give-up ceiling, applied even while telemetry is stale, so a badge
// can never stick forever if fresh frames never resume (e.g. agent went away).
const _CS_INFLIGHT_HARD_MS = 900000;   // 15 min
const _CS_INFLIGHT_META = {
    deleting:  { label: 'deleting…',  cls: 'bg-red-100 text-red-700',     dot: 'border-red-500' },
    stopping:  { label: 'stopping…',  cls: 'bg-amber-100 text-amber-700', dot: 'border-amber-500' },
    starting:  { label: 'starting…',  cls: 'bg-green-100 text-green-700', dot: 'border-green-500' },
    rebooting: { label: 'rebooting…', cls: 'bg-blue-100 text-blue-700',   dot: 'border-blue-500' },
    recloning: { label: 'recloning…', cls: 'bg-indigo-100 text-indigo-700', dot: 'border-indigo-500' },
    cloning:   { label: 'cloning…',   cls: 'bg-blue-100 text-blue-700',   dot: 'border-blue-500' },
};
function csVmInflightKey(v) { return String((v && (v._key || v.unique_id)) || (v && v.vmid) || ''); }
function csVmInflightBadge(op) {
    const m = _CS_INFLIGHT_META[op] || { label: op + '…', cls: 'bg-amber-100 text-amber-700', dot: 'border-amber-500' };
    return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold ${m.cls}" title="Operation in progress — waiting for telemetry to confirm"><span class="animate-spin w-2.5 h-2.5 rounded-full border-2 ${m.dot} border-t-transparent"></span>⏳ ${csEscape(m.label)}</span>`;
}
// Badge for an auto-prov placeholder row — a VM the run is provisioning that
// hasn't materialised in the telemetry VM list yet. Dedupe-by-vmid means the real
// row replaces it once it appears.
function csVmPlaceholderBadge(v) {
    const vp = (v && v._vidpid) ? ` <span class="text-slate-500 font-normal normal-case">${csEscape(v._vidpid)}</span>` : '';
    return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-sky-100 text-sky-700" title="Auto-provisioning in progress — this VM is being created"><span class="animate-spin w-2.5 h-2.5 rounded-full border-2 border-sky-500 border-t-transparent"></span>⏳ provisioning…</span>${vp}`;
}
// Reconcile the in-flight map against a fresh telemetry VM list: drop confirmed
// deletes (VM gone), hand back to the agent's own badge once telemetry reflects
// the op, and time out any entry older than 120s so a lost/failed op can't stick.
// Runs BEFORE the rows are built on each render, using REAL telemetry VMs only
// (call it before injecting auto-prov placeholders).
function csReconcileVmInflight(freshVms) {
    if (!_vmInflight.size) return;
    const now = Date.now();
    const byKey = new Map();
    (freshVms || []).forEach(v => { if (v) byKey.set(csVmInflightKey(v), v); });
    const frameAge = window._csHostFrameAge || {};
    for (const [key, ent] of Array.from(_vmInflight.entries())) {
        // Absolute give-up — even if telemetry never resumes, never stick forever.
        if (now - (ent && ent.ts || 0) > _CS_INFLIGHT_HARD_MS) { _vmInflight.delete(key); continue; }
        // Is THIS host's current frame NEWER than the action? A frame the agent
        // built BEFORE the click can neither confirm nor deny it. While telemetry
        // is stale we HOLD the in-flight badge instead of reverting to a pre-action
        // "running" snapshot (a slow mass-delete froze telemetry for ~7 min; the
        // old flat 120s timeout then reverted deleted VMs back to running).
        const _host = ent && ent.host;
        const _ageS = _host ? frameAge[_host] : null;
        const _frameEpoch = (_ageS != null && isFinite(_ageS)) ? (now - _ageS * 1000) : now;
        if (_frameEpoch < ((ent && ent.ts) || 0)) continue;   // stale/pre-action frame → hold
        // Fresh frame exists → normal settle timeout + telemetry reconcile apply.
        if (now - (ent && ent.ts || 0) > _CS_INFLIGHT_TIMEOUT_MS) { _vmInflight.delete(key); continue; }
        const v = byKey.get(key);
        if (!v) { if (ent.op === 'deleting') _vmInflight.delete(key); continue; }   // gone (from a fresh frame) → delete confirmed
        const st = String(v.status || '').toLowerCase();
        const ps = String(v.prov_status || '').toLowerCase();
        switch (ent.op) {
            case 'deleting':  if (ps === 'tearing_down') _vmInflight.delete(key); break;   // agent badge takes over
            case 'stopping':  if (st === 'stopped') _vmInflight.delete(key); break;
            case 'starting':  if (st === 'running') _vmInflight.delete(key); break;
            case 'rebooting': if (st === 'running') _vmInflight.delete(key); break;
            case 'recloning': if (ps === 'recloning') _vmInflight.delete(key); break;      // agent badge takes over
            case 'cloning':   if (ps === 'provisioning' || ps === 'recloning' || st === 'running') _vmInflight.delete(key); break;
        }
    }
}
// Re-render just the current category tab's rows into #cs-vm-list so an optimistic
// badge shows instantly (synchronous — no telemetry fetch). The next telemetry
// pulse (csVmOpFastRefresh burst) rebuilds from fresh data and reconciles.
function csVmRerenderInflight() {
    try {
        if (!window._csVmGrouped) return;
        const cat = window._csVmActiveTab || 'Simulation Clients';
        const list = csEl('cs-vm-list');
        if (list) list.innerHTML = csVmTable(csVmRenderRows(window._csVmGrouped[cat] || []));
    } catch (e) { console.warn('csVmRerenderInflight failed', e); }
}

function csVmStatusBadge(v) {
    // Optimistic override — the operator's click fires before the agent stamps
    // prov_status, so this wins over both the steady status and prov_status.
    const _inf = _vmInflight.get(csVmInflightKey(v));
    if (_inf) return csVmInflightBadge(_inf.op);
    const ps = String(v.prov_status || '').toLowerCase();
    if (ps === 'tearing_down') {
        return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-red-100 text-red-700"><span class="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse"></span>Deleting…</span>`;
    }
    // An active reclone (destroy + clone + boot + guest-agent wait) wins over the
    // steady status — the agent stamps prov_status="recloning" for its duration.
    if (ps === 'recloning') {
        return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-indigo-100 text-indigo-700"><span class="w-1.5 h-1.5 rounded-full bg-indigo-500 animate-pulse"></span>Recloning…</span>`;
    }
    // Missing-dongle shed countdown wins over the steady status (it's imminent).
    const shed = csShedBadge(v);
    if (shed) return shed;
    if (ps === 'provisioning' || v.pending_checkin === true) {
        const label = (String(v.status || '').toLowerCase() === 'running') ? 'Configuring' : 'Provisioning';
        return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-sky-100 text-sky-700"><span class="w-1.5 h-1.5 rounded-full bg-sky-500 animate-pulse"></span>${label}</span>`;
    }
    // Steady status — append the post-clone settle-reboot countdown ALONGSIDE
    // it (the box keeps running until reboot_at, so the reboot badge is a
    // secondary indicator, not a replacement for the running/stopped pill).
    const steady = csStatusBadge(v.status || 'unknown');
    const rb = csRebootBadge(v);
    return rb ? steady + ' ' + rb : steady;
}

function csAutoProvPhaseMeta(status) {
    switch (String(status || '').toLowerCase()) {
        case 'cloning':
        case 'provisioning':    return { label: 'Cloning', cls: 'bg-sky-100 text-sky-700' };
        case 'configuring':     return { label: 'Configuring', cls: 'bg-cyan-100 text-cyan-700' };
        case 'pending_checkin': return { label: 'Waiting for check-in', cls: 'bg-cyan-100 text-cyan-700' };
        case 'done':            return { label: 'Done', cls: 'bg-green-100 text-green-700' };
        case 'failed':          return { label: 'Failed', cls: 'bg-red-100 text-red-700' };
        default:                return { label: 'Pending', cls: 'bg-slate-100 text-slate-500' };
    }
}

// Normalize the live run into {running,total,completed,failed,items[]}. Prefer
// the authoritative prov_run the agent emits; otherwise derive it from per-VM
// prov_status/pending_checkin (so the feed still works on older agents).
function csAutoProvRunState(px, vms) {
    const run = px && px.prov_run;
    if (run && Array.isArray(run.items) && run.items.length) {
        const items = run.items
            .filter(it => it && it.vmid != null)
            .map(it => ({ vmid: it.vmid, vm_name: it.vm_name || null, bus: it.bus || null,
                          status: String(it.status || 'pending').toLowerCase() }));
        return {
            running: Boolean(run.running),
            total: Number.isFinite(+run.total) ? +run.total : items.length,
            completed: Number.isFinite(+run.completed) ? +run.completed : items.filter(i => i.status === 'done').length,
            failed: Number.isFinite(+run.failed) ? +run.failed : items.filter(i => i.status === 'failed').length,
            cancelled: Number.isFinite(+run.cancelled) ? +run.cancelled : items.filter(i => i.status === 'cancelled').length,
            startedAt: run.started_at || null,
            items,
        };
    }
    const provItems = (vms || [])
        .filter(v => String(v.prov_status || '').toLowerCase() === 'provisioning')
        .map(v => ({ vmid: v.vmid, vm_name: v.name || null, bus: null,
                     status: String(v.status || '').toLowerCase() === 'running' ? 'configuring' : 'cloning' }));
    const pendItems = (vms || [])
        .filter(v => v.pending_checkin === true && String(v.prov_status || '').toLowerCase() !== 'provisioning')
        .map(v => ({ vmid: v.vmid, vm_name: v.name || null, bus: null, status: 'pending_checkin' }));
    const items = [...provItems, ...pendItems];
    return { running: items.length > 0, total: items.length, completed: 0, failed: 0, startedAt: null, items };
}

// The live status tile mounted above the VM list — a status pill (Off / Idle /
// Provisioning… X/Y / Deleting N), a progress bar, and a per-VM phase feed.
function csAutoProvPanel(h) {
    const px = (h && h.proxmox) || {};
    const vms = csHostVms(h);
    const prov = px.provision || {};
    const autoOn = _autoProvEffective(prov.auto_provision_on) === true;
    const run = csAutoProvRunState(px, vms);
    const deleting = vms.filter(v => String(v.prov_status || '').toLowerCase() === 'tearing_down');
    const active = run.running && run.total > 0;
    const halt = prov.halt || null;

    let pill;
    if (deleting.length) {
        pill = `<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-red-50 text-red-700 text-xs font-bold"><span class="w-2 h-2 rounded-full bg-red-500 animate-pulse"></span>Deleting ${deleting.length} VM${deleting.length > 1 ? 's' : ''}…</span>`;
    } else if (active) {
        const bits = [`Provisioning… ${Math.min(run.completed, run.total)}/${run.total}`];
        if (run.failed) bits.push(`${run.failed} failed`);
        if (run.cancelled) bits.push(`${run.cancelled} cancelled`);
        pill = `<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-sky-50 text-sky-700 text-xs font-bold"><span class="animate-spin w-3 h-3 rounded-full border-2 border-sky-500 border-t-transparent"></span>${bits.join(' · ')}</span>`;
    } else if (!autoOn) {
        pill = `<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-100 text-slate-500 text-xs font-bold"><span class="w-2 h-2 rounded-full bg-slate-400"></span>Auto-Provisioning: Off</span>`;
    } else {
        pill = `<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-100 text-slate-600 text-xs font-bold"><span class="w-2 h-2 rounded-full bg-slate-400"></span>Auto-Provisioning: Idle</span>`;
    }

    // Idle + nothing deleting → compact pill + last-pass reason only.
    if (!active && !deleting.length) {
        const reason = prov.reason ? `<span class="text-xs text-slate-500 truncate">${csEscape(prov.reason)}</span>` : '';
        return `<div class="hpe-card rounded-lg p-5 mb-3 flex items-center justify-between gap-3">${pill}${reason}</div>`;
    }

    const pct = run.total > 0 ? Math.round((Math.min(run.completed, run.total) / run.total) * 100) : 0;
    const feedItems = [
        ...deleting.map(v => ({ vmid: v.vmid, vm_name: v.name, bus: null, status: 'deleting' })),
        ...run.items.filter(i => i.status !== 'done'),
    ];
    const feed = feedItems.map(it => {
        const meta = it.status === 'deleting'
            ? { label: 'Deleting', cls: 'bg-red-100 text-red-700' }
            : csAutoProvPhaseMeta(it.status);
        const name = it.vm_name || (it.vmid != null ? `VM ${it.vmid}` : (it.bus ? `Bus ${it.bus}` : 'Slot —'));
        return `<div class="flex items-center justify-between gap-2 py-1 border-b border-slate-100 last:border-0">
            <span class="text-xs font-mono text-slate-600 truncate">${csEscape(name)}</span>
            <span class="px-2 py-0.5 rounded text-xs font-bold ${meta.cls}">${meta.label}</span>
        </div>`;
    }).join('') || `<div class="text-xs text-slate-500 py-1">No active items.</div>`;

    const haltLine = (halt && halt.reason)
        ? `<div class="text-xs text-amber-600 mt-2">⏸ Paused — ${csEscape(halt.reason)} (CPU ${halt.cpu_pct}% ≥ ${halt.cpu_threshold}%, Mem ${halt.mem_pct}% ≥ ${halt.mem_threshold}%)</div>`
        : '';

    return `<div class="hpe-card rounded-lg p-5 mb-3">
        <div class="flex items-center justify-between gap-3 mb-2">
            <h3 class="text-sm font-bold text-slate-500">VM Auto-Provisioning</h3>
            ${pill}
        </div>
        ${active ? `<div class="flex items-center justify-between text-xs text-slate-500 mb-1"><span>${Math.min(run.completed, run.total)} of ${run.total} complete${run.failed ? ` · ${run.failed} failed` : ''}</span><span>${pct}%</span></div>
        <div class="h-2 rounded-full bg-slate-100 overflow-hidden mb-2"><div class="h-full bg-gradient-to-r from-brand to-sky-400" style="width:${pct}%"></div></div>` : ''}
        <div class="max-h-48 overflow-y-auto">${feed}</div>
        ${haltLine}
    </div>`;
}

// Start/Stop/Reboot/Reclone live in the "⋯ Actions ▾" dropdown (mirrors the
// Hypervisor VM table's PXMX_VM_ACTIONS/pxmxToggleVmActionMenu treatment);
// Delete + Console stay standalone since their disabled/locked states need
// to stay visible at a glance, not hidden inside a menu.
const CS_VM_ACTIONS = [
    { action: 'start_vm',   label: '▶ Start',    cls: 'bg-green-100 text-green-700 hover:bg-green-200' },
    { action: 'stop_vm',    label: '■ Stop',     cls: 'bg-amber-100 text-amber-700 hover:bg-amber-200' },
    { action: 'reboot_vm',  label: '↺ Reboot',   cls: 'bg-slate-200 text-slate-700 hover:bg-slate-300' },
    { action: 'reclone_vm', label: '⎘ Reclone',  cls: 'bg-indigo-100 text-indigo-700 hover:bg-indigo-200' },
    { action: 'delete_vm',  label: '🗑 Delete',   cls: 'bg-red-100 text-red-700 hover:bg-red-200' },
];

// Shared floating menu for the per-row "Actions ▾" button — one element
// reused across every row (created lazily, repositioned + repopulated per
// open) rather than one hidden menu per row, same convention as the
// Hypervisor page's _pxmxVmActionMenuEl. Click-toggle + outside-click closes.
function _csVmActionMenuEl() {
    let menu = document.getElementById('cs-vm-action-menu');
    if (!menu) {
        menu = document.createElement('div');
        menu.id = 'cs-vm-action-menu';
        menu.className = 'hidden fixed z-50 bg-white border border-slate-200 rounded-md shadow-lg py-1 text-xs min-w-[140px]';
        document.body.appendChild(menu);
        document.addEventListener('click', () => menu.classList.add('hidden'));
    }
    return menu;
}
window.csToggleVmActionMenu = function (evt, key) {
    evt.stopPropagation();
    const menu = _csVmActionMenuEl();
    const wasOpenForThisRow = menu.dataset.forKey === key && !menu.classList.contains('hidden');
    menu.classList.add('hidden');
    if (wasOpenForThisRow) return;
    const specs = CS_VM_ACTIONS.filter(s => s.action !== 'delete_vm');
    menu.innerHTML = specs.map(s =>
        `<button onclick="event.stopPropagation(); document.getElementById('cs-vm-action-menu').classList.add('hidden'); csVmAction(${csJsArg(key)},${csJsArg(s.action)})" class="w-full text-left px-3 py-1.5 hover:bg-slate-50 font-medium text-slate-700 flex items-center gap-1.5">${s.label}</button>`
    ).join('');
    const r = evt.currentTarget.getBoundingClientRect();
    menu.style.top = (r.bottom + 4) + 'px';
    menu.style.left = r.left + 'px';
    menu.dataset.forKey = key;
    menu.classList.remove('hidden');
};

function csVmRow(v) {
    const vid = csEscape(v.vmid);
    // rawKey goes to the handlers through csJsArg; key is for HTML attributes.
    const rawKey = v._key != null ? v._key : csVmKey(v);
    const key = csEscape(rawKey);
    // Auto-prov placeholder — a VM the run is provisioning that hasn't appeared in
    // telemetry yet. No real VM to act on, and no checkbox (bulk must skip it).
    const isPlaceholder = v._placeholder === true;
    // Disable actions on a VM that's being torn down — it's about to vanish.
    const busy = isPlaceholder || String(v.prov_status || '').toLowerCase() === 'tearing_down';
    // Route by composite key (spoke|host|vmid) — VMIDs can collide across hosts.
    const act = (label, action, cls) => busy
        ? `<button disabled title="VM is being deleted" class="px-2 py-0.5 rounded-full text-xs font-bold bg-slate-100 text-slate-500 cursor-not-allowed">${label}</button>`
        : `<button onclick="csVmAction(${csJsArg(rawKey)},${csJsArg(action)})" class="px-2 py-0.5 rounded-full text-xs font-bold ${cls}">${label}</button>`;
    // VNC console (mirrors the pxmx VM table's 🖥 Console button). qemu VMs
    // only — lxc containers have no VNC display, and templates aren't runnable.
    // Disabled while tearing_down. The opener resolves the VM's owning cs
    // spoke + host from the row so VNC_START routes to the right agent.
    const isLxc = String(v.type || '').toLowerCase() === 'lxc';
    const consoleBtn = (busy || isLxc || v.is_template)
        ? `<button disabled title="${isLxc ? 'Containers have no VNC console' : (v.is_template ? 'Templates have no console' : 'VM is being deleted')}" class="px-2 py-0.5 rounded-full text-xs font-bold bg-slate-100 text-slate-500 cursor-not-allowed">🖥 Console</button>`
        : `<button onclick="csOpenVmConsole(${csJsArg(rawKey)})" class="px-2 py-0.5 rounded-full text-xs font-bold bg-slate-800 text-slate-100" title="Open a noVNC console to this VM">🖥 Console</button>`;
    const menuBtn = busy
        ? `<button disabled class="px-2 py-0.5 rounded-full text-xs font-bold bg-slate-100 text-slate-500 cursor-not-allowed">⋯ Actions ▾</button>`
        : `<button onclick="event.stopPropagation(); csToggleVmActionMenu(event, ${csJsArg(rawKey)})" class="px-2 py-0.5 rounded-full text-xs font-bold bg-slate-100 text-slate-700 hover:bg-slate-200">⋯ Actions ▾</button>`;
    // Tenant-admin/admin: back a TEMPLATE VM up to the hub Template Repo. This is
    // the in-module equivalent of the Global-Admin "⬆ Back up to Hub" — the only
    // path a tenant admin (no Setup/Hypervisors nav) has to seed a template.
    const backupBtn = (!busy && v.is_template && csCanManageTemplates())
        ? `<button onclick="csBackupTemplateToHub(${csJsArg(rawKey)})" title="vzdump this template and store a copy in the hub Template Repo (My Templates). The archive is deleted from the chosen storage after streaming." class="px-2 py-0.5 rounded-full text-xs font-bold bg-sky-100 hover:bg-sky-200 text-sky-700 border border-sky-300">⬆ Back up to Hub</button>`
        : '';
    const selCell = isPlaceholder
        ? `<span class="inline-block w-3.5"></span> ${vid}`
        : `<input type="checkbox" class="cs-vm-sel" data-vmkey="${key}" data-vmid="${vid}" onchange="csVmSelUpdateHeader()"/> ${vid}`;
    const statusCell = isPlaceholder ? csVmPlaceholderBadge(v) : csVmStatusBadge(v);
    return `<tr>
      <td class="px-3 py-2 font-mono text-xs">${selCell}</td>
      <td class="px-3 py-2 text-sm">${csEscape(v.name || '—')}</td>
      <td class="px-3 py-2 text-slate-500">${csEscape(csVmOs(v))}</td>
      <td class="px-3 py-2">${statusCell}</td>
      <td class="px-3 py-2 text-xs text-slate-500">${csEscape(v._hostlabel || v._host || '—')}</td>
      <td class="px-3 py-2"><div class="flex flex-wrap gap-1">
        ${consoleBtn}
        ${menuBtn}
        ${backupBtn}
        ${act('Delete','delete_vm','bg-red-100 text-red-700')}
      </div></td>
    </tr>`;
}

// Render a category's rows, capped for scale (100s of hosts × VMs). Beyond the
// cap, prompt to narrow the Host filter rather than DOM tens of thousands of rows.
// Paged, not capped. The old behaviour rendered the first 400 and told the
// operator to "narrow the Host filter" — which is not a way to read a list, and
// on a tab holding fewer than the cap it just looked like the list ended. Same
// pager the Clients view uses, so the two behave identically.
const CS_VM_ROW_CAP = 400;          // kept: hard ceiling per PAGE render
const CS_VM_PAGE_SIZES = [25, 50, 100, 250, 'All'];
let csVmPageSize = 50;
let csVmPage = 1;

window.csVmSetPageSize = function (v) {
    csVmPageSize = (String(v) === 'All') ? 'All' : Math.max(1, Number(v) || 50);
    csVmPage = 1;
    csVmVmsTab(window._csVmActiveTab || 'Simulation Clients');
};
window.csVmGoPage = function (delta) {
    csVmPage = Math.max(1, csVmPage + delta);
    csVmVmsTab(window._csVmActiveTab || 'Simulation Clients');
};

// Pager markup for the CURRENT tab's list. Returned separately from the rows so
// it can sit outside <table>, matching the Clients view.
function csVmPager(total) {
    const size = (csVmPageSize === 'All') ? Math.max(1, total) : csVmPageSize;
    const totalPages = Math.max(1, Math.ceil(total / size));
    if (csVmPage > totalPages) csVmPage = totalPages;
    const start = (csVmPage - 1) * size;
    const first = total ? start + 1 : 0;
    const last = Math.min(start + size, total);
    const opts = CS_VM_PAGE_SIZES.map(n =>
        `<option value="${n}"${String(n) === String(csVmPageSize) ? ' selected' : ''}>${n}</option>`).join('');
    const btn = (label, delta, disabled) =>
        `<button onclick="csVmGoPage(${delta})" ${disabled ? 'disabled' : ''} class="px-2 py-0.5 rounded-full border ${disabled ? 'border-slate-100 text-slate-500 cursor-not-allowed' : 'border-slate-200 text-slate-600 hover:bg-slate-50'}">${label}</button>`;
    return `<div class="flex flex-wrap items-center justify-between gap-2 mt-3 text-xs text-slate-500">
        <span>Showing ${first.toLocaleString()}–${last.toLocaleString()} of ${total.toLocaleString()}</span>
        <div class="flex items-center gap-2">
          ${btn('‹ Prev', -1, csVmPage <= 1)}
          <span>Page ${csVmPage} of ${totalPages}</span>
          ${btn('Next ›', 1, csVmPage >= totalPages)}
          <span class="ml-2">Per page</span>
          <select onchange="csVmSetPageSize(this.value)" class="bg-white border border-slate-200 rounded px-2 py-0.5 text-xs">${opts}</select>
        </div>
      </div>`;
}

function csVmRenderRows(list) {
    const all = list || [];
    const size = (csVmPageSize === 'All') ? Math.max(1, all.length) : csVmPageSize;
    const totalPages = Math.max(1, Math.ceil(all.length / size));
    if (csVmPage > totalPages) csVmPage = totalPages;
    if (csVmPage < 1) csVmPage = 1;
    const start = (csVmPage - 1) * size;
    const shown = all.slice(start, start + Math.min(size, CS_VM_ROW_CAP));
    let html = shown.map(csVmRow).join('');
    if (size > CS_VM_ROW_CAP && all.length > CS_VM_ROW_CAP) {
        html += `<tr><td colspan="6" class="px-3 py-2 text-xs text-amber-700 bg-amber-50">Rendering is capped at ${CS_VM_ROW_CAP} rows per page — choose a smaller page size to page through all ${all.length.toLocaleString()}.</td></tr>`;
    }
    return html;
}

window.csVmVmsTab = function (cat) {
    // Switching tab resets to page 1 — landing on page 7 of a list you have not
    // seen yet reads as an empty tab.
    if (window._csVmActiveTab !== cat) csVmPage = 1;
    window._csVmActiveTab = cat;   // so csVmRerenderInflight targets the right tab
    const _list = (window._csVmGrouped && window._csVmGrouped[cat]) || [];
    const rows = csVmRenderRows(_list);
    const list = csEl('cs-vm-list');
    if (list) list.innerHTML = csVmTable(rows) + csVmPager(_list.length);
    ['Simulation Clients','Other','Containers','Templates'].forEach(c => {
        const b = csEl('cs-vmtab-' + c);
        if (b) b.className = 'px-3 py-1.5 rounded-md text-xs font-bold ' + (c === cat ? 'bg-brand/10 text-primary-text border border-brand' : 'bg-white text-slate-600 border border-slate-200 hover:bg-slate-50');
    });
};

// The proxmox-command `target` = the host the action runs on. Without it the hub
// defaults to the spoke's PRIMARY host, so an action on a multi-host spoke can
// hit the wrong host — e.g. a delete "succeeds" (destroy_vm finds the VM
// already-gone there) while the real VM survives on the SELECTED host. Pin it to
// the selected host so every action lands where the VM actually lives.
function csVmTarget() {
    const h = (typeof csVmSelectedHost === 'function' && csVmSelectedHost()) || {};
    return h.hostname || h.spoke_hostname || undefined;
}

// Present-tense label for a VM action, for immediate "…" feedback toasts.
const CS_VM_ACTION_LABEL = {
    delete_vm: 'Deleting', start_vm: 'Starting', stop_vm: 'Stopping',
    reboot_vm: 'Rebooting', reclone_vm: 'Recloning', snapshot_vm: 'Snapshotting',
};
function csVmActionLabel(a) { return CS_VM_ACTION_LABEL[a] || a; }

// Operation-gated fast refresh. After a VM op (clone / delete / restart / …) the
// table should visibly update as the VMs change or disappear, instead of waiting
// for the ~15s telemetry cadence. This bursts loadCSData('VM Server') every 15s
// (matching the telemetry cadence — a faster tick just re-renders stale data
// between pulses) for a bounded window, extended while operations are still in
// flight (window._csLiveOps has entries). It fires REGARDLESS of the Auto-refresh
// setting — so an operator who sets Auto-refresh = Off gets a stable table that
// only refreshes right after they act (refresh gated on an operation).
// Idempotent: a second op just extends the window, it never stacks tickers.
window._csVmOpUntil = 0;
function csVmOpFastRefresh(windowMs) {
    window._csVmOpUntil = Date.now() + (windowMs || 60000);
    if (window._csVmOpTicker) return;   // already bursting — window extended above
    const stop = () => {
        if (window._csVmOpTicker) { pollManager.unregister(window._csVmOpTicker); window._csVmOpTicker = null; }
    };
    const tick = async () => {
        if (currentSubView !== 'VM Server') { stop(); return; }   // operator left the page
        try { await loadCSData('VM Server', currentSubChild, true); } catch (e) { /* keep bursting */ }
        const opsActive = !!(window._csLiveOps && Object.keys(window._csLiveOps).length);
        if (Date.now() > window._csVmOpUntil && !opsActive) stop();  // settled → stop
    };
    window._csVmOpTicker = pollManager.register(tick, 15000);
    tick();   // fire immediately so the first update is prompt
}

window.csVmAction = async function (key, action) {
    // key is the composite spoke|host|vmid (routes to the VM's OWN host); tolerate
    // a bare vmid for any legacy caller.
    const v = (window._csVmByKey && window._csVmByKey[key])
           || (window._csVmByVmid && window._csVmByVmid[key]) || {};
    const vmid = v.vmid != null ? v.vmid : key;
    const args = { vmid: Number(vmid) };
    if (v.type) args.vm_type = v.type;
    const sid = encodeURIComponent(v._spoke || csVmSelectedSpoke);
    const target = v._host || csVmTarget();
    if (typeof showToast === 'function') showToast(`${csVmActionLabel(action)} VM ${vmid}…`, 'info');
    // Optimistic in-flight: mark the VM the moment we dispatch (before awaiting)
    // and re-render so its row shows the operation instantly. Telemetry reconciles
    // on the next csRenderVmServerVms (csReconcileVmInflight).
    const _op = _CS_ACTION_OP[action];
    if (_op) { _vmInflight.set(key, { op: _op, ts: Date.now(), host: v._host }); csVmRerenderInflight(); }
    if (action === 'delete_vm') await csExpirePendingForTarget(target);
    try {
        await csFetch(`/${csTenant()}/spokes/${sid}/proxmox-command?tenant_id=${csTenant()}`,
            { method: 'POST', body: JSON.stringify({ action, args, target }) });
        csVmFlash(action + ' queued');
        csVmOpFastRefresh();   // burst-refresh so the VM's state visibly updates
    } catch (e) { console.error('csVmAction: ' + action + ' failed', e); if (typeof showToast === 'function') showToast(action + ' failed: ' + (e.message || e), 'error'); }
};

window.csVmBulk = async function (action) {
    const keys = Array.from(document.querySelectorAll('.cs-vm-sel:checked')).map(c => c.dataset.vmkey);
    if (!keys.length) { if (typeof showToast === 'function') showToast('Select one or more VMs first.', 'info'); return; }
    // Resolve each selected VM to its OWNING host/spoke — VMIDs collide across
    // hosts, so a cross-host bulk must route each VM to its own host, not the
    // one selected host (the bug where delete only hit host 04).
    const items = keys.map(k => window._csVmByKey && window._csVmByKey[k]).filter(Boolean);
    if (!items.length) return;
    const byHost = {};
    items.forEach(v => { const hl = v._hostlabel || v._host || '?'; byHost[hl] = (byHost[hl] || 0) + 1; });
    const hostList = Object.keys(byHost);
    // No confirm dialog on delete (operator request): the toast below already
    // names the count and the hosts, and the rows go into an in-flight state
    // immediately, so the action is visible without a modal. The per-host
    // breakdown that used to live in the dialog rides the toast instead, so a
    // cross-host bulk still shows WHERE the VMs are going.
    if (typeof showToast === 'function') {
        const bd = hostList.map(h => `${h} (${byHost[h]})`).join(', ');
        showToast(`${csVmActionLabel(action)} ${items.length} VM(s) across ${hostList.length} host(s): ${bd}`, 'info');
    }
    // Optimistic in-flight: mark every selected VM the moment we dispatch (before
    // awaiting) and re-render so their rows show the operation instantly.
    const _op = _CS_ACTION_OP[action];
    if (_op) { items.forEach(v => _vmInflight.set(v._key, { op: _op, ts: Date.now(), host: v._host })); csVmRerenderInflight(); }
    // NOTE: no pre-teardown csExpirePendingForTarget() here. The spoke coalesces
    // a multi-VM delete into ONE idempotent delete_vms batch per host, and the
    // agent expires that host's stale pending commands inside destroy_vm itself
    // — so clearing here is redundant AND harmful: clear_commands expires
    // *delivered* (already-running) commands too, so a habitual re-click while
    // the first batch is still in flight would cancel it (the "have to try a few
    // times" churn). Idempotent destroy makes an overlapping re-click safe.
    // Bulk enqueue — group the selected VMs by their OWNING spoke and send ONE
    // request per spoke carrying the whole item list, instead of one request (and
    // one hub→spoke WS round-trip) per VM. Each item keeps its own target so VMs
    // route to their own host. The spoke enqueues them locally in a single handler
    // call, so there's no WS flood (the reason the old path paced sends at 250ms).
    const bySpoke = {};
    items.forEach(v => {
        const sp = v._spoke || csVmSelectedSpoke;
        const args = { vmid: Number(v.vmid) };
        if (v.type) args.vm_type = v.type;
        (bySpoke[sp] = bySpoke[sp] || []).push({ action, args, target: v._host, type: v.type });
    });
    let ok = 0, fail = 0;
    await Promise.all(Object.entries(bySpoke).map(async ([sp, list]) => {
        try {
            const r = await csFetch(`/${csTenant()}/spokes/${encodeURIComponent(sp)}/proxmox-command?tenant_id=${csTenant()}`,
                { method: 'POST', body: JSON.stringify({ action, items: list }) });
            ok += (r && typeof r.queued === 'number') ? r.queued : list.length;
        } catch (e) { console.error('csVmBulk spoke ' + sp + ' failed', e); fail += list.length; }
    }));
    if (typeof showToast === 'function') {
        if (fail) showToast(`${action}: ${ok} queued, ${fail} failed`, 'error');
        else csVmFlash(`${action} queued for ${ok} VM(s)`);
    }
    // The bulk selection has been consumed — clear it. Leaving boxes checked
    // pins csUserIsEditing() true (a checked .cs-vm-sel is its "pending
    // selection" signal), which makes csRenderVmServerVms bail before
    // re-rendering on every burst-refresh tick below — so the page would never
    // reflect the delete/reclone (the stale checked boxes block the very
    // refresh meant to show them draining). Clearing unlocks the next tick;
    // the re-render then rebuilds the table from fresh data anyway.
    document.querySelectorAll('.cs-vm-sel').forEach(cb => { cb.checked = false; });
    const _sa = document.getElementById('cs-vm-selectall'); if (_sa) _sa.checked = false;
    // Burst-refresh so the batch visibly drains. Scale the window to the batch
    // size (a 48-VM delete takes a while), capped at 5min; live-op events extend
    // it further while any teardown is still running.
    csVmOpFastRefresh(Math.min(300000, 45000 + items.length * 4000));
};

// Best-effort expiry of in-flight commands for the selected proxmox host before
// a VM teardown. Swallowed on failure — the delete still proceeds.
async function csExpirePendingForTarget(target) {
    const host = target || csVmTarget() || 'proxmox';
    try {
        await csFetch(`/${csTenant()}/proxmx/commands/pending?target=${encodeURIComponent(host)}&tenant_id=${csTenant()}`,
            { method: 'DELETE' });
    } catch (e) { console.warn('csExpirePendingForTarget: best-effort expiry failed', e); }
}

function csVmFlash(msg) {
    if (typeof showToast === 'function') showToast(msg, 'success');
}

// ── Terminal — xterm.js root shell on the pxmx host, over the hub relay ─────
// POST /api/pxmx/shell mints a session; the agent spawns a PTY bash on the host
// and the browser drives it over /ws/console-shell/{id}. Gated hub-side (opt-in
// toggle + Global/Tenant admin + audit). xterm is loaded via the shared
// _consoleLoadXterm() (same CDN import the serial console uses).
let _csVmShell = null;
async function csRenderVmServerTerminal() {
    csSetToolbar('');
    const h = csVmSelectedHost();
    if (!h) { csSet(csEmpty('No host selected.')); return; }
    const agentId = h.agent_id || '';
    const hostLabel = h.hostname || csVmHostId(h) || 'pxmx host';
    csSet(`<div>${csVmHostBanner()}
      <div class="hpe-card rounded-lg overflow-hidden shadow-sm" style="background:#1e1e1e">
        <div class="px-4 py-2 flex justify-between items-center bg-[#2d2d2d] text-slate-200">
          <div class="text-sm font-mono">⌨️ ${csEscape(hostLabel)} — root shell ${helpIcon('cs', null, 'Simulations help')}</div>
          <button onclick="csVmShellReconnect()" class="text-xs px-2 py-1 rounded-full bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand font-bold">↻ Reconnect</button>
        </div>
        <div id="cs-vm-term-body" style="height:60vh" class="p-1"></div>
        <div id="cs-vm-term-status" class="px-4 py-1 text-xs text-slate-400 bg-[#2d2d2d] font-mono">Connecting…</div>
      </div></div>`);
    window.__csVmShellCtx = { agentId };
    await csVmShellConnect(agentId);
}

async function csVmShellConnect(agentId) {
    csVmShellClose();
    const statusEl = document.getElementById('cs-vm-term-status');
    const body = document.getElementById('cs-vm-term-body');
    if (!body) return;
    const setStatus = (t) => { if (statusEl) statusEl.textContent = t; };
    const mod = (typeof _consoleLoadXterm === 'function') ? await _consoleLoadXterm() : null;
    if (!mod || !mod.Terminal) { setStatus('Failed to load terminal (CDN unreachable).'); return; }
    let session;
    try {
        const res = await fetch('/api/pxmx/shell', {
            method: 'POST', credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ agent_id: agentId }),
        });
        session = await res.json().catch(() => ({}));
        if (!res.ok) { setStatus(session.detail || 'Failed to open shell'); return; }
    } catch (e) { setStatus('Failed to open shell: ' + (e.message || e)); return; }
    const term = new mod.Terminal({ cursorBlink: true, fontSize: 13, scrollback: 5000,
                                    theme: { background: '#1e1e1e' } });
    term.open(body); term.focus();
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(`${proto}://${location.host}/ws/console-shell/${session.session_id}?token=${encodeURIComponent(session.ws_token)}`);
    ws.binaryType = 'arraybuffer';
    const sendResize = () => { if (ws.readyState === 1) { try { ws.send(JSON.stringify({ resize: { rows: term.rows, cols: term.cols } })); } catch (e) {} } };
    ws.onopen = () => { setStatus('Connected — root shell'); sendResize(); };
    ws.onmessage = (ev) => { if (typeof ev.data === 'string') term.write(ev.data); else term.write(new Uint8Array(ev.data)); };
    ws.onclose = (ev) => { setStatus('Disconnected' + (ev.reason ? ': ' + ev.reason : '') + ' — click Reconnect'); try { term.write('\r\n\x1b[33m[disconnected]\x1b[0m\r\n'); } catch (e) {} };
    term.onData(d => { if (ws.readyState === 1) ws.send(d); });
    if (term.onResize) term.onResize(() => sendResize());
    _csVmShell = { term, ws };
}

function csVmShellClose() {
    if (_csVmShell) {
        try { _csVmShell.ws.close(); } catch (e) {}
        try { _csVmShell.term.dispose(); } catch (e) {}
        _csVmShell = null;
    }
}
function csVmShellReconnect() { csVmShellConnect((window.__csVmShellCtx || {}).agentId); }

// ── USB (certified / uncertified + certify-ignore) ───────────────────────────
// The cs-spoke relay payload carries each dongle as {vidpid:"vid:pid", name|product,
// type, bus_path, vmid, prov_status, missing_since} — NOT pre-split vid/pid and
// NOT with active_vms/missing booleans. The source webui-hub frontend derives
// those client-side; we mirror that here so the tables render correctly.
// Curated VID:PID → product name (common USB Wi-Fi sim dongles) + VID → vendor
// fallback, so the USB table shows a friendly name when live telemetry omits one.
const _CS_USB_PRODUCTS = { '0bda:8812':'Realtek RTL8812AU (AC1200)','0bda:b812':'Realtek RTL88x2BU','0bda:c811':'Realtek RTL8811CU','0bda:8178':'Realtek RTL8192CU','0bda:818b':'Realtek RTL8192EU','0bda:f179':'Realtek RTL8188FTV','0e8d:7612':'MediaTek MT7612U','0e8d:7610':'MediaTek MT7610U','0e8d:7961':'MediaTek MT7921U','148f:5370':'Ralink RT5370','148f:3070':'Ralink RT3070','148f:7601':'MT7601U','0cf3:9271':'Atheros AR9271','2357:0120':'TP-Link TL-WN722N v2/v3','2357:010c':'TP-Link Archer T2U' };
const _CS_USB_VENDORS = { '0bda':'Realtek','0e8d':'MediaTek','148f':'Ralink','0cf3':'Qualcomm Atheros','2357':'TP-Link','0846':'NETGEAR','7392':'Edimax','2001':'D-Link','050d':'Belkin','13b1':'Linksys','8087':'Intel','0781':'SanDisk','1a86':'QinHeng','05e3':'Genesys Logic','2109':'VIA Labs','046d':'Logitech' };
function csUsbDeviceName(vidpid) {
    if (!vidpid) return '';
    const key = String(vidpid).toLowerCase();
    if (_CS_USB_PRODUCTS[key]) return _CS_USB_PRODUCTS[key];
    const vid = key.split(':')[0];
    return _CS_USB_VENDORS[vid] ? `${_CS_USB_VENDORS[vid]} device` : '';
}

async function csRenderVmServerUsb() {
    csSetToolbar('');
    let hosts;
    try { hosts = await csVmLoad(); } catch (e) { console.error('csRenderVmServerUsb: vm load failed', e); csSet(csErrorBox('Could not load USB', e)); return; }
    // Tenant-level ignored vid:pids (from this tenant's hub_config). The live
    // device tables below DROP ignored devices, so without listing them here a
    // tenant admin would have no way to UN-ignore one (that action otherwise
    // lives only on the superadmin Setup → Simulations USB page). Un-ignore is
    // the tenant-scoped POST /{tenant}/usb-vidpids action=remove (csUsbVidpid).
    let tenantIgnored = [];
    try {
        const _hc = await csFetch('/tenant/' + csTenant() + '/hub-config');
        let _raw = ((_hc && _hc.hub_config) || {}).usb_ignored_vidpids;
        if (typeof _raw === 'string' && _raw.trim()) { try { _raw = JSON.parse(_raw); } catch (_) { _raw = _raw.split(/[,\s]+/); } }
        tenantIgnored = (Array.isArray(_raw) ? _raw : []).map(x => String(x || '').trim().toLowerCase()).filter(Boolean);
    } catch (_) { /* non-fatal — just omit the ignored section */ }
    // Single-host view, same treatment as Details: the Host dropdown REPLACES
    // the selection rather than accumulating one. Scope to the host the banner
    // actually names -- csVmSelectedHosts() returns ALL hosts when the selection
    // is empty (the initial state), which would have shown four hosts' devices
    // under a picker reading "svr-01".
    const h = csVmSelectedHost();   // banner + single-host affordances
    const scopeHosts = h ? [h] : [];
    if (!scopeHosts.length) { csSet(csEmpty('No host selected.')); return; }
    // Aggregate USB across ALL selected hosts — the Host dropdown is multi-select,
    // and each host's proxmox block carries its OWN present_usb / unknown_usb /
    // usb_state / quarantine. Previously only the FIRST selected host's px was
    // read, so a multi-select still showed just one host. Tag each device with
    // its host so a device's origin is preserved through grouping.
    const present = [], unknown = [], usbState = [], quarantine = [];
    scopeHosts.forEach(hh => {
        const hpx = hh.proxmox || {};
        const hn = hh.spoke_name || hh.spoke_hostname || hh.spoke_id || '';
        (hpx.present_usb || []).forEach(u => present.push(Object.assign({ _host: hn }, u)));
        (hpx.unknown_usb || []).forEach(u => unknown.push(Object.assign({ _host: hn }, u)));
        (hpx.usb_state || []).forEach(e => usbState.push(e));
        (hpx.quarantine || []).forEach(q => quarantine.push(q));
    });
    // Index assigned-dongle state by bus_path (then vidpid) to derive active_vms
    // and missing status for each certified dongle.
    const stateByBus = {}, stateByVp = {};
    usbState.forEach(e => {
        if (!e || typeof e !== 'object') return;
        if (e.bus_path) stateByBus[e.bus_path] = e;
        if (e.vidpid) stateByVp[e.vidpid] = e;
    });
    const splitVp = u => {
        if (u.vid != null && u.pid != null) return [String(u.vid), String(u.pid)];
        const vp = String(u.vidpid || '');
        const i = vp.indexOf(':');
        return i > 0 ? [vp.slice(0, i), vp.slice(i + 1)] : [vp, ''];
    };
    const activeVms = u => {
        const e = (u.bus_path && stateByBus[u.bus_path]) || (u.vidpid && stateByVp[u.vidpid]) || {};
        const v = e.vmid;
        return (v != null && v !== '') ? [String(v)] : [];
    };
    const isMissing = u => {
        const e = (u.bus_path && stateByBus[u.bus_path]) || (u.vidpid && stateByVp[u.vidpid]) || {};
        return e.prov_status === 'missing' || e.missing_since != null;
    };
    // Approval-scope badge: the hub tags each certified device with
    // approval_scope (global / local / global+local) so the tenant can see how a
    // dongle was approved.
    const scopeBadge = s => {
        if (s === 'global+local') return '<span class="bg-green-100 text-green-700 px-1.5 py-0.5 rounded text-xs font-bold mr-1">Global</span><span class="bg-blue-100 text-blue-700 px-1.5 py-0.5 rounded text-xs font-bold">Local</span>';
        if (s === 'global') return '<span class="bg-green-100 text-green-700 px-1.5 py-0.5 rounded text-xs font-bold">Global</span>';
        if (s === 'local') return '<span class="bg-blue-100 text-blue-700 px-1.5 py-0.5 rounded text-xs font-bold">Local</span>';
        return '<span class="bg-slate-100 text-slate-500 px-1.5 py-0.5 rounded text-xs font-bold">Certified</span>';
    };
    const sc = u => u.approval_scope || '';
    const g = present.filter(u => sc(u) === 'global').length;
    const l = present.filter(u => sc(u) === 'local').length;
    const b = present.filter(u => sc(u) === 'global+local').length;
    const total = present.length + unknown.length;
    // Fleet-wide total across every host on this cs server (the per-host
    // `total` above is just the selected host). csUsbCount sums present+unknown
    // per host; usb_state is deliberately excluded (assigned-only subset).
    const fleetTotal = (hosts || []).reduce((n, hh) => n + csUsbCount(hh), 0);
    // Summary pills kept in alphabetical order by label.
    const summary = `<div class="mb-3 text-xs text-slate-500 flex flex-wrap items-center gap-x-4 gap-y-1">
      <span><b class="text-sm text-slate-700">${present.length}</b> certified</span>
      ${g ? `<span><b class="text-sm text-slate-700">${g}</b> global</span>` : ''}
      ${b ? `<span><b class="text-sm text-slate-700">${b}</b> global+local</span>` : ''}
      ${l ? `<span><b class="text-sm text-slate-700">${l}</b> local</span>` : ''}
      <span><b class="text-sm text-slate-700">${total}</b> on ${scopeHosts.length === 1 ? 'this host' : scopeHosts.length + ' selected hosts'}</span>
      <span><b class="text-sm text-slate-700">${fleetTotal}</b> total on cs server</span>
      <span><b class="text-sm text-slate-700">${unknown.length}</b> uncertified</span>
    </div>`;
    // Quarantined dongles (dmesg kernel USB errors — the only quarantine path).
    // One red badge per bus: bus-id + reason + live countdown to the 1h
    // auto-recovery. Surfaced here (the dongle-management surface) so an admin
    // sees WHY a dongle is sidelined and that it self-clears.
    const qt = quarantine.filter(q => q && q.bus_path);
    // Card-level correlation across EVERY sidelined dongle on this host --
    // quarantined, excluded, and mid-recovery. Grouping only the quarantine
    // list would miss a card whose ports are spread across the three states,
    // which is exactly how a failing card looks while it is still degrading.
    const _sidelined = qt
        .concat((scopeHosts[0] && (scopeHosts[0].proxmox || {}).excluded) || [])
        .concat(usbState.filter(e => e && e.recovery && e.bus_path));
    const _cardBanner = csCardSuspicionBanner(
        _sidelined, ((scopeHosts[0] && (scopeHosts[0].proxmox || {}).usb_diagnostics) || {}).controllers);
    const qtBox = qt.length ? `<div class="mb-4 border border-red-200 bg-red-50 rounded-lg p-3">
      ${_cardBanner}
      <p class="text-xs font-bold text-red-700 mb-2">Quarantined dongles (${qt.length}) — sidelined by kernel USB errors</p>
      <div class="flex flex-wrap gap-2">${qt.map(csQtBadge).join('')}</div>
      <p class="text-xs text-red-600/80 mt-2">Each auto-recovers after 1h and gets retried; re-quarantines if the kernel errors persist. A failed clone never quarantines a dongle.</p>
    </div>` : '';
    // Recovering dongles: an assigned dongle the agent is actively trying to
    // restore (usb_state[].recovery, set while it climbs the recovery ladder)
    // BEFORE it would quarantine — this is the "why is this VM recloning + which
    // dongle is bad" surface. guest_blind = attached host-side but the guest
    // can't see it; detached = passthrough keeps dropping (reclone strikes).
    const recovering = usbState.filter(e => e && e.recovery);
    const recBox = recovering.length ? `<div class="mb-4 border border-amber-200 bg-amber-50 rounded-lg p-3">
      <p class="text-xs font-bold text-amber-700 mb-2">Recovering dongles (${recovering.length}) — trying to restore before quarantine</p>
      <div class="flex flex-wrap gap-2">${recovering.map(csRecoveryBadge).join('')}</div>
      <p class="text-xs text-amber-600/80 mt-2">A dongle whose guest can't see it, or whose passthrough keeps dropping, climbs a recovery ladder (USB reset → reattach → reboot → reclone → quarantine). This shows WHY a VM is recloning and WHICH dongle is at fault; if every stage fails it lands in Quarantine above.</p>
    </div>` : '';
    // Type options for the per-row dropdown. A certified dongle that hasn't
    // been classified yet shows a "—" placeholder (selected) so the operator
    // must pick wired/wireless to assign it; picking it re-certifies (the
    // backend updates type on re-certify). Non-standard stored types are kept.
    const typeOpts = cur => {
        const std = ['wireless', 'wired'];
        let opts = '';
        if (!cur) opts += '<option value="" selected>—</option>';
        if (cur && !std.includes(cur)) opts += `<option value="${csEscape(cur)}" selected>${csEscape(cur)}</option>`;
        for (const t of std) opts += `<option value="${t}"${cur === t ? ' selected' : ''}>${t}</option>`;
        return opts;
    };
    // Group physical dongles by vid:pid — one row per device MODEL with a Count
    // of how many physical instances exist (10 dongles of obda:c811 → one row,
    // count 10), not a row per dongle. Type/Approved are per-vid:pid (assigned
    // at certify time, shared by every instance of that vid:pid); Active-VMs and
    // Status are merged across the instances of that vid:pid. The summary totals
    // above stay physical (present.length/unknown.length) so "10 of one type"
    // still counts as 10 dongles.
    const groupByVp = arr => {
        const m = new Map();
        for (const u of (arr || [])) {
            const [vid, pid] = splitVp(u);
            const key = `${vid}:${pid}`;
            let g = m.get(key);
            if (!g) {
                g = { vid, pid, vidpid: key, items: [], name: '', type: u.type || '', scope: '' };
                m.set(key, g);
            }
            g.items.push(u);
            const nm = u.description || u.name || u.product || csUsbDeviceName(key) || u.vidpid || '';
            if (nm && (g.name === '' || g.name === '—')) g.name = nm;
            const ssc = sc(u);
            if (ssc && !g.scope) g.scope = ssc;
            if (!g.type && u.type) g.type = u.type;
        }
        return [...m.values()];
    };
    const certGroups = groupByVp(present);
    const unGroups = groupByVp(unknown);
    const certRows = certGroups.map(g => {
        const vms = [...new Set(g.items.flatMap(activeVms))].filter(Boolean);
        const anyMissing = g.items.some(isMissing);
        return `<tr>
      <td class="px-3 py-2 text-sm">${csEscape(g.name || '—')}</td>
      <td class="px-3 py-2 font-mono text-xs">${csEscape(g.vid)}:${csEscape(g.pid)}</td>
      <td class="px-3 py-2"><select onchange="csUsbVidpid(${csJsArg(g.vid)},${csJsArg(g.pid)},'certify', this.value)" class="text-xs border border-slate-200 rounded px-1 py-0.5 bg-white">${typeOpts(g.type)}</select></td>
      <td class="px-3 py-2">${scopeBadge(g.scope)}</td>
      <td class="px-3 py-2 text-center text-sm font-bold text-slate-700">${g.items.length}</td>
      <td class="px-3 py-2 text-slate-500">${csEscape(vms.join(', ') || '—')}</td>
      <td class="px-3 py-2">${csStatusBadge(anyMissing ? 'warning' : 'ok')}</td>
    </tr>`;
    }).join('');
    const unRows = unGroups.map(g => { return `<tr>
      <td class="px-3 py-2 text-sm">${csEscape(g.name || '—')}</td>
      <td class="px-3 py-2 font-mono text-xs">${csEscape(g.vid)}:${csEscape(g.pid)}</td>
      <td class="px-3 py-2 text-center text-sm font-bold text-slate-700">${g.items.length}</td>
      <td class="px-3 py-2"><div class="flex gap-1 items-center">
        <select class="cs-usb-row-type text-xs border border-slate-200 rounded px-1 py-0.5 bg-white"><option value="">—</option><option value="wireless">wireless</option><option value="wired">wired</option></select>
        <button onclick="csUsbCertifyRow(this, ${csJsArg(g.vid)},${csJsArg(g.pid)})" class="bg-green-100 text-green-700 px-2 py-0.5 rounded-full text-xs font-bold">Certify</button>
        <button onclick="csUsbVidpid(${csJsArg(g.vid)},${csJsArg(g.pid)},'ignore')" class="bg-slate-200 text-slate-600 px-2 py-0.5 rounded-full text-xs font-bold">Ignore</button>
      </div></td>
    </tr>`; }).join('');
    // Ignored (this tenant) — un-ignore restores the adapter to service. Uses the
    // tenant-scoped remove action (no superadmin needed). Name via csUsbDeviceName.
    const ignRows = tenantIgnored.map(vp => {
        const _i = vp.indexOf(':');
        const vid = _i > 0 ? vp.slice(0, _i) : vp;
        const pid = _i > 0 ? vp.slice(_i + 1) : '';
        const nm = (typeof csUsbDeviceName === 'function' ? csUsbDeviceName(vp) : '') || '';
        return `<tr>
      <td class="px-3 py-2 text-sm">${csEscape(nm || '—')}</td>
      <td class="px-3 py-2 font-mono text-xs">${csEscape(vid)}:${csEscape(pid)}</td>
      <td class="px-3 py-2"><button onclick="csUsbVidpid(${csJsArg(vid)},${csJsArg(pid)},'remove')" class="bg-slate-200 text-slate-600 hover:bg-green-100 hover:text-green-700 px-2 py-0.5 rounded-full text-xs font-bold">Un-ignore</button></td>
    </tr>`;
    }).join('');
    // Diagnostic: when no dongles are present, show where the cs spoke put
    // USB data (admin-only sidecar from the hub) so a missing count can be
    // diagnosed without leaving the page.
    const dbg = window._csUsbDebug;
    const showDbg = (present.length + unknown.length === 0) && dbg && dbg.length;
    const dbgBox = showDbg ? `<details class="mb-3 border border-amber-200 bg-amber-50 rounded p-3">
      <summary class="text-xs font-bold text-amber-700 cursor-pointer">No USB dongles received — raw telemetry structure (admin)</summary>
      <pre class="text-xs text-slate-600 mt-2 whitespace-pre-wrap">${csEscape(JSON.stringify(dbg, null, 2))}</pre>
      <p class="text-xs text-amber-700 mt-2">If <code>proxmox.usb</code>/<code>top.usb</code> show no <code>present_usb</code>/<code>usb_devices</code>, the cs spoke isn't aggregating USB into its telemetry. If they appear under <code>top.usb</code> but not <code>proxmox.usb</code>, it's a hub shape-mapping gap.</p>
    </details>` : '';
    // Start the live countdown ticker so the QT badges' "clears in" timer ticks
    // between telemetry pulses (idempotent — one interval for the whole page).
    csStartShedTicker();
    // Two release actions (the USB page is the dongle-management surface). Both
    // ALSO force-unbind driver-bound dongles from the host driver (no reboot); they
    // differ only in which state store they clear, so the operator can keep one.
    // Raw values: csJsArg escapes them for the handler attribute.
    const _usbSid = String((h && h.spoke_id) || '');
    const _usbHost = String((h && (h.hostname || h.spoke_hostname || h.spoke_id)) || '');
    const _btnCls = 'text-xs font-bold px-3 py-1.5 rounded-full border border-amber-300 bg-amber-50 text-amber-700 hover:bg-amber-100 whitespace-nowrap';
    const _clearQtBtn = `<button onclick="csClearUsbQuarantine(${csJsArg(_usbSid)},${csJsArg(_usbHost)})" title="Clear the dmesg quarantine list (incl. the 5-strike permanent flag) + force-release driver-bound dongles on this host. Leaves the exclusion list intact." class="${_btnCls}">Clear Quarantine</button>`;
    const _clearExclBtn = `<button onclick="csClearUsbExclusions(${csJsArg(_usbSid)},${csJsArg(_usbHost)})" title="Clear the destroy-fail bus exclusions (repeated spin-up/down trips these) + force-release driver-bound dongles on this host. Leaves the quarantine list intact." class="${_btnCls}">Clear Exclusion List</button>`;
    csSet(`<div>${csVmHostBanner({ single: true })}
      ${dbgBox}
      <div class="flex items-center justify-between gap-3 mb-4">
        <p class="text-xs text-slate-500 min-w-0">Release sidelined dongles. Both actions also force-unbind a driver-bound dongle from the host (no reboot); they differ only in which state store they clear.</p>
        <div class="flex items-center gap-2">${_clearQtBtn}${_clearExclBtn}</div>
      </div>
      ${summary}
      ${recBox}
      ${qtBox}
      <p class="text-xs font-bold text-slate-500 mb-2">Certified USB (${certGroups.length} type${certGroups.length === 1 ? '' : 's'} · ${present.length} dongle${present.length === 1 ? '' : 's'})</p>
      ${csTable(['Device', 'VID:PID', 'Type', 'Approved', 'Count', 'Active VMs', 'Status'], certRows)}
      <p class="text-xs font-bold text-slate-500 mt-5 mb-2">Uncertified / Unknown (${unGroups.length} type${unGroups.length === 1 ? '' : 's'} · ${unknown.length} dongle${unknown.length === 1 ? '' : 's'}) — pick a type, then Certify</p>
      ${csTable(['Device', 'VID:PID', 'Count', 'Type & Actions'], unRows)}
      ${tenantIgnored.length ? `<p class="text-xs font-bold text-slate-500 mt-5 mb-2">Ignored (this tenant) (${tenantIgnored.length}) — un-ignore to bring an adapter back into service</p>${csTable(['Device', 'VID:PID', 'Action'], ignRows)}` : ''}
    </div>`);
}

window.csUsbVidpid = async function (vid, pid, action, type) {
    try {
        const body = { vid, pid, action };
        if (action === 'certify') {
            // Require an explicit wired/wireless (or storage/other) type — the
            // per-row dropdown's empty "—" must not certify a typeless dongle.
            // The backend updates type on re-certify, so changing a certified
            // dongle's dropdown just re-certifies with the new type.
            const t = String(type || '').trim().toLowerCase();
            if (t !== 'wireless' && t !== 'wired' && t !== 'storage' && t !== 'other') {
                if (typeof showToast === 'function') showToast('Select a type (wired or wireless) before certifying.', 'info');
                return;
            }
            body.type = t;
        }
        await csFetch(`/${csTenant()}/usb-vidpids?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify(body) });
        csVmFlash(action + ' queued for ' + vid + ':' + pid);
        setTimeout(() => loadCSData('VM Server', currentSubChild, true), 800);
    } catch (e) { console.error('csUsbVidpid: usb action failed', e); if (typeof showToast === 'function') showToast('USB action failed: ' + (e.message || e), 'error'); }
};

// Per-row Certify from the Uncertified table: reads the row's type <select>
// (empty "—" → block with an alert) and forwards to csUsbVidpid.
window.csUsbCertifyRow = async function (btn, vid, pid) {
    const cell = btn.closest('td');
    const sel = cell && cell.querySelector('.cs-usb-row-type');
    const type = sel ? sel.value : '';
    if (!type) { if (typeof showToast === 'function') showToast('Select a type (wired or wireless) before certifying.', 'info'); return; }
    await csUsbVidpid(vid, pid, 'certify', type);
};

// ── IoT (T3) — faithful "coming soon" placeholder ─────────────────────────────
function csRenderVmServerIot() {
    csSetToolbar('');
    const h = csVmSelectedHost() || (csVmHosts.length ? csVmHosts[0] : null);
    const px = (h && h.proxmox) || {};
    const t3 = px.t3_pci_devices || [];
    csSet(`<div>${csVmHostBanner({ single: true })}
      <p class="text-xs font-bold text-slate-500 mb-2">IoT / T3 PCI Devices (${t3.length})</p>
      ${t3.length ? csTable(['Device', 'Address', 'Driver'], t3.map(d => `<tr>
        <td class="px-3 py-2 text-sm">${csEscape(d.name || d.device || '—')}</td>
        <td class="px-3 py-2 font-mono text-xs">${csEscape(d.address || '—')}</td>
        <td class="px-3 py-2 text-slate-500">${csEscape(d.driver || '—')}</td></tr>`).join(''))
      : csEmpty('No IoT/T3 PCI devices reported.', 'IoT provisioning surfaces here once the spoke relays T3 device state.')}
    </div>`);
}

// ── PCI — allow-listed T1/T3 PCI vid:pids (counts) + present devices ──────────
async function csRenderVmServerPci() {
    csSetToolbar('');
    // Allow-listed T1/T3 PCI vid:pids come from this tenant's hub_config (the same
    // t1_pci_vidpids / t3_pci_vidpids the agent classifies + provisions against).
    let t1 = [], t3 = [];
    try {
        const _hc = await csFetch('/tenant/' + csTenant() + '/hub-config');
        const hc = (_hc && _hc.hub_config) || {};
        const _parse = (r) => {
            if (typeof r === 'string' && r.trim()) { try { r = JSON.parse(r); } catch (_) { r = r.split(/[,\s]+/); } }
            return (Array.isArray(r) ? r : []).map(x => String(x || '').trim().toLowerCase()).filter(Boolean);
        };
        t1 = _parse(hc.t1_pci_vidpids); t3 = _parse(hc.t3_pci_vidpids);
    } catch (e) { console.error('csRenderVmServerPci: hub-config load failed', e); }
    // Present T1/T3 PCI devices on the selected host (if the spoke relays them).
    const h = csVmSelectedHost() || (csVmHosts.length ? csVmHosts[0] : null);
    const px = (h && h.proxmox) || {};
    const t1Present = px.t1_pci_devices || [];
    const t3Present = px.t3_pci_devices || [];
    const _chips = (arr) => arr.length
        ? '<div class="flex flex-wrap gap-1.5 mt-1">' + arr.map(v => `<span class="font-mono text-xs px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-700">${csEscape(v)}</span>`).join('') + '</div>'
        : '<div class="text-xs text-slate-500 mt-1">none allow-listed</div>';
    const _devTable = (arr, label) => arr.length
        ? csTable(['Device', 'Address', 'Driver'], arr.map(d => `<tr>
            <td class="px-3 py-2 text-sm">${csEscape(d.name || d.device || '—')}</td>
            <td class="px-3 py-2 font-mono text-xs">${csEscape(d.address || '—')}</td>
            <td class="px-3 py-2 text-slate-500">${csEscape(d.driver || '—')}</td></tr>`).join(''))
        : csEmpty('No present ' + label + ' PCI devices reported.', 'Present PCI devices surface once the spoke relays them.');
    csSet(`<div>${csVmHostBanner({ single: true })}
      <div class="grid grid-cols-2 gap-3 mb-4">
        ${csStat('T1 allow-listed', t1.length)}${csStat('T3 allow-listed', t3.length)}
      </div>
      <p class="text-xs font-bold text-slate-500 mb-1">T1 PCI VID:PIDs — allow-list (${t1.length})</p>
      ${_chips(t1)}
      <p class="text-xs font-bold text-slate-500 mt-4 mb-1">T3 PCI VID:PIDs — allow-list (${t3.length})</p>
      ${_chips(t3)}
      <p class="text-xs font-bold text-slate-500 mt-5 mb-2">Present T1 PCI devices (${t1Present.length})</p>
      ${_devTable(t1Present, 'T1')}
      <p class="text-xs font-bold text-slate-500 mt-4 mb-2">Present T3 PCI devices (${t3Present.length})</p>
      ${_devTable(t3Present, 'T3')}
    </div>`);
}

const _csRemoteUsbBoundRoots = new WeakSet();

// Keep async USB loads from rendering over a different page or tenant.
function csRemoteUsbIsCurrent(tenant) {
    return typeof currentView !== 'undefined' && currentView === 'cs'
        && typeof currentSubView !== 'undefined' && currentSubView === 'VM Server'
        && typeof currentSubChild !== 'undefined' && currentSubChild === 'Remote USB'
        && csTenantRaw() === tenant;
}

// Turn structured rollback outcomes into a useful notification.
function csRemoteUsbErrorMessage(detail, fallback) {
    if (typeof detail === 'string') return detail;
    if (detail && typeof detail === 'object') {
        const status = String(detail.status || 'failed').replace(/_/g, ' ');
        const failures = [
            ...Object.values(detail.delivery || {}),
            ...Object.values(detail.compensation || {}),
        ].filter(item => item && item.status === 'failed')
            .map(item => item.message).filter(Boolean);
        return `Remote USB update ${status}${failures.length ? `: ${failures.join('; ')}` : ''}`;
    }
    return fallback;
}

// Fetch the hub route and surface its structured errors to the operator.
async function csRemoteUsbRequest(url, options = {}) {
    const response = await setupFetch(url, options);
    const text = await response.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; }
    catch {
        if (response.ok) throw new Error('Remote USB response was not valid JSON');
    }
    if (!response.ok) {
        const fallback = (data && data.message) || `${response.status} ${response.statusText}`;
        throw new Error(csRemoteUsbErrorMessage(data && data.detail, fallback));
    }
    return data;
}

// Render current exporter/importer relationships without exposing raw agent ids.
function csRemoteUsbPairs(agents) {
    const byId = new Map(agents.map(agent => [agent.agent_id, agent]));
    const seen = new Set();
    const pairs = [];
    for (const exporter of agents) {
        const remote = exporter.remote_usb || {};
        for (const importer of remote.paired_importers || []) {
            const key = exporter.agent_id + ':' + importer.agent_id;
            if (seen.has(key)) continue;
            seen.add(key);
            const importerAgent = byId.get(importer.agent_id);
            const exporterStatus = remote.runtime_status || 'not reported';
            const importerStatus = importerAgent
                ? importerAgent.remote_usb?.runtime_status || 'not reported' : 'unavailable';
            const status = `${exporterStatus} / ${importerStatus}`;
            const exporterName = `${exporter.name}${exporter.offline ? ' (offline)' : ''}`;
            const importerName = `${importerAgent?.name || 'Agent unavailable'}${importerAgent?.offline ? ' (offline)' : ''}`;
            const exporterMsg = remote?.runtime_message;
            const importerMsg = importerAgent?.remote_usb?.runtime_message;
            const diagnostics = [
                typeof exporterMsg === 'string' && exporterMsg ? `<div class="mt-1 text-slate-600">Exporter: ${csEscape(exporterMsg)}</div>` : '',
                typeof importerMsg === 'string' && importerMsg ? `<div class="mt-1 text-slate-600">Importer: ${csEscape(importerMsg)}</div>` : '',
            ].join('');
            pairs.push(`<tr>
              <td class="px-3 py-2">${csEscape(exporterName)}</td>
              <td class="px-3 py-2">${csEscape(importerName)}</td>
              <td class="px-3 py-2 font-mono text-xs">${csEscape(remote.exporter_address || '—')}</td>
              <td class="px-3 py-2 font-mono text-xs">${csEscape(importer.address || '—')}</td>
              <td class="px-3 py-2 text-xs">${csEscape(status)}${diagnostics}</td>
              <td class="px-3 py-2 text-right"><button type="button" class="hpe-btn hpe-btn-secondary text-xs"
                data-remote-usb-action="unpair" data-exporter-id="${csEscape(exporter.agent_id)}"
                data-importer-id="${csEscape(importer.agent_id)}">Unpair</button></td>
            </tr>`);
        }
    }
    return pairs.length ? `<div class="overflow-x-auto"><table class="w-full text-sm">
      <thead><tr class="text-left text-xs text-slate-500"><th class="px-3 py-2">Exporter</th>
      <th class="px-3 py-2">Client-Sim importer</th><th class="px-3 py-2">Exporter address</th>
      <th class="px-3 py-2">Importer address</th><th class="px-3 py-2">USB/IP status</th><th></th></tr></thead>
      <tbody>${pairs.join('')}</tbody></table></div>`
        : csEmpty('No Remote USB pairs configured.', 'Pair a certified USB exporter with a Client-Sim host.');
}

// Bind one delegated handler to the persistent Simulations content root.
function csRemoteUsbBind(root) {
    if (!root || _csRemoteUsbBoundRoots.has(root)) return;
    _csRemoteUsbBoundRoots.add(root);
    root.addEventListener('click', async event => {
        const button = event.target.closest('[data-remote-usb-action]');
        if (!button || !root.contains(button)) return;
        const action = button.getAttribute('data-remote-usb-action');
        const body = { tenant_id: csTenantRaw() };
        if (action === 'pair') {
            body.exporter_agent_id = csEl('cs-remote-usb-exporter')?.value || '';
            body.importer_agent_id = csEl('cs-remote-usb-importer')?.value || '';
            body.exporter_address = csEl('cs-remote-usb-exporter-address')?.value || '';
            body.importer_address = csEl('cs-remote-usb-importer-address')?.value || '';
            if (!body.exporter_agent_id || !body.importer_agent_id
                    || !body.exporter_address.trim() || !body.importer_address.trim()) {
                showToast('Select both hosts and enter their private IPv4 addresses.', 'error');
                return;
            }
        } else if (action === 'unpair') {
            body.exporter_agent_id = button.getAttribute('data-exporter-id') || '';
            body.importer_agent_id = button.getAttribute('data-importer-id') || '';
        } else return;

        button.disabled = true;
        try {
            const result = await csRemoteUsbRequest(`/api/pxmx/remote-usb/${action}`, {
                method: 'POST', body: JSON.stringify(body),
            });
            const delivery = result.delivery && typeof result.delivery === 'object'
                && !Array.isArray(result.delivery) ? Object.values(result.delivery) : [];
            const knownDeliveryStatuses = new Set([
                'acknowledged', 'queued', 'saved_for_reconnect', 'failed',
            ]);
            const incomplete = delivery.length !== 2
                || delivery.some(item => !item || !knownDeliveryStatuses.has(item.status));
            const failed = delivery.some(item => item?.status === 'failed');
            const pending = delivery.some(item => item?.status === 'queued'
                || item?.status === 'saved_for_reconnect');
            if (failed) showToast('Remote USB settings were saved, but delivery failed on at least one host.', 'error');
            else if (incomplete) showToast('Remote USB delivery status is incomplete; verify both hosts.', 'error');
            else if (pending) showToast('Remote USB settings were saved and queued for a host to reconnect.', 'info');
            else showToast(`Remote USB ${action === 'pair' ? 'pairing' : 'unpairing'} acknowledged by both host spokes.`, 'success');
            if (csRemoteUsbIsCurrent(body.tenant_id)) await csRenderVmServerVh();
        } catch (error) {
            showToast(error.message || 'Remote USB operation failed.', 'error');
        } finally {
            if (root.contains(button)) button.disabled = false;
        }
    });
}

// ── Remote USB — certified device pairing via Linux USB/IP ───────────────────
async function csRenderVmServerVh() {
    csSetToolbar('');
    const tenant = csTenantRaw();
    let data;
    try {
        data = await csRemoteUsbRequest(
            `/api/pxmx/remote-usb?tenant_id=${encodeURIComponent(tenant)}`);
    } catch (error) {
        if (csRemoteUsbIsCurrent(tenant)) {
            csSet(`<div>${csVmHostBanner()}${csErrorBox('Could not load Remote USB', error)}</div>`);
        }
        return;
    }
    if (!csRemoteUsbIsCurrent(tenant)) return;
    const agents = data.agents || [];
    const devices = data.certified_devices || [];
    const exporterOptions = agents.map(agent => `<option value="${csEscape(agent.agent_id)}"${agent.offline ? ' disabled' : ''}>${csEscape(agent.name)}${agent.hostname ? ` — ${csEscape(agent.hostname)}` : ''}${agent.offline ? ' — offline' : ''}</option>`).join('');
    const importerOptions = agents.map(agent => `<option value="${csEscape(agent.agent_id)}"${agent.client_simulation_enabled && !agent.offline ? '' : ' disabled'}>${csEscape(agent.name)}${agent.offline ? ' — offline' : agent.client_simulation_enabled ? '' : ' — Client-Sim disabled'}</option>`).join('');
    const certified = devices.length
        ? `<div class="flex flex-wrap gap-2">${devices.map(device => `<span class="px-2 py-1 rounded bg-slate-100 text-xs">
            ${csEscape(device.label || device.vidpid)} <span class="font-mono">${csEscape(device.vidpid)}</span></span>`).join('')}</div>`
        : csEmpty('No USB devices are certified for this tenant.', 'Certify a USB VID:PID in the Client-Sim USB approvals first.');
    csSet(`<div>${csVmHostBanner()}
      <div class="hpe-card rounded-lg p-5 shadow-sm mb-4">
        <h3 class="text-base font-bold mb-2">Remote USB</h3>
        <p class="text-sm text-amber-700 mb-4">USB/IP is unauthenticated and unencrypted. Use only a trusted private LAN or VPN; never expose TCP 3240 to the public internet. Confirm both addresses are directly reachable before pairing.</p>
        <p class="text-xs text-slate-500 mb-4">Existing Proxmox agents pull feature updates on their normal cycle (first check after 2 minutes, then every 10 minutes). USB/IP tools are installed by the agent when the feature is first enabled. Allow TCP 3240 only between the paired hosts in any Proxmox or network firewall.</p>
        <p class="text-xs font-bold text-slate-500 mb-2">Certified devices exported from the selected tenant</p>${certified}
      </div>
      <div class="hpe-card rounded-lg p-5 shadow-sm mb-4">
        <h3 class="text-base font-bold mb-3">Pair a USB exporter with a Client-Sim host</h3>
        <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
          <label class="text-sm">USB exporter
            <select id="cs-remote-usb-exporter" class="hpe-input w-full mt-1" required>
              <option value="">Select a Proxmox agent</option>${exporterOptions}</select>
          </label>
          <label class="text-sm">Exporter private IPv4 address
            <input id="cs-remote-usb-exporter-address" class="hpe-input w-full mt-1" placeholder="10.x.x.x, 172.16–31.x.x or 192.168.x.x" required>
          </label>
          <label class="text-sm">Client-Sim importer
            <select id="cs-remote-usb-importer" class="hpe-input w-full mt-1" required>
              <option value="">Select a CS-enabled Proxmox agent</option>${importerOptions}</select>
          </label>
          <label class="text-sm">Importer private IPv4 address
            <input id="cs-remote-usb-importer-address" class="hpe-input w-full mt-1" placeholder="10.x.x.x, 172.16–31.x.x or 192.168.x.x" required>
          </label>
        </div>
        <p class="text-xs text-slate-500 mt-3">The hub uses the entered addresses, not the observed WebSocket peer IP. Only platform-certified VID:PIDs are exported.</p>
        <div class="flex justify-end mt-4"><button type="button" class="hpe-btn hpe-btn-primary"
          data-remote-usb-action="pair">Pair devices</button></div>
      </div>
      <div class="hpe-card rounded-lg p-5 shadow-sm">
        <h3 class="text-base font-bold mb-3">Configured pairs</h3>
        ${csRemoteUsbPairs(agents)}
      </div>
    </div>`);
    csRemoteUsbBind(csEl('cs-content'));
}

// ── Command Queue ───────────────────────────────────────────────────────────
async function csRenderVmServerQueue(live) {
    csSetToolbar('');
    await csVmLoad().catch(() => {});   // populate csVmHosts for the host filter
    let cmds = [];
    try {
        // Default (live falsy) serves from the hub's cached CS_TELEMETRY
        // (instant). After a Send/Delete/Clear we pass live=true so the page
        // reflects the mutation immediately (the spoke just responded to the
        // action, so the round-trip is fast).
        const liveQs = live ? '&live=1' : '';
        const data = await csFetch(`/${csTenant()}/proxmx/commands?tenant_id=${csTenant()}${liveQs}`);
        cmds = (data && data.commands) || [];
    } catch (e) { console.error('csRenderVmServerQueue: command queue load failed', e); csSet(csErrorBox('Could not load command queue', e)); return; }
    // Filter the queue to the selected host(s); empty selection = all hosts.
    const _scope = csVmSelectedHosts();
    const _scopeHosts = new Set(_scope.map(h => h.hostname || h.spoke_hostname || h.spoke_id));
    const _filtered = csVmSelectedHostIds.length ? cmds.filter(c => _scopeHosts.has(c.target)) : cmds;
    // Newest on top: sort by created_at desc (fall back to age_secs asc when
    // created_at is absent — smaller age = newer). A mass-delete dump is far
    // easier to triage when the freshest commands (the ones still running /
    // just failed) sit at the top instead of scrolling past 30 stale rows.
    const shown = _filtered.slice().sort((a, b) => {
        const ca = Number(a.created_at || 0), cb = Number(b.created_at || 0);
        if (ca && cb) return cb - ca;
        const aa = Number(a.age_secs != null ? a.age_secs : 1e18);
        const ab = Number(b.age_secs != null ? b.age_secs : 1e18);
        return aa - ab;
    });
    const rows = shown.map(c => {
        // Second row: the command string (action + args JSON) so an operator
        // can see WHAT a queued command will do without cross-referencing the
        // Send form — e.g. `delete_vm {"vmid":90075}`. Collapsed under the row.
        const _argsStr = (() => { try { return c.args ? JSON.stringify(c.args) : ''; } catch (e) { return ''; } })();
        const _cmdStr = `${c.action || ''}${_argsStr ? ' ' + _argsStr : ''}`;
        return `<tr>
      <td class="px-3 py-2 font-mono text-xs">${csEscape(c.id ? c.id.slice(0,8) : '—')}</td>
      <td class="px-3 py-2 text-sm">${csEscape(c.action || '—')}</td>
      <td class="px-3 py-2 font-mono text-xs">${csEscape(c.target || '—')}</td>
      <td class="px-3 py-2">${csStatusBadge(c.status || 'pending')}</td>
      <td class="px-3 py-2 text-slate-500 text-xs">${csEscape(c.age_secs != null ? c.age_secs + 's' : '—')}</td>
      <td class="px-3 py-2 text-slate-500 text-xs">${csEscape(c.message || '—')}</td>
      <td class="px-3 py-2"><button data-cs-cmd-id="${csEscape(c.id || '')}" onclick="csCmdDelete(this)"
        class="bg-red-100 hover:bg-red-200 text-red-700 px-2 py-1 rounded-full text-xs font-bold">Delete</button></td>
    </tr><tr class="bg-slate-50/60">
      <td colspan="7" class="px-3 pb-2 pt-0 font-mono text-xs text-slate-500 break-all">${csEscape(_cmdStr || '—')}</td>
    </tr>`;
    }).join('');
    const sendForm = `<div class="hpe-card rounded-lg p-5 shadow-sm mb-4">
      <p class="text-xs font-bold text-slate-500 mb-2">Send Proxmox Command</p>
      <div class="flex flex-wrap gap-2 items-end text-sm">
        <div><label class="text-xs text-slate-500">Action</label>
          <select id="cs-cmd-action" class="border border-slate-200 rounded-md px-2 py-1">
            ${['start_vm','stop_vm','reboot_vm','snapshot_vm','reclone_vm','delete_vm','update_agent','unlock_template','proxmox_reclone_all'].map(a => `<option>${a}</option>`).join('')}
          </select></div>
        <div><label class="text-xs text-slate-500">Target (hostname)</label>
          <input id="cs-cmd-target" value="${csVmSelectedHostIds.length === 1 ? csEscape([..._scopeHosts][0] || '') : ''}" class="border border-slate-200 rounded-md px-2 py-1 w-40" placeholder="proxmox"/></div>
        <div><label class="text-xs text-slate-500">Args JSON</label>
          <input id="cs-cmd-args" class="border border-slate-200 rounded-md px-2 py-1 w-56" placeholder='{"vmid":90050}'/></div>
        <button onclick="csSendCommand()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-3 py-1.5 rounded-full text-xs font-bold">Send</button>
        <button onclick="csClearCommands()" class="bg-red-100 text-red-700 px-3 py-1.5 rounded-full text-xs font-bold">Clear Queue</button>
      </div></div>`;
    csSet(`<div>${csVmHostBanner()}${sendForm}
      <p class="text-xs font-bold text-slate-500 mb-2">Queue (${shown.length}${csVmSelectedHostIds.length ? ' of ' + cmds.length : ''})</p>
      ${csTable(['ID', 'Action', 'Target', 'Status', 'Age', 'Message', 'Actions'], rows)}
    </div>`);
}

window.csSendCommand = async function () {
    const action = csEl('cs-cmd-action') ? csEl('cs-cmd-action').value : '';
    const target = csEl('cs-cmd-target') ? csEl('cs-cmd-target').value.trim() : 'proxmox';
    let args = {};
    try { args = JSON.parse(csEl('cs-cmd-args').value || '{}'); } catch (e) { console.error('csSendCommand: args JSON parse failed, defaulting to {}', e); args = {}; }
    const type = action.startsWith('proxmox_') || action === 'unlock_template' || action === 'update_agent' ? action : null;
    try {
        await csFetch(`/${csTenant()}/proxmx/command?tenant_id=${csTenant()}`, { method: 'POST', body: JSON.stringify({ action, target, args, type }) });
        csRenderVmServerQueue(true);
    } catch (e) { console.error('csSendCommand: send failed', e); if (typeof showToast === 'function') showToast('Send failed: ' + (e.message || e), 'error'); }
};

window.csClearCommands = async function () {
    if (!confirm('Clear all pending/delivered commands?')) return;
    try {
        await csFetch(`/${csTenant()}/proxmx/commands?tenant_id=${csTenant()}`, { method: 'DELETE' });
        csRenderVmServerQueue(true);
    } catch (e) { console.error('csClearCommands: clear failed', e); if (typeof showToast === 'function') showToast('Clear failed: ' + (e.message || e), 'error'); }
};

// Two dongle-release actions. Both force-unbind driver-bound dongles from the
// host driver (agent side); they differ only in which state store they clear.
// Sent via the same command path as the maintenance ops.
// allSpokes: the USB quarantine / exclusion lists are PER-HOST state and each cs
// spoke owns its own host(s), so clearing them is only meaningful fleet-wide.
// Without the flag the hub enqueued to whichever spoke it happened to pick, which
// cleared ONE host and left the rest quarantined while the toast still read as a
// success.
async function _csUsbClearCmd(host, action, doneMsg, allSpokes) {
    const _toast = (msg, type) => { if (typeof showToast === 'function') showToast(msg, type); };
    try {
        const body = { action, target: host || 'proxmox', type: action, args: {} };
        if (allSpokes) body.all_spokes = true;
        const r = await csFetch(`/${csTenant()}/proxmx/command?tenant_id=${csTenant()}`, {
            method: 'POST', body: JSON.stringify(body) });
        if (!r) {
            _toast('Clear failed: no response received from server', 'error');
            return;
        }

        const bad = (r.errors || []).concat(r.refusals || []);
        // null means "the reply carried no fan-out count", which is NOT the same
        // as a reported 0. The per-command route (/proxmx/command) enqueues to a
        // SINGLE spoke and returns a queue result instead of a count, so the old
        // `|| 0` announced "Cleared 0 spoke(s)" on a command that had in fact
        // been accepted — the same regression csPushToast above documents.
        const nLive = (r.pushed_to_spokes != null) ? r.pushed_to_spokes : null;
        const queuedNames = Array.isArray(r.queued) ? r.queued : [];
        const isQueued = (r.queued_to_spokes > 0) || (r.queued === true) || (queuedNames.length > 0);
        // Likewise null = "queued, count unknown" (`r.queued === true`, one spoke).
        // Inventing the number 1 there reported a spoke count the server never sent.
        const nQ = (r.queued_to_spokes != null) ? r.queued_to_spokes
            : (queuedNames.length ? queuedNames.length : null);
        const qDetail = queuedNames.length ? `: ${queuedNames.join(', ')}` : '';

        const liveText = () => nLive === null
            ? ''
            : (r.spokes_total != null ? `${nLive}/${r.spokes_total}` : `${nLive}`);
        // Never leave an empty count slot in the sentence: with no reported count
        // the phrase drops the number rather than printing a blank or a zero.
        const clearedPhrase = () => liveText()
            ? `Cleared ${liveText()} spoke(s)`
            : 'Cleared on the reachable spoke(s)';
        const queuePart = !isQueued ? ''
            : (nQ === null ? `; queued for delivery on reconnect${qDetail}`
                : `; queued for ${nQ} unreachable spoke(s)${qDetail}`);

        if (bad.length > 0) {
            _toast(`${doneMsg}. ${clearedPhrase()}${queuePart} — failed: ${bad.join('; ')}`, 'error');
            return;
        }

        if (isQueued) {
            _toast(`${doneMsg}. ${clearedPhrase()}${queuePart} (applies when they reconnect)`, 'warning');
            return;
        }

        // Only a REPORTED zero means nothing was reachable. A missing count is
        // "no spoke data returned", which must not be announced as a failure.
        if (nLive === 0 && (r.spokes_total != null ? r.spokes_total > 0 : allSpokes)) {
            const denom = r.spokes_total != null ? `0/${r.spokes_total}` : '0';
            _toast(`${doneMsg}. No spokes were reachable (${denom} cleared).`, 'warning');
            return;
        }

        _toast(`${doneMsg}.${nLive !== null ? ` ${clearedPhrase()}.` : ''}`, 'success');
    } catch (e) {
        console.error(`_csUsbClearCmd: ${action} failed`, e);
        _toast(`Clear failed: ${e.message || e}`, 'error');
    }
}
// Purge the missing-dongle HISTORY (presence roster + boot baseline) on every
// spoke. For after a deliberate hardware change — dongles moved, ports rewired,
// a controller card pulled — where the recorded history describes a machine
// that no longer exists and would keep reporting phantom losses. Does NOT touch
// quarantine or the exclusion list; it only forgets what USED to be attached.
// UNLIKE clear_usb_quarantine / clear_usb_exclusions (which self-repair from live
// faults on the next pass), this is genuinely DESTRUCTIVE: the roster rebuilds
// only from what is CURRENTLY ATTACHED, so a genuinely-missing dongle — exactly
// what this panel exists to surface — is forgotten for good, not re-learned. It
// also runs FLEET-WIDE (every host), not just the one on screen. So it confirms
// first — the old "cheap and self-repairing, no confirm" rationale held for the
// quarantine/exclusion clears but never for this one.
window.csClearUsbHistory = async function (host) {
    if (!confirm('Purge missing-dongle history on ALL hosts (fleet-wide)?\n\n'
               + 'This forgets every recorded dongle. Genuinely-missing dongles '
               + 'will disappear from this panel and will NOT return on their own '
               + '— only currently-attached dongles are re-learned. Use this only '
               + 'after a deliberate hardware change (dongles moved / ports '
               + 'rewired / a controller card pulled).')) return;
    await _csUsbClearCmd(host, 'clear_usb_history', 'Dongle history purged on all spokes — missing counts rebuild from what is attached now', true);
    // The purge is ENQUEUED to each cs spoke; the pxmx agent runs it on its next
    // inbox poll (a few seconds later) and only then scrubs its telemetry. A
    // re-render now would still show the pre-purge roster, so refresh the panel
    // a couple of times as the agents catch up (csRenderDongleDiag no-ops if the
    // operator has since navigated away).
    if (typeof csRenderDongleDiag === 'function') {
        setTimeout(() => csRenderDongleDiag(), 5000);
        setTimeout(() => csRenderDongleDiag(), 15000);
    }
};

// No confirm dialog: the action is cheap and self-repairing — a dongle that is
// still genuinely faulty re-quarantines on the next pass, so a mis-click costs
// one provision cycle, not data. The button tooltip carries the explanation and
// the toast confirms what happened. Matches csClearUsbHistory.
window.csClearUsbQuarantine = async function (spokeId, host) {
    _csUsbClearCmd(host, 'clear_usb_quarantine', 'Quarantine cleared on all spokes + driver-bound dongles released — available on the next provision pass', true);
};
// Same reasoning as csClearUsbQuarantine: self-repairing, so no confirm.
window.csClearUsbExclusions = async function (spokeId, host) {
    _csUsbClearCmd(host, 'clear_usb_exclusions', 'Exclusion list cleared on all spokes + driver-bound dongles released — available on the next provision pass', true);
};

window.csCmdDelete = async function (btn) {
    const id = btn.dataset.csCmdId;
    if (!id) return;
    if (!confirm('Delete this command?')) return;
    try {
        await csFetch(`/${csTenant()}/proxmx/commands/${encodeURIComponent(id)}?tenant_id=${csTenant()}`, { method: 'DELETE' });
        csRenderVmServerQueue(true);
    } catch (e) { console.error('csCmdDelete: delete failed', e); if (typeof showToast === 'function') showToast('Delete failed: ' + (e.message || e), 'error'); }
};

// ── Details (node header + headline stats + telemetry tile grid + raw dump) ─
// Telemetry-freshness diagnostic panel for the per-server Details page. Renders
// the per-HOP age chain (agent built the frame → cs spoke ingested → hub cached →
// now) plus the agent's per-phase collect timings (the pvesh calls that stall on
// a loaded host) and the effective tick cadence. This is the "where is the delay"
// tool: a large agent-generated age with small phase times points at the spoke→hub
// relay; a large get_vm_list/get_node_stats points at an agent pvesh stall.
function csFreshnessPanel(h) {
    const f = (h && h.freshness) || {};
    const ph = f.phase_ms || {};
    const ms = v => (v == null ? '—' : v + 'ms');
    const secs = v => {
        if (v == null) return '—';
        if (v < 60) return v + 's';
        if (v < 3600) return Math.floor(v / 60) + 'm ' + Math.round(v % 60) + 's';
        return Math.floor(v / 3600) + 'h ' + Math.floor((v % 3600) / 60) + 'm';
    };
    const state = h.host_online
        ? '<span class="text-green-600 font-bold">● LIVE</span>'
        : (h.host_stale ? `<span class="text-amber-600 font-bold">● STALE (${csEscape(secs(h.host_age_s))})</span>`
                        : '<span class="text-slate-500 font-bold">● —</span>');
    const tile = (label, val, hint) => `<div class="rounded-md border border-slate-200 bg-white px-3 py-2">
        <div class="text-xs text-slate-500">${csEscape(label)}</div>
        <div class="text-sm font-mono font-bold text-slate-700">${csEscape(val)}</div>
        ${hint ? `<div class="text-xs text-slate-500">${csEscape(hint)}</div>` : ''}</div>`;
    // A tick that never COMPLETES is a distinct, serious state: the agent stamps
    // _last_tick_done_ts at the very end of the loop body, so a null here means
    // every tick has raised before finishing (logged as "Telemetry push failed")
    // or the process is being restarted mid-tick. It also starves the systemd
    // watchdog, which feeds only on that stamp — so the agent gets killed once
    // the 300s startup grace expires, and iter resets to 1 forever. Shown as a
    // bare "—" this was invisible; it is the single most diagnostic field here.
    const _neverDone = (f.last_tick_done_ts == null) && (f.iter != null);
    const _stallBanner = _neverDone ? `<div class="mb-2 border border-red-200 bg-red-50 rounded-md px-3 py-2">
        <p class="text-xs font-bold text-red-700">No telemetry tick has COMPLETED on this agent</p>
        <p class="text-xs text-red-600/90">The agent stamps completion at the end of its loop body, so every tick is
        either raising before it finishes (look for <code>Telemetry push failed</code> in the agent log) or the process is
        being restarted mid-tick (<code>Watchdog timeout</code> in journalctl). This also starves the systemd watchdog,
        which feeds only on that stamp — expect a kill once the 300s startup grace expires, and <b>tick #1</b> forever.</p>
      </div>` : '';
    return `<div class="hpe-card rounded-lg p-4 shadow-sm mb-4">
      ${_stallBanner}
      <div class="flex items-center justify-between mb-2 flex-wrap gap-2">
        <p class="text-xs font-bold text-slate-500">Telemetry Freshness</p>
        <span class="text-xs text-slate-500">${state} · agent v${csEscape(String(f.agent_version || '—'))} · tick #${csEscape(String(f.iter != null ? f.iter : '—'))}</span>
      </div>
      <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2 mb-3">
        ${tile('Agent generated', secs(f.agent_gen_age_s) + ' ago', 'frame built on agent')}
        ${tile('Agent → Spoke', f.agent_to_spoke_s != null ? f.agent_to_spoke_s + 's' : '—', 'relay to cs spoke')}
        ${tile('Spoke ingested', secs(f.spoke_ingest_age_s) + ' ago', 'cs spoke stored')}
        ${tile('Hub cached', secs(f.hub_cache_age_s) + ' ago', 'hub received frame')}
        ${tile('Tick cadence', f.interval_s != null ? f.interval_s + 's' : '—', 'agent loop interval')}
      </div>
      <div class="text-xs text-slate-500 mt-2">VMs ${csEscape(String(f.vm_count != null ? f.vm_count : '—'))} · nodes ${csEscape(String(f.node_count != null ? f.node_count : '—'))} · loop body ${ms(ph.body_ms)}. Read <b>loop body</b> against the tick cadence first: a body far larger than the cadence means the AGENT is stuck, not the relay. Per-phase timings (metrics / get_vm_list / get_node_stats / compute_tiers) are in the <b>Show Tech</b> download.</div>
    </div>`;
}

// ── VM Server → Details: human-readable telemetry helpers ────────────────────
// The Details "Telemetry" grid renders h.proxmox fields. Scalars stay in compact
// csKvTile boxes; nested objects (prov_run, delete_gate,
// vmid_range, agent_telemetry, …) used to stringify to an unreadable raw-JSON
// blob — these render them as readable key:value lines in a wider, column-
// spanning tile. Every interpolated string passes through csEscape.

// Compact age formatter (seconds → "12s"/"3m"/"2h"/"1d"). Null/NaN → '—'. The hub
// copy also has _csAgeLabel; this local one keeps both sim-views.js copies in
// sync and covers the cs-local copy, which lacks _csAgeLabel.
function csAgeShort(secs) {
    if (secs == null || isNaN(secs)) return '—';
    secs = Math.max(0, Math.floor(Number(secs)));
    if (secs < 60) return secs + 's';
    if (secs < 3600) return Math.floor(secs / 60) + 'm';
    if (secs < 86400) return Math.floor(secs / 3600) + 'h';
    return Math.floor(secs / 86400) + 'd';
}

// Friendly scalar rendering shared by the grid + the object-line formatter.
// Returns a RAW string (caller escapes). Booleans → Yes/No; epoch-ish keys →
// local datetime (csLastSeen); percentage-ish keys → "N%"; seconds keys → "Ns";
// phase_ms object → "vm_list 8548ms · node_stats 1182ms"; arrays → comma list;
// other nested objects → "k=v · k=v". Never a raw JSON blob.
function csFmtLeaf(k, v) {
    if (v === null || v === undefined || v === '') return '—';
    if (typeof v === 'boolean') return v ? 'Yes' : 'No';
    const kl = String(k).toLowerCase();
    if (typeof v === 'number' && v > 1e8 &&
        (kl === 'gen_ts' || kl === 'ingested_at' || kl === 'last_seen' ||
         kl === 'started_at' || kl === 'completed_at' || kl === 'since' ||
         kl.endsWith('_ts') || kl.endsWith('_at'))) {
        return csLastSeen(v);
    }
    if (typeof v === 'number' &&
        (kl === 'cpu_1h_avg' || kl === 'mem_1h_avg' || kl === 'cpu_avg' ||
         kl === 'mem_avg' || kl.endsWith('_pct') || kl.endsWith('_avg') ||
         kl.endsWith('_threshold'))) {
        return v + '%';
    }
    if (typeof v === 'number' && kl.endsWith('_s')) return v + 's';
    if (Array.isArray(v)) {
        return v.length ? v.map(x => (x !== null && typeof x === 'object') ? csFmtLeaf('', x) : String(x)).join(', ') : '(none)';
    }
    if (typeof v === 'object') {
        if (kl === 'phase_ms') return Object.entries(v).map(([j, jv]) => `${j.replace(/_ms$/, '')} ${jv}ms`).join(' · ');
        return Object.entries(v).map(([j, jv]) => `${j}=${csFmtLeaf(j, jv)}`).join(' · ');
    }
    return String(v);
}

// Render an object/array's fields as stacked "key  value" rows (readable, never
// JSON). Used for the wide telemetry tiles + as the fallback for unknown objects.
// Nested telemetry objects that always get the full-width multi-column layout,
// regardless of how many fields happen to be populated on a given frame —
// agent_telemetry's field count varies (reconnect fields only appear after a
// drop), and it should not flip between narrow and wide between refreshes.
const _CS_WIDE_TELEMETRY_KEYS = new Set(['agent_telemetry']);
// Anything else with at least this many keys is also too tall for the narrow
// tile, so it gets the wide treatment too.
const _CS_WIDE_TELEMETRY_MIN_KEYS = 8;

function csFmtObjRows(obj) {
    if (Array.isArray(obj)) {
        if (!obj.length) return '<div class="text-slate-500">(none)</div>';
        return obj.map(it => `<div class="font-mono text-slate-700 break-all">${csEscape(csFmtLeaf('', it))}</div>`).join('');
    }
    const keys = Object.keys(obj || {});
    if (!keys.length) return '<div class="text-slate-500">(empty)</div>';
    return keys.map(k => `<div class="flex justify-between gap-3 py-0.5 border-b border-slate-100 last:border-0">
        <span class="text-slate-500 whitespace-nowrap">${csEscape(k)}</span>
        <span class="text-slate-700 font-mono text-right break-all">${csEscape(csFmtLeaf(k, obj[k]))}</span>
      </div>`).join('');
}
// ── "is it the dongles, or is it the card?" ──────────────────────────────────
// Three sidelined dongles on one controller is not three dongle faults. Seen
// live: ports 2, 3 and 4 of one Renesas card all quarantined for "chronic
// detach", 5 strikes, same vid:pid — replacing three sticks would have fixed
// nothing.
//
// Groups sidelined dongles by their controller's PCI address (a display string
// would collide across two identical cards; the address never does) and reports
// any controller with 2+ distinct ports down. `total` is that controller's
// device count when the diagnostic has it, so 3-of-4 reads differently from
// 3-of-14.
const _CS_CARD_MIN_PORTS = 2;
function csCardSuspicion(entries, ctrls) {
    const byCard = {};
    (entries || []).forEach(e => {
        if (!e) return;
        // Fall back to the location minus its port when an older agent sends no
        // pci_address — imperfect across identical cards, but better than blind.
        const key = e.pci_address || String(e.location || '').replace(/\s*·\s*port\s.*$/, '');
        if (!key) return;
        const port = String(e.port || String(e.bus_path || '').split('-')[1] || e.bus_path || '');
        const g = byCard[key] || (byCard[key] = { key: key, ports: {}, reasons: {}, label: '' });
        g.ports[port] = true;
        const r = String(e.reason || '').trim();
        if (r) g.reasons[r] = (g.reasons[r] || 0) + 1;
        if (!g.label) g.label = String(e.location || '').replace(/\s*·\s*port\s.*$/, '') || key;
        if (!g.card) g.card = e.card_vidpid || '';
        if (!g.cardPorts) g.cardPorts = Number(e.card_ports || 0);
        if (!g.role) { g.role = e.card_role || ''; g.roleInferred = String(e.card_role_source || '') === 'inferred'; }
    });
    const ctrlBy = {};
    (ctrls || []).forEach(c => { if (c && c.pci_address) ctrlBy[c.pci_address] = c; });
    return Object.values(byCard).map(g => {
        const nPorts = Object.keys(g.ports).length;
        const total = (ctrlBy[g.key] || {}).device_count || null;
        // One reason shared by every port is a much stronger signal than a
        // grab-bag: a common-mode fault points at the card, not the dongles.
        const reasons = Object.entries(g.reasons).sort((a, b) => b[1] - a[1]);
        const single = reasons.length === 1;
        return {
            key: g.key, label: g.label, card: g.card || '', role: g.role || '',
            cardPorts: g.cardPorts || 0, roleInferred: !!g.roleInferred,
            ports: Object.keys(g.ports).sort(), nPorts: nPorts,
            total: total, reason: reasons.length ? reasons[0][0] : '',
            sameReason: single,
            severity: (nPorts >= 3 || (total && nPorts / total >= 0.5)) ? 'high' : 'medium',
        };
    }).filter(g => g.nPorts >= _CS_CARD_MIN_PORTS)
      .sort((a, b) => b.nPorts - a.nPorts);
}

// Banner naming the suspect card. Deliberately says what to DO -- the point is
// to stop someone swapping three good dongles.
function csCardSuspicionBanner(entries, ctrls) {
    const sus = csCardSuspicion(entries, ctrls);
    if (!sus.length) return '';
    return sus.map(s => {
        const hi = s.severity === 'high';
        // Denominator is dongles PRESENT on the card, not physical ports: a
        // 7-port card running 6 dongles has one empty port by choice, and
        // "3 of 7" would imply a missing device that was never there.
        const of = s.total ? ` of ${s.total} populated` : '';
        return `<div class="mb-2 rounded-md border px-3 py-2 ${hi ? 'border-red-300 bg-red-50' : 'border-amber-300 bg-amber-50'}">
          <p class="text-xs font-bold ${hi ? 'text-red-700' : 'text-amber-700'}">
            ⚠ Suspect controller — ${csEscape(s.label || s.key)}${(s.card && String(s.label || '').indexOf(s.card) < 0) ? ` <span class="font-mono">${csEscape(s.card)}</span>` : ''}${s.cardPorts ? ` <span class="font-normal">(${csEscape(String(s.cardPorts))}-port)</span>` : ''}${s.role ? ` [${csEscape(String(s.role).toUpperCase())}]` : ''}</p>
          <p class="text-xs ${hi ? 'text-red-600/90' : 'text-amber-600/90'}">
            ${s.nPorts}${of} port(s) sidelined on this one card (ports ${csEscape(s.ports.join(', '))})${s.sameReason && s.reason ? `, all with the same fault: <b>${csEscape(s.reason)}</b>` : ''}.
            Dongles failing together on a single controller point at the <b>card, its slot or its power</b> — not at the dongles.
            Reseat or replace the card, or move a dongle to a different controller to confirm, before swapping sticks.</p>
        </div>`;
    }).join('');
}


// ── "Replace Dongle" live watcher ────────────────────────────────────────────
// The job this replaces: SSH to the host and poll
// `ls /sys/bus/usb/devices/16-3` while pulling a stick. The whole point is that
// nobody should need the CLI to answer "did I just pull the RIGHT one?".
//
// Polls the agent's usb_probe on demand rather than reading telemetry: telemetry
// idles at 60s and is capped at 15s under load, so a hand in the chassis would
// be waiting on a frame. Probe is a handful of sysfs reads.
//
// Identity, not just presence, decides the verdict. A dongle REMOVED and one
// RESEATED both show present=true a second apart, and two dongles of a model
// share a vid:pid -- so the baseline is (vidpid, serial) and a changed serial
// on the same port is a REPLACEMENT, not a flap.
let _csDongleWatch = null;   // {bus, host, timer, baseline, state, seenGone}
const _CS_WATCH_POLL_MS = 2000;
const _CS_WATCH_MAX_MS = 10 * 60 * 1000;   // stop watching if walked away from

window.csReplaceDongle = function (bus) {
    const h = (typeof csVmSelectedHost === 'function' && csVmSelectedHost()) || null;
    const host = h ? (h.spoke_hostname || h.spoke_name || h.spoke_id) : '';
    csStopDongleWatch();
    _csDongleWatch = { bus: bus, host: host, baseline: null, state: 'starting',
                       started: Date.now(), seenGone: false };
    _csRenderWatch();
    _csWatchTick();
    _csDongleWatch.timer = setInterval(_csWatchTick, _CS_WATCH_POLL_MS);
};

window.csStopDongleWatch = function () {
    if (_csDongleWatch && _csDongleWatch.timer) clearInterval(_csDongleWatch.timer);
    _csDongleWatch = null;
    const el = document.getElementById('cs-dongle-watch');
    if (el) el.remove();
};

async function _csWatchTick() {
    const w = _csDongleWatch;
    if (!w) return;
    if (Date.now() - w.started > _CS_WATCH_MAX_MS) {
        w.state = 'timeout'; _csRenderWatch(); clearInterval(w.timer); w.timer = null; return;
    }
    let r;
    try {
        r = await csFetch(`/${csTenant()}/proxmx/command?tenant_id=${csTenant()}`, {
            method: 'POST',
            body: JSON.stringify({ action: 'usb_probe', target: w.host || 'proxmox',
                                   type: 'usb_probe', args: { bus_path: w.bus },
                                   bus_path: w.bus }) });
    } catch (e) {
        // A failed probe is NOT evidence the dongle went away -- saying
        // "removed" because the network blipped would send someone to pull the
        // wrong stick next.
        w.state = 'error'; w.error = String((e && e.message) || e); _csRenderWatch(); return;
    }
    const p = (r && (r.result || r.data || r)) || {};
    const ident = k => String(p[k] || '');
    if (!w.baseline && p.present) {
        w.baseline = { vidpid: ident('vidpid'), serial: ident('serial'),
                       mac: ident('mac'), product: ident('product'),
                       location: ident('location'), card: ident('pci_address') };
    }
    w.last = p;
    if (!p.present) {
        w.seenGone = true;
        w.state = 'removed';
    } else if (w.seenGone) {
        // Back on the same port. Which dongle?
        //
        // These adapters are NOT serialized and the whole fleet is one model,
        // so serial and vid:pid are identical across every stick and can
        // distinguish nothing. The MAC is burned per device and is the only
        // usable identity -- but it is readable only while the dongle is bound
        // HOST-side; once passed through to a VM the host has no netdev and the
        // probe returns ''. So identity is often genuinely UNKNOWABLE here, and
        // the honest state is "returned", not a coin-flip between reseated and
        // replaced. Claiming "reseated" for a new dongle would be worse than
        // saying nothing: it reads as "your swap didn't take".
        const b = w.baseline || {};
        const before = String(b.mac || ''), after = ident('mac');
        if (!before || !after) w.state = 'returned';
        else w.state = (before === after) ? 'reseated' : 'replaced';
    } else {
        w.state = 'present';
    }
    _csRenderWatch();
}

function _csRenderWatch() {
    const w = _csDongleWatch;
    if (!w) return;
    let el = document.getElementById('cs-dongle-watch');
    if (!el) {
        el = document.createElement('div');
        el.id = 'cs-dongle-watch';
        el.className = 'fixed bottom-4 right-4 z-50 w-96 rounded-lg shadow-xl border bg-white';
        document.body.appendChild(el);
    }
    const p = w.last || {}, b = w.baseline || {};
    const S = {
        starting: { cls: 'border-slate-300', dot: 'bg-slate-400',  head: 'Checking port…',        body: '' },
        present:  { cls: 'border-blue-300',  dot: 'bg-blue-500 animate-pulse',
                    head: 'Still plugged in — pull it now',
                    body: 'Watching this port. It will turn green the moment the dongle leaves the bus.' },
        removed:  { cls: 'border-green-400', dot: 'bg-green-500',
                    head: '✓ Removed — that was the right one',
                    body: 'This port is now empty. Insert the replacement and this panel will confirm it.' },
        replaced: { cls: 'border-green-500', dot: 'bg-green-600',
                    head: '✓ Replacement detected',
                    body: 'A DIFFERENT dongle is now on this port.' },
        reseated: { cls: 'border-amber-400', dot: 'bg-amber-500',
                    head: '⚠ Same dongle went back in',
                    body: 'Same MAC as the one removed — this is the original, reseated, not a replacement.' },
        returned: { cls: 'border-green-400', dot: 'bg-green-500',
                    head: '✓ A dongle is on this port again',
                    body: 'The removal was confirmed. Which dongle this is cannot be determined: these adapters carry no serial and the whole fleet is one model, so the only per-device identity is the MAC — and that is readable only while the dongle is bound host-side, not once it is passed through to a VM.' },
        error:    { cls: 'border-amber-400', dot: 'bg-amber-500',
                    head: 'Probe failed — cannot confirm',
                    body: 'Not the same as "removed". Treat the port as unknown until this clears: ' + csEscape(w.error || '') },
        timeout:  { cls: 'border-slate-300', dot: 'bg-slate-400',
                    head: 'Stopped watching', body: 'No change for 10 minutes.' },
    }[w.state] || { cls: 'border-slate-300', dot: 'bg-slate-400', head: w.state, body: '' };
    const was = b.vidpid ? `<div class="text-xs text-slate-500 mt-1">was ${csEscape(b.product || '')} <span class="font-mono">${csEscape(b.vidpid)}</span>${b.mac ? ' · mac ' + csEscape(b.mac) : ''}</div>` : '';
    const now = (p.present && w.state !== 'present') ? `<div class="text-xs text-slate-500">now <span class="font-mono">${csEscape(p.vidpid || '?')}</span>${p.mac ? ' · mac ' + csEscape(p.mac) : ''}${p.devnum ? ' · dev ' + csEscape(p.devnum) : ''}</div>` : '';
    // Neighbours make "did I grab the one next to it?" answerable at a glance.
    const sibs = Array.isArray(p.siblings) ? p.siblings.filter(x => x && x.bus_path !== w.bus) : [];
    const sibHtml = sibs.length ? `<div class="mt-2 pt-2 border-t border-slate-100">
        <p class="text-xs text-slate-500 mb-0.5">Others on this card</p>
        ${sibs.map(x => `<div class="text-xs text-slate-500 font-mono">${csEscape(x.bus_path)} · ${csEscape(x.vidpid || '—')}</div>`).join('')}
      </div>` : '';
    el.className = `fixed bottom-4 right-4 z-50 w-96 rounded-lg shadow-xl border-2 bg-white ${S.cls}`;
    el.innerHTML = `<div class="p-3">
        <div class="flex items-start justify-between gap-2">
          <div class="flex items-center gap-2">
            <span class="w-2 h-2 rounded-full ${S.dot}"></span>
            <span class="text-xs font-bold text-slate-700">${csEscape(S.head)}</span>
          </div>
          <button onclick="csStopDongleWatch()" class="text-slate-500 hover:text-slate-600 text-xs font-bold">✕</button>
        </div>
        <div class="text-xs text-slate-600 mt-1">${S.body}</div>
        <div class="text-xs text-slate-500 mt-2 font-mono">${csEscape(w.bus)}${b.location ? ' · ' + csEscape(b.location) : ''}</div>
        ${was}${now}${sibHtml}
      </div>`;
}



// Friendly inner HTML for the well-known nested telemetry objects. Returns null
// to fall back to the generic csFmtObjRows layout for anything unrecognized (so
// data is never hidden by a special-case that doesn't fit the shape).
function csFmtKnownObj(k, v) {
    const o = v || {};
    const esc = s => csEscape(String(s));
    if (k === 'prov_run') {
        const items = Array.isArray(o.items) ? o.items : [];
        const head = o.running
            ? `running ${esc(items.length)}${o.total != null ? '/' + esc(o.total) : ''} (completed ${esc(o.completed != null ? o.completed : 0)}, failed ${esc(o.failed != null ? o.failed : 0)})`
            : (o.completed_at ? `idle · last run: completed ${esc(o.completed != null ? o.completed : 0)}, failed ${esc(o.failed != null ? o.failed : 0)}` : 'idle');
        const list = items.map(it => `<div class="font-mono text-slate-700 break-all">vmid ${esc(it.vmid != null ? it.vmid : '?')} · ${esc(it.vidpid || it.bus || '—')} · ${esc(it.status || '—')}</div>`).join('');
        return `<div class="text-slate-700 mb-1">${head}</div>${list}`;
    }
    if (k === 'delete_gate') {
        if (!Object.keys(o).length) return null;
        const pct = x => (x != null ? esc(x) + '%' : '—');
        return `<div class="text-slate-700 mb-1"><b>${esc(o.reason || '—')}</b></div>
            <div class="grid grid-cols-2 gap-x-3 gap-y-0.5 font-mono text-slate-700">
              <div>CPU ${pct(o.cpu_avg)} / ${pct(o.cpu_threshold)}</div>
              <div>Mem ${pct(o.mem_avg)} / ${pct(o.mem_threshold)}</div>
              <div>cooldown ${esc(o.cooldown_remaining_s != null ? o.cooldown_remaining_s : 0)}s</div>
              <div>tracked ${esc(o.tracked_usb_vms != null ? o.tracked_usb_vms : 0)}</div>
              <div>eligible ${esc(o.eligible_candidates != null ? o.eligible_candidates : 0)}</div>
              <div>exceeded ${o.threshold_exceeded ? 'yes' : 'no'}</div>
            </div>`;
    }
    // quarantine / excluded arrive as ARRAYS of sidelined dongles. The generic
    // renderer flattened each one to `bus_path=16-3 · since=1785811300 · ...`,
    // which is a data structure, not an answer. What an operator needs, in
    // order: which dongle, WHERE IT PHYSICALLY IS, why it is sidelined, and
    // whether it will come back on its own.
    if (k === 'quarantine' || k === 'excluded') {
        const list = Array.isArray(v) ? v : [];
        if (!list.length) return '<div class="text-slate-500">(none)</div>';
        const qt = k === 'quarantine';
        // Card-level correlation first: if the whole group is one bad card,
        // that is the finding, and the per-dongle rows below are its evidence.
        const banner = csCardSuspicionBanner(list, null);
        return banner + list.map(e => {
            const o = e || {};
            // Location is omitted entirely when the agent could not determine
            // it -- an empty line beats "add-in card or onboard".
            const loc = o.location
                ? `<span class="text-slate-700 font-semibold">${esc(o.location)}</span>`
                : '<span class="text-slate-500">location unknown</span>';
            // The DONGLE's vid:pid is deliberately not shown: every dongle in
            // the fleet is the same model, so it identifies nothing. The CARD's
            // does identify something -- there are several controller models in
            // these hosts -- and card_role says which tier the config assigns
            // it, which is the actual question ("is that the T1 card or a T2
            // card?"). Both still ship in Show Tech.
            const role = String(o.card_role || '').toUpperCase();
            // A role matched against a configured allow-list is a FACT; one
            // derived from "it holds dongles, so it must be T2" is a guess.
            // Showing them identically would let an unpopulated t2_pci_vidpids
            // masquerade as a configured answer.
            // Inference is fine here and reads the same as a configured match:
            // a card holding dongles IS the T2 path, so hedging in the badge
            // would be noise of exactly the kind "add-in card or onboard" was.
            // Provenance stays in the tooltip and in the Show Tech dump.
            const roleTip = String(o.card_role_source || '') === 'inferred'
                ? 'Derived: this card is on no configured PCI allow-list, and a card holding dongles is the T2 path. Add its vid:pid to t2_pci_vidpids to pin it explicitly.'
                : 'Matched against the configured PCI allow-list.';
            // Port count sits next to the vid:pid because it is the only thing
            // that DISTINGUISHES the card models here: the 4-port and 7-port
            // cards ship the same vid:pid, so the id alone cannot tell you
            // which one you are looking at. maxchild can.
            const cardPorts = Number(o.card_ports || 0);
            const cardDevs = Number(o.card_devices || 0);
            // maxchild identifies the card MODEL (the 4- and 7-port cards here
            // share a vid:pid); device_count says how loaded it is. Shown as
            // "6/7 ports" so both numbers are present without a second lookup.
            const cardLoad = cardPorts
                ? `<span class="text-slate-500" title="${esc(cardDevs + ' device(s) present on a ' + cardPorts + '-port card')}">${esc(cardDevs || '?')}/${esc(cardPorts)} ports</span>`
                : '';
            const card = o.card_vidpid
                ? `<span class="text-slate-600">card <span class="font-mono">${esc(o.card_vidpid)}</span>${cardLoad ? ' · ' + cardLoad : ''}${role ? ` <span title="${esc(roleTip)}" class="px-1 rounded bg-slate-200 text-slate-700 font-bold text-xs">${esc(role)}</span>` : ''}</span>`
                : '';
            const id = [o.name ? esc(o.name) : '', card].filter(Boolean).join(' · ');
            const since = o.since
                ? `${esc(csLastSeen(o.since))} <span class="text-slate-500">(${esc(csAgeShort(Date.now() / 1000 - Number(o.since)))} ago)</span>`
                : '—';
            // The one thing that decides whether a human must intervene.
            const back = o.permanent
                ? '<span class="text-red-700 font-bold">PERMANENT — never auto-recovers</span>'
                : o.recovers_in_s != null
                    ? `returns in ${esc(csAgeShort(o.recovers_in_s))}`
                    : (qt ? 'retried next pass' : 'clears when the bus goes absent');
            const flags = [
                o.strikes ? `strike ${esc(o.strikes)}/5` : '',
                o.present === false ? '<span class="text-amber-600">absent from host</span>' : 'present',
            ].filter(Boolean).join(' · ');
            return `<div class="py-1.5 border-b border-slate-100 last:border-0">
              <div class="flex items-baseline gap-2 flex-wrap">
                <span class="font-mono font-bold text-slate-700">${esc(o.bus_path || '?')}</span>
                <span class="text-slate-500">│</span>${loc}
              </div>
              ${id ? `<div class="text-slate-500">${id}</div>` : ''}
              <div class="text-slate-600">${esc(o.reason || (qt ? 'quarantined' : 'excluded'))}</div>
              <div class="text-xs text-slate-500">${back} · ${flags}</div>
              <div class="text-xs text-slate-500">since ${since}</div>
              ${o.bus_path ? `<button onclick="csReplaceDongle(${csJsArg(o.bus_path)})"
                class="mt-1 px-2 py-0.5 rounded-full border border-slate-300 bg-white hover:bg-slate-50 text-xs font-bold text-slate-600"
                title="Watch this port live while you pull the dongle — confirms you removed the RIGHT one without touching the CLI.">⟳ Replace Dongle</button>` : ''}
            </div>`;
        }).join('');
    }
    if (k === 'vmid_range') {
        if (o.start == null && o.end == null) return null;
        return `<div class="font-mono text-slate-700">${esc(o.start != null ? o.start : '—')}–${esc(o.end != null ? o.end : '—')}${o.batch_id ? ' · batch ' + esc(o.batch_id) : ''}</div>`;
    }
    return null;  // agent_telemetry + unknowns → generic csFmtObjRows
}

// Sentinel key for the t1_pci_devices + prov_run paired row.
const _CS_PAIR_T1_PROV = '__cs_pair_t1_prov';

// One telemetry tile. Scalars → compact csKvTile with pretty formatting; objects/
// arrays → a wider, column-spanning tile whose body is readable key:value lines
// (friendly for well-known keys, generic rows otherwise) that scroll inside the
// box instead of blowing out the row.
// `spanCls` overrides the object-tile grid span. Default is the standalone
// placement; the paired row (below) passes 'col-span-1' so each half sits in one
// cell of its own 2-col wrapper instead of trying to span 2 of 2 and stacking.
function csTelemetryTile(k, v, spanCls) {
    // t1_pci_devices + prov_run side by side. Both are 2-col tiles, so in the
    // 3-col lg grid they can NEVER share a row by adjacency alone (2+2 > 3).
    // Wrapping them in a full-width row with its own 2-col grid puts them on one
    // line at every breakpoint from sm up, instead of only at xl.
    if (k === _CS_PAIR_T1_PROV) {
        const [a, b] = v || [];
        if (!a || !b) return '';
        return `<div class="col-span-1 sm:col-span-2 lg:col-span-3 xl:col-span-4 grid grid-cols-1 sm:grid-cols-2 gap-3">
          ${csTelemetryTile(a[0], a[1], 'col-span-1')}
          ${csTelemetryTile(b[0], b[1], 'col-span-1')}
        </div>`;
    }
    if (k === 'pve_version') return csKvTile(k, csPveVersion(v));
    // Combined CPU/Mem 1h tile (see csRenderVmServerDetails). Rendered as a
    // SCALAR tile — it is one reading, not a nested object, so it must not fall
    // into the generic key:value object layout below.
    // Combined VM-set / provisioning tile (see csRenderVmServerDetails).
    if (k === 'vm set / provisioning') {
        const o = v || {};
        const set = (o.effective_vm_set == null || o.effective_vm_set === '')
            ? '—' : `set ${o.effective_vm_set}`;
        // 0 means "no override" — the agent derives the set from the hostname
        // suffix. Saying "auto" is the operator-meaningful reading of that 0.
        const ov = Number(o.vm_set_override || 0);
        const src = ov > 0 ? `override ${ov}` : 'auto';
        // provision_halt is None/false when running, or {halted, reason}.
        const h = o.provision_halt;
        const halted = !!(h && (h === true || h.halted));
        const why = (h && h.reason) ? ` (${h.reason})` : '';
        return csKvTile(k, `${set} · ${src} · ${halted ? 'HALTED' + why : 'provisioning'}`);
    }
    if (k === 'cpu / mem 1h avg') {
        const f = x => {
            const n = Number(x);
            return (x == null || x === '' || !isFinite(n)) ? '—' : n.toFixed(1) + '%';
        };
        return csKvTile(k, `${f((v || {}).cpu_1h_avg)} / ${f((v || {}).mem_1h_avg)}`);
    }
    if (v !== null && typeof v === 'object') {
        const known = csFmtKnownObj(k, v);
        // Field-heavy objects (agent_telemetry above all) were squeezed into a
        // 2-column tile with a max-h-48 scroll, so reading a dozen fields meant
        // scrolling inside a small box on an otherwise empty page. Those now
        // span the FULL grid width and lay their rows out in columns, so every
        // field is visible at once and the scroll cap comes off entirely.
        // Known-shape objects keep their hand-built layout (they are already
        // compact); only the generic key/value rendering gets the grid.
        const nKeys = !known && !Array.isArray(v) ? Object.keys(v || {}).length : 0;
        const wide = _CS_WIDE_TELEMETRY_KEYS.has(k) || nKeys >= _CS_WIDE_TELEMETRY_MIN_KEYS;
        if (wide) {
            return `<div class="rounded-md border border-slate-200 bg-white px-3 py-2 ${spanCls || 'col-span-1 sm:col-span-2 lg:col-span-3 xl:col-span-4'}">
              <p class="text-xs text-slate-500 break-all">${csEscape(k)}</p>
              <div class="text-xs text-slate-700 mt-1 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-x-6">${csFmtObjRows(v)}</div>
            </div>`;
        }
        const inner = known || csFmtObjRows(v);
        return `<div class="rounded-md border border-slate-200 bg-white px-3 py-2 ${spanCls || 'sm:col-span-2 lg:col-span-2'}">
          <p class="text-xs text-slate-500 break-all">${csEscape(k)}</p>
          <div class="text-xs text-slate-700 mt-1 space-y-0.5 max-h-48 overflow-auto">${inner}</div>
        </div>`;
    }
    // Scalars: friendly rendering (booleans → Yes/No, epochs → datetime, %/s).
    return csKvTile(k, csFmtLeaf(k, v));
}

// "Link & Approval" card — hub-live connection/approval state for THIS host, the
// answer to "is the agent connected & approved?" without SSH. Spoke online, the
// agent-link/approval state (filled async by csFillLinkApproval from
// /api/pxmx/agents), a source/provenance line, and reconnect info from
// h.freshness. The agent row paints a "checking…" placeholder replaced once the
// raw fetch resolves.
function csLinkApprovalCard(h) {
    const f = (h && h.freshness) || {};
    const spokeName = h.spoke_name || h.spoke_id || '—';
    const spokeDot = h.spoke_online
        ? '<span class="text-green-600 font-bold">● Online</span>'
        : '<span class="text-slate-500 font-bold">○ Offline</span>';
    // Source / provenance — Live / Stale / Warm-cache / Offline · via <spoke name>.
    // Show the readable spoke NAME (not the bare UUID); keep a short id hint for
    // correlation when a display name exists.
    const _sid = String(h.spoke_id || '');
    const via = ` · via ${csEscape(String(spokeName || '').toUpperCase())}${(spokeName !== _sid && _sid) ? ' (' + csEscape(_sid.slice(0, 8)) + ')' : ''}`;
    let src;
    if (h.host_online) src = `<span class="text-green-600 font-bold">Live</span>${via}`;
    else if (h.host_stale) src = `<span class="text-amber-600 font-bold">Stale (${csEscape(csAgeShort(h.host_age_s))})</span>${via}`;
    else if (h.cache_fresh) src = `<span class="text-sky-600 font-bold">Warm-cache (${csEscape(csAgeShort(h.cache_age_s))})</span>${via}`;
    else src = `<span class="text-slate-500 font-bold">Offline</span>${via}`;
    // Reconnect info (from h.freshness; null on older agents → '—').
    const rc = (f.reconnect_count != null) ? csEscape(String(f.reconnect_count)) : '—';
    let drop = '';
    if (f.last_disconnect_reason) {
        drop = ` · <span class="text-slate-500">last drop: ${csEscape(String(f.last_disconnect_reason))}${f.last_disconnect_age_s != null ? ' (' + csEscape(csAgeShort(f.last_disconnect_age_s)) + ' ago)' : ''}</span>`;
    }
    return `<div class="hpe-card rounded-lg p-4 shadow-sm mb-4">
      <p class="text-xs font-bold text-slate-500 mb-2">Link &amp; Approval</p>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-1 text-sm text-slate-700">
        <div><span class="text-slate-500">Spoke:</span> ${csEscape(String(spokeName || '').toUpperCase())} ${spokeDot}</div>
        <div id="cs-link-agent"><span class="text-slate-500">Agent link:</span> <span class="text-slate-500">checking…</span></div>
        <div class="sm:col-span-2"><span class="text-slate-500">Source:</span> ${src}</div>
        <div class="sm:col-span-2"><span class="text-slate-500">Reconnects:</span> ${rc}${drop}</div>
      </div>
    </div>`;
}

// Fill the "Agent link" cell in the Link & Approval card from /api/pxmx/agents.
// That endpoint is NOT reachable via csFetch (csFetch prepends /sim/api), so it's
// a raw same-origin fetch. Matches THIS host to an agent by hostname; the target
// element may be gone if the page re-rendered, so every write is guarded.
async function csFillLinkApproval(h) {
    if (!document.getElementById('cs-link-agent')) return;
    const hn = (h.proxmox?.node?.hostname || h.hostname || h.spoke_hostname || '').toLowerCase();
    let html;
    try {
        const res = await fetch('/api/pxmx/agents', { credentials: 'same-origin' });
        const d = await res.json();
        const match = (list) => (Array.isArray(list) ? list : []).find(a => (a.hostname || '').toLowerCase() === hn);
        const online = hn ? match(d.agents) : null;
        const pending = hn ? match(d.pending_agents) : null;
        const offline = hn ? match(d.offline_agents) : null;
        const hb = (a) => (a && a.heartbeat_age_s != null) ? ` <span class="text-slate-500">(${csEscape(csAgeShort(a.heartbeat_age_s))} ago)</span>` : '';
        if (online) html = `<span class="text-green-600 font-bold">● Connected</span>${hb(online)}`;
        else if (pending) html = `<span class="text-amber-600 font-bold">⏳ Pending approval</span> <span class="text-slate-500">— approve in Setup → Spokes &amp; Agents</span>`;
        else if (offline) html = `<span class="text-slate-500 font-bold">○ Offline</span>${hb(offline)}`;
        else if (!hn) html = `<span class="text-slate-500">unknown (host reports no hostname)</span>`;
        else html = `<span class="text-slate-500 font-bold">○ Not connected</span>`;
    } catch (e) {
        console.error('csFillLinkApproval: /api/pxmx/agents fetch failed', e);
        html = `<span class="text-slate-500">unavailable</span>`;
    }
    const el = document.getElementById('cs-link-agent');
    if (el) el.innerHTML = `<span class="text-slate-500">Agent link:</span> ` + html;
}
// ── Show Tech ────────────────────────────────────────────────────────────────
// "show tech-support" for one host: dump EVERYTHING the hub holds, as JSON.
//
// Built from the RAW host record, deliberately NOT from the rendered tiles.
// The Details grid is curated -- fields get skipped (agent_version,
// usb_state, present_usb, vms, usb_diagnostics, node...) and tiles get merged
// or removed as the page is tidied. If this dump were assembled from what is
// on screen, tidying the UI would silently delete diagnostic evidence. It is
// assembled from `h` instead, so removing something from the page never
// removes it from the download. That inversion is the whole point.
//
// Nothing is filtered, truncated or prettified: USB dongle state, PCI
// slots/ports, quarantine, exclusions, per-VM records, boot baseline, kernel
// evidence and agent internals all land verbatim.
function csShowTechPayload(h) {
    const px = (h && h.proxmox) || {};
    const seen = new WeakSet();
    // Cycle-safe deep clone. A host record is plain relayed JSON, but a stray
    // back-reference must not turn the whole download into an exception.
    const safe = v => JSON.parse(JSON.stringify(v, (k, val) => {
        if (val && typeof val === 'object') {
            if (seen.has(val)) return '[circular]';
            seen.add(val);
        }
        return val;
    }));
    let host;
    try { host = safe(h); } catch (e) { host = { _error: String(e) }; }
    return {
        _meta: {
            kind: 'lm-show-tech',
            host: h && (h.spoke_name || h.spoke_hostname || h.spoke_id) || 'unknown',
            spoke_id: (h && h.spoke_id) || '',
            node: (px.node && px.node.hostname) || '',
            agent_version: px.agent_version || '',
            pve_version: px.pve_version || '',
            tenant: (typeof csTenant === 'function' ? csTenant() : ''),
            generated_at: new Date().toISOString(),
            generated_at_local: new Date().toLocaleString(),
            source: 'raw host telemetry record (NOT the rendered page)',
            note: 'Fields hidden from the Details UI are intentionally present here.',
        },
        // Explicit index of the things the UI does not show, so whoever reads
        // the file knows to look for them rather than assuming they are absent.
        _contents: {
            usb_diagnostics: !!px.usb_diagnostics && !!px.usb_diagnostics.generated_at,
            usb_dongles_present: (px.present_usb || []).length,
            usb_dongles_unknown: (px.unknown_usb || []).length,
            usb_assigned_state: (px.usb_state || []).length,
            usb_quarantined: (px.quarantine || []).length,
            usb_excluded: (px.excluded || []).length,
            usb_controllers: (((px.usb_diagnostics || {}).controllers) || []).length,
            pci_t1_devices: (px.t1_pci_devices || []).length,
            pci_t3_devices: (px.t3_pci_devices || []).length,
            vms: (px.vms || []).length,
        },
        host: host,
    };
}

window.csShowTech = function (btn) {
    const h = (typeof csVmSelectedHost === 'function' && csVmSelectedHost()) || null;
    if (!h) { if (btn) { btn.textContent = 'No host'; setTimeout(() => { btn.textContent = '⤓ Show Tech'; }, 1500); } return; }
    let text;
    try {
        text = JSON.stringify(csShowTechPayload(h), null, 2);
    } catch (e) {
        console.error('csShowTech: payload build failed', e);
        if (btn) { btn.textContent = 'Failed'; setTimeout(() => { btn.textContent = '⤓ Show Tech'; }, 2000); }
        return;
    }
    const name = String(h.spoke_name || h.spoke_hostname || h.spoke_id || 'host').replace(/[^\w.-]+/g, '_');
    // Local date in the filename — a support bundle is read by a human who
    // thinks in their own timezone, not in UTC.
    const d = new Date();
    const p2 = n => String(n).padStart(2, '0');
    const stamp = `${d.getFullYear()}${p2(d.getMonth() + 1)}${p2(d.getDate())}-${p2(d.getHours())}${p2(d.getMinutes())}`;
    try {
        const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
        const a = document.createElement('a');
        a.href = url; a.download = `showtech-${name}-${stamp}.json`;
        document.body.appendChild(a); a.click(); a.remove();
        // Revoke on the next tick — revoking synchronously can cancel the
        // download in some browsers before it has read the blob.
        setTimeout(() => URL.revokeObjectURL(url), 30000);
        if (btn) { btn.textContent = '✓ Downloaded'; setTimeout(() => { btn.textContent = '⤓ Show Tech'; }, 2000); }
    } catch (e) {
        console.error('csShowTech: download failed, falling back to clipboard', e);
        if (typeof csCopyText === 'function') csCopyText(text, btn);
    }
};



async function csRenderVmServerDetails() {
    csSetToolbar('');
    try { await csVmLoad(); } catch (e) { console.error('csRenderVmServerDetails: vm load failed', e); csSet(csErrorBox('Could not load details', e)); return; }
    const h = csVmSelectedHost();
    if (!h) { csSet(csEmpty('No host selected.')); return; }
    const px = h.proxmox || {};
    const node = px.node || {};
    // usb_count is the ASSIGNED-dongle subset (len(usb_state)) — it undercounts
    // and reads 0 when no dongle is assigned, so hide it from the telemetry grid.
    // The headline USB stat below uses csUsbCount (present+unknown = physical
    // dongles), the same source as the Overview per-host row + USB view.
    // `provision` is pulled out of the generic grid and rendered LAST as its
    // own full-width card (csProvisionCard) — it's a nested object that wraps
    // badly as a raw csKvTile and deserves a readable layout.
    // agent_version is already the headline "Agent" stat in the row above, so a
    // second AGENT_VERSION tile in the grid just repeated it.
    // Trimmed hard now that Show Tech exists: agent_version duplicates the
    // headline stat, usb_diagnostics has its own panel, and agent_telemetry /
    // ingested_at are agent internals nobody reads off a tile. All of them are
    // still in the Show Tech download -- it is built from the raw record, not
    // from this list.
    const skip = ['vms','usb_state','present_usb','unknown_usb','node','usb_count','provision','agent_version','usb_diagnostics','agent_telemetry','ingested_at'];
    const entries = Object.entries(px).filter(([k]) => !skip.includes(k));
    // cpu_1h_avg + mem_1h_avg are ONE reading of the same thing (the rolling
    // averages the delete gate acts on), so they get one tile instead of two
    // half-empty ones. Collapsed in place — the combined tile takes cpu's
    // position and mem is dropped — so the surrounding field order is unchanged.
    // Also normalises the formatting: the raw values arrive at different
    // precisions (40.1 vs 71.31), which looked like two unrelated numbers.
    // Drop both raw fields, then RE-INSERT the combined tile high in the grid:
    // immediately after t1_pci_devices. T1 spans two columns, so on the 4-col
    // layout that lands this tile in the last column of that row — directly
    // below running_count and to the right of T1. It is a headline number the
    // delete gate acts on, so it belongs near the top rather than buried after
    // delete_gate where the raw key order put it.
    const _pair = { cpu_1h_avg: px.cpu_1h_avg, mem_1h_avg: px.mem_1h_avg };
    for (const k of ['cpu_1h_avg', 'mem_1h_avg']) {
        const i = entries.findIndex(([ek]) => ek === k);
        if (i >= 0) entries.splice(i, 1);
    }
    if (px.cpu_1h_avg != null || px.mem_1h_avg != null) {
        // Anchor by preference; fall back down the list so a host missing the
        // PCI fields still gets it high up rather than appended at the end.
        let _at = -1;
        for (const anchor of ['t1_pci_devices', 'running_count', 'vm_count']) {
            const i = entries.findIndex(([ek]) => ek === anchor);
            if (i >= 0) { _at = i + 1; break; }
        }
        entries.splice(_at >= 0 ? _at : entries.length, 0, ['cpu / mem 1h avg', _pair]);
    }
    // effective_vm_set + vm_set_override + provision_halt are one question:
    // which VM set is in force, was it forced by an override, and is
    // provisioning actually running. Three tiles each holding one token read as
    // unrelated knobs. Collapsed at the position of whichever appears FIRST, so
    // the group stays where the operator already looks for it.
    const _setKeys = ['vm_set_override', 'effective_vm_set', 'provision_halt'];
    let _setAt = -1;
    _setKeys.forEach(k => {
        const i = entries.findIndex(([ek]) => ek === k);
        if (i >= 0 && (_setAt < 0 || i < _setAt)) _setAt = i;
    });
    if (_setAt >= 0) {
        const _set = { effective_vm_set: px.effective_vm_set,
                       vm_set_override: px.vm_set_override,
                       provision_halt: px.provision_halt };
        for (const k of _setKeys) {
            const i = entries.findIndex(([ek]) => ek === k);
            if (i >= 0) { entries.splice(i, 1); if (i < _setAt) _setAt--; }
        }
        entries.splice(_setAt, 0, ['vm set / provisioning', _set]);
    }
    // t1_pci_devices and prov_run answer "what T1 hardware is here" and "what is
    // being built on it" — read together in practice. Pair them into one
    // full-width row anchored at t1's position. Done LAST so the cpu/mem and
    // vm-set collapses above still resolve their anchors against the raw keys.
    // Consequence: the pair consumes the whole row, so the cpu/mem tile that
    // followed t1 now starts the next row rather than sitting beside it.
    const _t1i = entries.findIndex(([k]) => k === 't1_pci_devices');
    const _pri = entries.findIndex(([k]) => k === 'prov_run');
    if (_t1i >= 0 && _pri >= 0) {
        const _t1e = entries[_t1i], _pre = entries[_pri];
        // Splice the later index first so the earlier one stays valid.
        const [hi, lo] = _t1i > _pri ? [_t1i, _pri] : [_pri, _t1i];
        entries.splice(hi, 1); entries.splice(lo, 1);
        entries.splice(Math.min(_t1i, entries.length), 0, [_CS_PAIR_T1_PROV, [_t1e, _pre]]);
    }
    // Human-readable tiles: scalars pretty-printed (pve_version → 9.2.3,
    // last_seen/ingested_at epoch → local datetime, bools → Yes/No, %/s units);
    // nested objects (prov_run/delete_gate/vmid_range/
    // agent_telemetry) render as readable key:value lines in a wider column-
    // spanning tile instead of a raw JSON blob (csTelemetryTile).
    const tiles = entries.map(([k, v]) => csTelemetryTile(k, v)).join('');
    const _delId = csVmHostId(h);
    // Details renders exactly ONE host, so the picker is single-select here:
    // picking a host SWITCHES to it. With the shared multi-select, ticking a
    // second host left this page rendering the first (csVmSelectedHost resolves
    // the sticky id first), so the new pick looked like it did nothing.
    csSet(`<div>${csVmHostBanner({ single: true })}
      <div class="flex justify-end gap-2 mb-3">
        <button onclick="csShowTech(this)"
          class="bg-slate-700 hover:bg-slate-800 text-white px-3 py-1.5 rounded-full text-xs font-bold"
          title="Download EVERYTHING the hub holds for this host as JSON — the complete raw telemetry record, including USB dongle state, PCI slots/ports, VM list and agent internals that are deliberately NOT rendered on screen. Built from the source record, so anything removed from this page is still in the download.">
          ⤓ Show Tech
        </button>
        <button onclick="csDeleteHost(${csJsArg(String(_delId))})"
          class="bg-red-600 hover:bg-red-700 text-white px-3 py-1.5 rounded-full text-xs font-bold"
          title="Remove this host from the VM Server view and clear its cached/stored data. Use for a host that has been intentionally shut down. If the host comes back online it will re-appear.">
          Delete host + clear cache
        </button>
      </div>
      <div class="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
        ${csStat('Node', node.hostname || '—')}${csStat('USB', csUsbCount(h))}
        ${csDongleStats(h)}
        ${csResourceStat(px)}
        ${csStat('Agent', px.agent_version || '—')}
      </div>
      ${csLinkApprovalCard(h)}
      ${csFreshnessPanel(h)}
      <p class="text-xs font-bold text-slate-500 mt-4 mb-2">USB Diagnostics</p>
      ${_csDongleDiagHost(h)}
      <div class="flex items-center justify-between mb-2">
        <p class="text-xs font-bold text-slate-500">Telemetry</p>
        <span class="text-xs text-slate-500">${entries.length} field${entries.length === 1 ? '' : 's'}</span>
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">${tiles}</div>
      <p class="text-xs font-bold text-slate-500 mt-4 mb-2">Auto-Provisioning</p>
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">${csProvisionCard(px)}</div>
      <details class="mt-4 text-xs"><summary class="cursor-pointer text-slate-500">Raw payload</summary>${csJsonDump(h)}</details>
    </div>`);
    // Progressive fill: the page is painted immediately above; fill the "Agent
    // link" cell once /api/pxmx/agents resolves (raw fetch — not csFetch-able).
    // Not awaited, so it never blocks the render.
    csFillLinkApproval(h).catch(e => console.error('csRenderVmServerDetails: link/approval fill failed', e));
}

// Delete a VM Server host row + clear its cached/stored data. For a host the
// operator has intentionally shut down that otherwise lingers as a STALE row.
// Hits DELETE /sim/api/proxmox/host/{hostname}: the hub drops the host from its
// simulations cache (immediate UI removal) and best-effort tells the owning cs
// spoke to drop it from proxmox_states so it isn't re-relayed. If the host comes
// back online it will re-appear on the next telemetry frame.
window.csDeleteHost = async function (hostname) {
    if (!hostname) return;
    if (!confirm(`Delete host '${hostname}'?\n\nThis removes it from the VM Server view and clears its cached/stored data on the hub. Use this for a host you've intentionally shut down. If it comes back online it will re-appear.`))
        return;
    try {
        const d = await csFetch(`/proxmox/host/${encodeURIComponent(hostname)}?tenant_id=${csTenant()}`,
            { method: 'DELETE' });
        if (typeof showToast === 'function') showToast((d && d.message) || 'Host removed', 'success');
        // Clear selection so the now-deleted host isn't referenced, then reload
        // the VM Server view (mirrors csVmHostAll's reload path).
        csVmSelectedHostIds = [];
        csVmSelectedHostId = '';
        loadCSData('VM Server', currentSubChild || 'VMs', true);
    } catch (e) {
        console.error('csDeleteHost: delete failed', e);
        if (typeof showToast === 'function') showToast('Delete failed: ' + (e.message || e), 'error');
    }
};

// ── Clients / Central (per-spoke, from the aggregate reads) ────
async function csRenderVmServerClients() {
    csSetToolbar('');
    try { await csVmLoad(); } catch (e) { console.error('csRenderVmServerClients: vm load failed', e); csSet(csErrorBox('Could not load', e)); return; }
    const h = csVmSelectedHost();
    let clients = [];
    try {
        const data = await csFetch(`/aggregate/clients?tenant_id=${csTenant()}`);
        const row = (data && data.clients || []).find(c => c.spoke_id === (h && h.spoke_id));
        clients = row ? (row.clients || []) : [];
    } catch (e) { console.error('csRenderVmServerClients: per-host clients fetch failed', e); }
    const rows = clients.map(c => `<tr>
      <td class="px-3 py-2 text-sm">${csEscape(c.hostname || c.id || '—')}</td>
      <td class="px-3 py-2 text-slate-500">${csEscape(c.platform || c.hw_type || '—')}</td>
      <td class="px-3 py-2">${csOnlineBadge(c.online)}</td>
      <td class="px-3 py-2 font-mono text-xs">${csEscape(c.simulation_id || '—')}</td>
    </tr>`).join('');
    csSet(`<div>${csVmHostBanner()}${csTable(['Client', 'Platform', 'Online', 'Simulation'], rows)}</div>`);
}

async function csRenderVmServerCentral() {
    csSetToolbar('');
    try { await csVmLoad(); } catch (e) { console.error('csRenderVmServerCentral: vm load failed', e); csSet(csErrorBox('Could not load', e)); return; }
    const h = csVmSelectedHost();
    let central = {};
    try {
        const data = await csFetch(`/aggregate/central?tenant_id=${csTenant()}`);
        const row = (data && data.spokes || []).find(s => s.spoke_id === (h && h.spoke_id));
        central = (row && row.central_status) || {};
    } catch (e) { console.error('csRenderVmServerCentral: per-host central fetch failed', e); }
    const status = central.status || central.token_state || 'unknown';
    const wc = central.wireless_clients || 0;
    const ha = central.hardware_alerts || 0;
    csSet(`<div>${csVmHostBanner()}
      <div class="grid grid-cols-3 gap-3 mb-4">${csStat('Status', status)}${csStat('Wireless', wc)}${csStat('Alerts', ha)}</div>
      <details class="text-xs"><summary class="cursor-pointer text-slate-500">Raw central payload</summary>${csJsonDump(central)}</details>
    </div>`);
}

// ── Setup → Diagnostics: CS Bridge Status (hub-side relay state per agent) ───
// Lets an Azure-hub operator diagnose "why isn't svr-02 deleting?" without SSH:
// per agent, the bridge decision (ACTIVE / SKIP not-enabled / SKIP no-cs-spoke)
// + relay outcome counters (accepted / re-queued / gave-up / completed / failed)
// + the last outcome ts. The same data is in the hub log (WebUI Logs →
// Simulations) as greppable [cs-bridge] lines; this panel surfaces it structured.
// Read-only; refreshes on render. Global across the tenant's agents — that's
// why it lives under Setup/Diagnostics, not under a host-scoped VM Server tab.
// Spoke Repo / Update Status cards (Setup → Diagnostics) — from
// /aggregate/api-server's health.repo (CS_GET_REPO_STATUS). Answers "did my push
// reach the spoke?" from the UI: branch, served VERSION, key script versions,
// and warnings when a spoke tracks a non-main branch (main pushes never arrive)
// or is serving pre-split scripts.
function _csRepoStatusSection(apiData) {
    const spokes = (apiData && apiData.spokes) || [];
    const esc = csEscape;
    // Compact row per spoke, matching the DHCP / sim-tag health panels: the
    // 4-cell csStat grid this replaced was ~5x taller per spoke and pushed the
    // rest of Diagnostics below the fold on a 4-spoke fleet. Same facts, two
    // lines — headline on top, the forensic detail in a mono strip beneath.
    const cards = spokes.map(sp => {
        const rp = ((sp.api_server || {}).health || {}).repo;
        const name = sp.spoke_name || sp.display_name || sp.spoke_id;
        const online = (typeof csOnlineBadge === 'function') ? csOnlineBadge(sp.spoke_online) : '';
        if (!rp) {
            return `<div class="border border-slate-200 rounded-md p-3 mb-2">
                <div class="flex items-center justify-between gap-2">
                  <span class="text-xs font-bold text-slate-600">${esc(name)}</span>${online}
                </div>
                <div class="text-xs text-slate-500 italic mt-1">repo status unavailable — spoke offline or pre-update</div>
              </div>`;
        }
        const rs = rp.scripts || {};
        const warns = [];
        if (rp.configured_branch && rp.configured_branch !== 'main') {
            warns.push([`tracks branch <b>${esc(rp.configured_branch)}</b>, not <b>main</b> — pushes to main won't reach this spoke`, 'text-amber-600']);
        }
        if (!rp.dns_latency_present) {
            warns.push(['dns_latency.sh missing — serving pre-split client scripts', 'text-red-500']);
        }
        // Branch + served VERSION are the two facts that answer "did my push
        // land"; they ride the header so a healthy spoke is one glance.
        const branchCls = (rp.configured_branch && rp.configured_branch !== 'main')
            ? 'text-amber-700 bg-amber-50 border-amber-200' : 'text-slate-600 bg-white border-slate-200';
        return `<div class="border border-slate-200 rounded-md p-3 mb-2">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <span class="text-xs font-bold text-slate-600">${esc(name)}</span>
              <span class="flex flex-wrap items-center gap-2 justify-end">
                ${online}
                <span class="border rounded-full px-2 py-0.5 text-xs font-bold ${branchCls}">${esc(rp.configured_branch || 'branch ?')}</span>
                <span class="text-xs text-slate-500">v${esc(rp.served_version || '?')}</span>
              </span>
            </div>
            <div class="text-xs text-slate-500 font-mono mt-1 break-all">simulation.sh ${esc(rs['simulation.sh'] || '?')} · dns_latency.sh ${esc(rp.dns_latency_present ? (rs['dns_latency.sh'] || 'yes') : 'MISSING')} · dns_fail ${esc(rs['dns_fail.sh'] || '?')} · head ${esc(rp.head || '?')} · checked-out ${esc(rp.checked_out_branch || '?')} · source ${esc(rp.source_of_truth || '?')}</div>
            ${warns.map(([w, c]) => `<div class="text-xs ${c} mt-1">⚠️ ${w}</div>`).join('')}
          </div>`;
    }).join('');
    // Two-up on wide screens so a 4-spoke fleet fills the width instead of
    // stacking four narrow full-width cards down the page.
    return cards
        ? `<div class="grid grid-cols-1 xl:grid-cols-2 gap-2">${cards}</div>`
        : '<p class="text-xs text-slate-500 italic">No spokes reporting.</p>';
}

// ── Diagnostics page shell ───────────────────────────────────────────────────
// Every panel used to render expanded, each under its own paragraph of prose, so
// finding the one broken thing meant scrolling past everything healthy. Sections
// are now collapsibles carrying a one-line verdict in the header: the page is
// scannable at a glance, and anything with a problem auto-opens while healthy
// sections stay shut. The prose moved into an "ℹ What this means" sub-collapsible
// — still there when you need it, out of the way when you don't.
const _CS_DIAG_TONE = {
    ok:   { dot: 'bg-green-500', cls: 'text-slate-500' },
    warn: { dot: 'bg-amber-400', cls: 'text-amber-700' },
    bad:  { dot: 'bg-red-500',   cls: 'text-red-600' },
    idle: { dot: 'bg-slate-300', cls: 'text-slate-500' },
};

// Section data for the page-level Copy button. Each renderer stashes its payload
// here as it loads; csCopyAllDiagnostics flattens whatever has arrived.
window._csDiagData = window._csDiagData || {};

// ── Tile primitives, matching the Telemetry Freshness panel ──────────────────
// Same treatment as csFreshnessPanel: bordered white tile, micro-caps label,
// mono value, optional hint — laid out on a responsive grid that FILLS the
// width. The point is that the numbers you scan for sit in fixed-width tiles
// across the screen instead of wrapping inside a paragraph.
function csDiagTile(label, val, hint, tone) {
    const v = tone === 'bad' ? 'text-red-600'
        : tone === 'warn' ? 'text-amber-600'
        : tone === 'good' ? 'text-primary-text' : 'text-slate-700';
    return `<div class="rounded-md border border-slate-200 bg-white px-3 py-2">
        <div class="text-xs text-slate-500">${csEscape(label)}</div>
        <div class="text-sm font-mono font-bold ${v} truncate" title="${csEscape(val)}">${csEscape(val)}</div>
        ${hint ? `<div class="text-xs text-slate-500 truncate" title="${csEscape(hint)}">${csEscape(hint)}</div>` : ''}</div>`;
}

// Default 5-up on large screens, matching the freshness grid.
function csDiagTiles(tiles, cols) {
    return `<div class="grid grid-cols-2 sm:grid-cols-3 ${cols || 'lg:grid-cols-5'} gap-2 mb-3">${tiles.join('')}</div>`;
}

// Group label inside a section (freshness's "Agent collect phase — last tick").
function csDiagSub(text, right) {
    return `<div class="flex items-center justify-between mb-2 flex-wrap gap-2 mt-3">
      <p class="text-xs font-bold text-slate-500">${csEscape(text)}</p>
      ${right ? `<span class="text-xs text-slate-500">${right}</span>` : ''}</div>`;
}

// Footer note, freshness's closing-paragraph treatment.
function csDiagNote(html) {
    return `<div class="text-xs text-slate-500 mt-2">${html}</div>`;
}

function csDiagSection(id, title, opts) {
    const o = opts || {};
    const tone = _CS_DIAG_TONE[o.tone || 'idle'] || _CS_DIAG_TONE.idle;
    return `<details id="${id}-wrap" class="hpe-card rounded-lg shadow-sm p-0 mb-3"${o.open ? ' open' : ''}>
      <summary class="cursor-pointer select-none px-5 py-3 flex items-center gap-3">
        <span id="${id}-dot" class="inline-block w-2.5 h-2.5 rounded-full ${tone.dot} shrink-0"></span>
        <span class="text-sm font-bold text-navy shrink-0">${csEscape(title)}</span>
        <span id="${id}-sum" class="text-xs ${tone.cls} truncate">${o.summary || ''}</span>
        <span class="ml-auto flex items-center gap-2 shrink-0">${o.actions || ''}</span>
      </summary>
      <div class="px-5 pb-5">
        ${o.help ? `<details class="mb-3"><summary class="cursor-pointer text-xs text-slate-500 hover:text-slate-600">ℹ What this means</summary>
          <div class="text-xs text-slate-500 mt-1 leading-relaxed">${o.help}</div></details>` : ''}
        <div id="${id}">${o.body || '<p class="text-slate-500 italic text-xs">Loading…</p>'}</div>
      </div>
    </details>`;
}

// Set a section's verdict once its data lands. A non-ok tone auto-opens the
// section — a problem must never be hidden behind a collapsed header.
function csDiagSummary(id, tone, text) {
    const t = _CS_DIAG_TONE[tone] || _CS_DIAG_TONE.idle;
    const dot = document.getElementById(`${id}-dot`);
    const sum = document.getElementById(`${id}-sum`);
    const wrap = document.getElementById(`${id}-wrap`);
    if (dot) dot.className = `inline-block w-2.5 h-2.5 rounded-full ${t.dot} shrink-0`;
    if (sum) { sum.className = `text-xs ${t.cls} truncate`; sum.textContent = text || ''; }
    if (wrap && (tone === 'warn' || tone === 'bad')) wrap.open = true;
}

// Buttons live inside <summary>, where a click would toggle the collapsible.
function csDiagStop(ev) { ev.preventDefault(); ev.stopPropagation(); }
window.csDiagStop = csDiagStop;

// ── Copy the whole page as plain text ────────────────────────────────────────
// The single most useful thing when reporting an issue: one paste carrying every
// section. Stamped with the fetch time and an explicit staleness warning —
// pasting an unrefreshed panel into a ticket has already caused an
// already-fixed spoke to be reported as still failing.
function _csDiagBridgeText(snap) {
    if (!snap || !snap.available) return 'CS BRIDGE: not available (bridge poller has not completed a cycle)';
    const L = [`CS BRIDGE — ${(snap.agents || []).length} agent(s), cycle ${snap.cycle || '?'}`,
               `  timeouts: spoke→agent fast ${snap.configured_fast_s ?? '?'}s / long ${snap.configured_long_s ?? '?'}s` +
               `; hub→spoke ${snap.relay_timeout_s ?? '?'}s / ${snap.relay_timeout_long_s ?? '?'}s; max retries ${snap.max_retries ?? '?'}`];
    (snap.agents || []).forEach(a => {
        L.push(`  ${a.agent_id || '?'} (${a.hostname || '?'}) via ${a.host_spoke || '?'}`);
        L.push(`    decision=${a.decision || '?'} inbox=${a.last_inbox_count ?? 0} accepted=${a.accepted || 0} ` +
               `requeued=${a.requeued || 0} gave_up=${a.gave_up || 0} completed=${a.completed || 0} failed=${a.failed || 0}`);
        if (a.last_outcome) L.push(`    last=${a.last_outcome} @ ${a.last_ts_iso || ''}`);
    });
    return L.join('\n');
}

function _csDiagRepoText(apiData) {
    const spokes = (apiData && apiData.spokes) || [];
    if (!spokes.length) return 'REPO STATUS: no spokes reported';
    const L = [`REPO / UPDATE STATUS — ${spokes.length} spoke(s)`];
    spokes.forEach(sp => {
        const rp = ((sp.api_server || {}).health || {}).repo;
        const name = sp.spoke_name || sp.display_name || sp.spoke_id;
        if (!rp) { L.push(`  ${name}: repo status unavailable (offline or pre-update)`); return; }
        L.push(`  ${name}: branch=${rp.configured_branch || '?'} version=${rp.served_version || rp.version || '?'}` +
               `${rp.configured_branch && rp.configured_branch !== 'main' ? '  ** NOT main — pushes to main will not reach this spoke **' : ''}` +
               `${rp.dns_latency_present === false ? '  ** dns_latency.sh MISSING **' : ''}`);
    });
    return L.join('\n');
}

function _csDiagDongleText(hosts) {
    const L = ['MISSING DONGLES'];
    let any = false;
    (hosts || []).forEach(h => {
        const d = (h.proxmox || {}).usb_diagnostics;
        const name = h.spoke_name || h.spoke_hostname || h.spoke_id || '?';
        if (!d || !d.generated_at) { L.push(`  ${name}: no diagnostic reported (agent likely predates this feature)`); return; }
        any = true;
        const u = d.uhubctl || {};
        const _bb = d.boot_baseline || {};
        L.push(`  ${name}: ${(d.lost_since_boot || []).length} LOST since boot / ` +
               `${((d.passed_through || []).length + (d.boot_passthrough || []).length)} passed-through / ` +
               `${((d.lost_transient || []).length + (d.missing_transient || []).length)} transient / ` +
               `${(d.missing || []).length} missing(roster) / ${d.present_count ?? '?'} present` +
               `  boot_baseline=${_bb.count ?? '?'}${_bb.trusted === false ? ' (UNTRUSTED — taken mid-boot)' : ''}` +
               `  uhubctl=${u.supported ? 'SUPPORTED (' + (u.ppps_hubs || []).length + ' PPPS hub)' : u.installed ? 'installed, no PPPS hub' : 'not installed'}`);
        (d.missing || []).forEach(m => L.push(`    ${m.bus_path} [${m.location || 'location unknown'}] ${m.vidpid} ${m.product} — missing ${m.missing_for_s != null ? m.missing_for_s + 's' : '?'}`));
        (d.causes || []).forEach(c => L.push(`    CAUSE [${c.confidence}] ${c.cause}: ${c.detail}` + (c.remedy ? ` | FIX: ${c.remedy}` : '')));
        const k = d.kernel || {};
        L.push(`    kernel(${k.window_s || 0}s): ` + (!k.available ? 'UNREADABLE (not the same as clean)'
            : Object.entries(k.totals || {}).map(([a, b]) => `${a}=${b}`).join(' ') || 'no USB errors'));
        (k.samples || []).slice(0, 8).forEach(s => L.push(`      ${s}`));
        const autoN = (d.power || []).filter(p => p && p.autosuspend_enabled).length;
        L.push(`    autosuspend: ${autoN}/${(d.power || []).length} devices on 'auto'` +
               `   controllers: ${(d.controllers || []).map(c => c.pci_address + ' [' + (c.loc_label || '?') + '] (' + c.device_count + ')').join(' ') || '—'}`);
        const gw = (h.proxmox || {}).guest_watchdog || {};
        if (gw.ran_at) {
            L.push(`    guest-watchdog: checked=${gw.checked} responding=${gw.responding} ` +
                   `reset=[${(gw.reset || []).join(' ')}] cycled=[${(gw.power_cycled || []).join(' ')}] ` +
                   `started=[${(gw.started || []).join(' ')}] skipped=${gw.skipped}`);
        }
    });
    if (!any && L.length === 1) L.push('  (no host reported a dongle diagnostic)');
    return L.join('\n');
}

function csCopyAllDiagnostics(btn) {
    const D = window._csDiagData || {};
    const stamp = D.fetched_at || new Date().toLocaleString();
    const parts = [
        `LM DIAGNOSTICS — tenant ${(typeof csTenant === 'function' ? csTenant() : '?')}`,
        `captured ${stamp}  (this is the last FETCHED data — press Refresh for live values)`,
        '', _csDiagRepoText(D.repo), '', _csDiagBridgeText(D.bridge),
        '', _csDiagDongleText(D.hosts),
        '', (typeof _csSimTagHealthText === 'function' ? _csSimTagHealthText(D.tagHealth) : ''),
        '', (typeof _csDhcpHealthText === 'function' ? _csDhcpHealthText(window._csDhcpLast || {}) : ''),
    ];
    csCopyText(parts.join('\n'), btn);
}
window.csCopyAllDiagnostics = csCopyAllDiagnostics;

async function csRenderSetupDiagnostics() {
    csSetToolbar('');
    // Repo/update status per spoke (best-effort; shown even if the CS bridge
    // isn't up yet — it's the "did my change reach the spoke?" panel).
    let repoSection = '';
    window._csDiagData = window._csDiagData || {};
    window._csDiagData.fetched_at = new Date().toLocaleString();
    try {
        const apiData = await csFetch(`/aggregate/api-server?tenant_id=${csTenant()}`);
        window._csDiagData.repo = apiData;          // for the page-level Copy
        repoSection = _csRepoStatusSection(apiData);
    } catch (e) { console.error('csRenderSetupDiagnostics: api-server fetch failed', e); }
    let snap = null;
    try {
        snap = await csFetch(`/${csTenant()}/cs-bridge-status?tenant_id=${csTenant()}`);
        window._csDiagData.bridge = snap;
    } catch (e) { console.error('csRenderSetupDiagnostics: load failed', e); csSet(`<div>${repoSection}${csErrorBox('Could not load CS bridge status', e)}</div>`); return; }
    if (!snap || !snap.available) {
        csSet(`<div>${repoSection}
          <p class="text-sm text-slate-500">CS bridge not started on this hub yet. The bridge poller runs on the hub; status appears here once it completes its first cycle (a few seconds after hub boot).</p>
        </div>`);
        return;
    }
    const agents = snap.agents || [];
    // Collapse CS-disabled (SKIP not-enabled) agents out of the table per the
    // "hide non-CS everywhere in the cs app" rule — their host + VMs are already
    // hidden in VM Server; the Diagnostics panel keeps a one-line count so the
    // "why isn't svr-02 deleting" diagnostic the panel exists for still surfaces
    // *that* an agent is disabled, without listing the disabled agent/VMs.
    const _disabled = agents.filter(a => (a.decision || '').startsWith('SKIP not-enabled'));
    const _shown = agents.filter(a => !(a.decision || '').startsWith('SKIP not-enabled'));
    const _cfgFast = snap.configured_fast_s != null ? `${snap.configured_fast_s}s` : '15s (default)';
    const _cfgLong = snap.configured_long_s != null ? `${snap.configured_long_s}s` : '60s (default)';
    const cfg = csDiagSub('Relay configuration') + csDiagTiles([
        csDiagTile('Cycle', snap.cycle || '—', 'bridge poll phase'),
        csDiagTile('Max retries', String(snap.max_retries ?? '—'), 'before gave-up'),
        csDiagTile('Spoke→agent fast', _cfgFast, 'configured'),
        csDiagTile('Spoke→agent long', _cfgLong, 'configured'),
        csDiagTile('Hub→spoke', `${snap.relay_timeout_s ?? '—'}s / ${snap.relay_timeout_long_s ?? '—'}s`, 'actual fast / long'),
    ]) + csDiagNote('Set the spoke→agent windows in <b>Setup → General → Agent Relay Timeouts</b>. Hub→spoke tracks the configured value +5s (never below the env default) so the hub does not pre-empt the spoke\'s wait. If hub→spoke still shows the env defaults (16s/65s) after saving General, the save did not reach global_config — re-save.');
    // 11 columns forced a horizontal scroll on every screen width. The five
    // counters collapse into ONE mono "queue" cell (zeros greyed so a nonzero
    // number is what your eye lands on), and hostname rides under the agent id
    // rather than owning a column. Five columns fit without scrolling.
    const _n = (v, cls) => {
        const num = Number(v || 0);
        return `<span class="${num ? cls : 'text-slate-500'}">${csEscape(String(num))}</span>`;
    };
    const head = ['Agent', 'Via (host spoke)', 'Decision', 'Queue (in·ok·rq·gave·done·fail)', 'Last outcome'];
    const body = _shown.map(a => {
        const _decClass = (a.decision || '').startsWith('ACTIVE') ? 'text-emerald-600' :
                         (a.decision || '').startsWith('SKIP') ? 'text-amber-600' : 'text-slate-500';
        return `<tr class="border-b border-slate-100 hover:bg-slate-50 align-top">
      <td class="px-4 py-2">
        <div class="text-xs font-medium text-slate-700" title="${csEscape(a.agent_id || '')}">${csEscape(String(a.hostname || _spokeLabelFor(a.agent_id || '') || '—').toUpperCase())}</div>
      </td>
      <td class="px-4 py-2 text-xs text-slate-500" title="${csEscape(a.host_spoke || '')}">${csEscape(String(a.host_spoke ? _spokeLabelFor(a.host_spoke) : '—').toUpperCase())}</td>
      <td class="px-4 py-2 text-xs ${_decClass}">${csEscape(a.decision || '—')}</td>
      <td class="px-4 py-2 font-mono text-xs whitespace-nowrap" title="inbox · accepted · re-queued · gave up · completed · failed">
        ${_n(a.last_inbox_count, 'text-slate-600')}<span class="text-slate-500">·</span>${_n(a.accepted, 'text-emerald-600')}<span class="text-slate-500">·</span>${_n(a.requeued, 'text-amber-600')}<span class="text-slate-500">·</span>${_n(a.gave_up, 'text-red-600')}<span class="text-slate-500">·</span>${_n(a.completed, 'text-slate-600')}<span class="text-slate-500">·</span>${_n(a.failed, 'text-red-600')}
      </td>
      <td class="px-4 py-2 text-xs text-slate-500">${csEscape(a.last_outcome ? (a.last_outcome + ' @ ' + (a.last_ts_iso || '')) : '—')}</td>
    </tr>`;
    }).join('');
    // Section verdicts, computed once so the collapsed headers are honest.
    const _stuck = _shown.filter(a => Number(a.gave_up || 0) || Number(a.failed || 0)).length;
    const _bridgeTone = _stuck ? 'bad' : (_shown.length ? 'ok' : 'warn');
    const _bridgeSum = _shown.length
        ? `${_shown.length} agent(s)` + (_stuck ? ` · ${_stuck} with gave-up/failed commands` : ' · no stuck commands')
          + (_disabled.length ? ` · ${_disabled.length} hidden (CS disabled)` : '')
        : 'no active agents seen';
    const _repoSpokes = ((window._csDiagData || {}).repo || {}).spokes || [];
    const _offBranch = _repoSpokes.filter(sp => {
        const rp = ((sp.api_server || {}).health || {}).repo;
        return rp && rp.configured_branch && rp.configured_branch !== 'main';
    }).length;
    const _repoTone = _offBranch ? 'warn' : (_repoSpokes.length ? 'ok' : 'idle');
    const _repoSum = _repoSpokes.length
        ? `${_repoSpokes.length} spoke(s)` + (_offBranch ? ` · ${_offBranch} tracking a non-main branch` : ' · all on main')
        : 'no repo status reported';
    const _disabledLine = _disabled.length
      ? `<p class="text-xs text-amber-600 mb-2">${csEscape(String(_disabled.length))} agent(s) hidden (CS disabled) — enable in Agent Config to manage their VMs.</p>`
      : '';
    const _btn = 'text-xs px-3 py-1 rounded-full border border-slate-300 text-slate-600 hover:bg-slate-50';
    const _act = (label, fn, title) =>
        `<button type="button" onclick="csDiagStop(event); ${fn}" class="${_btn}" title="${csEscape(title || '')}">${label}</button>`;

    csSet(`<div>
      <div class="hpe-card rounded-lg shadow-sm p-5 mb-4 flex flex-wrap items-center gap-3">
        <div>
          <p class="text-lg font-bold text-navy">Diagnostics</p>
          <p class="text-xs text-slate-500">Captured ${csEscape(window._csDiagData.fetched_at)} — sections with a problem open automatically.</p>
        </div>
        <div class="ml-auto flex items-center gap-2">
          <button type="button" onclick="csCopyAllDiagnostics(this)" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-2 rounded-full text-xs font-bold" title="Copy EVERY section below as plain text — repo status, CS bridge, missing dongles, sim tags and sim DHCP. Paste straight into a ticket or chat.">⧉ Copy all diagnostics</button>
          <button type="button" onclick="csRenderSetupDiagnostics()" class="${_btn}">↻ Refresh all</button>
        </div>
      </div>

      ${csDiagSection('cs-diag-repo', 'Repo & update status', {
        tone: _repoTone, summary: _repoSum, open: _repoTone !== 'ok',
        body: repoSection || '<p class="text-xs text-slate-500 italic">No repo status reported.</p>',
        help: 'Did my push actually reach the spoke? <b>Branch</b> and the served <b>VERSION</b> are the two facts that answer it. A spoke tracking a non-main branch will never see pushes to main.',
      })}

      ${csDiagSection('cs-diag-bridge', 'CS bridge — per-agent relay', {
        tone: _bridgeTone, summary: _bridgeSum, open: _bridgeTone !== 'ok',
        body: `${_disabledLine}${_shown.length ? csTable(head, body) : '<p class="text-sm text-slate-500">No active agents seen yet.</p>'}${cfg}`,
        help: `ACTIVE = the bridge is polling + relaying this agent's queue. <b>Via</b> = the spoke the agent is actually connected to; <b>cs_spoke</b> in the Decision is the tenant's queue broker (one per tenant). The <b>Queue</b> cell reads <code>in·ok·rq·gave·done·fail</code>: <b>in</b> = commands found in the agent's inbox last poll (0 with 0 accepted = nothing queued / hostname-key mismatch; &gt;0 with 0 accepted = relay path issue). <b>rq</b> climbing = agent too busy to ACK (transient, retried to max). <b>gave</b>/<b>fail</b> = retries exhausted or a genuine rejection. SKIP no-cs-spoke = no client-sim spoke bound to the tenant. Same data streams to <b>WebUI Logs → Simulations</b> as <code>[cs-bridge]</code> lines.`,
      })}

      ${csDiagSection('cs-dongle-diag', 'Missing dongles — probable cause', {
        actions: _act('⌫ Purge history', 'csClearUsbHistory(\'\')',
                      'Forget the presence roster + boot baseline on every spoke. Use after moving dongles or pulling a controller card, so "missing" is recounted from what is actually attached. Quarantine and exclusions untouched.')
               + _act('↻', 'csRenderDongleDiag()', 'Refresh this panel'),
        help: 'Where dongles went when a host\'s <code>lsusb</code> count decays over days. The agent keeps a persisted roster of every certified dongle it has ever seen, so a bus that stops appearing is reported as <b>missing</b> rather than silently vanishing from the totals. The provisioning health ladder cannot recover these: its <code>usb_reset</code> rung writes <code>/sys/bus/usb/devices/&lt;bus&gt;/authorized</code>, which stops existing the moment the device leaves the bus. Causes are ranked from kernel evidence tied to the missing bus; <b>uhubctl</b> reports whether per-port power cycling is possible on this host at all.',
      })}

      ${csDiagSection('cs-sim-tag-health', 'Sim label (tag) health', {
        actions: _act('⧉', 'csCopySimTagHealth(this)', 'Copy this panel as plain text')
               + _act('↻', 'csRenderSimTagHealth()', 'Refresh this panel'),
        help: 'Why a host shows no / stale / wrong <code>sim-</code> tags. Tagging is <b>per spoke</b> — each dispatches only to the agents connected to it — so a host whose agent does not resolve is never tagged and its VMs keep whatever tags they had. Per VM: <b>Desired</b> is what the engine says the client is running, <b>Actual</b> is what is on the box.',
      })}

      ${csDiagSection('cs-dhcp-health', 'Sim DHCP (Kea) health', {
        actions: _act('⧉', 'csCopyDhcpHealth(this)', 'Copy this panel as plain text — including last errors and notes')
               + _act('↻', 'csRenderDhcpHealth()', 'Refresh this panel'),
        help: 'The cs-owned Kea instance (<code>kea-dhcp4-sim</code>) serving the isolated sim-client network. <b>Serving</b> needs all of: the unit active, the configured NIC present, and a lease DB. A crash-looping Kea hands out nothing while the spoke itself looks perfectly healthy, which is why this is separate from spoke status.',
      })}
    </div>`);
    csRenderDhcpHealth();
    csRenderSimTagHealth();
    csRenderDongleDiag();
}

// ── Missing-dongle diagnostics (Setup → Diagnostics) ────────────────────────
// Renders the agent's usb_diagnostics snapshot per host: what's gone, the ranked
// probable cause, and whether the uhubctl power-cycle path exists on that box.
//
// Deliberate distinction throughout: "no dongles missing" and "the agent hasn't
// reported a diagnostic yet" render DIFFERENTLY. An empty panel that reads as
// "all good" when the agent is simply too old to send the field would hide the
// exact problem this panel was built to surface.
const _CS_CAUSE_STYLE = {
    high:    'border-red-200 bg-red-50 text-red-700',
    medium:  'border-amber-200 bg-amber-50 text-amber-700',
    low:     'border-slate-200 bg-slate-50 text-slate-600',
    unknown: 'border-slate-200 bg-slate-50 text-slate-500',
};

function _csDongleDiagHost(h) {
    const px = h.proxmox || {};
    const d = px.usb_diagnostics;
    const name = csEscape(String(h.spoke_name || h.spoke_hostname || h.spoke_id || '?').toUpperCase());
    if (!d || !d.generated_at) {
        return `<div class="border border-slate-200 rounded-lg p-3 mb-3">
          <div class="flex items-center justify-between mb-1">
            <span class="font-mono text-xs font-bold text-slate-600">${name}</span>
            <span class="text-xs text-slate-500">no diagnostic reported</span>
          </div>
          <p class="text-xs text-slate-500">This host's agent has not sent a dongle diagnostic. That is <b>not</b> the same as "no dongles missing" — it usually means the agent predates this feature and needs an update.</p>
        </div>`;
    }
    const missing = Array.isArray(d.missing) ? d.missing : [];
    // Absent BY DESIGN: their PCI controller was handed to a VM (T1/T3
    // passthrough), so the host correctly stops seeing them — ~4 per host. Kept
    // out of the "missing" count so that number only ever means "lost".
    const passed = Array.isArray(d.passed_through) ? d.passed_through : [];
    // Boot-anchored losses: present at boot, gone now, excluding controllers
    // handed to VMs and dongles too briefly attached to be inventory. This is
    // the authoritative "what should be here and is not".
    const lost = Array.isArray(d.lost_since_boot) ? d.lost_since_boot : [];
    const bootPt = Array.isArray(d.boot_passthrough) ? d.boot_passthrough : [];
    const transient = (Array.isArray(d.lost_transient) ? d.lost_transient : [])
        .concat(Array.isArray(d.missing_transient) ? d.missing_transient : []);
    const bb = d.boot_baseline || {};
    const causes = Array.isArray(d.causes) ? d.causes : [];
    const kernel = d.kernel || {};
    const power = Array.isArray(d.power) ? d.power : [];
    const autoN = power.filter(p => p && p.autosuspend_enabled).length;
    const ctrls = Array.isArray(d.controllers) ? d.controllers : [];
    const nowS = Date.now() / 1000;
    const age = d.generated_at ? csAgeShort(nowS - d.generated_at) + ' ago' : '—';

    // Physical location, recorded by the agent while the dongle was still
    // present. "0000:80:14.0" means nothing at the rack; "PCIe slot 1 · port 3"
    // is the whole point of the field. Older agents don't send it -> em dash.
    const missRows = missing.map(m => `<tr>
      <td class="px-3 py-1.5 font-mono text-xs">${csEscape(m.bus_path || '—')}</td>
      <td class="px-3 py-1.5 text-xs text-slate-600">${csEscape(m.location || '—')}</td>
      <td class="px-3 py-1.5 text-xs text-slate-600">${csEscape(m.product || '—')}</td>
      <td class="px-3 py-1.5 font-mono text-xs text-slate-500">${csEscape(m.vidpid || '—')}</td>
      <td class="px-3 py-1.5 text-xs text-slate-500">${csEscape(m.last_seen ? csAgeShort(nowS - m.last_seen) + ' ago' : '—')}</td>
      <td class="px-3 py-1.5 text-xs ${m.missing_for_s > 86400 ? 'text-red-600 font-bold' : 'text-amber-600'}">${m.missing_for_s != null ? csEscape(csAgeShort(m.missing_for_s)) : '—'}</td>
    </tr>`).join('');

    const causeCards = causes.map(c => {
        const cls = _CS_CAUSE_STYLE[c.confidence] || _CS_CAUSE_STYLE.low;
        return `<div class="border rounded-md p-2 mb-1.5 ${cls}">
          <div class="flex items-center gap-2 mb-0.5">
            <span class="text-xs font-bold">${csEscape(c.cause || '—')}</span>
            <span class="text-xs opacity-70">${csEscape(c.confidence || '')}</span>
          </div>
          <p class="text-xs opacity-90">${csEscape(c.detail || '')}</p>
          ${c.remedy ? `<p class="text-xs mt-1"><b>Fix:</b> ${csEscape(c.remedy)}</p>` : ''}
        </div>`;
    }).join('');

    // Guest-agent watchdog last sweep, as a tile: an automatic VM reset or power
    // cycle should be attributable at a glance, not buried in raw telemetry.
    const gw = px.guest_watchdog || {};
    const gwActs = (gw.reset || []).length + (gw.power_cycled || []).length + (gw.started || []).length;
    const gwTile = !gw.ran_at
        ? { val: '—', hint: 'no sweep reported', tone: null }
        : { val: `${gw.responding ?? '?'}/${gw.checked ?? '?'}`,
            hint: gwActs ? `${(gw.reset || []).length} reset · ${(gw.power_cycled || []).length} cycled · ${(gw.started || []).length} started`
                         : 'guests responding, no action taken',
            tone: gwActs ? 'warn' : 'good' };

    const kTotals = Object.entries(kernel.totals || {});
    // Who caused these? The recovery ladder's usb_reset writes authorized 0/1,
    // which the kernel logs as a disconnect -- a category counted as evidence.
    // Without the split, the agent's own recovery attempts read back as proof
    // the dongle is failing. Only SPONTANEOUS events are evidence of hardware.
    const attr = kernel.attribution || null;
    const attrLine = (attr && (attr.self_inflicted || attr.spontaneous))
        ? `<div class="mt-1 text-xs ${attr.spontaneous ? 'text-slate-600' : 'text-slate-500'}">`
          + `<b>${csEscape(String(attr.spontaneous))}</b> spontaneous`
          + (attr.self_inflicted
              ? ` · <span class="text-slate-500">${csEscape(String(attr.self_inflicted))} self-inflicted (agent usb_reset — not hardware evidence)</span>`
              : '')
          + (attr.spontaneous === 0 && attr.self_inflicted
              ? ` — <span class="text-primary-text font-bold">every logged event was ours; no hardware fault evidenced</span>`
              : '')
          + `</div>`
        : '';
    const kernelLine = !kernel.available
        ? '<span class="text-amber-600">kernel log unreadable — evidence could not be checked (not the same as a clean log)</span>'
        : kTotals.length
            ? kTotals.map(([k, v]) => `<span class="mr-3"><b>${csEscape(k)}</b> ${csEscape(String(v))}</span>`).join('')
            : '<span class="text-slate-500">no USB errors logged in the window</span>';

    const u = d.uhubctl || {};
    const kTotalN = kTotals.reduce((n, [, v]) => n + Number(v || 0), 0);
    // Hub tier. Renders NOTHING when there is no external hub -- which is the
    // current fleet -- so this stays dark until one is fitted rather than
    // showing an empty section forever. Root hubs are the controller itself and
    // are only worth listing alongside a real hub, for contrast.
    const hubs = Array.isArray(d.hubs) ? d.hubs : [];
    const realHubs = hubs.filter(h => h && !h.is_root_hub);
    const hubHtml = !realHubs.length ? '' : `
      <p class="text-xs font-bold text-slate-500 mt-3 mb-1">USB hubs</p>
      <div class="overflow-x-auto">${csTable(['Hub', 'Product', 'Ports', 'Attached', 'Power', 'Per-port power'],
        realHubs.map(h => {
            const over = Number(h.attached || 0) > Number(d.hub_dongle_ceiling || 7);
            return `<tr>
              <td class="px-3 py-1.5 font-mono text-xs">${csEscape(h.bus_path || '—')}</td>
              <td class="px-3 py-1.5 text-xs text-slate-600">${csEscape(h.product || '—')}</td>
              <td class="px-3 py-1.5 text-xs text-slate-500">${csEscape(String(h.ports != null ? h.ports : '—'))}</td>
              <td class="px-3 py-1.5 text-xs ${over ? 'text-red-600 font-bold' : 'text-slate-700'}">${csEscape(String(h.attached != null ? h.attached : '—'))}${over ? ` / ${csEscape(String(d.hub_dongle_ceiling || 7))}` : ''}</td>
              <td class="px-3 py-1.5 text-xs ${h.self_powered ? 'text-slate-600' : 'text-amber-600 font-bold'}">${h.self_powered ? 'self-powered' : 'bus-powered'}</td>
              <td class="px-3 py-1.5 text-xs">${h.ppps
                  ? '<span class="px-1.5 py-0.5 rounded text-xs font-bold bg-green-100 text-green-700" title="uhubctl can cut VBUS on an individual port — a far less destructive recovery rung than usb_reset, which yanks the device out from under a VM holding it.">✓ can power-cycle</span>'
                  : '<span class="text-slate-500 text-xs">no PPPS</span>'}</td>
            </tr>`;
        }).join(''))}</div>
      ${realHubs.flatMap(h => (h.warnings || []).map(w =>
        `<div class="mt-1 text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded px-2 py-1">⚠ ${csEscape(h.bus_path)}: ${csEscape(w)}</div>`)).join('')}`;
    return `<div class="hpe-card rounded-lg p-4 shadow-sm mb-4">
      <div class="flex items-center justify-between mb-2 flex-wrap gap-2">
        <p class="text-xs font-bold text-slate-500">${name}</p>
        <span class="text-xs text-slate-500">${missing.length
            ? `<span class="text-red-600 font-bold">● ${missing.length} MISSING</span>`
            : '<span class="text-green-600 font-bold">● NONE MISSING</span>'} · collected ${csEscape(age)}</span>
      </div>
      ${csDiagTiles([
        csDiagTile('Present', String(d.present_count ?? '—'), 'certified, on the bus'),
        csDiagTile('Missing', String(missing.length), 'was seen, now gone', missing.length ? 'bad' : 'good'),
        csDiagTile('Lost since boot', String(lost.length),
                   bb.trusted === false ? 'baseline taken mid-boot — not authoritative'
                                        : 'present at boot, gone now',
                   lost.length ? 'bad' : 'good'),
        csDiagTile('Passed through', String(passed.length + bootPt.length),
                   (passed.length + bootPt.length) ? 'VM-owned controller — expected' : 'none'),
        csDiagTile('Transient', String(transient.length),
                   `seen < ${csAgeShort(d.inventory_min_age_s || 14400)} — not inventory`),
        csDiagTile('Ever seen', String(d.known_count ?? '—'), 'persisted roster'),
        csDiagTile('Autosuspend', `${autoN}/${power.length}`, "power/control=auto", autoN ? 'warn' : null),
        csDiagTile('Kernel events', String(kTotalN), `${csAgeShort(kernel.window_s || 0)} window`,
                   !kernel.available ? 'warn' : (kTotalN ? 'bad' : null)),
        csDiagTile('uhubctl', u.supported ? 'PPPS ✓' : u.installed ? 'no PPPS hub' : 'not installed',
                   u.supported ? `${(u.ppps_hubs || []).length} hub(s) — uhubctl -a cycle`
                               : (u.error || 'port power cycling unavailable'),
                   u.supported ? 'good' : 'warn'),
        csDiagTile('Controllers', String(ctrls.length),
                   ctrls.map(c => `${c.loc_label || c.pci_address} (${c.device_count})`).join(' · ') || '—'),
        csDiagTile('Guest watchdog', gwTile.val, gwTile.hint, gwTile.tone),
      ], 'lg:grid-cols-4')}
      ${missing.length ? csDiagSub('Missing dongles') +
        `<div class="overflow-x-auto mb-2">${csTable(['Bus', 'Location', 'Product', 'vid:pid', 'Last seen', 'Missing for'], missRows)}</div>` : ''}
      ${causes.length ? csDiagSub('Probable cause — ranked') +
        `<div class="grid grid-cols-1 xl:grid-cols-2 gap-2">${causeCards}</div>` : ''}
      ${hubHtml}
      ${kernel.available && kTotals.length ? csDiagNote(`Kernel: ${kernelLine}${attrLine}`) : ''}
      ${!kernel.available ? csDiagNote('<span class="text-amber-600">Kernel log unreadable — evidence could not be checked. This is <b>not</b> the same as a clean log.</span>') : ''}
    </div>`;
}

async function csRenderDongleDiag() {
    const el = document.getElementById('cs-dongle-diag');
    if (!el) return;
    let hosts = [];
    try { hosts = await csVmLoad(); }
    catch (e) {
        console.error('csRenderDongleDiag: vm load failed', e);
        el.innerHTML = '<p class="text-xs text-red-500">Could not load host data.</p>';
        return;
    }
    const _hn = h => (h.spoke_name || h.spoke_hostname || h.spoke_id || '');
    const sorted = (hosts || []).slice().sort((a, b) =>
        _hn(a).localeCompare(_hn(b), undefined, { numeric: true, sensitivity: 'base' }));
    (window._csDiagData = window._csDiagData || {}).hosts = sorted;   // page-level Copy
    if (!sorted.length) {
        el.innerHTML = '<p class="text-xs text-slate-500 italic">No hosts in scope.</p>';
        csDiagSummary('cs-dongle-diag', 'idle', 'no hosts in scope');
        return;
    }
    const totalMissing = sorted.reduce((n, h) =>
        n + (((h.proxmox || {}).usb_diagnostics || {}).missing || []).length, 0);
    const anyPpps = sorted.some(h =>
        ((((h.proxmox || {}).usb_diagnostics || {}).uhubctl) || {}).supported);
    const reported = sorted.filter(h => ((h.proxmox || {}).usb_diagnostics || {}).generated_at).length;
    // "Nothing missing" and "no agent has reported yet" are different verdicts —
    // the header must not read all-clear when the data simply hasn't arrived.
    csDiagSummary('cs-dongle-diag',
        totalMissing ? 'bad' : (reported ? 'ok' : 'warn'),
        !reported ? `no diagnostic reported by ${sorted.length} host(s) — agents may predate this feature`
                  : totalMissing ? `${totalMissing} missing across ${sorted.length} host(s)`
                                 + (anyPpps ? ' · uhubctl available' : ' · no PPPS hub')
                  : `none missing · ${reported}/${sorted.length} host(s) reporting`);
    const summary = `<div class="flex flex-wrap items-center gap-2 mb-3 text-xs text-slate-500">
      <span><b class="text-sm ${totalMissing ? 'text-red-600' : 'text-slate-700'}">${totalMissing}</b> dongle(s) missing fleet-wide</span>
      <span class="text-xs">·</span>
      <span class="text-xs">${anyPpps
        ? 'at least one host can power-cycle ports with <code>uhubctl -a cycle</code>'
        : 'no host has a PPPS-capable hub — the fallback is an xHCI unbind/rebind, which resets every device on that controller'}</span>
    </div>`;
    el.innerHTML = summary + sorted.map(_csDongleDiagHost).join('');
}
window.csRenderDongleDiag = csRenderDongleDiag;

// ── Register all VM Server children ─────────────────────────────────────────
window.CS_CHILD_RENDERERS['VM Server::Overview']     = csRenderVmServer;
window.CS_CHILD_RENDERERS['VM Server::VMs']          = csRenderVmServerVms;
window.CS_CHILD_RENDERERS['VM Server::Terminal']     = csRenderVmServerTerminal;
window.CS_CHILD_RENDERERS['VM Server::USB']           = csRenderVmServerUsb;
window.CS_CHILD_RENDERERS['VM Server::PCI']           = csRenderVmServerPci;
window.CS_CHILD_RENDERERS['VM Server::IoT']           = csRenderVmServerIot;
window.CS_CHILD_RENDERERS['VM Server::Remote USB']    = csRenderVmServerVh;
window.CS_CHILD_RENDERERS['VM Server::Command Queue'] = csRenderVmServerQueue;
window.CS_CHILD_RENDERERS['VM Server::Details']       = csRenderVmServerDetails;
// VM Server :: Clients / Central / API Server children removed from the nav
// (those surfaces live in their own top-level Simulations tabs). The render
// fns (csRenderVmServerClients/Central/ApiServer) are left as inert dead code.

// Simulations → Dashboard compliance views (leadership reporting).
// Compliance = % of graded polls where a check was OK (no-data polls excluded),
// from GET /sim/api/aggregate/compliance. Three candidate layouts, each its own
// Dashboard tab, so the best parts can be kept and the rest removed:
//   Compliance          — scorecard: week / month / quarter / year + 12-month trend
//   Compliance by Check — per check: 24h hourly bar, flaps, 24h/7d/30d/90d/1y
//   Compliance Heatmap  — checks × last 12 months

const CS_COMPLIANCE_WINDOWS = [['d7', 'Week', '7 days'], ['d30', 'Month', '30 days'],
                               ['d90', 'Quarter', '90 days'], ['y1', 'Year', '365 days']];

async function csComplianceLoad() {
    csSetToolbar('');
    const data = await csFetch(`/aggregate/compliance?tenant_id=${csTenant()}`);
    if (!data || !Array.isArray(data.checks)) {
        csSet(csEmpty('Compliance data is unavailable.', 'Try again in a minute.'));
        return null;
    }
    if (!data.checks.length) {
        csSet(csEmpty('No check history yet.', 'Compliance appears once checks have been polled.'));
        return null;
    }
    return data;
}

// Text colour for a compliance % (≥99 green, ≥95 amber, else red).
function csCompColor(v) {
    if (v === null || v === undefined) return 'text-slate-500';
    return v >= 99 ? 'text-emerald-600' : (v >= 95 ? 'text-amber-600' : 'text-red-500');
}

// Background colour for a heatmap / bar cell.
function csCompBg(v) {
    if (v === null || v === undefined) return 'bg-slate-100 text-slate-500';
    return v >= 99 ? 'bg-emerald-500 text-white' : (v >= 95 ? 'bg-amber-400 text-white' : 'bg-red-500 text-white');
}

function csCompPct(v, cls = 'text-xs font-semibold') {
    if (v === null || v === undefined) return '<span class="text-slate-500">—</span>';
    return `<span class="${csCompColor(v)} ${cls}">${v}%</span>`;
}

// "▲ 0.4 pts" vs the previous period; empty when either side is unknown.
function csCompDelta(cur, prev) {
    if (cur === null || cur === undefined || prev === null || prev === undefined) {
        return '<span class="text-slate-500">no previous period yet</span>';
    }
    const d = Math.round((cur - prev) * 10) / 10;
    if (d === 0) return '<span class="text-slate-500">no change vs previous</span>';
    const up = d > 0;
    return `<span class="${up ? 'text-emerald-600' : 'text-red-500'}">${up ? '▲' : '▼'} ${Math.abs(d)} pts vs previous</span>`;
}

function csCompMonthLabel(m) {
    const [y, mo] = m.split('-');
    const names = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    return `${names[Number(mo) - 1]} ${y.slice(2)}`;
}

function csCompSinceNote(data) {
    if (!data.since) return '';
    const since = new Date(data.since * 1000).toISOString().slice(0, 10);
    return `<p class="text-xs text-slate-500">History starts ${since}; longer periods fill in as data accumulates.
      Compliance = share of polls where the check was OK (polls with no data are left out). Months and quarters are UTC calendar periods.</p>`;
}

function csCompProductTag(c) {
    return c.product ? `<span class="text-xs text-slate-500 mr-1">${csEscape(c.product)}</span>` : '';
}

// ── Option A: scorecard ─────────────────────────────────────────────────────
async function csRenderCompliance() {
    const data = await csComplianceLoad();
    if (!data) return;
    const cards = CS_COMPLIANCE_WINDOWS.map(([k, label, span]) => {
        const o = data.overall[k] || {};
        const cover = o.days ? `based on ${o.days} day${o.days === 1 ? '' : 's'} of data` : 'no data';
        return `<div class="bg-white border border-slate-200 rounded-lg p-4">
          <div class="text-xs text-slate-500 font-semibold">${label} <span class="normal-case font-normal">· last ${span}</span></div>
          <div class="mt-1">${csCompPct(o.pct, 'text-3xl font-bold')}</div>
          <div class="text-xs mt-1">${csCompDelta(o.pct, o.prev)}</div>
          <div class="text-xs text-slate-500 mt-1">${cover}</div>
        </div>`;
    }).join('');
    // Vertical bar per month; height = compliance %.
    const bars = data.months.map(m => {
        const h = m.pct === null ? 0 : Math.max(2, m.pct);
        return `<div class="flex flex-col items-center flex-1 min-w-0" title="${csCompMonthLabel(m.m)}: ${m.pct === null ? 'no data' : m.pct + '% (' + m.ok + ' of ' + m.graded + ' polls OK)'}">
          <div class="text-xs ${csCompColor(m.pct)} font-semibold h-4">${m.pct === null ? '' : m.pct + '%'}</div>
          <div class="w-full h-32 flex items-end"><div class="w-full rounded-t ${csCompBg(m.pct).split(' ')[0]}" style="height:${h}%"></div></div>
          <div class="text-xs text-slate-500 mt-1">${csCompMonthLabel(m.m)}</div>
        </div>`;
    }).join('');
    const quarters = data.quarters.map(q => `<div class="bg-white border border-slate-200 rounded-lg p-3 text-center">
        <div class="text-xs text-slate-500 font-semibold">${csEscape(q.q)}</div>
        <div class="mt-1">${csCompPct(q.pct, 'text-xl font-bold')}</div></div>`).join('');
    // Every check with its % for each period (worst month first).
    const keys = CS_COMPLIANCE_WINDOWS.map(w => w[0]);
    const pctCells = vals => vals.map(v => `<td class="px-3 py-2 text-right">${csCompPct(v)}</td>`).join('');
    const overallRow = `<tr class="bg-slate-50 font-semibold"><td class="px-3 py-2 text-sm">Overall</td><td></td>
      ${pctCells(keys.map(k => (data.overall[k] || {}).pct))}</tr>`;
    const checkRows = data.checks.map(c => `<tr class="border-t border-slate-100">
      <td class="px-3 py-2 font-mono text-xs">${csCompProductTag(c)}${csEscape(c.check)}</td>
      <td class="px-3 py-2 text-right text-xs text-slate-500">${c.sites}</td>
      ${pctCells(keys.map(k => c[k]))}</tr>`).join('');
    const headCells = CS_COMPLIANCE_WINDOWS.map(([, label]) => `<th class="px-3 py-2 text-right font-semibold">${label}</th>`).join('');
    csSet(`<div class="space-y-5">
      <div class="grid grid-cols-2 lg:grid-cols-4 gap-3">${cards}</div>
      <div class="bg-white border border-slate-200 rounded-lg p-4">
        <div class="text-sm font-semibold text-slate-700 mb-2">Last 12 months</div>
        <div class="flex gap-2 items-end">${bars}</div>
      </div>
      <div><div class="text-sm font-semibold text-slate-700 mb-2">Quarters</div><div class="grid grid-cols-4 gap-3">${quarters}</div></div>
      <div class="bg-white border border-slate-200 rounded-lg overflow-x-auto">
        <div class="text-sm font-semibold text-slate-700 px-4 pt-4 pb-2">All checks <span class="text-xs font-normal text-slate-500">· worst month first</span></div>
        <table class="w-full text-sm">
          <thead class="text-xs text-slate-500 bg-slate-50">
            <tr><th class="px-3 py-2 text-left font-semibold">Check</th><th class="px-3 py-2 text-right font-semibold">Sites</th>${headCells}</tr>
          </thead>
          <tbody>${overallRow}${checkRows}</tbody>
        </table>
      </div>
      ${csCompSinceNote(data)}
    </div>`);
}

// ── Option B: by check ──────────────────────────────────────────────────────
// One cell per hour: green all OK, amber mixed (flapping), red mostly failing, grey no data.
function csCompHourBar(hours) {
    if (!hours || !hours.length) return '<span class="text-xs text-slate-500">daily data only</span>';
    return `<div class="flex gap-px">${hours.map(c => {
        const bad = c.w + c.e;
        const graded = c.o + bad;
        let cls = 'bg-slate-200';
        if (graded && !bad) cls = 'bg-emerald-500';
        else if (graded && bad * 2 >= graded) cls = 'bg-red-500';
        else if (graded) cls = 'bg-amber-400';
        const t = new Date(c.h * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        return `<div class="w-2 h-4 rounded-sm ${cls}" title="${t} — OK ${c.o}, warning ${c.w}, error ${c.e}"></div>`;
    }).join('')}</div>`;
}

function csCompFlaps(n) {
    if (n === null || n === undefined) return '<span class="text-slate-500">—</span>';
    const cls = n >= 3 ? 'text-amber-600 font-bold' : (n ? 'text-slate-700' : 'text-slate-500');
    return `<span class="${cls} text-xs" title="Status changes between consecutive polls in the last 24 hours">${n}</span>`;
}

async function csRenderComplianceByCheck() {
    const data = await csComplianceLoad();
    if (!data) return;
    const cols = ['h24', 'd7', 'd30', 'd90', 'y1'];
    const o = data.overall;
    const overall = `<tr class="bg-slate-50 font-semibold">
      <td class="px-3 py-2 text-sm">Overall</td><td class="px-3 py-2"></td><td class="px-3 py-2"></td>
      <td class="px-3 py-2 text-right"></td>
      ${['d7', 'd30', 'd90', 'y1'].map(k => `<td class="px-3 py-2 text-right">${csCompPct((o[k] || {}).pct)}</td>`).join('')}
    </tr>`;
    const rows = data.checks.map(c => `<tr class="border-t border-slate-100">
      <td class="px-3 py-2 font-mono text-xs">${csCompProductTag(c)}${csEscape(c.check)}
        <div class="text-xs text-slate-500">${c.sites} site${c.sites === 1 ? '' : 's'}</div></td>
      <td class="px-3 py-2">${csCompHourBar(c.hours)}</td>
      <td class="px-3 py-2 text-right">${csCompFlaps(c.flaps)}</td>
      ${cols.map(k => `<td class="px-3 py-2 text-right">${csCompPct(c[k])}</td>`).join('')}
    </tr>`).join('');
    const th = h => `<th class="px-3 py-2 text-left font-semibold">${h}</th>`;
    const thr = h => `<th class="px-3 py-2 text-right font-semibold">${h}</th>`;
    csSet(`<div class="space-y-3">
      <div class="overflow-x-auto bg-white border border-slate-200 rounded-lg">
        <table class="w-full text-sm">
          <thead class="text-xs text-slate-500 bg-slate-50">
            <tr>${th('Check')}${th('Last 24 hours')}${thr('Flaps')}${thr('24h')}${thr('7d')}${thr('30d')}${thr('90d')}${thr('1y')}</tr>
          </thead>
          <tbody>${overall}${rows}</tbody>
        </table>
      </div>
      <p class="text-xs text-slate-500"><span class="inline-block w-2 h-3 bg-emerald-500 rounded-sm"></span> all OK
        &nbsp;<span class="inline-block w-2 h-3 bg-amber-400 rounded-sm"></span> mixed (flapping)
        &nbsp;<span class="inline-block w-2 h-3 bg-red-500 rounded-sm"></span> mostly failing
        &nbsp;<span class="inline-block w-2 h-3 bg-slate-200 rounded-sm"></span> no data</p>
      ${csCompSinceNote(data)}
    </div>`);
}

// ── Option C: heatmap ───────────────────────────────────────────────────────
async function csRenderComplianceHeatmap() {
    const data = await csComplianceLoad();
    if (!data) return;
    const cell = v => `<td class="p-0.5"><div class="${csCompBg(v)} rounded text-xs font-semibold text-center py-1.5 min-w-[3.25rem]">${v === null || v === undefined ? '—' : v + '%'}</div></td>`;
    const head = data.months.map(m => `<th class="px-1 py-2 text-center font-semibold">${csCompMonthLabel(m.m)}</th>`).join('');
    const overall = `<tr><td class="px-3 py-1 text-sm font-semibold">Overall</td>${data.months.map(m => cell(m.pct)).join('')}${cell((data.overall.y1 || {}).pct)}</tr>`;
    const rows = data.checks.map(c => `<tr><td class="px-3 py-1 font-mono text-xs whitespace-nowrap">${csCompProductTag(c)}${csEscape(c.check)}</td>${c.months.map(cell).join('')}${cell(c.y1)}</tr>`).join('');
    csSet(`<div class="space-y-3">
      <div class="overflow-x-auto bg-white border border-slate-200 rounded-lg p-2">
        <table class="text-sm">
          <thead class="text-xs text-slate-500"><tr><th class="px-3 py-2 text-left font-semibold">Check</th>${head}<th class="px-1 py-2 text-center font-semibold">Year</th></tr></thead>
          <tbody>${overall}<tr><td colspan="${data.months.length + 2}" class="h-2"></td></tr>${rows}</tbody>
        </table>
      </div>
      <p class="text-xs text-slate-500"><span class="inline-block w-3 h-3 bg-emerald-500 rounded-sm"></span> ≥ 99%
        &nbsp;<span class="inline-block w-3 h-3 bg-amber-400 rounded-sm"></span> 95–99%
        &nbsp;<span class="inline-block w-3 h-3 bg-red-500 rounded-sm"></span> &lt; 95%
        &nbsp;<span class="inline-block w-3 h-3 bg-slate-100 border border-slate-200 rounded-sm"></span> no data</p>
      ${csCompSinceNote(data)}
    </div>`);
}

window.CS_CHILD_RENDERERS['Dashboard::Compliance'] = csRenderCompliance;
window.CS_CHILD_RENDERERS['Dashboard::Compliance by Check'] = csRenderComplianceByCheck;
window.CS_CHILD_RENDERERS['Dashboard::Compliance Heatmap'] = csRenderComplianceHeatmap;

window.CS_CHILD_RENDERERS['Dashboard::Checks']       = csRenderSimulations;
window.CS_CHILD_RENDERERS['Dashboard::Hardware']     = csRenderSimHardware;
window.CS_CHILD_RENDERERS['Dashboard::Client Count'] = csRenderSimClientCount;

window.CS_CHILD_RENDERERS['Clients::All'] = function () { return csRenderClients('all'); };
window.CS_CHILD_RENDERERS['Clients::T1']  = function () { return csRenderClients('t1'); };
window.CS_CHILD_RENDERERS['Clients::T2']  = function () { return csRenderClients('t2'); };
window.CS_CHILD_RENDERERS['Clients::T3']  = function () { return csRenderClients('t3'); };
window.CS_CHILD_RENDERERS['Clients::Offline'] = function () { return csRenderClients('offline'); };

window.csOpenVmConsole = async function (key) {
    // VNC console for a cs sim VM — the cs VM Server table's analogue of the
    // pxmx VM table's 🖥 Console button (main.js pxmxOpenConsole). Resolves the
    // VM from its composite key (spoke|host|vmid), POSTs /sim/api/{tenant}/vm-console
    // to mint a one-shot vnc session routed to the VM's owning cs spoke (which
    // relays VNC_START to its pxmx agent), then reuses the pxmx noVNC loader +
    // tabbed dock (main.js globals pxmxLoadNoVNC / pxmxAddConsoleTab) — the
    // hub's /ws/console/{session_id} byte relay is spoke-agnostic, so only the
    // registered spoke_id differs from the pxmx path. In the cs LOCAL spoke UI
    // (distributed mode) those hub globals are absent, so this degrades to a
    // "centralized mode" toast instead of a broken POST — one source file works
    // in both contexts.
    const v = (window._csVmByKey && window._csVmByKey[key])
           || (window._csVmByVmid && window._csVmByVmid[key]) || {};
    const vmid = v.vmid != null ? v.vmid : key;
    if (vmid == null || !v._spoke) {
        if (typeof showToast === 'function') showToast('VM not found in cache', 'error');
        return;
    }
    if (typeof pxmxLoadNoVNC !== 'function' || typeof pxmxAddConsoleTab !== 'function') {
        if (typeof showToast === 'function')
            showToast('VM console is available in centralized (hub) mode.', 'info');
        return;
    }
    if (typeof showToast === 'function') showToast(`Connecting to console for ${v.name || vmid}…`, 'info');
    let session;
    try {
        session = await csFetch(`/${csTenant()}/vm-console`, {
            method: 'POST',
            body: JSON.stringify({
                spoke_id: v._spoke || '',
                vmid: Number(vmid),
                // Use the VM's OWN Proxmox node (v.node, stamped by the agent's
                // vm_inventory _vm_entry) — NOT the host banner's hostname
                // (v._host). When the Proxmox node name differs from the system
                // hostname, v._host addresses the wrong node and vncproxy 500s
                // ("nodes/<hostname>/qemu-server/<vmid>.conf does not exist").
                // Mirrors the pxmx console (main.js pxmxOpenConsole), which sends
                // vm.node and works. Fall back to v._host only when the agent
                // didn't stamp node (legacy/older agent).
                node: v.node || v._host || '',
                agent_id: v.agent_id || '',
                type: v.type || 'qemu',
            }),
        });
    } catch (e) {
        if (typeof showToast === 'function') showToast('Console start failed: ' + (e.message || e), 'error');
        return;
    }
    if (!session || !session.session_id) {
        if (typeof showToast === 'function')
            showToast('Console start failed: ' + (session && (session.detail || session.message) || 'no session'), 'error');
        return;
    }
    const RFB = await pxmxLoadNoVNC();
    if (!RFB) { if (typeof showToast === 'function') showToast('Failed to load noVNC (CDN unreachable)', 'error'); return; }
    // pxmxAddConsoleTab expects {name, vmid, unique_id}; build the shape from
    // the cs row (unique_id is display-only in the dock's list/header).
    const vmForModal = { name: v.name || vmid, vmid: vmid, unique_id: `${v._host || 'cs'}/${vmid}` };
    pxmxAddConsoleTab(vmForModal, RFB, session);
};

/* ===========================================================================
 * 8. Spoke Management — list spokes, admin assign/rebind, PSK self-provision
 *    GET  /sim/api/spokes?tenant_id={T}                  (scoped to caller)
 *    POST /sim/api/tenant/{T}/spokes/{id}/claim           (PSK claim)
 *    GET/POST/DELETE /sim/api/tenant/{T}/onboarding-psk   (PSK mint/revoke)
 * =========================================================================== */

async function csRenderSpokeManagement() {
    const admin = (typeof isAdmin === 'function') ? isAdmin() : false;
    const tenant = csTenantRaw();
    let spokes = [];
    try {
        const data = await csFetch(`/spokes?tenant_id=${csTenant()}`);
        spokes = (data && data.spokes) || [];
    } catch (e) { console.error('csRenderSpokeManagement: spokes load failed', e); csSetToolbar(''); csSet(csErrorBox('Could not load spokes', e)); return; }

    // Attach assigned_site / label from module metadata if the list didn't
    // already include them (the aggregate list may omit metadata-only fields).
    window._csSpokeRows = spokes;
    const total = spokes.length;
    const online = spokes.filter(s => s.connected).length;
    const pending = spokes.filter(s => !s.approved).length;
    const unbound = spokes.filter(s => !s.tenant_id).length;

    csSetToolbar(`<input id="cs-spoke-q" oninput="csSpokeFilter()" placeholder="Search spokes…" class="bg-white border border-slate-300 rounded-md px-3 py-1.5 text-sm outline-none focus:ring-2 focus:ring-green-500 w-64">
      <button onclick="csSpokeExpandAll(true)" class="ml-2 text-xs text-slate-500 hover:text-slate-700">Expand all</button>
      <button onclick="csSpokeExpandAll(false)" class="ml-1 text-xs text-slate-500 hover:text-slate-700">Collapse all</button>
      <button onclick="csRenderSpokeManagement()" class="ml-2 text-xs text-primary-text font-bold hover:underline">Refresh</button>`);

    const banner = (admin && (pending || unbound))
        ? `<div class="hpe-card rounded-lg p-5 shadow-sm border-l-4 border-amber-400 bg-amber-50">
             <p class="text-sm text-amber-700"><b>${pending}</b> pending, <b>${unbound}</b> unbound — assign/approve below so their telemetry reaches a tenant's VM Server.</p>
           </div>`
        : '';

    const summary = csSummaryRow([[total, 'Spokes'], [online, 'Online'], [pending, 'Pending'], [unbound, 'Unbound']]);

    const typeBadge = (t) => {
        const s = String(t || '').toLowerCase();
        const cls = (s === 'simulation' || s === 'client-sim' || s === 'cs')
            ? 'bg-green-100 text-green-700' : 'bg-slate-100 text-slate-500';
        return `<span class="px-2 py-0.5 rounded text-xs font-bold ${cls}">${csEscape(t || '—')}</span>`;
    };
    const tenantCell = (t) => t ? csEscape(t) : `<span class="text-amber-600 font-semibold">unbound</span>`;

    // Two <tr>s per spoke (data row + a full-width actions row underneath) so
    // the 6 admin action buttons get their own line instead of being crammed
    // into a narrow trailing "Actions" cell, which forced them to wrap. Both
    // rows share the same class + data-cs-* attributes so csSpokeFilter's
    // search hides/shows the pair together.
    window._csSpokeRowHtml = function (s) {
        const isPending = !s.approved;
        const assignBtn = admin
            ? `<button onclick="openSpokeAssignModal(${csJsArg(s.spoke_id)},${csJsArg(s.tenant_id || '')})" class="text-xs text-primary-text font-bold hover:underline whitespace-nowrap">${!s.tenant_id ? 'Assign' : 'Rebind'}</button>`
            : '';
        const approveBtn = admin
            ? `<button onclick="csSpokeApprove(${csJsArg(s.spoke_id)},${isPending ? 'true' : 'false'})" class="text-xs ${isPending ? 'text-green-600 font-bold' : 'text-amber-600'} hover:underline whitespace-nowrap">${isPending ? 'Approve' : 'Revoke'}</button>`
            : '';
        const labelBtn = admin
            ? `<button onclick="csSpokeEditLabel(${csJsArg(s.spoke_id)},${csJsArg((s.display_name || s.spoke_id || ''))})" class="text-xs text-slate-500 hover:underline whitespace-nowrap">Label</button>`
            : '';
        const cfgBtn = admin
            ? `<button onclick="csSpokePatchConfig(${csJsArg(s.spoke_id)})" class="text-xs text-slate-500 hover:underline whitespace-nowrap">Config</button>`
            : '';
        const diagBtn = admin
            ? `<button onclick="csSpokeDiag(${csJsArg(s.spoke_id)})" class="text-xs text-slate-500 hover:underline whitespace-nowrap">Diag</button>`
            : '';
        const delBtn = admin
            ? `<button onclick="csSpokeDelete(${csJsArg(s.spoke_id)})" class="text-xs text-red-500 hover:underline whitespace-nowrap" title="Remove this spoke and its registration from the hub">Delete</button>`
            : '';
        const actions = admin
            ? `<div class="flex flex-wrap items-center gap-4">${assignBtn}${approveBtn}${labelBtn}${cfgBtn}${diagBtn}${delBtn}</div>`
            : '<span class="text-slate-500">—</span>';
        const dataAttrs = `data-cs-spoke="${csEscape(s.spoke_id).toLowerCase()}" data-cs-name="${csEscape((s.display_name || s.spoke_id || '').toLowerCase())}"`;
        return `<tr class="cs-spoke-row" ${dataAttrs}>
          <td class="px-3 pt-2 pb-1 text-sm whitespace-nowrap">${csEscape((s.display_name && s.display_name !== s.spoke_id) ? s.display_name : (s.hostname || '—'))}</td>
          <td class="px-3 pt-2 pb-1 font-mono text-xs text-slate-500 whitespace-nowrap">${csEscape(s.spoke_id)}</td>
          <td class="px-3 pt-2 pb-1 whitespace-nowrap">${typeBadge(s.module_type)}</td>
          <td class="px-3 pt-2 pb-1 whitespace-nowrap">${csOnlineBadge(s.connected)}</td>
          <td class="px-3 pt-2 pb-1 whitespace-nowrap">${s.approved ? '<span class="text-green-600 text-xs font-bold">Approved</span>' : '<span class="text-amber-600 text-xs font-bold">Pending</span>'}</td>
          <td class="px-3 pt-2 pb-1 text-xs whitespace-nowrap">${tenantCell(s.tenant_id)}</td>
          <td class="px-3 pt-2 pb-1 text-xs text-slate-500 whitespace-nowrap">${(s.vm_count != null) ? s.vm_count : '—'}</td>
        </tr>
        <tr class="cs-spoke-row" ${dataAttrs}>
          <td class="px-3 pt-0 pb-2.5" colspan="7">${actions}</td>
        </tr>`;
    };

    const rows = spokes.map(window._csSpokeRowHtml).join('');
    const spokesCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <div class="flex justify-between items-center mb-3">
        <h3 class="text-sm font-bold text-slate-500">Spokes ${helpIcon('cs', null, 'Simulations help')}</h3>
        <span class="text-xs text-slate-500">${admin ? 'All tenants (admin)' : 'Tenant: ' + csEscape(tenant)}</span>
      </div>
      ${csTable(['Name', 'Spoke ID', 'Type', 'State', 'Approval', 'Tenant', 'VMs'], rows)}
    </div>`;

    const claimCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <h3 class="text-sm font-bold text-slate-500 mb-2">Claim a Pending Simulation Spoke ${helpIcon('cs', null, 'Simulations help')}</h3>
      <p class="text-xs text-slate-500 mb-3">If a <b>Simulation</b> spoke connected <em>without</em> a PSK it lands as pending. Enter its Spoke ID and this tenant's onboarding PSK to approve + bind it to <span class="font-mono">${csEscape(tenant)}</span>. Only Simulation (Client-Sim) spokes can be claimed here.</p>
      <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
        <input id="cs-claim-id" placeholder="spoke-id" class="bg-white border border-slate-300 rounded-md px-3 py-2 text-sm font-mono">
        <input id="cs-claim-psk" placeholder="onboarding PSK" class="bg-white border border-slate-300 rounded-md px-3 py-2 text-sm font-mono">
        <button onclick="csClaimSpoke()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-2 rounded-full text-sm font-bold shadow-sm">Claim</button>
      </div>
    </div>`;

    let pskCard = '';
    try { pskCard = await csSpokeMgmtPskCard(); } catch (e) { console.error('csRenderSpokeManagement: psk card load failed', e); pskCard = `<div class="hpe-card rounded-lg p-5 shadow-sm">${csErrorBox('Onboarding PSK', e).replace('py-10', 'py-6')}</div>`; }

    csSet(`<div class="space-y-4">${banner}${summary}${spokesCard}${claimCard}${pskCard}</div>`);
}

window.csSpokeFilter = function () {
    const q = (csEl('cs-spoke-q') && csEl('cs-spoke-q').value || '').toLowerCase();
    document.querySelectorAll('.cs-spoke-row').forEach(tr => {
        const hay = (tr.getAttribute('data-cs-spoke') || '') + ' ' + (tr.getAttribute('data-cs-name') || '');
        tr.classList.toggle('hidden', q && !hay.includes(q));
    });
};

window.csSpokeExpandAll = function (open) {
    // No per-row expandable detail in this view (actions are inline buttons);
    // this collapses/expands the whole spokes card for a focused list view.
    const card = document.querySelector('#cs-content .hpe-card');
    if (!card) return;
    card.querySelectorAll('details').forEach(d => { d.open = !!open; });
};

// Friendly name for a Spoke Management row id (confirms/prompts show this, not the UUID).
function csSpokeLabel(spokeId) {
    const s = (window._csSpokeRows || []).find(r => r.spoke_id === spokeId);
    return s ? _spokeName(s) : _spokeLabelFor(spokeId);
}

window.csSpokeApprove = async function (spokeId, isPending) {
    const action = isPending ? 'approve' : 'unapprove';
    if (!confirm(`${isPending ? 'Approve' : 'Revoke'} spoke ${csSpokeLabel(spokeId)}?`)) return;
    try {
        await csFetch(`/${csTenant()}/spokes/${encodeURIComponent(spokeId)}/approve`, { method: 'POST', body: JSON.stringify({ action }) });
        if (typeof showToast === 'function') showToast(`Spoke ${action}d`, 'success');
        await csRenderSpokeManagement();
    } catch (e) { console.error('csSpokeApprove: approve/unapprove failed', e); if (typeof showToast === 'function') showToast(e.message, 'error'); }
};

window.csSpokeEditLabel = async function (spokeId, current) {
    const label = prompt(`Label for ${csSpokeLabel(spokeId)}:`, current);
    if (label === null) return;
    try {
        await csFetch(`/${csTenant()}/spokes/${encodeURIComponent(spokeId)}/label`, { method: 'PATCH', body: JSON.stringify({ label }) });
        if (typeof showToast === 'function') showToast('Label saved', 'success');
        await csRenderSpokeManagement();
    } catch (e) { console.error('csSpokeEditLabel: label save failed', e); if (typeof showToast === 'function') showToast(e.message, 'error'); }
};

window.csSpokePatchConfig = async function (spokeId) {
    const raw = prompt(`Config JSON to push to ${csSpokeLabel(spokeId)} (applied via CS_CONFIG_UPDATE):`, '{\n  \n}');
    if (raw === null) return;
    let cfg;
    try { cfg = JSON.parse(raw); } catch (e) { console.error('csSpokePatchConfig: invalid JSON', e); if (typeof showToast === 'function') showToast('Invalid JSON: ' + e.message, 'error'); return; }
    try {
        const r = await csFetch(`/${csTenant()}/spokes/${encodeURIComponent(spokeId)}/config`, { method: 'PATCH', body: JSON.stringify({ config: cfg }) });
        csPushToast(r, 'Config pushed');
    } catch (e) { console.error('csSpokePatchConfig: config push failed', e); if (typeof showToast === 'function') showToast(e.message, 'error'); }
};

window.csSpokeDiag = async function (spokeId) {
    try {
        const d = await csFetch(`/${csTenant()}/spokes/${encodeURIComponent(spokeId)}/config-diag`);
        alert(`Spoke ${csSpokeLabel(spokeId)} config-diag:\n\n` +
              `last_seen: ${d.last_seen || '—'}\n` +
              `applied_error: ${d.applied_error || 'none'}\n` +
              `telemetry_keys: ${(d.telemetry_keys || []).join(', ') || '—'}\n\n` +
              `applied_config:\n${JSON.stringify(d.applied_config, null, 2)}`);
    } catch (e) { console.error('csSpokeDiag: config-diag failed', e); if (typeof showToast === 'function') showToast(e.message, 'error'); }
};

window.csSpokeDelete = async function (spokeId) {
    if (!confirm(`Permanently delete spoke ${csSpokeLabel(spokeId)}? This closes its connection and wipes its registration + keys. It must fully re-onboard to return.`)) return;
    try {
        await csFetch(`/spokes/${encodeURIComponent(spokeId)}?tenant_id=${csTenant()}`, { method: 'DELETE' });
        if (typeof showToast === 'function') showToast('Spoke deleted', 'success');
        await csRenderSpokeManagement();
    } catch (e) { console.error('csSpokeDelete: delete failed', e); if (typeof showToast === 'function') showToast(e.message, 'error'); }
};

async function csSpokeMgmtPskCard() {
    const data = await csFetch('/tenant/' + csTenant() + '/onboarding-psk');
    const psks = (data && data.psks) || [];
    const tenant = csTenantRaw();
    const rows = psks.map(p => `<tr>
      <td class="px-3 py-2 font-mono text-xs">${csEscape(p)}</td>
      <td class="px-3 py-2 text-right"><button onclick="csSpokeMgmtRevokePsk(${csJsArg(p)})" class="text-xs text-red-500 hover:underline" title="Revoke this pre-shared key — agents using it will be disconnected">Revoke</button></td>
    </tr>`).join('');
    const deploy = psks.length
        ? `<div class="mt-3 text-xs text-slate-500 bg-slate-50 border border-slate-200 rounded-md p-3">
             <p class="font-bold text-slate-600 mb-1">Self-provision a spoke (auto-bind to ${csEscape(tenant)}):</p>
             <p class="font-mono">LM_ONBOARDING_PSK=&lt;psk&gt; LM_TENANT_ID_HINT=${csEscape(tenant)}</p>
             <p class="mt-1 text-slate-500">Set these env vars (or <span class="font-mono">--onboarding-psk</span> / <span class="font-mono">--tenant-id-hint</span>) on the spoke and restart — it auto-approves + binds on connect.</p>
           </div>`
        : '<p class="text-xs text-slate-500 mt-2">Generate a PSK to reveal the self-provision deploy snippet.</p>';
    return `<div class="hpe-card rounded-lg p-5 shadow-sm">
      <div class="flex justify-between items-center mb-3">
        <h3 class="text-sm font-bold text-slate-500">Onboarding PSK <span class="text-slate-500 normal-case font-normal">· tenant ${csEscape(tenant)}</span> ${helpIcon('cs', null, 'Simulations help')}</h3>
        <button onclick="csSpokeMgmtGenPsk()" class="bg-brand/10 hover:bg-brand/20 text-primary-text border border-brand px-4 py-1.5 rounded-full text-xs font-bold shadow-sm">+ Generate</button>
      </div>
      ${psks.length ? csTable(['PSK', ''], rows) : '<p class="text-xs text-slate-500 italic py-4 text-center">No PSKs issued.</p>'}
      ${deploy}
    </div>`;
}

window.csSpokeMgmtGenPsk = async function () {
    try { await csFetch('/tenant/' + csTenant() + '/onboarding-psk', { method: 'POST', body: '{}' }); await csRenderSpokeManagement(); }
    catch (e) { console.error('csSpokeMgmtGenPsk: psk generate failed', e); showToast(e.message, 'error'); }
};

window.csSpokeMgmtRevokePsk = async function (psk) {
    try { await csFetch('/tenant/' + csTenant() + '/onboarding-psk', { method: 'DELETE', body: JSON.stringify({ psk }) }); await csRenderSpokeManagement(); }
    catch (e) { console.error('csSpokeMgmtRevokePsk: psk revoke failed', e); showToast(e.message, 'error'); }
};

window.csClaimSpoke = async function () {
    const spokeId = ((csEl('cs-claim-id') && csEl('cs-claim-id').value) || '').trim();
    const psk = ((csEl('cs-claim-psk') && csEl('cs-claim-psk').value) || '').trim();
    if (!spokeId || !psk) {
        showToast('Spoke ID and PSK are required.', 'error');
        return;
    }
    try {
        await csFetch('/tenant/' + csTenant() + '/spokes/' + encodeURIComponent(spokeId) + '/claim?tenant_id=' + csTenant(),
            { method: 'POST', body: JSON.stringify({ onboarding_psk: psk }) });
        showToast('Claimed — spoke approved + bound.', 'success');
        await csRenderSpokeManagement();
    } catch (e) {
        console.error('csClaimSpoke: claim failed', e);
        const m = (e && e.message) ? e.message : String(e);
        showToast('Claim failed: ' + m, 'error');
    }
};

// ── Simulation Build Assistant (Simulations → Assistant) ────────────────────
// A chat-style, multi-turn conversation that helps scope a new client
// simulation — the LLM logic lives entirely on the ab agent (relayed via
// /api/sim-assistant/chat, mirroring /api/help/ask); this file only owns the
// chat UI + the running message history. The hub keeps no session state, so
// the FULL transcript is echoed back on every turn — held in
// window._csAssistantMessages so it survives switching away from this tab
// and back (lost on a full page reload, which is expected for a client-side
// session). "File as Feature Request" packages the transcript through the
// EXISTING /api/bug-report pipeline (type=feature, admin-approval-gated) —
// this UI never writes code or files anything on its own initiative.
window._csAssistantMessages = window._csAssistantMessages || [];

// Tailwind preflight strips heading sizes, list bullets and margins, so the
// help renderer's bare tags get explicit classes inside a chat bubble.
const _CS_ASST_MD_CLASSES = {
    h1: 'text-base font-bold mt-3 mb-1 first:mt-0', h2: 'text-base font-bold mt-3 mb-1 first:mt-0',
    h3: 'text-sm font-bold mt-2 mb-1 first:mt-0', h4: 'text-sm font-semibold mt-2 mb-1 first:mt-0',
    h5: 'text-sm font-semibold mt-2 mb-1 first:mt-0', h6: 'text-sm font-semibold mt-2 mb-1 first:mt-0',
    p: 'my-1.5 first:mt-0 last:mb-0', ul: 'list-disc pl-5 my-1.5 space-y-0.5 first:mt-0 last:mb-0',
    ol: 'list-decimal pl-5 my-1.5 space-y-0.5 first:mt-0 last:mb-0', hr: 'my-3 border-slate-200',
    table: 'block overflow-x-auto my-2 text-xs border-collapse',
    th: 'border border-slate-200 bg-slate-50 px-2 py-1 text-left font-semibold',
    td: 'border border-slate-200 px-2 py-1 align-top', a: 'text-primary-text underline',
};

// Give rendered markdown readable styles: a dark, horizontally scrolling
// monospace box for code blocks, a tinted chip for inline code, real heading
// sizes and list bullets.
function _csAsstStyleMarkdown(html) {
    return String(html)
        .replace(/<pre><code>/g, '<pre class="bg-slate-800 text-slate-100 p-3 rounded-lg overflow-x-auto text-xs my-2 font-mono"><code class="whitespace-pre">')
        .replace(/<code>/g, '<code class="font-mono text-xs px-1 py-0.5 rounded bg-slate-100 text-slate-800 break-words">')
        .replace(/<(h[1-6]|p|ul|ol|hr|table|th|td|a)(?=[\s>])/g,
            (m, tag) => '<' + tag + ' class="' + _CS_ASST_MD_CLASSES[tag] + '"');
}

// One chat turn. The user's own text sits on the right in a solid green
// bubble labelled "You" (shown verbatim, line breaks kept); an assistant
// reply sits on the left in a white card labelled "Assistant", with its
// markdown rendered.
function _csAssistantBubble(role, text) {
    if (role === 'user') {
        return '<div class="flex flex-col items-end mt-3 first:mt-0" data-role="user">' +
            '<div class="text-xs font-semibold text-slate-600 mb-0.5 mr-2">You</div>' +
            '<div class="max-w-[85%] rounded-2xl rounded-tr-sm px-3.5 py-2 text-sm leading-relaxed bg-primary text-white shadow-sm">' +
            '<div class="cs-assistant-msg whitespace-pre-wrap break-words">' + csEscape(text) + '</div></div></div>';
    }
    const body = window.renderHelpMarkdown ? _csAsstStyleMarkdown(window.renderHelpMarkdown(text))
        : '<p class="whitespace-pre-wrap">' + csEscape(text) + '</p>';
    return '<div class="flex flex-col items-start mt-3 first:mt-0" data-role="assistant">' +
        '<div class="flex items-center gap-1.5 text-xs font-semibold text-primary-text mb-0.5 ml-2">' +
        '<span class="inline-block w-2 h-2 rounded-full bg-brand"></span>Assistant</div>' +
        '<div class="max-w-[92%] min-w-0 rounded-2xl rounded-tl-sm px-3.5 py-2 text-sm leading-relaxed bg-white border border-slate-300 text-slate-900 shadow-sm">' +
        '<div class="cs-assistant-msg break-words">' + body + '</div></div></div>';
}

function _csAssistantScrollToBottom() {
    const log = csEl('cs-assistant-log');
    if (log) log.scrollTop = log.scrollHeight;
}

// Grow the reply textarea with its content, from one row up to a cap, then
// scroll inside it. The legacy page's single-line <input> is left alone.
function _csAsstAutoGrow(input) {
    if (!input || input.tagName !== 'TEXTAREA') return;
    input.style.height = 'auto';
    input.style.height = Math.min(input.scrollHeight + 2, 192) + 'px';
}

function csAssistantSetInput(text) {
    const input = csEl('cs-assistant-input');
    if (input) {
        input.value = text;
        _csAsstAutoGrow(input);
        input.focus();
    }
}
window.csAssistantSetInput = csAssistantSetInput;

function _csAssistantRenderLog() {
    const log = csEl('cs-assistant-log');
    if (!log) return;
    if (!window._csAssistantMessages.length) {
        log.innerHTML = '<p class="text-sm text-slate-500 text-center mt-8 mb-6">' +
            'Tell me what you want to build — e.g. "I want a simulation that runs this ' +
            'script" and paste it in. I\'ll ask if I need more.</p>' +
            '<div class="flex flex-wrap gap-2 justify-center max-w-lg mx-auto">' +
            '<button onclick="csAssistantSetInput(\'I want to create a new simulation based on dns_fail with custom burst rate and interval.\')" class="px-3 py-1.5 text-xs rounded-full border border-slate-200 bg-white text-slate-600 hover:border-brand hover:text-primary-text shadow-sm transition-colors">Clone dns_fail (custom burst/rate)</button>' +
            '<button onclick="csAssistantSetInput(\'I want to create a steady high-bandwidth TCP traffic simulation using iperf.\')" class="px-3 py-1.5 text-xs rounded-full border border-slate-200 bg-white text-slate-600 hover:border-brand hover:text-primary-text shadow-sm transition-colors">High-Throughput Iperf</button>' +
            '<button onclick="csAssistantSetInput(\'I want to create an alert simulation that causes client DHCP exhaustion.\')" class="px-3 py-1.5 text-xs rounded-full border border-slate-200 bg-white text-slate-600 hover:border-brand hover:text-primary-text shadow-sm transition-colors">DHCP Starvation Sim</button>' +
            '<button onclick="csAssistantSetInput(\'I want a web browsing simulation that requests external HTTPS sites with randomized pauses.\')" class="px-3 py-1.5 text-xs rounded-full border border-slate-200 bg-white text-slate-600 hover:border-brand hover:text-primary-text shadow-sm transition-colors">Web HTTPS Latency</button>' +
            '</div>';
        return;
    }
    log.innerHTML = window._csAssistantMessages.map(m => _csAssistantBubble(m.role, m.content)).join('');
    _csAssistantScrollToBottom();
}

async function csAssistantSend() {
    const input = csEl('cs-assistant-input');
    if (!input) return;
    const text = (input.value || '').trim();
    if (!text) return;
    input.value = '';
    input.disabled = true;
    const sendBtn = csEl('cs-assistant-send');
    if (sendBtn) sendBtn.disabled = true;

    window._csAssistantMessages.push({ role: 'user', content: text });
    _csAssistantRenderLog();
    const log = csEl('cs-assistant-log');
    if (log) log.insertAdjacentHTML('beforeend',
        '<div id="cs-assistant-thinking" class="flex justify-start mt-3">' +
        '<div class="rounded-2xl px-3.5 py-2 text-sm bg-white border border-slate-300 text-slate-600 shadow-sm">Thinking…</div></div>');
    _csAssistantScrollToBottom();

    try {
        const res = await fetch('/api/sim-assistant/chat', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ messages: window._csAssistantMessages }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
        window._csAssistantMessages.push({ role: 'assistant', content: data.answer || '(no answer)' });
    } catch (e) {
        console.error('csAssistantSend: chat failed', e);
        window._csAssistantMessages.push({
            role: 'assistant',
            content: '⚠️ ' + ((e && e.message) ? e.message : String(e)),
        });
    } finally {
        input.disabled = false;
        if (sendBtn) sendBtn.disabled = false;
        _csAssistantRenderLog();
        input.focus();
    }
}

async function csAssistantSubmitFeatureRequest() {
    if (!window._csAssistantMessages.length) {
        showToast('Chat with the assistant first, then submit.', 'error');
        return;
    }
    const transcript = window._csAssistantMessages
        .map(m => (m.role === 'user' ? 'User: ' : 'Assistant: ') + m.content)
        .join('\n\n---\n\n');
    const explanation = 'New simulation requested via the Simulation Build Assistant.\n\n' +
        '=== CONVERSATION TRANSCRIPT ===\n\n' + transcript;
    try {
        const res = await fetch('/api/bug-report', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                explanation, severity: 'medium', type: 'feature',
                context: { currentView: 'Simulations', source: 'sim-assistant', module: 'simulation' },
            }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
        showToast('Filed as a feature request — pending admin approval.', 'success');
        window._csAssistantMessages.push({
            role: 'assistant',
            content: '✅ Filed as a feature request (id `' + (data.id || '?') +
                '`). An admin needs to approve it in Setup → before it moves forward. ' +
                'You can keep chatting to refine the spec, or start a new conversation.',
        });
        _csAssistantRenderLog();
    } catch (e) {
        console.error('csAssistantSubmitFeatureRequest: submit failed', e);
        showToast('Could not file the request: ' + ((e && e.message) ? e.message : String(e)), 'error');
    }
}

function csAssistantNewConversation() {
    window._csAssistantMessages = [];
    _csAssistantRenderLog();
}

// ── Interactive sessions (AppBuilder-owned) ─────────────────────────────────
// When AppBuilder supports it (/available → sessions:true), the assistant is a
// live agent session on AB: a read-only Copilot CLI agent over the real cs + lm
// repos, AB's skills and AGENTS.md rules. This UI starts a session, sends each
// reply, and polls for events (tool activity, assistant messages, the
// structured spec). Submit hands the finished spec to AppBuilder, which files
// one issue per repo and builds it; build status streams back into the chat.
// Older AppBuilders fall back to the legacy /chat flow above.
const _CS_ASST_SID_KEY = 'lm.simAssistant.session';
window._csAsst = window._csAsst || null;

function _csAsstNew() {
    return { sid: null, seq: 0, events: [], spec: null, ready: false, choices: [],
             state: 'idle', submitted: [], builds: [], premium: 0, pollTimer: null,
             canSubmit: !!(window._csAsstCaps && window._csAsstCaps.can_submit) };
}

function _csAsstBusy(st) {
    return st === 'preparing' || st === 'running' || st === 'submitting';
}

async function _csAsstApi(method, url, body) {
    const res = await fetch(url, {
        method, headers: body ? { 'Content-Type': 'application/json' } : undefined,
        body: body ? JSON.stringify(body) : undefined,
    });
    let data = {};
    try { data = await res.json(); } catch (e) { data = {}; }
    if (!res.ok) {
        const err = new Error(data.detail || ('HTTP ' + res.status));
        err.status = res.status;
        throw err;
    }
    return data;
}

function _csAsstApply(data) {
    const a = window._csAsst;
    if (!a || !data) return;
    if (data.session_id && data.session_id !== a.sid) return;
    (data.events || []).forEach(e => {
        if (e.seq > a.seq) { a.events.push(e); a.seq = e.seq; }
    });
    ['state', 'spec', 'ready', 'problems', 'intent', 'choices', 'submitted', 'builds'].forEach(k => {
        if (data[k] !== undefined) a[k] = data[k];
    });
    if (data.premium_requests !== undefined) a.premium = data.premium_requests;
}

function _csAsstEventHtml(e) {
    const t = e.text || '';
    if (e.kind === 'user') return _csAssistantBubble('user', t);
    if (e.kind === 'assistant') return _csAssistantBubble('assistant', t);
    // Tool and status lines are the agent's working notes: small, muted and
    // indented under a rule, so they read as neither party's message.
    if (e.kind === 'tool') return '<div class="text-xs font-mono text-slate-500 ml-4 pl-2 border-l-2 border-slate-300 py-0.5 truncate" title="' +
        csEscape(t) + '">› ' + csEscape(t) + '</div>';
    if (e.kind === 'status') return '<div class="text-xs italic text-slate-500 ml-4 pl-2 border-l-2 border-slate-300 py-0.5">' + csEscape(t) + '</div>';
    if (e.kind === 'error') return '<div class="text-xs text-red-700 bg-red-50 border border-red-200 rounded-md px-3 py-1.5 mt-2">⚠️ ' + csEscape(t) + '</div>';
    if (e.kind === 'submit') return '<div class="text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-md px-3 py-1.5 mt-2">✅ ' + csEscape(t) + '</div>';
    return '';
}

function _csAsstRenderLog() {
    const log = csEl('cs-assistant-log');
    const a = window._csAsst;
    if (!log || !a) return;
    if (!a.events.length) {
        window._csAssistantMessages = [];
        _csAssistantRenderLog();
        return;
    }
    let html = a.events.map(_csAsstEventHtml).join('');
    if (_csAsstBusy(a.state)) {
        html += '<div class="flex items-center gap-2 text-xs text-slate-500 ml-4 mt-2">' +
            '<span class="inline-block w-3 h-3 border-2 border-slate-300 border-t-brand rounded-full animate-spin"></span>' +
            (a.state === 'submitting' ? 'Handing off to AppBuilder…' : 'Working…') + '</div>';
    } else if (a.choices && a.choices.length && !(a.submitted || []).length) {
        html += '<div class="flex flex-wrap gap-2 mt-2 ml-2">' + a.choices.map((c, i) =>
            '<button onclick="csAssistantChoose(' + i + ')" class="px-3 py-1.5 text-xs rounded-full border border-brand text-primary-text bg-white hover:bg-emerald-50">' +
            csEscape(c) + '</button>').join('') + '</div>';
    }
    log.innerHTML = html;
    _csAssistantScrollToBottom();
}

// One short spec field as a label/value pair in the panel's two-column grid.
function _csAsstSpecRow(label, valueHtml) {
    return '<dt class="text-slate-500 whitespace-nowrap">' + csEscape(label) + '</dt>' +
        '<dd class="text-slate-800 min-w-0 break-words">' + valueHtml + '</dd>';
}

// One long spec field, clamped to three lines; clicking it shows the rest.
function _csAsstSpecLong(label, valueHtml) {
    return '<details class="group mt-2 text-xs">' +
        '<summary class="cursor-pointer list-none [&::-webkit-details-marker]:hidden" title="Click to show more or less">' +
        '<span class="block text-slate-500">' + csEscape(label) + '</span>' +
        '<span class="text-slate-800 break-words whitespace-pre-line line-clamp-3 group-open:line-clamp-none">' + valueHtml + '</span>' +
        '</summary></details>';
}

// The spec fields the assistant has not filled in yet, named on one line.
// Once AB marks the spec ready they are no longer "needed", only unset.
function _csAsstMissingLine(missing, ready) {
    if (!missing.length) return '';
    const label = ready ? '<span class="font-semibold text-slate-600">Not set:</span> '
        : '<span class="font-semibold text-amber-700">Still needed:</span> ';
    return '<div class="mt-2 text-xs text-slate-600">' + label + missing.map(csEscape).join(' · ') + '</div>';
}

// What the spec's client_ip answer means for the user: does the simulation
// leave its clients with a working IP address?
function _csAsstClientIpLabel(v) {
    if (v === 'keeps' || v === true) return 'Yes';
    if (v === 'loses' || v === false) return 'No (by design)';
    return v ? String(v) : '';
}

// Right-hand spec panel. Filled short fields form a two-column grid, long
// text is clamped and expandable, and every empty field is named once on a
// single "Still needed" line instead of taking a row of its own. Only fields
// the request actually needs go on that line: optional ones (Alert, Config
// knobs) and fields a removal does not use are simply left out when empty.
function _csAsstRenderSpec() {
    const el = csEl('cs-assistant-spec');
    const a = window._csAsst;
    if (!el || !a) return;
    const s = a.spec || {};
    const intent = a.intent || s.intent || '';
    const explain = intent === 'explain';
    const intentLabel = { ui: 'UI change', create: 'New simulation', modify: 'Change existing', remove: 'Remove simulation', explain: 'Explain only' }[intent] || '';
    const badge = explain ? '<span class="text-xs font-semibold px-2 py-0.5 rounded-full bg-sky-100 text-sky-800">Explain only</span>'
        : a.ready ? '<span class="text-xs font-semibold px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800">Ready to build</span>'
        : '<span class="text-xs font-semibold px-2 py-0.5 rounded-full bg-slate-100 text-slate-600">Gathering</span>';
    // Each field lands in exactly one place: the grid, a long block, or the missing line.
    const rows = [], longs = [], missing = [];
    const field = (label, ok, valueHtml, needed = true) => { if (ok) rows.push(_csAsstSpecRow(label, valueHtml)); else if (needed) missing.push(label); };
    const long = (label, ok, text, needed = true) => { if (ok) longs.push(_csAsstSpecLong(label, csEscape(text))); else if (needed) missing.push(label); };
    const grid = () => rows.length ? '<dl class="grid grid-cols-[auto,1fr] gap-x-3 gap-y-1 text-xs">' + rows.join('') + '</dl>' : '';
    const premium = a.premium ? '<div class="mt-3 text-xs text-slate-500">Copilot premium requests used: ' + csEscape(a.premium) + '</div>' : '';
    let html = '<div class="flex items-center justify-between mb-2"><h3 class="text-sm font-bold text-slate-800">Spec</h3>' + badge + '</div>';
    field('Request', !!intent, csEscape(intentLabel) + (s.target ? ' · <code>' + csEscape(s.target) + '</code>' : ''));
    if (explain) {
        el.innerHTML = html + grid() + '<div class="mt-2 text-xs text-slate-500">Read-only walkthrough of how this simulation works — nothing is filed or built. Ask to change it to get a buildable spec.</div>' + premium;
        return;
    }
    // Intent-specific warning or note, then the intent-specific fields.
    if (intent === 'modify') {
        html += '<div class="mb-2 rounded-md border border-amber-300 bg-amber-50 px-2 py-1 text-xs leading-snug text-amber-900">' +
            '<b>Changing a working simulation</b> affects every client running it. Duplicating it and changing the copy is recommended. ' +
            'In-place changes ship as their own PR, recorded with your LM login.</div>';
        field('Edit confirmed', !!s.modify_confirmed, 'Yes');
        long('Diagnosis', !!s.diagnosis, s.diagnosis);
        const why = s.verified_broken ? 'Verified defect — patch'
            : (s.override_reason ? 'Works as built — user override: ' + s.override_reason : '');
        long('Why change in place', !!why, why);
    } else if (intent === 'remove') {
        html += '<div class="mb-2 rounded-md border border-rose-300 bg-rose-50 px-2 py-1 text-xs leading-snug text-rose-900">' +
            '<b>Removing a simulation</b> takes it away from every client running it. ' +
            'Removals ship as their own PR, recorded with your LM login and reason.</div>';
        field('Removal confirmed', !!s.remove_confirmed, 'Yes');
        long('Reason', !!s.remove_reason, s.remove_reason);
    } else if (intent === 'ui') {
        html += '<div class="mb-2 text-xs text-slate-500">Cosmetic change to the Simulations pages only — no simulation is changed or duplicated.</div>';
    } else if (s.duplicate_of) {
        field('Duplicated from', true, '<code>' + csEscape(s.duplicate_of) + '</code>');
    }
    // Fields every buildable request shares; a removal only needs the name.
    const buildable = intent !== 'remove';
    field('Name', !!s.name, '<code>' + csEscape(s.name || '') + '</code>');
    long('Summary', !!s.summary, s.summary, buildable);
    long('Behavior', !!s.behavior, s.behavior, buildable);
    if (intent !== 'ui') {
        field('Platforms', !!(s.platforms && s.platforms.length), csEscape((s.platforms || []).join(', ')), buildable);
        field('Alert', !!s.alert, csEscape(s.alert || ''), false);
        // An older AB never sends client_ip, so only ask for it when the key exists.
        const ip = _csAsstClientIpLabel(s.client_ip);
        field('Clients keep an IP', !!ip, csEscape(ip), buildable && 'client_ip' in s);
        field('Config knobs', !!(s.config_knobs && s.config_knobs.length),
            (s.config_knobs || []).map(k => '<code>' + csEscape(k.key) + '</code>' + (k.default ? '=' + csEscape(k.default) : '')).join(', '), false);
    }
    const tps = s.touchpoints || [];
    let tpsHtml = '';
    if (tps.length) {
        tpsHtml = '<details class="mt-2 text-xs"><summary class="cursor-pointer text-slate-500">Touch-points (' + tps.length + ')</summary>' +
            '<div class="mt-1 ml-3 space-y-0.5 text-slate-800">' +
            tps.map(t => '<div class="truncate" title="' + csEscape(t.change || '') + '"><span class="text-slate-500">' + csEscape(t.repo) + ':</span> ' + csEscape(t.path) + '</div>').join('') +
            '</div></details>';
    } else {
        missing.push('Touch-points');
    }
    html += grid() + longs.join('') + tpsHtml + _csAsstMissingLine(missing, a.ready);
    // Guardrails, open questions, build links and usage.
    const probs = a.problems || [];
    if (probs.length) {
        html += '<div class="mt-2 text-xs font-semibold text-rose-700">Blocked by guardrails</div><ul class="list-disc ml-5 text-xs text-rose-800">' +
            probs.map(q => '<li>' + csEscape(q) + '</li>').join('') + '</ul>';
    }
    const oq = s.open_questions || [];
    if (oq.length) {
        html += '<div class="mt-2 text-xs font-semibold text-amber-700">Open questions</div><ul class="list-disc ml-5 text-xs text-amber-800">' +
            oq.map(q => '<li>' + csEscape(q) + '</li>').join('') + '</ul>';
    }
    const builds = a.builds || [];
    if (builds.length) {
        const label = { queued: 'Queued for AppBuilder', feature_needs_info: 'AppBuilder needs info',
            feature_built: 'PR opened', feature_flagged: 'Needs a human (boundary)', feature_failed: 'Build failed' };
        const short = v => csEscape(String(v || '').length > 220 ? String(v).slice(0, 220) + '…' : String(v || ''));
        html += '<div class="mt-3 pt-2 border-t border-slate-200 text-xs font-semibold text-slate-700 mb-1">Build</div>' +
            builds.map(b => '<div class="text-xs mb-1"><a class="text-primary-text hover:underline" target="_blank" rel="noopener" href="' +
                csEscape(b.url || '#') + '">' + csEscape(b.repo + '#' + b.number) + '</a> — ' + csEscape(label[b.status] || b.status) +
                (b.pr_url ? ' · <a class="text-primary-text hover:underline" target="_blank" rel="noopener" href="' + csEscape(b.pr_url) + '">PR</a>' : '') +
                (b.reason ? '<div class="text-slate-500">' + short(b.reason) + '</div>' : '') + '</div>').join('');
    }
    el.innerHTML = html + premium;
}

function _csAsstRenderControls() {
    const a = window._csAsst;
    if (!a) return;
    const busy = _csAsstBusy(a.state);
    const done = (a.submitted || []).length > 0;
    const input = csEl('cs-assistant-input');
    const send = csEl('cs-assistant-send');
    const stop = csEl('cs-assistant-stop');
    const submit = csEl('cs-assistant-submit');
    if (input) {
        input.disabled = busy || done;
        input.placeholder = done ? 'Submitted — start a new conversation to scope something else.'
            : 'Reply or paste a script… (Shift+Enter for a new line)';
    }
    if (send) send.disabled = busy || done;
    if (stop) stop.classList.toggle('hidden', !(a.state === 'running' || a.state === 'preparing'));
    if (submit) {
        submit.disabled = !a.ready || busy || done;
        const explain = (a.intent || (a.spec || {}).intent) === 'explain';
        submit.title = a.ready ? '' : explain ? 'Explain-only conversations are not built.'
            : (a.problems || []).length ? 'Blocked: ' + a.problems.join('; ')
            : 'Available once the assistant marks the spec ready (no open questions).';
        submit.textContent = done ? 'Submitted' : (a.canSubmit ? 'Submit to AppBuilder' : 'File for approval');
        submit.classList.toggle('opacity-50', submit.disabled);
    }
}

function _csAsstRender() {
    _csAsstRenderLog();
    _csAsstRenderSpec();
    _csAsstRenderControls();
}

function _csAsstSchedulePoll() {
    const a = window._csAsst;
    if (!a || !a.sid) return;
    if (a.pollTimer) clearTimeout(a.pollTimer);
    const buildsPending = (a.builds || []).some(b => !b.done) || ((a.submitted || []).length && !(a.builds || []).length);
    let delay = null;
    if (_csAsstBusy(a.state)) delay = 1500;
    else if (buildsPending) delay = 15000;
    if (delay === null) return;
    a.pollTimer = setTimeout(_csAsstPoll, delay);
}

async function _csAsstPoll() {
    const a = window._csAsst;
    if (!a || !a.sid) return;
    a.pollTimer = null;
    if (!csEl('cs-assistant-log')) return; // navigated away; resumes on re-render
    const sid = a.sid;
    try {
        const data = await _csAsstApi('GET', '/api/sim-assistant/session/' + encodeURIComponent(sid) + '?since=' + a.seq);
        _csAsstApply(data);
    } catch (e) {
        if (e.status === 404) {
            console.warn('sim assistant: session expired', e);
            localStorage.removeItem(_CS_ASST_SID_KEY);
            window._csAsst = _csAsstNew();
            _csAsstRender();
            return;
        }
        console.error('sim assistant: poll failed', e);
    }
    _csAsstRender();
    _csAsstSchedulePoll();
}

async function _csAsstSend(text) {
    const a = window._csAsst;
    if (!a || !text || _csAsstBusy(a.state)) return;
    a.choices = [];
    a.state = 'preparing';
    _csAsstRenderControls();
    try {
        let data;
        if (!a.sid) {
            data = await _csAsstApi('POST', '/api/sim-assistant/session', { message: text });
            a.sid = data.session_id;
            localStorage.setItem(_CS_ASST_SID_KEY, a.sid);
        } else {
            data = await _csAsstApi('POST', '/api/sim-assistant/session/' + encodeURIComponent(a.sid) + '/reply', { message: text });
        }
        _csAsstApply(data);
        a.state = data.state || 'preparing';
    } catch (e) {
        console.error('sim assistant: send failed', e);
        a.state = 'awaiting_user';
        a.events.push({ seq: a.seq, kind: 'error', text: (e && e.message) ? e.message : String(e) });
    }
    _csAsstRender();
    _csAsstSchedulePoll();
}

function csAssistantChoose(i) {
    const a = window._csAsst;
    const c = a && a.choices && a.choices[i];
    if (c) _csAsstSend(c);
}

async function csAssistantStop() {
    const a = window._csAsst;
    if (!a || !a.sid) return;
    try {
        await _csAsstApi('POST', '/api/sim-assistant/session/' + encodeURIComponent(a.sid) + '/cancel');
    } catch (e) {
        console.error('sim assistant: cancel failed', e);
        showToast('Could not stop: ' + e.message, 'error');
    }
}

async function _csAsstFileForApproval() {
    const a = window._csAsst;
    const transcript = a.events.filter(e => e.kind === 'user' || e.kind === 'assistant')
        .map(e => (e.kind === 'user' ? 'User: ' : 'Assistant: ') + e.text).join('\n\n---\n\n');
    const explanation = 'New simulation requested via the Simulation Build Assistant (session ' + a.sid + ').\n\n' +
        '=== SPEC ===\n\n' + JSON.stringify(a.spec, null, 2) + '\n\n=== CONVERSATION TRANSCRIPT ===\n\n' + transcript;
    const data = await _csAsstApi('POST', '/api/bug-report', {
        explanation, severity: 'medium', type: 'feature',
        context: { currentView: 'Simulations', source: 'sim-assistant', module: 'simulation', sim_session_id: a.sid },
    });
    a.events.push({ seq: a.seq, kind: 'submit', text: 'Filed as a feature request (id ' + (data.id || '?') +
        ') — pending admin approval in Setup.' });
    showToast('Filed — pending admin approval.', 'success');
}

async function csAssistantSubmitSession() {
    const a = window._csAsst;
    if (!a || !a.sid || !a.ready) return;
    if (!a.canSubmit) {
        try { await _csAsstFileForApproval(); } catch (e) {
            console.error('sim assistant: file for approval failed', e);
            showToast('Could not file the request: ' + e.message, 'error');
        }
        _csAsstRender();
        return;
    }
    if (!confirm('Hand this spec to AppBuilder? It will file one issue per repo and build it as PRs to dev.')) return;
    a.state = 'submitting';
    _csAsstRender();
    try {
        const data = await _csAsstApi('POST', '/api/sim-assistant/session/' + encodeURIComponent(a.sid) + '/submit');
        _csAsstApply(data);
        showToast('Submitted to AppBuilder.', 'success');
        await _csAsstPoll();
        return;
    } catch (e) {
        console.error('sim assistant: submit failed', e);
        a.state = 'awaiting_user';
        showToast('Submit failed: ' + e.message, 'error');
    }
    _csAsstRender();
}

function csAssistantNewSession() {
    const a = window._csAsst;
    if (a && a.pollTimer) clearTimeout(a.pollTimer);
    localStorage.removeItem(_CS_ASST_SID_KEY);
    window._csAsst = _csAsstNew();
    _csAsstRender();
    const input = csEl('cs-assistant-input');
    if (input) input.focus();
}

function _csAsstInputKey(ev) {
    if (ev.key === 'Enter' && !ev.shiftKey) {
        ev.preventDefault();
        csAssistantSessionSend();
    }
}

function csAssistantSessionSend() {
    const input = csEl('cs-assistant-input');
    if (!input) return;
    const text = (input.value || '').trim();
    if (!text) return;
    input.value = '';
    _csAsstAutoGrow(input);
    _csAsstSend(text);
}

async function _csRenderAssistantSessions(caps) {
    window._csAsstCaps = caps;
    if (!window._csAsst) {
        window._csAsst = _csAsstNew();
        const saved = localStorage.getItem(_CS_ASST_SID_KEY);
        if (saved) window._csAsst.sid = saved;
    }
    window._csAsst.canSubmit = !!caps.can_submit;
    // Starter prompts (shared with the legacy empty state) fill the input.
    window.csAssistantSetInput = csAssistantSetInput;
    // Full-width page sized to the viewport: a one-line header, then the chat
    // beside the spec panel (stacked under it below the lg breakpoint).
    const about = 'Make a cosmetic change to the Simulations pages, create (or duplicate) a simulation, change or remove an existing one, or ask how one works. An AppBuilder agent reads the real cs + lm code, asks what it needs, and builds a complete spec; AppBuilder then builds it (PRs to dev → qa → main). Other requests are declined.';
    csSet(`
        <div class="flex flex-col gap-2 h-[calc(100vh-17rem)] min-h-[28rem]">
            <div class="flex items-center gap-3 min-w-0">
                <h2 class="text-lg font-bold text-navy whitespace-nowrap">Simulation Build Assistant</h2>
                <p class="flex-1 min-w-0 truncate text-xs text-slate-500" title="${csEscape(about)}">${csEscape(about)}</p>
                <div class="flex gap-2 shrink-0">
                    <button onclick="csAssistantNewSession()"
                        class="text-xs px-3 py-1.5 rounded-full bg-slate-100 text-slate-700 hover:bg-slate-200">New conversation</button>
                    <button id="cs-assistant-submit" onclick="csAssistantSubmitSession()" disabled
                        class="text-xs px-3 py-1.5 rounded-full bg-primary text-white font-semibold hover:bg-primary-hover opacity-50">Submit to AppBuilder</button>
                </div>
            </div>
            <div class="flex-1 flex flex-col lg:flex-row gap-2 min-h-0">
                <div class="flex-1 flex flex-col gap-2 min-w-0 min-h-0">
                    <div id="cs-assistant-log" class="flex-1 min-h-0 overflow-y-auto rounded-lg border border-slate-200 bg-slate-100 px-3 py-2"></div>
                    <form class="flex gap-2 items-end" onsubmit="event.preventDefault(); csAssistantSessionSend();">
                        <textarea id="cs-assistant-input" rows="1" onkeydown="_csAsstInputKey(event)"
                            class="flex-1 border border-slate-300 rounded-2xl px-3 py-2 text-sm bg-white outline-none focus:border-brand resize-none overflow-y-auto"></textarea>
                        <button id="cs-assistant-stop" type="button" onclick="csAssistantStop()"
                            class="hidden bg-slate-100 text-slate-700 rounded-full px-4 py-2 text-sm hover:bg-slate-200">Stop</button>
                        <button id="cs-assistant-send" type="submit"
                            class="bg-primary text-white rounded-full px-4 py-2 text-sm font-semibold hover:bg-primary-hover">Send</button>
                    </form>
                </div>
                <div id="cs-assistant-spec" class="w-full lg:w-80 xl:w-96 max-h-44 lg:max-h-none shrink-0 overflow-y-auto rounded-lg border border-slate-200 bg-white px-3 py-2"></div>
            </div>
        </div>
    `);
    const box = csEl('cs-assistant-input');
    if (box) box.addEventListener('input', () => _csAsstAutoGrow(box));
    _csAsstRender();
    if (window._csAsst.sid) await _csAsstPoll();
    const input = csEl('cs-assistant-input');
    if (input && !input.disabled) input.focus();
}

window.csAssistantChoose = csAssistantChoose;
window.csAssistantStop = csAssistantStop;
window.csAssistantSubmitSession = csAssistantSubmitSession;
window.csAssistantNewSession = csAssistantNewSession;
window.csAssistantSessionSend = csAssistantSessionSend;
window._csAsstInputKey = _csAsstInputKey;

async function csRenderAssistant() {
    csSetToolbar('');
    let available = false;
    let caps = {};
    try {
        const res = await fetch('/api/sim-assistant/available');
        caps = await res.json();
        available = !!(res.ok && caps.available);
    } catch (e) {
        console.error('csRenderAssistant: availability check failed', e);
    }
    if (available && caps.sessions) {
        await _csRenderAssistantSessions(caps);
        return;
    }
    if (available && caps.sessions_reason) {
        console.info('Simulation assistant: interactive sessions unavailable —', caps.sessions_reason);
    }
    if (!available) {
        csSet(csEmpty(
            'The Simulation Build Assistant is unavailable — the AppBuilder (ab) LLM ' +
            'agent is not connected.', 'Connect an ab agent to the hub to enable it.'));
        return;
    }
    csSet(`
        <div class="flex flex-col gap-2 h-[calc(100vh-17rem)] min-h-[28rem]">
            <div class="flex items-center gap-3 min-w-0">
                <h2 class="text-lg font-bold text-navy whitespace-nowrap">Simulation Build Assistant</h2>
                <p class="flex-1 min-w-0 truncate text-xs text-slate-500" title="Describe what you want to build, or ask to copy/vary an existing sim (e.g. &quot;dns_fail&quot; for one deployment) — I can look up the real source and ask for anything missing.">Describe what you want to build, or ask to copy/vary an existing sim (e.g. "dns_fail" for one deployment) — I can look up the real source and ask for anything missing.</p>
                <div class="flex gap-2 shrink-0">
                    <button onclick="csAssistantNewConversation()"
                        class="text-xs px-3 py-1.5 rounded-full bg-slate-100 text-slate-700 hover:bg-slate-200">
                        New conversation
                    </button>
                    <button onclick="csAssistantSubmitFeatureRequest()"
                        class="text-xs px-3 py-1.5 rounded-full bg-primary text-white font-semibold hover:bg-primary-hover">
                        File as Feature Request
                    </button>
                </div>
            </div>
            <div id="cs-assistant-log" class="flex-1 min-h-0 overflow-y-auto rounded-lg border border-slate-200 bg-slate-100 px-3 py-2"></div>
            <form id="cs-assistant-form" class="flex gap-2" onsubmit="event.preventDefault(); csAssistantSend();">
                <input id="cs-assistant-input" type="text" placeholder="e.g. I want a simulation that runs this script… or: copy dns_fail for the LRB deployment"
                    class="flex-1 border border-slate-300 rounded-full px-4 py-2 text-sm bg-white outline-none focus:border-brand">
                <button id="cs-assistant-send" type="submit"
                    class="bg-primary text-white rounded-full px-4 py-2 text-sm font-semibold hover:bg-primary-hover">
                    Send
                </button>
            </form>
        </div>
    `);
    _csAssistantRenderLog();
    const input = csEl('cs-assistant-input');
    if (input) input.focus();
}
window.csRenderAssistant = csRenderAssistant;
window.csAssistantSend = csAssistantSend;
window.csAssistantSubmitFeatureRequest = csAssistantSubmitFeatureRequest;
window.csAssistantNewConversation = csAssistantNewConversation;

})();
