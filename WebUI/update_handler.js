// update_handler.js — client side of the hub/spoke "Update All" flow.
//
// POST /setup/update -> core/src/main.py perform_update (orchestrates the
// git pull + service restart for the hub and/or spokes). When the hub itself
// restarts (status === 'success'), _waitForHubReadyThenReload() polls
// /status until the new process is ready, mirroring the server-side restart
// watchdog in /usr/local/bin/lm-update-restart (which snapshots pre-swap and
// rolls back on boot failure — see core/src/update_recovery.py).
async function triggerUpdate(evt) {
    // Defense-in-depth: the footer button is only rendered for admins and the
    // /setup/update route enforces admin server-side (403), but bail here too
    // so a non-admin can never trigger the action from the client.
    if (typeof isAdmin === 'function' && !isAdmin()) {
        if (typeof showToast === 'function') showToast('Admin access required to run an update.', 'error');
        return;
    }
    const btn = (evt && evt.currentTarget) || document.getElementById('update-btn');
    if (!btn) return;

    const originalText = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Updating...';
    btn.classList.add('opacity-50', 'cursor-not-allowed');

    // The hub arms its OWN restart *before* this request's response is flushed
    // (perform_update launches /usr/local/bin/lm-update-restart — 3s grace — and
    // writes the force watchdog sentinel, then run_repo_sync_all still has to run
    // check_update_health + persist its status before the route can reply). If
    // that tail outruns the grace, the process dies mid-response and the fetch
    // below rejects with a network error even though the update SUCCEEDED. A
    // dropped connection right after a successful POST therefore means "the
    // restart we asked for started", not "the update failed" — see the catch.
    const _isRestartDrop = (err) => (
        err instanceof TypeError
        || /failed to fetch|load failed|networkerror|network request failed|connection/i.test(err.message || '')
    ) && err.message !== 'Session expired';
    const _narrateRestart = (msg) => {
        if (typeof showToast === 'function') showToast(msg, 'info');
        window.__lmUpdateInProgress = true;
        _waitForHubReadyThenReload(btn);
    };

    try {
        const response = await fetch('/setup/update?force_spokes=true', { method: 'POST' });
        if (!response.ok) {
            // 502/503/504 while the hub is going down is the proxy reporting the
            // restart, not an update failure — narrate it like the drop above.
            if (response.status === 502 || response.status === 503 || response.status === 504) {
                _narrateRestart('Update accepted — the hub is restarting to apply it. '
                    + 'This page reloads once it is back.');
                return;
            }
            const error = await response.json().catch(() => ({}));
            throw new Error(error.detail || 'Update failed');
        }
        const data = await response.json();
        if (typeof showToast === 'function') {
            const running = data.running_version || window.__lmHubVersion || '';
            const target = data.target_version || window.__lmTargetVersion || '';
            let msg;
            if (data.status === 'success') {
                // The hub WILL restart — but say WHY. Two distinct cases:
                //  • new code was pulled (target advanced past running), or
                //  • stale reload: code was already downloaded (by an earlier
                //    auto-pull that deferred its restart to the window) and this
                //    click applies it — no NEW download, but a real restart.
                if (target && target !== running) {
                    msg = `New version downloaded (${running ? running + ' → ' : ''}${target}) — restarting to apply.`;
                } else {
                    msg = `Applying a pending update${running ? ` (version ${running})` : ''} — restarting to load it. `
                        + `(Already downloaded earlier; nothing new to fetch.)`;
                }
            } else {
                // Truly current — no restart happens.
                msg = data.message
                    || (running ? `Already up to date (version ${running}) — no restart.` : 'No update needed — no restart.');
            }
            showToast(msg, data.status === 'success' ? 'success' : 'info');
        }

        // Only the hub-restart path (status === 'success') actually restarts the
        // server; a spoke-only trigger ('checked'/'no_update') does not, so
        // re-enable the button instead of reloading (the toast already reported it).
        if (data.status === 'success') {
            // The hub is restarting. Reloading on a fixed delay risks landing on
            // the still-down (or still-starting) server → browser "page cannot be
            // displayed", followed by a manual re-login. Instead, poll /status:
            // it returns 503 while the hub is starting and 200 once ready. We only
            // reload after observing the restart actually happen (the old process
            // stops responding) AND the new process reports ready — so we never
            // reload the pre-restart process, and never reload a half-up server.
            // Flag it so the periodic status poll doesn't ALSO pop its own
            // "update in progress" sticky toast on top of this button's own
            // "Restarting…" narration (the page reloads out of this state anyway).
            window.__lmUpdateInProgress = true;
            _waitForHubReadyThenReload(btn);
        } else {
            btn.disabled = false;
            btn.textContent = originalText;
            btn.classList.remove('opacity-50', 'cursor-not-allowed');
        }
    } catch (err) {
        // A dropped connection here is the hub going down to apply the update we
        // just asked for — the restart was armed before the response could be
        // flushed (see the ordering note above). Narrate the restart instead of
        // crying "Critical Error" over a successful update. A real HTTP failure
        // (non-ok with a detail body) or a 'Session expired' throw from the
        // global fetch override still surfaces as an error.
        if (_isRestartDrop(err)) {
            _narrateRestart('Update accepted — the hub is restarting to apply it. '
                + 'This page reloads once it is back.');
            return;
        }
        if (typeof showToast === 'function') showToast('Critical Error: ' + err.message, 'error');
        btn.disabled = false;
        btn.textContent = originalText;
        btn.classList.remove('opacity-50', 'cursor-not-allowed');
    }
}

// Poll /status until the hub has restarted and is ready, then reload.
//
// Phases (driven by the /status response, which is 200 when ready and 503
// while the WebSocket server is still starting; a network error means the old
// process has exited and the new one is not yet listening):
//   1. Wait for the restart to begin: the old process keeps returning 200, so
//      keep polling (sawDown stays false) until /status stops being 200.
//   2. Once we see a non-200 (network error or 503), mark sawDown — the
//      restart is in progress.
//   3. Require TWO consecutive 200s before reloading (mirrors ab's
//      showUpdateSplash fix): a single 200 can come from a still-starting or
//      flapping process; two back-to-back ready ticks mean the new process is
//      stably up.
//
// If the hub never comes back within maxWait, reload anyway as a best-effort
// fallback so the user is not left on a stuck "Restarting…" button.
function _waitForHubReadyThenReload(btn) {
    let sawDown = false;
    let readyStreak = 0;        // consecutive ready (200) ticks after sawDown
    let elapsed = 0;
    const interval = 1500;      // poll every 1.5s
    const maxWait = 120000;     // give up and reload after 2 min
    const setLabel = (t) => { if (btn) btn.textContent = t; };

    const tick = async () => {
        elapsed += interval;
        if (elapsed > maxWait) {
            setLabel('Reloading…');
            window.location.reload();
            return;
        }
        let status = 'down'; // 'ready' (200) | 'starting' (any non-200 response) | 'down' (network error)
        try {
            const r = await fetch('/status', { credentials: 'same-origin' });
            status = r.ok ? 'ready' : 'starting';
        } catch (e) {
            status = 'down';
        }
        if (status !== 'ready') {
            sawDown = true; // restart is in progress (old process gone or new one starting)
            readyStreak = 0; // any non-ready tick breaks the consecutive-ready streak
            setLabel(`Restarting… (${Math.round(elapsed / 1000)}s)`);
            setTimeout(tick, interval);
            return;
        }
        // /status is 200. If we already saw the restart begin, require TWO
        // consecutive ready ticks before reloading — a single 200 can come from
        // a still-starting or flapping process (ab's showUpdateSplash fix).
        // Otherwise the old process is still up and the restart hasn't started
        // yet; keep waiting.
        readyStreak++;
        if (sawDown && readyStreak >= 2) {
            setLabel('Reloading…');
            window.location.reload();
        } else {
            setLabel(`Restarting… (${Math.round(elapsed / 1000)}s)`);
            setTimeout(tick, interval);
        }
    };
    // Small initial delay so the restart has a moment to begin before polling.
    setTimeout(tick, 1000);
}