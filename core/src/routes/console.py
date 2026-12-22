"""VNC + serial console relay routes and helpers."""
# Logging (a dedicated "Console" logger, set up below).
import asyncio
import logging
# Environment/file access used by some helpers.
import os
# Wall-clock timestamps for sessions and caches.
import time
import console_dpa_guard
import console_probe_fence

# Shared Hub helpers: websocket types, tenant access rules and common stdlib modules.
from api import (
    HTTPException, Request, WebSocket, WebSocketDisconnect, WebSocketState, access, asyncio,
    base64, json, secrets, uuid,
)

# The console module is hub-native but logs under a dedicated "Console" logger
# (not the shared "Hub" logger imported above) so its lines roll up into the
# WebUI Logs → Console tab via hub.console_logs. See main.py ConsoleLogHandler +
# setup_admin.get_module_logs (module == "console"). Shadows the imported name.
logger = logging.getLogger("Console")

# Idle keepalive cadence for the browser console WS relays. When no device
# output flows for this many seconds, the relay sends a control "ping" frame so
# every hop of the tunnel (browser↔proxy↔hub, plus any LB/nginx) keeps the
# connection alive and the browser can tell a quiet-but-live console apart from a
# dropped tunnel. Well under common idle timeouts (nginx 60s, Azure LB 4min).
_CONSOLE_WS_PING_SECS = 20.0


def _console_tenant_in(eff, tid) -> bool:
    """Whether a port's effective tenant ``eff`` belongs to tenant ``tid``: the
    same tenant, or a member of ``tid`` when it is a tenant group (SSPLM)."""
    # Normalise both ids; match the same tenant, or a member of the tenant group.
    e, t = access._norm_tenant_id(eff), access._norm_tenant_id(tid)
    return bool(e) and (e == t or e in access._GROUP_MEMBERS.get(t, set()))


def _console_port_disposition(admin: bool, visible: bool, eff: str, sel, shared: bool,
                              in_sel: bool) -> str:
    """How a console port should be treated for the requesting session.

    Returns one of:
      * ``"show"``  — list the port as-is (full, no masking).
      * ``"mask"``  — SHARED-tenant infra: list only if the device IP falls in
                      the scoping tenant's NetBox prefixes (subnet mask applied
                      by the caller). This is how a shared console server's ports
                      get routed to the right tenant.
      * ``"hide"``  — not visible to this session / selected tenant.

    Inputs mirror the tenant model:
      * ``visible`` — ``access.spoke_visible_to_session(sess, eff)``: admin→all,
        SHARED tenant→everyone, own dedicated tenant→yes, unassigned→admin-only.
      * ``eff``     — the port's effective tenant (per-port override, else the
        agent binding; ``""`` when unassigned). A per-port override is exactly
        how an admin pins ONE device of a shared console server to a tenant.
      * ``sel``     — the SELECTED tenant from the picker (``None`` == an
        unscoped programmatic call; ``"default"`` == the ADMIN tenant scope).
      * ``shared``  — ``access.tenant_is_shared(eff)``.
      * ``in_sel``  — ``eff`` is ``sel`` or a member of the ``sel`` group.

    Only a port whose tenant IS the shared tenant is routed by its device IP.
    A port with any other tenant set (its override, or the agent's tenant via
    "inherit") belongs to that tenant; its IP never moves it elsewhere — the
    same address can exist in another tenant's VRF.

    Dedicated data belongs wholly to its tenant (exact-match the picker, like
    ``/api/pxmx/agents``); shared data is visible to all but subnet-masked;
    unassigned is an admin-only holding state.

    ``default`` is the ADMIN tenant, not an "All tenants" view: under it an
    admin sees UNASSIGNED ports, ports explicitly bound to ``default`` and
    shared infra (unmasked — the ADMIN tenant owns no NetBox prefixes of its
    own, so masking there would fail closed), but never another tenant's
    dedicated ports. Same rule routes/nw.py names "ADMIN(default) must not
    accumulate across tenants".
    """
    # Not visible at all -> hide.
    if not visible:
        return "hide"
    # An admin with no tenant picked (or the ADMIN tenant) sees the admin scope.
    admin_scope = admin and (sel is None or sel == access.ADMIN_TENANT_ID)
    if not eff:                              # unassigned holding state
        return "show" if admin_scope else "hide"
    if shared:                               # shared infra → everyone, masked
        return "show" if admin_scope or (sel is not None and in_sel) else "mask"
    if sel is not None and not in_sel:       # tenant set → honor the picker only
        return "hide"
    return "show"


def console_port_search_blob(p: dict) -> str:
    """Lower-cased haystack of a console port's identifiers, for substring
    search matching (hostname, alias, vendor, model, device path, port_id,
    agent name, and the identified device IP)."""
    # Gather the identifying fields from the port and its probe/identity data.
    probe = p.get("probe") or {}
    ident = probe.get("identity") or {}
    parts = [
        p.get("alias"), ident.get("hostname"), ident.get("ip"),
        ident.get("vendor") or probe.get("vendor"), ident.get("model"),
        p.get("device"), p.get("port_id"), p.get("agent_name"),
        ident.get("serial") or probe.get("serial"),
        ident.get("mac") or probe.get("mac"),
    ]
    # Join the non-empty ones into one lower-case string.
    return " ".join(str(x) for x in parts if x).lower()


def console_port_matches(p: dict, needle: str) -> bool:
    """True when ``needle`` (already lower-cased, non-empty) is a substring of
    the port's identifier blob."""
    return bool(needle) and needle in console_port_search_blob(p)


def console_port_result(p: dict) -> dict:
    """Shape a tenant-scoped console port into a global-search / device-detail
    result row carrying everything the WebUI needs to connect
    (``openConsoleTerminal(spoke_id, port_id)``)."""
    # Pull identity details from the probe and build the result row.
    probe = p.get("probe") or {}
    ident = probe.get("identity") or {}
    return {
        "source": "console",
        "type": "console",
        "name": ident.get("hostname") or p.get("alias") or p.get("device"),
        "ip": ident.get("ip") or None,
        "spoke_id": p.get("spoke_id"),
        "port_id": p.get("port_id"),
        "device": p.get("device"),
        "agent_name": p.get("agent_name"),
        "tenant_id": p.get("tenant_id") or "",
        "baud": (p.get("settings") or {}).get("baud"),
        "vendor": ident.get("vendor") or probe.get("vendor") or None,
        "model": ident.get("model") or None,
        "serial": ident.get("serial") or probe.get("serial") or None,
        "device_type": ident.get("model") or probe.get("model") or None,
        "mac": ident.get("mac") or probe.get("mac") or None,
        "in_use": bool(p.get("in_use")),
        "dpa": p.get("dpa"),
    }


def _correlate_stacks(ports: list) -> None:
    """Point every VSF stack member at the console port that reaches its conductor.

    The spoke can only see its OWN serial lines, but a stack's chassis are often
    cabled to different console servers, so matching a stack member to the
    conductor has to happen here — this is the one place that holds every port
    the caller may see. Works off ``conductor_mac`` (from the member's own
    ``show vsf``) matched against each port's learned device MAC.

    Ports the caller isn't allowed to see are already filtered out, so a stack is
    only ever correlated within the requester's own visibility.

    Mutates ``ports`` in place, deep-copying the nested ``probe``/``stack`` dicts
    first because the warm cache hands out shared references that are reused
    across requests.
    """
    # Index every visible port by its device MAC and its stack local MAC.
    by_mac = {}
    # Annotate each stack member (copying the shared dicts before changing them).
    for port in ports:
        probe = port.get("probe") or {}
        for mac in ((probe.get("identity") or {}).get("mac"),
                    (probe.get("stack") or {}).get("local_mac")):
            if mac:
                by_mac.setdefault(str(mac).lower(), port)

    for port in ports:
        probe = port.get("probe") or {}
        stack = probe.get("stack") or {}
        if not stack.get("is_stack"):
            continue
        stack = dict(stack)
        probe = dict(probe)
        role = stack.get("role") or ""
        stack["is_conductor"] = role == "conductor"
        # A stable key so the UI can group the chassis of one stack together,
        # even when they hang off different console agents.
        stack["stack_id"] = (stack.get("stack_mac") or stack.get("conductor_mac") or "")
        # If another visible port is this stack's conductor, link to it.
        conductor_mac = str(stack.get("conductor_mac") or "").lower()
        peer = by_mac.get(conductor_mac) if conductor_mac else None
        if peer is not None and peer is not port:
            peer_probe = peer.get("probe") or {}
            stack["conductor_port_id"] = peer.get("port_id") or ""
            stack["conductor_spoke_id"] = peer.get("spoke_id") or ""
            stack["conductor_hostname"] = (
                peer.get("alias")
                or ((peer_probe.get("identity") or {}).get("hostname") or ""))
        # Put the updated copies back on the port.
        probe["stack"] = stack
        port["probe"] = probe


def register(app, hub, ctx):
    """Register console routes on the Hub app."""
    # Session, admin/console-access and tenant helpers from the shared route context.
    _session_user = ctx._session_user
    _is_admin = ctx._is_admin
    _is_tenant_admin = getattr(ctx, "_is_tenant_admin", lambda s: False)
    _has_console_write_access = ctx._has_console_write_access
    _has_console_access = ctx._has_console_access
    _resolve_tenant = ctx._resolve_tenant
    _effective_tenant = getattr(ctx, "_effective_tenant",
                                lambda req, explicit=None: None)

    # Browser websocket for a Proxmox VNC console.
    @app.websocket("/ws/console/{session_id}")
    async def pxmx_console_ws(websocket: WebSocket, session_id: str):
        """Browser↔Proxmox VNC byte relay (agent-terminates-WSS).

        Auth: the single-use ``ws_token`` query param must match the session
        record minted by ``pxmx_create_console``. Two relay tasks:
        ``browser_to_spoke`` sends raw bytes to the agent as VNC_FRAME_DOWN
        (fire-and-forget); ``spoke_to_browser`` sends queued Proxmox frames
        (VNC_FRAME_UP) to the browser as bytes, and handles control tuples
        (VNC_READY / VNC_ERROR / VNC_DISCONNECT) from _handle_agent_relay_up.
        On any exit, sends VNC_DISCONNECT down so the agent closes the Proxmox
        WSS and drops the session."""
        # Look up the VNC session; a missing session or wrong token is closed with 4401.
        token = websocket.query_params.get("token") or ""
        hub = app.state.hub
        sess = hub.get_vnc_session(session_id)
        if not sess or sess.get("ws_token") != token:
            await websocket.accept()
            await websocket.close(code=4401, reason="invalid or expired console session")
            return
        # Pull the agent, frame queue and VM id from the session. The VM's
        # write lock is keyed by its agent as well as its unique_id
        # (_vnc_lock_key): a unique_id names no agent.
        spoke_id = sess["spoke_id"]
        queue = sess["queue"]
        unique_id = str(sess.get("unique_id") or "")
        agent_id = str(sess.get("agent_id") or "")
        # Mark connected so the 60s TTL no longer reaps this session (a viewer
        # sits on a console far longer than 60s, and each upstream frame re-reads
        # the session by id). connected_at drives the multiuser presence roster.
        import time as _time
        sess["connected"] = True
        sess["connected_at"] = _time.time()
        # Accept the browser connection and start the two relay directions.
        await websocket.accept()
        relay_tasks: list = []
        try:
            async def browser_to_spoke():
                """Forward browser input bytes to the agent (only while we hold the write lock)."""
                while True:
                    # Read the next frame; stop on disconnect and turn text frames into bytes.
                    msg = await websocket.receive()
                    if msg.get("type") == "websocket.disconnect":
                        raise WebSocketDisconnect(code=msg.get("code", 1000))
                    raw = msg.get("bytes")
                    if raw is None:
                        text = msg.get("text")
                        if not text:
                            continue
                        raw = text.encode()
                    # Write-lock gate: a read-only viewer's keyboard/mouse input
                    # never reaches the VM. The screen keeps streaming to them
                    # either way (QEMU multiplexes VNC_FRAME_UP to every viewer
                    # regardless) — only this direction is gated. Re-checked live
                    # (not just at open) so a force-takeover elsewhere downgrades
                    # this session's input immediately, without a reconnect.
                    if unique_id and not hub.vnc_is_writer(unique_id, session_id, agent_id):
                        continue
                    # Send the bytes to the agent (base64-encoded).
                    await hub.send_to_spoke_command(spoke_id, "VNC_FRAME_DOWN", {
                        "session_id": session_id,
                        "data": base64.b64encode(raw).decode(),
                    })

            async def spoke_to_browser():
                """Forward queued VNC frames to the browser and act on control messages."""
                while True:
                    # Raw bytes go straight to the browser; tuples are control messages.
                    item = await queue.get()
                    if isinstance(item, (bytes, bytearray)):
                        await websocket.send_bytes(bytes(item))
                    elif isinstance(item, tuple) and item:
                        kind = item[0]
                        # An agent error closes the browser socket with 1011.
                        if kind == "error":
                            await websocket.close(code=1011, reason=str(item[1]))
                            return
                        if kind == "disconnect":
                            # Proxmox side closed — close the browser WS so noVNC
                            # surfaces "Disconnected" instead of hanging on a dead
                            # socket waiting for bytes that will never come.
                            await websocket.close(code=1000, reason="console closed")
                            return
                        if kind == "downgraded":
                            # Another viewer forced a takeover — tell the browser
                            # to flip noVNC into view-only, without closing the
                            # connection (the screen keeps streaming).
                            try:
                                await websocket.send_text(json.dumps({"type": "downgraded"}))
                            except Exception:
                                pass
                            continue
                        # kind == "ready": the Proxmox WSS is open and RFB frames
                        # are about to flow. No-op — KEEP the relay loop running so
                        # later VNC_FRAME_UP bytes reach the browser. Returning here
                        # was the bug: it killed the only queue consumer on
                        # VNC_READY, so the RFB handshake never reached the browser
                        # and noVNC timed out → "Disconnected: closed" / blank screen.
                        continue
                    # Anything else ends the relay.
                    else:
                        return

            # Run both directions until one ends, then cancel the other.
            relay_tasks = [asyncio.create_task(browser_to_spoke()),
                           asyncio.create_task(spoke_to_browser())]
            done, pending = await asyncio.wait(relay_tasks,
                                               return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*relay_tasks, return_exceptions=True)
            # Re-raise a real error from a finished task (disconnects/cancels are normal).
            for task in done:
                exc = task.exception()
                if exc and not isinstance(exc, (WebSocketDisconnect, asyncio.CancelledError)):
                    raise exc
        # A browser disconnect is normal; other errors are logged.
        except WebSocketDisconnect:
            pass
        except Exception as exc:
            logger.warning("console ws %s relay failed: %s", session_id, exc)
        finally:
            # Always clean up: drop the session, tell the agent, stop the tasks, close the socket.
            hub.unregister_vnc_session(session_id)
            try:
                await hub.send_to_spoke_command(spoke_id, "VNC_DISCONNECT",
                                                {"session_id": session_id})
            except Exception:
                pass
            for task in relay_tasks:
                if not task.done():
                    task.cancel()
            if relay_tasks:
                await asyncio.gather(*relay_tasks, return_exceptions=True)
            if websocket.application_state != WebSocketState.DISCONNECTED:
                try:
                    await websocket.close()
                except Exception:
                    pass

    # Browser websocket for a host shell (xterm) session.
    @app.websocket("/ws/console-shell/{session_id}")
    async def pxmx_shell_ws(websocket: WebSocket, session_id: str):
        """Browser↔host-PTY byte relay (agent-terminates-PTY) — the xterm terminal.
        Mirrors /ws/console (VNC): browser keystrokes → SHELL_IN; PTY output
        (SHELL_OUT, queued via _handle_agent_relay_up) → browser bytes. A JSON text
        frame ``{"resize":{"rows","cols"}}`` becomes SHELL_RESIZE. ws_token gated."""
        # Look up the shell session; a missing session or wrong token is closed with 4401.
        token = websocket.query_params.get("token") or ""
        hub = app.state.hub
        sess = hub.get_shell_session(session_id)
        if not sess or sess.get("ws_token") != token:
            await websocket.accept()
            await websocket.close(code=4401, reason="invalid or expired shell session")
            return
        # Mark the session connected, accept the browser and start the two relay directions.
        spoke_id = sess["spoke_id"]
        queue = sess["queue"]
        sess["connected"] = True
        await websocket.accept()
        relay_tasks: list = []
        try:
            async def browser_to_spoke():
                """Forward browser keystrokes (and resize requests) to the agent's shell."""
                while True:
                    # Read the next frame; stop on disconnect.
                    msg = await websocket.receive()
                    if msg.get("type") == "websocket.disconnect":
                        raise WebSocketDisconnect(code=msg.get("code", 1000))
                    raw = msg.get("bytes")
                    if raw is None:
                        text = msg.get("text")
                        if not text:
                            continue
                        # A JSON control frame carries a window resize; anything
                        # else is treated as keystroke text.
                        try:
                            ctl = json.loads(text)
                        except Exception:
                            ctl = None
                        if isinstance(ctl, dict) and "resize" in ctl:
                            r = ctl.get("resize") or {}
                            await hub.send_to_spoke_command(spoke_id, "SHELL_RESIZE", {
                                "session_id": session_id,
                                "rows": r.get("rows", 24), "cols": r.get("cols", 80),
                            })
                            continue
                        # Plain text is keystrokes.
                        raw = text.encode()
                    # Send the bytes to the agent (base64-encoded).
                    await hub.send_to_spoke_command(spoke_id, "SHELL_IN", {
                        "session_id": session_id,
                        "data": base64.b64encode(raw).decode(),
                    })

            async def spoke_to_browser():
                """Forward queued shell output to the browser and act on control messages."""
                while True:
                    # Raw bytes go straight to the browser; error/disconnect close the socket.
                    item = await queue.get()
                    if isinstance(item, (bytes, bytearray)):
                        await websocket.send_bytes(bytes(item))
                    elif isinstance(item, tuple) and item:
                        kind = item[0]
                        if kind == "error":
                            await websocket.close(code=1011, reason=str(item[1]))
                            return
                        if kind == "disconnect":
                            await websocket.close(code=1000, reason="shell closed")
                            return
                        continue  # "ready" — keep draining
                    else:
                        return

            # Run both directions until one ends, then cancel the other.
            relay_tasks = [asyncio.create_task(browser_to_spoke()),
                           asyncio.create_task(spoke_to_browser())]
            done, pending = await asyncio.wait(relay_tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*relay_tasks, return_exceptions=True)
            # Re-raise a real error from a finished task (disconnects/cancels are normal).
            for task in done:
                exc = task.exception()
                if exc and not isinstance(exc, (WebSocketDisconnect, asyncio.CancelledError)):
                    raise exc
        # A browser disconnect is normal; other errors are logged.
        except WebSocketDisconnect:
            pass
        except Exception as exc:
            logger.warning("shell ws %s relay failed: %s", session_id, exc)
        finally:
            # Always clean up: drop the session, tell the agent, stop the tasks, close the socket.
            hub.unregister_shell_session(session_id)
            try:
                await hub.send_to_spoke_command(spoke_id, "SHELL_DISCONNECT", {"session_id": session_id})
            except Exception:
                pass
            for task in relay_tasks:
                if not task.done():
                    task.cancel()
            if relay_tasks:
                await asyncio.gather(*relay_tasks, return_exceptions=True)
            if websocket.application_state != WebSocketState.DISCONNECTED:
                try:
                    await websocket.close()
                except Exception:
                    pass

    # ── Console role: serial console access (/api/console/*, /ws/console-serial) ──
    def _console_unwrap(result):
        """request_response envelope → the spoke's inner data dict.

        An explicit ``data: null`` is NO payload, so it yields {} like every
        other non-dict result — ``.get("data", result)`` only defaults on an
        ABSENT key, so a null used to leak out as a literal JSON ``null`` body
        that the WebUI then dereferenced."""
        # Prefer payload.data when present, else the dict itself; non-dicts become {}.
        if isinstance(result, dict):
            data = result.get("payload", {}).get("data")
            if data is not None:
                return data
            return result
        return {}

    def _console_spoke_or_none(hub, body):
        """Target console spoke: explicit spoke_id, else the first connected one."""
        return (body or {}).get("spoke_id") or hub.get_spoke_by_type("console")

    def _tenant_has_own_console(tid) -> bool:
        """Shared-infra console ports are hidden from ``tid``. Follows the
        tenant's "Access to shared tenant" mode like ``access.tenant_left_shared``:
        ``deny`` always hides them, ``allow`` never does, and ``auto`` hides them
        once a console agent is bound to the tenant, so shared stays shared, not a
        mix. Exact match: one group member owning a console must not cut the
        shared ports of the group's other members."""
        if not tid:
            return False
        # An explicit allow/deny mode wins over owning a console.
        if not access.tenant_is_shared(tid) and \
                access._norm_tenant_id(tid) != access._norm_tenant_id(access.ADMIN_TENANT_ID):
            mode = access.tenant_shared_access(hub, tid)
            if mode != "auto":
                return mode == "deny"
        # Look at every console spoke (connected or cached) for one dedicated to this tenant.
        sids = set(hub.get_all_spokes_by_type("console") or [])
        sids |= set(((getattr(hub, "warm_cache", None) or {}).get("console_ports") or {}))
        for sid in sids:
            st = hub.state.get_spoke_tenant(sid) or ""
            if (st and not access.tenant_is_shared(st)
                    and access._norm_tenant_id(st) == access._norm_tenant_id(tid)):
                return True
        return False

    async def _console_tenant_ok(sess, sid, eff, device_ip):
        """Whether a NON-admin session may open/act on a console port — kept
        consistent with the ``/api/console/ports`` listing so a tenant can use
        exactly the ports it can see. Dedicated → the caller's own tenant. SHARED
        → the identified device IP must fall in the caller's tenant prefixes (the
        ``console`` subnet-filter), fail-closed when the tenant has no prefixes or
        the device has no IP. Unassigned / other tenant → no. (Admin bypasses at
        the call site.)"""
        # Must be visible at all; a dedicated tenant's port is fine as is.
        if not access.spoke_visible_to_session(sess, eff):
            return False
        if not access.tenant_is_shared(eff):
            return True                      # dedicated to a tenant the caller owns
        # Shared port: only the caller's tenants that don't have their own console count.
        user = (sess or {}).get("user", {}) or {}
        tids = [t for t in dict.fromkeys((user.get("tenants") or []) + [user.get("tenant_id")])
                if t and not _tenant_has_own_console(t)]
        if not tids:
            return False                     # the caller's tenants all have their own consoles
        if not access.filter_enabled(hub, "console"):
            return True                      # subnet mask off → shared is open to all
        # Collect those tenants' prefixes; the device IP must fall inside one.
        prefixes = []
        for t in tids:
            try:
                prefixes += access.shared_slice_prefixes(
                    hub, t, await access.resolve_prefixes_for_tenant(hub, t) or [], "console")
            except Exception:  # noqa: BLE001
                pass
        if not prefixes:
            return False
        return access.filter_record_by_prefixes({"ip": device_ip}, prefixes, ("ip",)) is not None

    async def _assert_port_tenant(request, sid, port_id):
        """Cross-tenant guard for per-port Console actions (settings, detect-baud,
        identify, config get/push). A non-admin may only act on a port it can see
        in the listing (see :func:`_console_tenant_ok`): dedicated to one of its
        tenants, or a SHARED-tenant device whose IP is in its prefixes. Admin
        bypasses. Resolve the port's effective tenant and device IP from
        CONSOLE_LIST_PORTS; inherit the agent's tenant only for a live port
        without an override."""
        # Every caller needs the same owner revision for the spoke-side fence.
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        guard = console_dpa_guard.guard_for(hub)
        if guard.has_pending_console(_dpa_guard_spoke(hub, sid)):
            raise HTTPException(status_code=409, detail="Console tenant return is pending")
        owner = hub.state.get_spoke_tenant(sid)
        # A failed or ambiguous lookup cannot prove that the port has no override.
        pid = str(port_id or "").strip()
        if not pid:
            raise HTTPException(status_code=400, detail="port_id is required")
        try:
            lr = await hub.request_response(sid, "CONSOLE_LIST_PORTS", {}, timeout=60.0)
        except Exception as exc:
            logger.warning("console: cannot verify port tenant for %s: %s", sid, type(exc).__name__)
            raise HTTPException(status_code=503, detail="Cannot verify console port tenant") from exc
        if isinstance(lr, dict):
            envelope = lr.get("payload")
            if (lr.get("status") not in (None, "SUCCESS")
                    or (isinstance(envelope, dict) and envelope.get("status") not in (None, "SUCCESS"))):
                raise HTTPException(status_code=502, detail="Invalid console port response")
        try:
            data = _console_unwrap(lr)
        except (AttributeError, TypeError) as exc:
            raise HTTPException(status_code=502, detail="Invalid console port response") from exc
        ports = data.get("ports") if isinstance(data, dict) else None
        if (not isinstance(ports, list) or any(not isinstance(p, dict) for p in ports)
                or data.get("status") not in (None, "SUCCESS")):
            raise HTTPException(status_code=502, detail="Invalid console port response")
        matches = [p for p in ports if str(p.get("port_id", "")) == pid]
        if not matches:
            raise HTTPException(status_code=404, detail="Console port not found")
        if len(matches) != 1:
            raise HTTPException(status_code=502, detail="Ambiguous console port response")
        match = matches[0]
        if guard.has_pending_console(_dpa_guard_spoke(hub, sid)):
            raise HTTPException(status_code=409, detail="Console tenant return is pending")
        revision = match.get("owner_revision") if data.get("owner_revision_supported") is True else None
        if data.get("owner_revision_supported") is True and not isinstance(revision, str):
            raise HTTPException(status_code=502, detail="Invalid console port ownership revision")
        if _is_admin(sess):
            _assert_dpa_owner(hub, sid, owner)
            return revision
        probe = match.get("probe") or {}
        identity = (probe.get("identity") or {}) if isinstance(probe, dict) else None
        if not isinstance(identity, dict):
            raise HTTPException(status_code=502, detail="Invalid console port response")
        override = match.get("tenant_id")
        if override is not None and (isinstance(override, bool) or not isinstance(override, (str, int))):
            raise HTTPException(status_code=502, detail="Invalid console port response")
        device_ip = identity.get("ip")
        # The port's tenant (override, else the agent's) must pass the tenant check.
        eff = override if override is not None and override != "" else (hub.state.get_spoke_tenant(sid) or "")
        if not await _console_tenant_ok(sess, sid, eff, device_ip):
            raise HTTPException(status_code=403,
                                detail="not authorized for this console port's tenant")
        if guard.has_pending_console(_dpa_guard_spoke(hub, sid)):
            raise HTTPException(status_code=409, detail="Console tenant return is pending")
        _assert_dpa_owner(hub, sid, owner)
        return revision

    def _console_credentials_ref(hub):
        """The configured Key Vault reference for the console auto-login
        credential list, or "" when the creds live in hub state. Env
        ``LM_CONSOLE_CREDENTIALS_REF`` wins, then
        ``global_config["console_credentials_ref"]``. A value like
        ``kv:console-auto-credentials`` (or a bare secret name) names a Key Vault
        secret holding the JSON credential list."""
        # The env var wins, then the global config setting.
        gc = hub.state.system_state.get("global_config", {}) or {}
        return (os.environ.get("LM_CONSOLE_CREDENTIALS_REF")
                or (gc.get("console_credentials_ref") if isinstance(gc, dict) else "")
                or "").strip()

    def _console_creds_keyvault_backed(hub):
        """True when the credential list is sourced (read-only) from Key Vault."""
        return bool(_console_credentials_ref(hub))

    def _console_creds_from_vault(hub, ref):
        """Resolve + parse the JSON credential list from the credential store
        (Key Vault). Returns a normalised ``[{username,password}]`` list, or
        ``None`` if the secret can't be fetched/parsed (caller fails closed)."""
        # Fetch the secret text from the credential store.
        from security.credential_store import get_credential_provider, resolve_secret_text
        gc = hub.state.system_state.get("global_config", {}) or {}
        raw = resolve_secret_text(ref, get_credential_provider(gc))
        if not raw:
            return None
        # Parse the JSON; keep only entries with a username.
        try:
            data = json.loads(raw)
        except Exception:  # noqa: BLE001
            logger.warning("console: Key Vault credential secret is not valid JSON")
            return None
        out = []
        for c in (data or []):
            if isinstance(c, dict) and c.get("username"):
                out.append({"username": str(c.get("username", "")),
                            "password": str(c.get("password", ""))})
        return out

    def _console_load_credentials(hub):
        """Resolve the global auto-identify credential list ([] when unset).

        Sourced ONLY from the Key Vault reference in
        :func:`_console_credentials_ref`. The hub no longer keeps console
        passwords in its own state — see
        :func:`_console_purge_legacy_credentials`."""
        # No reference -> no credentials; an unresolvable one is logged and treated as none.
        ref = _console_credentials_ref(hub)
        if not ref:
            return []
        creds = _console_creds_from_vault(hub, ref)
        if creds is None:
            logger.warning("console: credential ref %r configured but could "
                           "not be resolved from the vault", ref)
            return []
        return creds

    def _console_load_legacy_blob_credentials(hub):
        """Decrypt+parse the retired hub-local ``console_credentials_enc``
        blob into ``[{username,password}]`` (``[]`` when absent, empty, or
        undecryptable). Shared by the purge guard and by the ``to-vault``
        migration endpoint, which is the only way an operator can actually
        move this blob's contents into the Credential Vault — it predates
        the vault and is never written there by anything else."""
        # Decrypt and parse the blob; any problem means "no credentials".
        try:
            state = hub.state.system_state
            blob = state.get("console_credentials_enc")
            if not blob:
                return []
            from security.encryption import hub_encryption
            parsed = json.loads(hub_encryption.decrypt(blob.encode()))
        except Exception:  # noqa: BLE001 — no state / undecryptable / malformed
            return []
        # Keep only entries with a username.
        return [{"username": str(c.get("username", "")), "password": str(c.get("password", ""))}
                for c in (parsed or []) if isinstance(c, dict) and c.get("username")]

    async def _console_purge_legacy_credentials(hub):
        """Drop the retired hub-local console password blob
        (``console_credentials_enc``) from hub state, once, and say so —
        UNLESS it still decrypts to a usable credential list that has no
        equivalent in the Credential Vault yet, in which case it is left in
        place (with a loud warning) so the operator has a chance to migrate
        it via ``POST /api/console/credentials/to-vault`` first.

        Console logins live in the Credential Vault — which works on EVERY
        deployment, falling back to its own encrypted ``blobs`` map when no
        cloud vault is configured (``cred_vault._vault_available``) — so this
        second, module-private password store had no remaining purpose once
        migrated. But an install that never migrated has, until now, had this
        blob as its ONLY copy of its console auto-login passwords: purging it
        unconditionally — as the previous version of this function did, from
        a plain GET — silently destroyed the only readable copy the first
        time the console credentials page loaded, with no way to recover them
        (the retired POST returns 409). That is unrecoverable data loss, not
        hygiene.

        The blob being Fernet-encrypted with the hub key does mean any install
        whose key was replaced (re-install, restore, rotation without
        ``LM_FERNET_KEY_PREVIOUS``) holds an ORPHAN it can never read — for
        that class deleting still costs nothing, an unreadable blob has no
        recoverable content, so purge proceeds exactly as before.

        "Already migrated" is checked against the ACTUAL Credential Vault
        (``_console_creds_all_buckets``, i.e. real ``cred_vault`` buckets),
        never :func:`_console_load_credentials` (which only resolves an
        external Key Vault *reference* and is unrelated to what ``to-vault``
        writes) — and it is a content match (every blob credential's
        username+password pair must already be present in the vault), not
        mere non-emptiness, so an unrelated credential already sitting in the
        vault can no longer cause this blob's own logins to be discarded.

        Never raises: this also runs on the seed path, and credential hygiene
        must not be able to break credential delivery."""
        # Nothing to do if the blob isn't in state.
        try:
            state = hub.state.system_state
            if "console_credentials_enc" not in state:
                return False
        except Exception:  # noqa: BLE001 — no/odd state object (early boot)
            return False

        # A readable blob is kept unless every login in it is already in the vault.
        blob_creds = _console_load_legacy_blob_credentials(hub)
        if blob_creds:
            try:
                vault_creds = await _console_creds_all_buckets(hub)
            except Exception:  # noqa: BLE001 — vault read failed; be cautious
                vault_creds = []
            vault_keys = {(c.get("username", ""), c.get("password", "")) for c in vault_creds}
            blob_keys = {(c["username"], c["password"]) for c in blob_creds}
            migrated = blob_keys.issubset(vault_keys)
            if not migrated:
                logger.warning(
                    "console: the legacy hub-local credential store still "
                    "holds a readable, unmigrated console login list — NOT "
                    "purging it. Run POST /api/console/credentials/to-vault "
                    "to move it into the Credential Vault, after which it "
                    "will be dropped automatically.")
                return False

        # Purge (best effort), mark state for saving and log it.
        try:
            state.pop("console_credentials_enc", None)
        except Exception:  # noqa: BLE001
            return False
        try:
            hub.state._mark_dirty()
        except Exception:  # noqa: BLE001 — never block a request on persistence
            pass
        logger.info("console: removed the retired hub-local credential blob "
                    "(console_credentials_enc); console logins are managed in "
                    "the Credential Vault")
        return True

    # Name of the Credential Vault secret (in the Global Admin slot, __admin__)
    # that holds the console auto-identify login list as a hub-mode
    # (automation-readable) secret ``{"credentials": [{username,password}, …]}``.
    _CONSOLE_VAULT_SECRET = "console-auto-credentials"
    # Vault secret types the console module accepts as device auto-login logins.
    # ``console`` is the dedicated device-console type; ``login`` is an ordinary
    # username+password secret — a normal login now works for the console too, so
    # an operator no longer has to duplicate it under a separate "Console login"
    # type. Both are swept from the reachable buckets (automation-readable only).
    _CONSOLE_CRED_TYPES = ("console", "login")

    def _console_get_selection(hub, bucket):
        """The set of vault-secret NAMES this bucket has opted IN to the console
        auto-identify sweep, or ``None`` when the bucket has never recorded a
        selection — meaning every automation-readable ``console``/``login``
        secret in the bucket is used (the original, still-default behavior).
        Recording an empty selection clears it back to ``None`` rather than
        "select nothing" (see :func:`_console_set_selection`), so a bucket can
        never be silently swept with zero credentials."""
        # A stored list becomes a set; anything else means "no selection recorded".
        gc = hub.state.system_state.get("global_config", {}) or {}
        sel = (gc.get("console_credential_selection") or {}).get(bucket)
        return set(sel) if isinstance(sel, list) else None

    def _console_set_selection(hub, bucket, names):
        """Persist ``bucket``'s console auto-identify selection. An empty/falsy
        ``names`` clears the bucket's entry entirely (reverting to "use every
        candidate") instead of storing an empty list."""
        # Store the sorted names, or drop the entry when the list is empty; mark state for saving.
        gc = hub.state.system_state.setdefault("global_config", {})
        store = gc.setdefault("console_credential_selection", {})
        if names:
            store[bucket] = sorted(set(names))
        else:
            store.pop(bucket, None)
        hub.state.system_state["global_config"] = gc
        hub.state._mark_dirty()

    def _console_selection_filter(hub, recs):
        """Drop ``automation_list_by_type`` results a bucket has explicitly
        deselected via :func:`_console_set_selection`. Buckets with no recorded
        selection are unaffected (every candidate still counts)."""
        out = []
        # Skip secrets the bucket has a selection for but didn't select.
        for rec in recs:
            sel = _console_get_selection(hub, rec.get("bucket"))
            if sel is not None and rec.get("name") not in sel:
                continue
            out.append(rec)
        return out

    def _console_creds_from_cred_vault(creds_dict):
        """Normalise a Credential Vault secret value into ``[{username,password}]``.

        Accepts BOTH shapes: the multi-login list
        ``{"credentials":[{username,password},…]}`` (legacy
        ``console-auto-credentials`` secret) and a single flat login
        ``{"username","password"}`` (a ``console``-type secret, one login each)."""
        d = creds_dict or {}
        out = []
        # Multi-login list shape first.
        items = d.get("credentials")
        if isinstance(items, list):
            for c in items:
                if isinstance(c, dict) and c.get("username"):
                    out.append({"username": str(c.get("username", "")),
                                "password": str(c.get("password", ""))})
        # Otherwise a single flat login.
        if not out and d.get("username"):
            out.append({"username": str(d.get("username", "")),
                        "password": str(d.get("password", ""))})
        return out

    async def _console_current_credentials(hub, bucket):
        """Resolve one current tenant login without named, shared or legacy fallbacks."""
        import credential_rotation
        bucket = credential_rotation.console_current_tenant(hub, bucket) or bucket
        try:
            value = await credential_rotation.current_credential(hub, bucket)
        except Exception as error:  # noqa: BLE001 -- provider errors can contain credentials
            logger.warning("console: Current Password unavailable for %r (%s)",
                           bucket, type(error).__name__)
            raise HTTPException(503, "Current tenant password is unavailable") from None
        username = value.get("username")
        if not isinstance(username, str) or not username.strip():
            raise HTTPException(409, "Current Password needs a login username for Console")
        return [{"username": username.strip(), "password": value["password"]}]

    async def _console_creds_for_tenant(hub, tenant, stats=None):
        """Aggregate console auto-login credentials from the Credential Vault for
        a console spoke bound to ``tenant``. Secrets typed ``console`` OR ``login``
        count (see ``_CONSOLE_CRED_TYPES``) — an ordinary username+password login
        now works for the console, so an operator no longer has to re-enter it
        under a separate "Console login" type.

        Reachable slots: the spoke's own tenant bucket + the global ``__admin__``
        slot — so a tenant's console password is never pushed to another tenant's
        console spoke. The legacy global ``console-auto-credentials`` list secret
        (``__admin__``) is still honoured for backward-compat. De-duped by
        (username, password).

        ``stats`` — when a dict is passed it is filled with ``buckets``,
        ``candidates`` (vault secrets of an accepted type that were readable)
        and ``unusable`` (those that carried no username/password pair, e.g. an
        API-key-shaped ``login`` holding client_id/client_secret). The seed path
        uses it to explain WHY a console spoke got no logins instead of
        retrying silently forever."""
        # An explicit current source never inherits other accounts or stale fallbacks.
        import credential_rotation
        if credential_rotation.console_uses_current(hub, tenant):
            return await _console_current_credentials(hub, tenant)
        # Collected logins and the (username, password) pairs already seen; set up stats.
        creds, seen = [], set()
        if stats is not None:
            stats.setdefault("buckets", [])
            stats.setdefault("candidates", 0)
            stats.setdefault("unusable", 0)

        def _add(items):
            """Append logins we haven't seen yet."""
            for c in items:
                key = (c["username"], c["password"])
                if key not in seen:
                    seen.add(key)
                    creds.append(c)

        # Search the admin bucket plus the tenant's own bucket.
        try:
            import cred_vault as _cv
            buckets = [_cv.ADMIN_BUCKET]
            if tenant and tenant not in buckets:
                buckets.append(tenant)
            if stats is not None:
                stats["buckets"] = list(buckets)
            # Read console/login secrets (minus deselected ones); count candidates/unusable.
            recs = _console_selection_filter(
                hub, await _cv.automation_list_by_type(hub, _CONSOLE_CRED_TYPES, buckets))
            for rec in recs:
                got = _console_creds_from_cred_vault(rec.get("value"))
                if stats is not None:
                    stats["candidates"] += 1
                    if not got:
                        stats["unusable"] += 1
                _add(got)
            # Legacy single named list secret in the admin slot.
            try:
                val = await _cv.automation_get(hub, _cv.ADMIN_BUCKET, _CONSOLE_VAULT_SECRET)
                _add(_console_creds_from_cred_vault(val))
            except Exception as exc:  # noqa: BLE001 — absent / unreadable
                logger.debug("console: legacy vault list secret %r unavailable: "
                             "%s: %s", _CONSOLE_VAULT_SECRET, type(exc).__name__, exc)
        except Exception as exc:  # noqa: BLE001 — vault not configured
            # Never silent: an unreadable vault yields the SAME empty list as a
            # vault with no console logins, which sends operators hunting in the
            # UI for a fault that is actually server-side (see _console_warn_no_credentials).
            logger.warning("console: could not read console credentials for tenant "
                           "%r from the vault: %s: %s", tenant, type(exc).__name__, exc,
                           exc_info=True)
        return creds

    async def _console_creds_in_bucket(hub, bucket, *, named_only=False):
        """Console auto-login creds from ONE explicit vault bucket only — no
        ``__admin__`` fallback and no legacy list secret. Used to show a tenant
        admin exactly the logins it manages (its own tenant bucket), kept
        separate from the inherited global logins it may not enumerate."""
        import credential_rotation
        if not named_only and credential_rotation.console_uses_current(hub, bucket):
            return await _console_current_credentials(hub, bucket)
        # Collected logins and the pairs already seen.
        creds, seen = [], set()

        def _add(items):
            """Append logins we haven't seen yet."""
            for c in items:
                key = (c["username"], c["password"])
                if key not in seen:
                    seen.add(key)
                    creds.append(c)

        # Read console/login secrets from just this bucket (minus deselected ones).
        try:
            import cred_vault as _cv
            recs = _console_selection_filter(
                hub, await _cv.automation_list_by_type(hub, _CONSOLE_CRED_TYPES, [bucket]))
            for rec in recs:
                _add(_console_creds_from_cred_vault(rec.get("value")))
        except Exception as exc:  # noqa: BLE001 — vault not configured / unreadable
            logger.warning("console: could not read console credentials from vault "
                           "bucket %r: %s: %s", bucket, type(exc).__name__, exc,
                           exc_info=True)
        return creds

    async def _console_creds_all_buckets(hub):
        """Every console/login vault secret across ALL buckets, deduped — the
        Global-Admin fleet-wide inventory.

        A Global Admin viewing the Credential Library with NO tenant selected
        manages every tenant's console logins, and those logins live in the
        per-tenant buckets, not the ``__admin__`` slot — so scanning only
        ``__admin__`` (what ``_console_creds_for_tenant(hub, None)`` does) shows
        an empty list even when the fleet has many. Aggregate all buckets here,
        matching the diagnostics banner which counts the same set. The per-spoke
        SEED stays tenant-scoped via ``_console_creds_for_tenant`` — only this
        Global-Admin *display* is fleet-wide."""
        # Collected logins and the pairs already seen.
        creds, seen = [], set()

        def _add(items):
            """Append logins we haven't seen yet."""
            for c in items:
                key = (c["username"], c["password"])
                if key not in seen:
                    seen.add(key)
                    creds.append(c)

        # Read console/login secrets from every bucket (minus deselected ones).
        try:
            import cred_vault as _cv
            recs = _console_selection_filter(
                hub, await _cv.automation_list_by_type(hub, _CONSOLE_CRED_TYPES, None))
            for rec in recs:
                _add(_console_creds_from_cred_vault(rec.get("value")))
            # Legacy single named list secret in the admin slot.
            try:
                _add(_console_creds_from_cred_vault(
                    await _cv.automation_get(hub, _cv.ADMIN_BUCKET, _CONSOLE_VAULT_SECRET)))
            except Exception as exc:  # noqa: BLE001 — absent / unreadable
                logger.debug("console: legacy vault list secret %r unavailable: "
                             "%s: %s", _CONSOLE_VAULT_SECRET, type(exc).__name__, exc)
        except Exception as exc:  # noqa: BLE001 — vault not configured
            logger.warning("console: could not enumerate console credentials across "
                           "vault buckets: %s: %s", type(exc).__name__, exc, exc_info=True)
        return creds

    async def _console_load_credentials_resolved(hub, tenant=None, stats=None):
        """Async credential resolution used by the (async) seed path. Console
        logins come from the central Credential Vault, so they are managed
        alongside every other secret; the Key Vault *reference* list
        (:func:`_console_load_credentials`) remains as a fallback for installs
        configured that way.

        ``tenant`` scopes the vault lookup to that tenant's bucket + ``__admin__``
        (the per-spoke seed passes the spoke's tenant); ``None`` aggregates every
        reachable console/login secret (used by diagnostics/reporting).
        ``stats`` is forwarded to :func:`_console_creds_for_tenant`."""
        # Prefer the Credential Vault; fall back to the Key Vault reference list.
        try:
            creds = await _console_creds_for_tenant(hub, tenant, stats=stats)
            if creds:
                return creds
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 — not configured / absent / unreadable
            pass
        return _console_load_credentials(hub)

    def _cv_admin_bucket():
        """Return the vault's admin bucket name ("__admin__" if cred_vault can't be loaded)."""
        try:
            import cred_vault as _cv
            return _cv.ADMIN_BUCKET
        except Exception:  # noqa: BLE001
            return "__admin__"

    def _cv_bucket_has_psk(hub, bucket):
        """True when ``bucket`` has a pass-phrase set — the WebUI then prompts for
        it before a console-credential save (writing a secret needs the PSK)."""
        try:
            import cred_vault as _cv
            return bool(_cv.bucket_has_psk(hub, bucket))
        except Exception:  # noqa: BLE001
            return False

    def _vault_enabled(hub):
        """True when the Credential Vault is usable as a credential store — i.e.
        an Azure Key Vault is configured (:func:`cred_vault._vault_available`).
        Per the operator directive, when this is on, module passwords belong in
        the vault; local passwords should be migrated there manually."""
        try:
            import cred_vault as _cv
            return bool(_cv._vault_available(hub))
        except Exception:  # noqa: BLE001
            return False

    async def _console_vault_secret_present(hub):
        """True when at least one console login lives in the Credential Vault —
        any ``console``- or ``login``-type automation-readable secret (any
        reachable bucket) or the legacy ``__admin__``/``console-auto-credentials``
        list secret."""
        try:
            return bool(await _console_creds_all_buckets(hub))
        except Exception:  # noqa: BLE001
            return False

    async def _console_hub_git_head():
        """Short git HEAD of the hub's own checkout, for the diagnostics debug
        block (tells an operator whether the HUB — where the console seed /
        self-update logic lives — is actually on the latest code). '' on any
        failure; never raises."""
        # Ask git for the short HEAD of the repo three levels up (5s timeout).
        try:
            repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
            proc = await asyncio.create_subprocess_exec(
                "git", "-C", repo, "rev-parse", "--short", "HEAD",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            return out.decode().strip() if proc.returncode == 0 else ""
        except Exception:  # noqa: BLE001
            return ""

    def _console_mark_seeded(hub, sid):
        """Remember that spoke ``sid`` has been sent its credentials this process."""
        s = getattr(hub, "_console_creds_seeded", None)
        if s is None:
            s = set()
            hub._console_creds_seeded = s
        s.add(sid)

    def _console_warn_no_credentials(hub, sid, tenant, stats):
        """Explain — once per spoke — that a console spoke has NO auto-login
        credentials, and where to add them.

        The seed retries on every trigger, so this must not log on every pass;
        the spoke id is remembered until a seed succeeds
        (:func:`_console_clear_no_credentials`). The message names the buckets
        actually searched and, when the vault DID hold candidate secrets that
        carried no username/password pair, says so — that is the difference
        between "you never added a console login" and "the login you added is
        the wrong shape" (e.g. an API-key secret typed ``login`` holding
        client_id/client_secret), which otherwise looks identical from the UI."""
        # Warn only once per spoke.
        warned = getattr(hub, "_console_creds_warned", None)
        if warned is None:
            warned = set()
            hub._console_creds_warned = warned
        if sid in warned:
            return
        warned.add(sid)
        # Explain why: secrets with no usable login, or no console/login secrets at all.
        buckets = ", ".join(stats.get("buckets") or []) or "(vault unavailable)"
        cand = stats.get("candidates") or 0
        unusable = stats.get("unusable") or 0
        if cand and unusable == cand:
            why = (f"{cand} candidate secret(s) were found in [{buckets}] but none "
                   f"contained a username/password pair — check their fields")
        elif cand:
            why = f"{cand} candidate secret(s) in [{buckets}] yielded no usable login"
        else:
            why = (f"no console/login secret exists in [{buckets}] — add one in "
                   f"Credential Library (automation-readable)")
        logger.warning("console: spoke %s (tenant %r) has NO auto-login "
                       "credentials; device profiling and auto-identify will "
                       "fail to log in — %s", sid, tenant or "(none)", why)

    def _console_clear_no_credentials(hub, sid):
        """Forget the no-credentials warning for ``sid`` once it is seeded, so a
        later regression is reported again instead of being suppressed."""
        warned = getattr(hub, "_console_creds_warned", None)
        if warned:
            warned.discard(sid)

    async def _console_seed_credentials(hub, spokes):
        """Push the credential list to any console spoke not yet seeded this
        process (so a spoke that connects after credentials were set still gets
        them). Credentials are resolved PER SPOKE from the spoke's tenant scope,
        so a tenant's console logins only ever reach that tenant's console spoke.
        Fire-and-forget + signed. Un-seeded spokes are seeded CONCURRENTLY:
        each resolve pulls from the Credential Vault (a per-spoke network
        round-trip), so a serial loop made the console page's seed step scale
        linearly with the number of console agents."""
        # Only spokes not yet seeded; drop the legacy blob first.
        seeded = getattr(hub, "_console_creds_seeded", None) or set()
        todo = [sid for sid in spokes if sid not in seeded]
        if not todo:
            return
        await _console_purge_legacy_credentials(hub)

        async def _seed_one(sid):
            """Resolve the logins for one spoke's tenant and send them to it."""
            # Look up the spoke's tenant (none if that fails) and resolve its logins.
            try:
                tenant = hub.state.get_spoke_tenant(sid) or ""
            except Exception:  # noqa: BLE001
                tenant = ""
            stats = {}
            creds = await _console_load_credentials_resolved(hub, tenant, stats=stats)
            if not creds:
                # Nothing to push yet — retry on the next seed trigger. Say so
                # ONCE per spoke: a console spoke with no logins cannot
                # auto-identify or log in during profiling, and previously this
                # returned in silence (or, worse, surfaced as an unrelated
                # "could not decrypt stored credentials" line from the retired
                # hub-local store) leaving the operator nothing to act on.
                _console_warn_no_credentials(hub, sid, tenant, stats)
                return
            # Send them to the spoke; on success mark it seeded and clear any old warning.
            import credential_rotation
            if credential_rotation.console_uses_current(hub, tenant):
                _console_unwrap(await hub.request_response(
                    sid, "CONSOLE_SET_CREDENTIALS", {"credentials": creds}, timeout=15))
                _console_mark_seeded(hub, sid)
                _console_clear_no_credentials(hub, sid)
                return
            try:
                await hub.send_to_spoke_command(sid, "CONSOLE_SET_CREDENTIALS", {"credentials": creds})
                _console_mark_seeded(hub, sid)
                _console_clear_no_credentials(hub, sid)
            except Exception:  # noqa: BLE001
                pass

        # A failed seed stays pending without breaking another tenant's data page.
        results = await asyncio.gather(*(_seed_one(sid) for sid in todo),
                                       return_exceptions=True)
        for sid, result in zip(todo, results):
            if isinstance(result, Exception):
                logger.warning("console: credential seed pending for %r (%s)",
                               sid, type(result).__name__)

    async def _console_refresh_current_credentials(tenant):
        """Re-seed only this tenant's consoles, retaining explicit delivery failures."""
        spokes = [sid for sid in hub.get_all_spokes_by_type("console") or []
                  if access.same_tenant(hub.state.get_spoke_tenant(sid), tenant)]
        seeded = getattr(hub, "_console_creds_seeded", set())
        for sid in spokes:
            seeded.discard(sid)
        hub._console_creds_seeded = seeded
        try:
            credentials = await _console_load_credentials_resolved(hub, tenant)
        except Exception as error:  # noqa: BLE001 -- selection is saved; delivery remains pending
            logger.warning("console: saved source could not be resolved (%s)", type(error).__name__)
            return {"status": "pending", "spokes": len(spokes),
                    "reason": "Console credential resolution is unavailable"}
        # Offline consoles resolve the latest source on their next connection/API seed.
        failed = 0
        for sid in spokes:
            try:
                _console_unwrap(await hub.request_response(
                    sid, "CONSOLE_SET_CREDENTIALS", {"credentials": credentials}, timeout=15))
                _console_mark_seeded(hub, sid)
            except Exception as error:  # noqa: BLE001 -- never expose credential-bearing errors
                failed += 1
                logger.warning("console: credential refresh failed for %r (%s)",
                               sid, type(error).__name__)
        result = {"status": "pending" if failed or not spokes else "queued",
                  "consoles": len(spokes), "failed": failed}
        if not spokes:
            result["reason_code"] = "no_connected_target"
        elif failed:
            result["reason_code"] = "delivery_incomplete"
        return result

    hub.console_refresh_current_credentials = _console_refresh_current_credentials

    async def _console_push_llm_flag(hub, spokes, enabled):
        """Push the LLM-identify runtime gate to console spokes (fire-and-forget,
        signed) so the toggle takes effect without an agent restart."""
        for sid in spokes:
            try:
                await hub.send_to_spoke_command(sid, "CONSOLE_SET_LLM_IDENTIFY",
                                                {"enabled": bool(enabled)})
            except Exception:  # noqa: BLE001
                pass

    async def _console_profile_one(hub, sid, port_id, revision=None):
        """Profile one port, fingerprint-first: run the deterministic built-in
        fingerprint (spoke login-identify) and, only when it can't recognize the
        device, fall back to the AI (scrubbed output → AppBuilder). Returns an
        identify-shaped result dict (adds ``source='fingerprint'`` on a DB hit).

        Ambiguous IP: when the fingerprint reports ``"ip"`` in ``ambiguous_fields``
        (2+ distinct device addresses, e.g. a multi-VLAN switch), its stored ip is
        only the first candidate. The candidates in ``ip_candidates`` go to the
        dedicated ``llm.resolve_ambiguous_ip`` call (NOT the general orchestrate()
        pipeline, which redacts every IP and so can never pick one); every other
        fingerprint field is kept as-is. Result keys on that path:
          * ``source`` — ``'fingerprint+llm'`` if the LLM picked the ip, else
            ``'fingerprint'`` (first-candidate best guess unchanged).
          * ``llm_resolved_fields`` — ``["ip"]`` when the LLM picked it.
          * ``ambiguous_fields`` — fields STILL unconfirmed. Omitted when empty,
            like the spoke's own result.
          * ``ip_candidates`` — the distinct candidates, while ip is unconfirmed.
          * ``ip_resolution`` — why the ip ended up confirmed or not:
            ``not_asked`` / ``failed`` / ``unknown`` / ``low_confidence`` /
            ``resolved`` (see ``_console_resolve_ambiguous_ip``), plus
            ``ip_resolution_confidence`` when the model reported a score.

        This is the explicit, on-demand profiling path — nothing calls it
        automatically, so passive capture stays passive unless an operator asks."""
        from routes import console_llm_identify as llm  # local import (optional feature)
        await _console_seed_credentials(hub, [sid])
        # 1. Known fingerprint in the DB → no AI needed.
        try:
            r = _console_unwrap(await hub.request_response(
                sid, "CONSOLE_AUTOPROBE", {"port_id": port_id, "expected_owner_revision": revision}, timeout=90.0))
        except Exception:  # noqa: BLE001
            r = {}
        if r.get("status") == "ERROR":
            return r
        # A fingerprint hit: build the result; resolve an ambiguous IP with the LLM if needed.
        if r and (r.get("vendor") or r.get("identity")):
            out = {"status": "OK", "identified": True, "source": "fingerprint",
                   "vendor": r.get("vendor"), "identity": dict(r.get("identity") or {}),
                   "logged_in": bool(r.get("logged_in"))}
            ambiguous = [f for f in (r.get("ambiguous_fields") or []) if f]
            if not ambiguous:
                return out
            out["ambiguous_fields"] = ambiguous
            if "ip" in ambiguous:
                await _console_resolve_ambiguous_ip(hub, llm, sid, port_id, out, r)
            return out
        # 2. Unknown device → ask the AI (requires the AppBuilder relay).
        agent = llm.find_ab(hub)
        if not agent:
            return {"status": "ERROR", "identified": False, "need_agent": True,
                    "message": "Device not in the fingerprint DB and the AppBuilder LLM agent is not connected."}
        await _console_push_llm_flag(hub, [sid], True)  # permit the spoke's LLM collect
        return await llm.orchestrate(hub, agent, sid, port_id, expected_revision=revision)

    # A pick the model itself is unsure of must not be promoted to a confirmed
    # answer. Anything at or above this scores as usable; a pick BELOW it keeps
    # the fingerprint's first-candidate ip and stays flagged ambiguous.
    _IP_RESOLVE_MIN_CONFIDENCE = 0.6

    async def _console_resolve_ambiguous_ip(hub, llm, sid, port_id, out, fp):
        """Ask the LLM which of the fingerprint's ``ip_candidates`` is the device's
        own address and merge it into ``out["identity"]["ip"]`` (in place). No
        agent / the LLM can't tell → ``out`` keeps the fingerprint's first-candidate
        ip with ``"ip"`` left in ``ambiguous_fields`` so the UI marks it unconfirmed.

        ``out["ip_resolution"]`` is always set, because the outcomes are NOT
        interchangeable — a caller retries a transport failure but must not retry
        a decision the model already declined to make:
          * ``not_asked``       — no AppBuilder agent, or fewer than 2 candidates
          * ``failed``          — the resolve call raised (retryable)
          * ``unknown``         — asked; the LLM couldn't decide or named a
                                  non-candidate (not retryable)
          * ``low_confidence``  — a pick came back below the threshold
          * ``resolved``        — the pick was adopted
        ``out["ip_resolution_confidence"]`` carries the score whenever the model
        reported one."""
        # Pair each candidate IP with where it was seen.
        ctx_map = fp.get("ip_candidate_context") or {}
        cands = [{"ip": ip, "source": ctx_map.get(ip) or ""}
                 for ip in (fp.get("ip_candidates") or []) if ip]
        # Always publish the candidates behind an ambiguous ip: reporting "ip is
        # ambiguous" with no list left the UI with nothing to show.
        if cands:
            out["ip_candidates"] = [c["ip"] for c in cands]
        # No AppBuilder agent or fewer than 2 candidates -> nothing to ask.
        agent = llm.find_ab(hub)
        if not agent or len(cands) < 2:
            out["ip_resolution"] = "not_asked"
            return
        # Ask the LLM, giving it the vendor/model/type as context; a failure keeps the best guess.
        ident = out["identity"]
        context = ", ".join(str(v) for v in (out.get("vendor"), ident.get("model"),
                                             ident.get("type")) if v)
        try:
            pick = await llm.resolve_ambiguous_ip(hub, agent, cands, context)
        except Exception as e:  # noqa: BLE001 - keep the fingerprint best guess
            logger.warning("console profile: LLM ip resolve failed for %s/%s: %s",
                           sid, port_id, e)
            out["ip_resolution"] = "failed"
            return
        # No answer is "unknown".
        if not pick or not pick.get("ip"):
            out["ip_resolution"] = "unknown"
            return
        conf = pick.get("confidence")
        # A missing confidence is "the model didn't report one", not a low score.
        if conf is not None and conf < _IP_RESOLVE_MIN_CONFIDENCE:
            out["ip_resolution"] = "low_confidence"
            out["ip_resolution_confidence"] = conf
            return
        # A late LLM answer must not be stored after the port changes owner.
        revision = fp.get("owner_revision", "")
        try:
            cap = _console_unwrap(await hub.request_response(
                sid, "CONSOLE_GET_CAPTURE", {"port_id": port_id, "expected_owner_revision": revision}, timeout=15.0))
        except Exception as exc:  # noqa: BLE001
            logger.warning("console profile: capture unavailable for %s/%s: %s", sid, port_id, exc)
            out["ip_resolution"] = "failed"
            return
        if (not isinstance(cap, dict) or cap.get("status") == "ERROR"
                or not isinstance(revision, str) or cap.get("owner_revision", "") != revision):
            out["ip_resolution"] = "failed"
            return
        await _console_push_llm_flag(hub, [sid], True)
        if not await llm._persist(hub, sid, port_id, cap.get("capture") or "",
                                  {"vendor": out["vendor"], "identity": {**ident, "ip": pick["ip"]},
                                   "logged_in": out["logged_in"]}, revision):
            out["ip_resolution"] = "failed"
            return
        # Adopt the pick and record how it was resolved.
        ident["ip"] = pick["ip"]
        out["source"] = "fingerprint+llm"
        out["llm_resolved_fields"] = ["ip"]
        out["ip_resolution"] = "resolved"
        if conf is not None:
            out["ip_resolution_confidence"] = conf
        # The IP is no longer ambiguous; drop it from the lists.
        out.pop("ip_candidates", None)
        remaining = [f for f in out["ambiguous_fields"] if f != "ip"]
        if remaining:
            out["ambiguous_fields"] = remaining
        else:
            out.pop("ambiguous_fields", None)
    async def _list_visible_console_ports(request: Request):
        """Serial ports across every connected Console spoke, each tagged with its
        spoke_id and EFFECTIVE tenant (per-port override, else the agent's tenant).

        Tenant-scoped exactly like the rest of the platform (the WebUI passes
        ``?tenant=<currentTenant>`` from the picker; ``default``/empty == the
        global "All" view):

          * A console agent DEDICATED to a tenant → all its ports are that
            tenant's; they never appear under another tenant (the reported leak).
          * A console agent on the SHARED tenant → visible to every tenant, but
            each port is routed by its identified device IP against the viewing
            tenant's NetBox prefixes (the ``console`` subnet-filter module). An
            admin can still pin ONE port to a specific tenant via the per-port
            override, which then behaves as dedicated. A tenant that has its own
            console agent gets no shared ports this way (shared or own, never a
            mix).
          * An UNASSIGNED agent/port → admin-only holding state (global view).

        Visibility mirrors ``access.spoke_visible_to_session`` +
        ``filter_record_by_prefixes`` (see ``_console_port_disposition``)."""
        # Who is asking, and which tenant they picked.
        sess = _session_user(request)
        admin = _is_admin(sess)
        explicit = str(request.query_params.get("tenant") or "").strip()
        # Picker tenant (like /api/pxmx/agents): explicit ?tenant= else session
        # tenant. "default" is the ADMIN tenant (unassigned + default-bound +
        # shared), NOT an "All tenants" view; only a genuinely absent ?tenant=
        # (a programmatic call) is unscoped.
        tid = _resolve_tenant(request, explicit or None)
        sel = tid or None
        admin_scope = admin and (sel is None or sel == access.ADMIN_TENANT_ID)
        # Tenant whose prefixes shared-console ports are masked against: the
        # selected tenant, else (non-admin) the caller's own tenant. The ADMIN
        # tenant owns no NetBox prefixes, so never mask against it.
        mask_scope = (None if sel == access.ADMIN_TENANT_ID else sel) \
            or (None if admin else (sess or {}).get("user", {}).get("tenant_id") or None)
        # Is the console subnet filter on?
        hub = app.state.hub
        console_filter_on = access.filter_enabled(hub, "console")
        # A tenant with its own console agent never gets shared ports by IP.
        mask_own_console = _tenant_has_own_console(mask_scope)
        # Fetch the masking tenant's prefixes (an error means none, so shared ports hide).
        mask_prefixes = None
        if mask_scope and console_filter_on:
            try:
                mask_prefixes = access.shared_slice_prefixes(
                    hub, mask_scope, await access.resolve_prefixes_for_tenant(hub, mask_scope), "console")
            except Exception:  # noqa: BLE001 - prefix fetch best-effort; fail closed below
                mask_prefixes = []
        # Connected console spokes; make sure each has its credentials. Set up the outputs.
        spokes = hub.get_all_spokes_by_type("console") or []
        await _console_seed_credentials(hub, spokes)  # ensure new console spokes have creds
        ports, errors, visible_spokes = [], {}, set()
        stale_spokes: set = set()

        def _emit_ports(sid, raw_ports, stale):
            """Enrich + tenant-gate one spoke's raw port list into ``ports``.

            Shared by the live path and the warm-cache (spoke-offline) path so the
            visibility/masking rules are identical. ``stale=True`` tags ports
            served from the last-known snapshot. Each port dict is COPIED before
            enrichment so the persisted warm-cache list is never mutated in place
            (it's reused across requests)."""
            guard = console_dpa_guard.guard_for(hub)
            if guard.has_pending_console(_dpa_guard_spoke(hub, sid)):
                return
            # The agent's tenant and friendly name.
            stenant = hub.state.get_spoke_tenant(sid) or ""
            agent_name = hub.state.get_module_name(sid)  # friendly name, not the UUID
            # A dedicated agent bound to the selected tenant is "present" for it
            # even before its ports enumerate (accurate empty-state); shared /
            # unassigned agents only count once a port actually passes below.
            # Under the ADMIN scope an UNASSIGNED agent is also "present": that
            # holding state belongs to ADMIN.
            if (sel is None
                    or (_console_tenant_in(stenant, sel) and not access.tenant_is_shared(stenant))
                    or (admin_scope and not stenant)):
                visible_spokes.add(sid)
            # Copy each port and tag it with spoke, agent and tenant details.
            for src in (raw_ports or []):
                p = dict(src)
                override = p.get("tenant_id") or ""
                eff = override or stenant
                p["spoke_id"] = sid
                p["agent_name"] = agent_name    # display name for the "Console agent" column
                p["tenant_id"] = eff            # effective (what scoping/NetBox uses)
                p["tenant_override"] = override  # per-port override, if any
                p["agent_tenant"] = stenant      # the whole-agent binding
                if stale:
                    p["stale"] = True            # served from warm cache (spoke offline)
                # Decide show / mask / hide for this caller.
                shared = access.tenant_is_shared(eff)
                visible = access.spoke_visible_to_session(sess, eff)
                disp = _console_port_disposition(admin, visible, eff, sel, shared,
                                                 _console_tenant_in(eff, sel))
                if disp == "hide":
                    continue
                if disp == "mask":
                    # Shared infra: route by the identified device IP. Toggle off
                    # → show unmasked; no scope/prefixes → fail closed (hide).
                    if mask_own_console:
                        continue
                    if console_filter_on:
                        if not mask_scope or not mask_prefixes:
                            continue
                        device_ip = ((p.get("probe") or {}).get("identity") or {}).get("ip")
                        if access.filter_record_by_prefixes(
                                {"ip": device_ip}, mask_prefixes, ("ip",)) is None:
                            continue
                # Passed: keep the port and count its spoke as visible.
                ports.append(p)
                visible_spokes.add(sid)

        # Serve from the warm cache: a background loop
        # (run_console_ports_refresh_loop) keeps the last-known CONSOLE_LIST_PORTS
        # list fresh for every connected console spoke with a generous timeout,
        # so a page load never blocks on a live per-spoke poll (a single wedged
        # console host used to stall the whole page for 15s). Freshness is judged
        # by cache AGE: a healthy spoke is re-polled every refresh interval, so an
        # entry older than the stale window means the background poll can't reach
        # it (wedged/offline) → serve it marked ``stale`` and kick a refresh. Raw
        # (pre tenant-filter) per the warm-cache contract; _emit_ports re-applies
        # visibility per reader.
        refresh_after = getattr(hub, "CONSOLE_PORTS_REFRESH_INTERVAL", 30.0)
        stale_after = getattr(hub, "CONSOLE_PORTS_STALE_AFTER", 120.0)
        _fetched_at = getattr(hub, "warm_fetched_at", None)
        now = time.time()
        # Serve each spoke from cache; note ones never fetched (cold) or due a refresh (aging).
        cold, aging = [], []
        for sid in spokes:
            cached = hub.warm_get("console_ports", sid)
            if cached is None:
                cold.append(sid)          # never fetched — first-ever load below
                continue
            ts = _fetched_at("console_ports", sid) if _fetched_at else None
            age = (now - ts) if ts else None
            is_stale = age is None or age > stale_after
            _emit_ports(sid, cached, stale=is_stale)
            if is_stale:
                stale_spokes.add(sid)     # background refresh can't keep it warm
            if age is None or age > refresh_after:
                aging.append(sid)         # cache is aging → refresh in background

        # Cold-start: a connected spoke with no cache yet. Do ONE bounded live
        # fetch so the first-ever page load isn't blank, then it's cache-served
        # (and the background loop keeps it warm) from here on. 60s base window,
        # extended by the spoke's SPOKE_PROGRESS keepalives while it enumerates.
        # Fetched CONCURRENTLY: these are independent per-spoke polls, so a serial
        # loop made the first page load scale linearly with the number of console
        # agents (a wedged one stacking its full 60s onto every other's wait).
        async def _cold_fetch(sid):
            """Fetch one spoke's ports live and cache them; return (sid, ports, error)."""
            try:
                r = await hub.request_response(sid, "CONSOLE_LIST_PORTS", {}, timeout=60.0)
                raw_ports = _console_unwrap(r).get("ports") or []
                await hub.warm_set("console_ports", sid, raw_ports)
                return sid, raw_ports, None
            except Exception as e:  # noqa: BLE001 - one dead console shouldn't blank the rest
                return sid, None, str(e)

        # Fetch all cold spokes at once; record errors, emit the rest.
        if cold:
            for sid, raw_ports, err in await asyncio.gather(*(_cold_fetch(s) for s in cold)):
                if err is not None:
                    errors[sid] = err
                else:
                    _emit_ports(sid, raw_ports, stale=False)

        # Aging entries → refresh in the background (never blocks the response).
        # Deduped by the hub so repeated page loads don't stack polls.
        if aging and hasattr(hub, "schedule_console_ports_refresh"):
            hub.schedule_console_ports_refresh(aging)

        # Known console spokes that are fully DISCONNECTED (not in the live list)
        # but have a warm-cached port list: surface their last-known device names
        # marked stale, so a hub reboot while a console host is also down still
        # shows the fleet instead of an empty page.
        for sid in list((getattr(hub, "warm_cache", {}) or {}).get("console_ports", {})):
            if sid in spokes:
                continue
            cached = hub.warm_get("console_ports", sid)
            if cached:
                stale_spokes.add(sid)
                _emit_ports(sid, cached, stale=True)

        # Cross-spoke: a stack's chassis can hang off different console agents,
        # so the conductor lookup runs once over the fully-assembled visible list.
        _correlate_stacks(ports)

        # Console servers to report: all of them unscoped, else only those visible to the tenant.
        all_spokes = list(spokes) + [s for s in stale_spokes if s not in spokes]
        consoles = all_spokes if sel is None else [s for s in all_spokes if s in visible_spokes]
        if sel is not None:
            # errors / stale_spokes name console servers, so scope them like the
            # ports: a tenant must not see another tenant's servers here.
            def _for_sel(sid):
                """Whether console server ``sid`` should be named to the selected tenant."""
                st = hub.state.get_spoke_tenant(sid) or ""
                return (sid in visible_spokes
                        or (_console_tenant_in(st, sel) and not access.tenant_is_shared(st))
                        or (admin_scope and not st))
            errors = {s: e for s, e in errors.items() if _for_sel(s)}
            stale_spokes = {s for s in stale_spokes if _for_sel(s)}
        # Build the response.
        out = {"consoles": consoles, "ports": ports, "errors": errors,
               "stale_spokes": sorted(stale_spokes)}
        # DPA is configured per console server: admins get every connected
        # one by name (including servers with no port visible under the
        # selected tenant); a tenant admin gets the servers dedicated to its
        # own tenants.
        dpa = [sid for sid in spokes if _dpa_manageable(sess, sid)]
        if dpa:
            out["dpa_consoles"] = [{"spoke_id": sid, "name": hub.state.get_module_name(sid) or sid}
                                   for sid in dpa]
        return out

    # List the console ports the caller can see.
    @app.get("/api/console/ports")
    async def console_ports(request: Request):
        """Serial ports across every connected Console spoke (tenant-scoped)."""
        return await _list_visible_console_ports(request)

    # Expose the tenant-scoped console listing so other route modules (global
    # search, device-detail) can surface a found device's console for connect
    # without duplicating the visibility/masking logic.
    app.state.console_list_visible_ports = _list_visible_console_ports

    # ── Console → NetBox device sync config/status (System → Sync card) ───────
    # Console auto-identify results are mirrored into NetBox event-driven (see
    # HubVncConsoleMixin._handle_console_probe). These routes expose the toggle
    # + creation defaults (global_config["console_netbox_device_sync"]) and the
    # per-tenant last-sync status, mirroring the other discovery-sync cards.
    @app.get("/setup/console-netbox-sync")
    async def get_console_netbox_sync(request: Request):
        """Return the Console -> NetBox sync config and whether NetBox is connected."""
        # Admins only.
        hub = app.state.hub
        sess = _session_user(request)
        if not sess or not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin required")
        # Return the config and whether an IPAM (NetBox) spoke is connected.
        cfg = hub.state.system_state.get("global_config", {}).get("console_netbox_device_sync", {}) or {}
        return {"config": cfg, "netbox_connected": bool(hub.get_spoke_by_type("ipam"))}

    # Save the Console -> NetBox sync config.
    @app.post("/setup/console-netbox-sync")
    async def set_console_netbox_sync(request: Request):
        """Merge the posted config into the stored Console -> NetBox sync config."""
        # Admins only.
        hub = app.state.hub
        sess = _session_user(request)
        if not sess or not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin required")
        # Read the JSON body (defaulting to {}) and take its "config" dict.
        try:
            data = await request.json()
        except Exception:
            data = {}
        cfg = (data or {}).get("config", {}) if isinstance(data, dict) else {}
        # Merge it over the old config, store it and mark state for saving.
        gc = hub.state.system_state.get("global_config", {}) or {}
        old = gc.get("console_netbox_device_sync", {}) or {}
        merged = {**old, **cfg}
        gc["console_netbox_device_sync"] = merged
        hub.state.system_state["global_config"] = gc
        hub.state._mark_dirty()
        return {"status": "ok", "config": merged}

    # Per-tenant status of the Console -> NetBox sync.
    @app.get("/setup/console-netbox-sync/status")
    async def console_netbox_sync_status(request: Request):
        """Return the last sync status for each tenant."""
        # Admins only.
        hub = app.state.hub
        sess = _session_user(request)
        if not sess or not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin required")
        # Reshape each tenant's status row for the UI.
        rows = hub.console_netbox_sync_status()
        tenants = [{
            "tenant_id": r.get("tenant_id"),
            "tenant_name": r.get("tenant_name") or r.get("tenant_id"),
            "status": r.get("status"),
            "synced": r.get("synced", 0),
            "errors": r.get("errors", 0),
            "last_device": r.get("last_device", ""),
            "message": r.get("message", ""),
            "last_sync_ts": r.get("last_sync_ts"),
        } for r in rows]
        try:
            write_fence = await console_probe_fence.probe_status(hub)
        except (console_dpa_guard.ConsoleDpaGuardError, console_probe_fence.ConsoleProbeFenceError) as exc:
            logger.warning("Console probe write fence unavailable: %s", exc)
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return {"tenants": tenants, "write_fence": write_fence}

    # Change a port's settings or alias.
    @app.post("/api/console/settings")
    async def console_settings(request: Request):
        """Set per-port settings (baud/parity/flow) or alias on a Console spoke."""
        hub = app.state.hub
        # Read the JSON body (defaulting to {}).
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Find the console spoke and check the caller may act on this port.
        sid = _console_spoke_or_none(hub, body)
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        revision = await _assert_port_tenant(request, sid, (body or {}).get("port_id"))
        # An "alias" key sets the alias; otherwise it's a settings change.
        cmd = "CONSOLE_SET_ALIAS" if "alias" in body else "CONSOLE_SET_SETTINGS"
        r = await hub.request_response(sid, cmd, {**(body or {}), "expected_owner_revision": revision}, timeout=15.0)
        return _console_unwrap(r)

    # Detect a port's baud rate.
    @app.post("/api/console/detect-baud")
    async def console_detect_baud(request: Request):
        """Auto-detect + lock a port's baud rate (sweeps candidates; up to ~45s)."""
        hub = app.state.hub
        # Read the JSON body (defaulting to {}).
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Find the console spoke and check the caller may act on this port.
        sid = _console_spoke_or_none(hub, body)
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        revision = await _assert_port_tenant(request, sid, (body or {}).get("port_id"))
        # Ask the spoke to sweep baud rates (allow up to 45s).
        r = await hub.request_response(sid, "CONSOLE_DETECT_BAUD",
                                       {"port_id": (body or {}).get("port_id"),
                                        "expected_owner_revision": revision}, timeout=45.0)
        return _console_unwrap(r)

    # Run the fingerprint identify on one port.
    @app.post("/api/console/identify")
    async def console_identify(request: Request):
        """Manually trigger the read-only auto-identify (fingerprint) on a port.
        Seeds credentials first so the login step can succeed."""
        hub = app.state.hub
        # Read the JSON body (defaulting to {}).
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Find the console spoke and check the caller may act on this port.
        sid = _console_spoke_or_none(hub, body)
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        revision = await _assert_port_tenant(request, sid, (body or {}).get("port_id"))
        # Make sure the spoke has its logins, then run the probe (up to 90s).
        await _console_seed_credentials(hub, [sid])
        r = await hub.request_response(sid, "CONSOLE_AUTOPROBE",
                                       {"port_id": (body or {}).get("port_id"),
                                        "expected_owner_revision": revision}, timeout=90.0)
        return _console_unwrap(r)

    # Profile one device (fingerprint first, then the LLM).
    @app.post("/api/console/identify-llm")
    async def console_identify_llm(request: Request):
        """Profile ONE device (on-demand). Fingerprint-first: a device the
        built-in/learned fingerprint DB already recognizes is resolved WITHOUT the
        AI; only an unknown device is relayed (scrubbed) to the LLM, which may run
        spoke-validated read-only commands to identify it. Clicking this button is
        the explicit opt-in, so no global toggle gates it. Profiling is read-only
        device identification, so it's open to the console VIEW tier (Global
        Admin, tenant admin, or any ``console`` user) — matching the plain
        ``/api/console/identify`` fingerprint action; the per-port
        ``_assert_port_tenant`` guard then confines a non-admin to a port it can
        see (own-dedicated, or a shared device in its subnet)."""
        # Needs console view access.
        sess = _session_user(request)
        if not (_is_admin(sess) or _has_console_access(sess)):
            raise HTTPException(status_code=403, detail="Console access required")
        hub = app.state.hub
        # Read the JSON body (defaulting to {}); spoke and port are required.
        try:
            body = await request.json()
        except Exception:
            body = {}
        sid = _console_spoke_or_none(hub, body)
        port_id = (body or {}).get("port_id")
        if not sid or not port_id:
            raise HTTPException(status_code=400, detail="spoke_id/port_id required")
        # Check the caller may act on this port.
        revision = await _assert_port_tenant(request, sid, port_id)
        # Profile it; an error is a 502, and no LLM agent available is a 409.
        try:
            res = await _console_profile_one(hub, sid, port_id, revision)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"profiling error: {e}")
        if res.get("need_agent"):
            raise HTTPException(status_code=409, detail=res.get("message"))
        return res

    # Profile every visible port in the background.
    @app.post("/api/console/identify-llm-all")
    async def console_identify_llm_all(request: Request):
        """Profile EVERY visible console port at once (on-demand). Each port is
        fingerprint-first (known devices resolve without the AI); only unknown
        ones are relayed (scrubbed) to the LLM. Runs in the background with bounded
        concurrency and returns immediately — results stream back through the
        normal probe/port refresh. Ports a user currently has open are skipped.
        Profiling is read-only device identification, so it's open to the console
        VIEW tier (Global Admin, tenant admin, or any ``console`` user); the target
        list is the caller's tenant-scoped visible ports
        (``_list_visible_console_ports``), so a non-admin only profiles the ports
        it can see."""
        # Needs console view access.
        sess = _session_user(request)
        if not (_is_admin(sess) or _has_console_access(sess)):
            raise HTTPException(status_code=403, detail="Console access required")
        hub = app.state.hub
        # Targets are the visible ports nobody has open; count the ones skipped.
        data = await _list_visible_console_ports(request)  # tenant-scoped like the list view
        all_ports = data.get("ports") or []
        targets = [(p.get("spoke_id"), p.get("port_id"), p.get("owner_revision")) for p in all_ports
                   if p.get("spoke_id") and p.get("port_id") and not p.get("in_use")]
        skipped_in_use = sum(1 for p in all_ports if p.get("in_use"))
        if not targets:
            return {"queued": 0, "skipped_in_use": skipped_in_use}
        # Prep every involved spoke once (seed creds) up front.
        spokes = sorted({sid for sid, _, _ in targets})
        await _console_seed_credentials(hub, spokes)

        sem = asyncio.Semaphore(2)  # single AppBuilder agent → keep it gentle

        async def _run_one(sid, pid, revision):
            """Profile one port (at most 2 at a time); a failure is only logged."""
            async with sem:
                try:
                    await _console_profile_one(hub, sid, pid, revision)
                except Exception as e:  # noqa: BLE001 - one bad port can't stop the batch
                    logger.warning("bulk profiling failed for %s/%s: %s", sid, pid, e)

        async def _run_all():
            """Profile every target port."""
            await asyncio.gather(*[_run_one(sid, pid, revision) for sid, pid, revision in targets])

        # Start them in the background and return straight away.
        asyncio.create_task(_run_all())  # fire-and-forget; survives this request
        return {"queued": len(targets), "skipped_in_use": skipped_in_use}

    # Read the LLM-identify toggle.
    @app.get("/api/console/llm-identify")
    async def console_llm_identify_get(request: Request):
        """Current state of the LLM-assisted identify toggle (admin). Reports
        whether it's enabled and whether the AppBuilder LLM agent is connected."""
        from routes import console_llm_identify as llm
        # Admins only.
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin only")
        hub = app.state.hub
        return {"enabled": llm.hub_llm_identify_enabled(hub),
                "available": llm.find_ab(hub) is not None}

    # Turn LLM-identify on or off.
    @app.post("/api/console/llm-identify")
    async def console_llm_identify_set(request: Request):
        """Enable/disable LLM-assisted identify (admin). Persists the hub setting
        and pushes the runtime gate to every connected Console spoke."""
        from routes import console_llm_identify as llm
        # Admins only.
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin only")
        hub = app.state.hub
        # Read the JSON body (defaulting to {}) for the new setting.
        try:
            body = await request.json()
        except Exception:
            body = {}
        enabled = bool((body or {}).get("enabled"))
        # Save it and push it to every console spoke.
        hub.state.system_state["console_llm_identify_enabled"] = enabled
        hub.state._mark_dirty()
        await _console_push_llm_flag(hub, hub.get_all_spokes_by_type("console") or [], enabled)
        return {"enabled": enabled, "available": llm.find_ab(hub) is not None}

    # ── Direct Port Access (DPA) knob + per-port override ────────────────────
    def _dpa_manageable(sess, sid) -> bool:
        """Global Admin: any console server. Tenant admin: only a server bound
        to one of its own (non-shared) tenants — DPA is a whole-server setting,
        so a shared server stays Global-Admin-only."""
        # Admins can manage any server; tenant admins only one dedicated to their own tenant.
        if _is_admin(sess):
            return True
        if not _is_tenant_admin(sess):
            return False
        st = hub.state.get_spoke_tenant(sid) or ""
        mine = (sess or {}).get("user", {}).get("tenants") or []
        return not access.tenant_is_shared(st) and access.tenant_among(st, mine)

    def _console_dpa_spoke(hub, body):
        """The console spoke named by body["spoke_id"] (or the first one), only
        if it really is a connected console spoke."""
        # Use the requested (or first) spoke only if it is a connected console spoke.
        sid = _console_spoke_or_none(hub, body)
        consoles = hub.get_all_spokes_by_type("console") or []
        return sid if sid and sid in consoles else None

    def _console_dpa_result(r):
        """Unwrap a DPA command reply, turning a spoke-side validation ERROR
        into an HTTP 400 so the WebUI shows the reason."""
        # A spoke-side ERROR becomes a 400; missing or unexpected replies fail closed.
        data = _console_unwrap(r)
        if isinstance(data, dict) and data.get("status") == "ERROR":
            raise HTTPException(status_code=400, detail=data.get("message") or "DPA request failed")
        if not isinstance(data, dict) or data.get("status") != "SUCCESS":
            raise HTTPException(status_code=502, detail="Invalid DPA response from console spoke")
        return data

    def _console_verified_ports(reply):
        """Reject failed, malformed, or incomplete console inventory replies."""
        envelope = reply.get("payload") if isinstance(reply, dict) else None
        if (not isinstance(reply, dict) or reply.get("status") not in (None, "SUCCESS")
                or (isinstance(envelope, dict) and envelope.get("status") not in (None, "SUCCESS"))):
            raise HTTPException(status_code=502, detail="Cannot verify console port ownership")
        try:
            ports = _console_unwrap(reply)
        except (AttributeError, TypeError) as exc:
            raise HTTPException(status_code=502, detail="Cannot verify console port ownership") from exc
        if (not isinstance(ports, dict) or ports.get("status") != "SUCCESS"
                or not isinstance(ports.get("ports"), list)
                or any(not isinstance(item, dict) for item in ports["ports"])):
            raise HTTPException(status_code=502, detail="Cannot verify console port ownership")
        return ports

    def _dpa_ref_matches_tenant(hub, sid, ref):
        """Only the console's current tenant may supply its DPA vault reference."""
        import cred_vault
        tenant = hub.state.get_spoke_tenant(sid) or ""
        bucket = ref.get("bucket") if isinstance(ref, dict) else None
        if not isinstance(bucket, str):
            return False
        return (bucket == cred_vault.ADMIN_BUCKET if not tenant or access.tenant_is_shared(tenant)
                else access.same_tenant(bucket, tenant))

    def _dpa_public_result(hub, sid, result):
        """Hide a former tenant's reference after a console changes ownership."""
        config = result.get("config")
        if isinstance(config, dict) and config.get("vault_credential"):
            if not _dpa_ref_matches_tenant(hub, sid, config["vault_credential"]):
                result = {**result, "config": {**config, "vault_credential": None}}
        return result

    def _assert_dpa_owner(hub, sid, owner):
        """Reject changed ownership; this check does not serialize an in-flight command."""
        if not access.same_tenant(owner, hub.state.get_spoke_tenant(sid)):
            raise HTTPException(status_code=409, detail="Console tenant changed; retry the request")

    async def _console_dpa_refresh_ports(hub, sid):
        """Re-cache the spoke's port list right after a DPA change. The Console
        page is served from the warm cache (refreshed every ~30s), so without
        this the reload that follows a save keeps showing rows without the
        DPA badge. Best-effort: a slow spoke just falls back to the loop."""
        # Refresh just this spoke's cached ports (15s limit); a failure is only logged.
        refresh = getattr(hub, "refresh_console_ports_cache", None)
        if refresh is None:
            return
        try:
            await refresh([sid], timeout=15.0)
        except Exception as exc:  # noqa: BLE001
            logger.debug("console DPA: port cache refresh for %s failed: %s", sid, exc)

    dpa_guard_tasks = set()

    async def _run_guarded_dpa(operation):
        """Keep registry mutations serialized even when the HTTP caller disconnects."""
        async def run():
            """Hold the ownership lock until the entire spoke operation finishes."""
            try:
                guard = console_dpa_guard.guard_for(app.state.hub)
                async with guard.lock:
                    return await operation(guard)
            except console_probe_fence.ConsoleProbeFenceError as exc:
                logger.warning("Console probe write fence blocked owner change: %s", exc)
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            except (console_dpa_guard.ConsoleDpaGuardError, OSError) as exc:
                logger.error("Shared DPA ownership guard failed: %s", exc)
                raise HTTPException(status_code=503, detail="Shared DPA ownership registry unavailable") from exc

        task = asyncio.create_task(run())
        dpa_guard_tasks.add(task)

        def finished(done):
            """Release the retained task and retrieve abandoned exceptions."""
            dpa_guard_tasks.discard(done)
            if not done.cancelled():
                done.exception()

        task.add_done_callback(finished)
        return await asyncio.shield(task)

    def _dpa_guard_spoke(hub, sid):
        """Use the canonical spoke id for durable ownership records."""
        primary = getattr(hub, "_primary_key", None)
        return primary(sid) if callable(primary) else sid

    # Read the DPA config for one console server.
    @app.get("/api/console/dpa")
    async def console_dpa_get(request: Request):
        """Direct Port Access config + status for one console spoke (admin, or a
        tenant admin on a server dedicated to its tenant)."""
        # Find the console spoke named in ?spoke_id= and check the caller may manage it.
        sess = _session_user(request)
        hub = app.state.hub
        body = {"spoke_id": request.query_params.get("spoke_id", "")}
        sid = _console_dpa_spoke(hub, body)
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        if not _dpa_manageable(sess, sid):
            raise HTTPException(status_code=403, detail="admin only")
        owner = hub.state.get_spoke_tenant(sid)
        # Ask the spoke for its DPA config.
        r = await hub.request_response(sid, "CONSOLE_GET_DPA", {}, timeout=15.0)
        _assert_dpa_owner(hub, sid, owner)
        result = _console_dpa_result(r)
        if result.get("scoped") is not None and not _is_admin(sess):
            raise HTTPException(status_code=403, detail="Shared DPA requires a global administrator")
        if _is_admin(sess):
            try:
                guard = console_dpa_guard.guard_for(hub)
                registered = guard.tenants(_dpa_guard_spoke(hub, sid))
                result = {**result, "registered_tenants": registered,
                          "registered_tenant_options": [
                              {"tenant_id": tenant,
                               "name": (hub.state.get_tenant(tenant) or {}).get("name") or "Unavailable tenant"}
                              for tenant in registered]}
            except console_dpa_guard.ConsoleDpaGuardError as exc:
                raise HTTPException(status_code=503, detail="Shared DPA ownership registry unavailable") from exc
        return {"spoke_id": sid, "shared_pool_owner": bool(owner and access.tenant_is_shared(owner)),
                **_dpa_public_result(hub, sid, result)}

    # Update the DPA config on one console server.
    @app.post("/api/console/dpa")
    async def console_dpa_set(request: Request):
        """Update the persisted DPA knob on a console spoke (admin, or a tenant
        admin on a server dedicated to its tenant). Resolve the selected vault
        password only for the spoke command; never return it to the browser."""
        # Who is asking; read the JSON body (a bad or non-dict body becomes {}).
        sess = _session_user(request)
        hub = app.state.hub
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        # Find the console spoke and check the caller may manage it.
        sid = _console_dpa_spoke(hub, body)
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        if not _dpa_manageable(sess, sid):
            raise HTTPException(status_code=403, detail="admin only")
        owner = hub.state.get_spoke_tenant(sid)
        if "password" in body or body.get("clear_password"):
            raise HTTPException(status_code=400, detail="Select a password from the Credential Vault")
        current = _console_dpa_result(
            await hub.request_response(sid, "CONSOLE_GET_DPA", {}, timeout=15.0))
        _assert_dpa_owner(hub, sid, owner)
        if current.get("scoped") is not None and not _is_admin(sess):
            raise HTTPException(status_code=403, detail="Shared DPA requires a global administrator")
        config = current.get("config")
        if not isinstance(config, dict):
            raise HTTPException(status_code=502, detail="Could not read the console's DPA configuration")
        # Forward only the known DPA fields.
        payload = {
            k: v for k, v in body.items()
            if k in ("enabled", "ssh_enabled", "telnet_enabled", "ssh_bind", "ssh_base",
                     "telnet_bind", "telnet_base", "allow", "advertise_host",
                     "authorized_keys")
        }
        if not payload.get("enabled", config.get("enabled")) and "vault_credential" in body:
            raise HTTPException(status_code=400, detail="Enable DPA to change its vault password")
        if payload.get("enabled", config.get("enabled")):
            if not config.get("vault_credential_supported"):
                raise HTTPException(status_code=409, detail="Update the console spoke before enabling DPA")
            import instance_vault
            ref = body.get("vault_credential", config.get("vault_credential"))
            if not _dpa_ref_matches_tenant(hub, sid, ref):
                raise HTTPException(status_code=400, detail="Select a vault password belonging to the console's tenant")
            record = {"vault_credential": ref}
            await instance_vault.validate_ref(hub, record, sess, is_admin=_is_admin(sess),
                                              storage_key="console_dpa")
            resolved = await instance_vault.overlay(hub, record, "console_dpa")
            password = resolved.get("password")
            if not isinstance(password, str) or len(password) < 8:
                raise HTTPException(status_code=400, detail="Vault password must be at least 8 characters")
            payload.update(vault_credential=ref, password=password)
        # Apply it, then refresh the cached port list so the change shows straight away.
        _assert_dpa_owner(hub, sid, owner)
        r = await hub.request_response(sid, "CONSOLE_SET_DPA", payload, timeout=60.0)
        _assert_dpa_owner(hub, sid, owner)
        result = {"spoke_id": sid, **_dpa_public_result(hub, sid, _console_dpa_result(r))}
        await _console_dpa_refresh_ports(hub, sid)
        _assert_dpa_owner(hub, sid, owner)
        return result

    @app.post("/api/console/dpa-scoped")
    async def console_dpa_scoped(request: Request):
        """Serialize scoped binds with tenant deletion and revocation."""
        return await _run_guarded_dpa(lambda guard: _console_dpa_scoped(request, guard))

    async def _console_dpa_scoped(request: Request, guard):
        """Bind one explicitly assigned port to its tenant's Vault password."""
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="global admin only")
        hub = app.state.hub
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Invalid request")
        if "password" in body or body.get("clear_password"):
            raise HTTPException(status_code=400, detail="Select a password from the Credential Vault")
        sid = _console_dpa_spoke(hub, body)
        port_id = body.get("port_id")
        generation = body.get("generation")
        if not sid or not isinstance(port_id, str) or not port_id.strip():
            raise HTTPException(status_code=400, detail="A connected console and port are required")
        if "generation" not in body or (generation is not None and type(generation) is not int):
            raise HTTPException(status_code=400, detail="Scoped DPA generation is required")
        owner = hub.state.get_spoke_tenant(sid)
        current = _console_dpa_result(await hub.request_response(sid, "CONSOLE_GET_DPA", {}, timeout=15.0))
        _assert_dpa_owner(hub, sid, owner)
        if current.get("scoped_supported") is not True:
            raise HTTPException(status_code=409, detail="Update the console spoke before configuring shared DPA")
        scope = current.get("scoped")
        if (scope.get("generation") if isinstance(scope, dict) else None) != generation:
            raise HTTPException(status_code=409, detail="Scoped DPA changed; reload and retry")
        reply = await hub.request_response(sid, "CONSOLE_LIST_PORTS", {}, timeout=60.0)
        _assert_dpa_owner(hub, sid, owner)
        ports = _console_verified_ports(reply)
        matches = [p for p in ports["ports"] if isinstance(p, dict) and p.get("port_id") == port_id]
        if len(matches) != 1:
            raise HTTPException(status_code=409, detail="Console port is missing or ambiguous")
        tenant = matches[0].get("tenant_id")
        if not isinstance(tenant, str) or not tenant.strip() or access.tenant_is_shared(tenant):
            raise HTTPException(status_code=400, detail="Assign this port to a tenant before configuring DPA")
        try:
            owner_tenant = hub.state.tenant_key(tenant)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail="Port tenant is ambiguous") from exc
        if owner_tenant is None or hub.state.get_tenant(owner_tenant) is None:
            raise HTTPException(status_code=409, detail="Port tenant no longer exists")
        ref = body.get("vault_credential")
        bucket = ref.get("bucket") if isinstance(ref, dict) else None
        if not isinstance(bucket, str) or not access.same_tenant(bucket, tenant):
            raise HTTPException(status_code=400, detail="Select a Vault password belonging to the port's tenant")
        import instance_vault
        record = {"vault_credential": ref}
        await instance_vault.validate_ref(hub, record, sess, is_admin=True, storage_key="console_dpa")
        resolved = await instance_vault.overlay(hub, record, "console_dpa")
        password = resolved.get("password")
        if not isinstance(password, str) or len(password) < 8:
            raise HTTPException(status_code=400, detail="Vault password must be at least 8 characters")
        _assert_dpa_owner(hub, sid, owner)
        config = {k: body[k] for k in ("ssh_bind", "ssh_base", "allow", "advertise_host") if k in body}
        guarded_sid = _dpa_guard_spoke(hub, sid)
        guard.reserve(guarded_sid, owner_tenant)
        try:
            await asyncio.to_thread(guard.remember, guarded_sid, owner_tenant)
        finally:
            guard.release(guarded_sid, owner_tenant)
        _assert_dpa_owner(hub, sid, owner)
        result = _console_dpa_result(await hub.request_response(sid, "CONSOLE_BIND_SCOPED_DPA", {
            "expected_generation": generation, "port_id": port_id, "tenant_id": tenant,
            "vault_credential": ref, "password": password, "config": config,
        }, timeout=90.0))
        _assert_dpa_owner(hub, sid, owner)
        await _console_dpa_refresh_ports(hub, sid)
        _assert_dpa_owner(hub, sid, owner)
        return {"spoke_id": sid, **result}

    @app.post("/api/console/dpa-scoped/pool")
    async def console_dpa_scoped_pool(request: Request):
        """Serialize shared-pool credential updates with tenant operations."""
        return await _run_guarded_dpa(lambda guard: _console_dpa_scoped_pool(request, guard))

    async def _console_dpa_scoped_pool(request: Request, guard):
        """Resolve the shared pool's admin Vault password only for the spoke."""
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="global admin only")
        try:
            body = await request.json()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid request") from exc
        if not isinstance(body, dict) or "password" in body:
            raise HTTPException(status_code=400, detail="Select a password from the Credential Vault")
        sid = _console_dpa_spoke(hub, body)
        generation = body.get("generation")
        if not sid or "generation" not in body or (generation is not None and type(generation) is not int):
            raise HTTPException(status_code=400, detail="Console and scoped DPA generation are required")
        owner = hub.state.get_spoke_tenant(sid)
        if not owner or not access.tenant_is_shared(owner) or hub.state.get_tenant(owner) is None:
            raise HTTPException(status_code=409, detail="Console must belong to a shared tenant")
        import cred_vault
        ref = body.get("vault_credential")
        if not isinstance(ref, dict) or ref.get("bucket") != cred_vault.ADMIN_BUCKET:
            raise HTTPException(status_code=400, detail="Select a shared pool password from the admin Vault")
        current = _console_dpa_result(await hub.request_response(sid, "CONSOLE_GET_DPA", {}, timeout=15.0))
        _assert_dpa_owner(hub, sid, owner)
        if current.get("scoped_pool_supported") is not True:
            raise HTTPException(status_code=409, detail="Update the console spoke before configuring the pool")
        scope = current.get("scoped")
        if scope is not None and not isinstance(scope, dict):
            raise HTTPException(status_code=502, detail="Invalid shared DPA state")
        if (scope.get("generation") if isinstance(scope, dict) else None) != generation:
            raise HTTPException(status_code=409, detail="Scoped DPA changed; reload and retry")
        import instance_vault
        record = {"vault_credential": ref}
        await instance_vault.validate_ref(hub, record, sess, is_admin=True, storage_key="console_dpa")
        resolved = await instance_vault.overlay(hub, record, "console_dpa")
        password = resolved.get("password")
        if not isinstance(password, str) or len(password) < 8:
            raise HTTPException(status_code=400, detail="Vault password must be at least 8 characters")
        _assert_dpa_owner(hub, sid, owner)
        guarded_sid = _dpa_guard_spoke(hub, sid)
        guard.reserve(guarded_sid, owner)
        try:
            await asyncio.to_thread(guard.remember, guarded_sid, owner)
        finally:
            guard.release(guarded_sid, owner)
        _assert_dpa_owner(hub, sid, owner)
        result = _console_dpa_result(await hub.request_response(sid, "CONSOLE_CONFIGURE_SCOPED_POOL", {
            "expected_generation": generation, "tenant_id": owner,
            "vault_credential": ref, "password": password,
        }, timeout=90.0))
        _assert_dpa_owner(hub, sid, owner)
        return {"spoke_id": sid, **result}

    @app.post("/api/console/dpa-scoped/pool/clear")
    async def console_dpa_scoped_pool_clear(request: Request):
        """Serialize shared-pool retirement with console and tenant changes."""
        return await _run_guarded_dpa(lambda guard: _console_dpa_scoped_pool_clear(request, guard))

    async def _console_dpa_scoped_pool_clear(request: Request, guard):
        """Forget the parent only after the spoke confirms pool access is disabled."""
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="global admin only")
        try:
            body = await request.json()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid request") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Invalid request")
        sid = _console_dpa_spoke(hub, body)
        generation = body.get("generation")
        if not sid or type(generation) is not int:
            raise HTTPException(status_code=400, detail="Console and scoped DPA generation are required")
        owner = hub.state.get_spoke_tenant(sid)
        current = _console_dpa_result(await hub.request_response(sid, "CONSOLE_GET_DPA", {}, timeout=15.0))
        _assert_dpa_owner(hub, sid, owner)
        if current.get("scoped_pool_supported") is not True:
            raise HTTPException(status_code=409, detail="Update the console spoke before clearing the pool")
        scope = current.get("scoped")
        if not isinstance(scope, dict) or scope.get("generation") != generation:
            raise HTTPException(status_code=409, detail="Scoped DPA changed; reload and retry")
        pool = scope.get("pool_tenant")
        if pool and not access.same_tenant(pool, owner):
            raise HTTPException(status_code=409, detail="Console pool no longer matches its owner")
        result = _console_dpa_result(await hub.request_response(sid, "CONSOLE_CLEAR_SCOPED_POOL", {
            "expected_generation": generation,
        }, timeout=90.0))
        _assert_dpa_owner(hub, sid, owner)
        updated, config = result.get("scoped"), result.get("config")
        if (not isinstance(updated, dict) or updated.get("phase") != "quarantined"
                or updated.get("pool_tenant") or updated.get("bindings") != {}
                or not isinstance(config, dict) or config.get("enabled") is not False):
            raise HTTPException(status_code=502, detail="Console did not confirm pool retirement")
        guarded_sid = _dpa_guard_spoke(hub, sid)
        for registered in guard.tenants(guarded_sid):
            if access.same_tenant(registered, owner):
                await asyncio.to_thread(guard.forget, guarded_sid, registered)
        return {"spoke_id": sid, **result}

    @app.post("/api/console/dpa-scoped/unbind")
    async def console_dpa_scoped_unbind(request: Request):
        """Serialize port unbind with tenant deletion and other scoped changes."""
        return await _run_guarded_dpa(lambda guard: _console_dpa_scoped_unbind(request, guard))

    async def _console_dpa_scoped_unbind(request: Request, guard):
        """Revoke and remove one scoped DPA port binding."""
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="global admin only")
        hub = app.state.hub
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Invalid request")
        sid = _console_dpa_spoke(hub, body)
        port_id, generation = body.get("port_id"), body.get("generation")
        if not sid or not isinstance(port_id, str) or not port_id.strip() or type(generation) is not int:
            raise HTTPException(status_code=400, detail="Console, port and scoped DPA generation are required")
        owner = hub.state.get_spoke_tenant(sid)
        current = _console_dpa_result(await hub.request_response(sid, "CONSOLE_GET_DPA", {}, timeout=15.0))
        _assert_dpa_owner(hub, sid, owner)
        scope = current.get("scoped")
        if current.get("scoped_supported") is not True:
            raise HTTPException(status_code=409, detail="Update the console spoke before configuring shared DPA")
        if not isinstance(scope, dict) or scope.get("generation") != generation:
            raise HTTPException(status_code=409, detail="Scoped DPA changed; reload and retry")
        binding = scope.get("bindings", {}).get(port_id, {})
        tenant = binding.get("tenant_id") if isinstance(binding, dict) else None
        result = _console_dpa_result(await hub.request_response(sid, "CONSOLE_UNBIND_SCOPED_DPA", {
            "expected_generation": generation, "port_id": port_id,
        }, timeout=90.0))
        _assert_dpa_owner(hub, sid, owner)
        updated = result.get("scoped")
        bindings = updated.get("bindings") if isinstance(updated, dict) else None
        if isinstance(tenant, str) and isinstance(bindings, dict):
            for registered in guard.tenants(_dpa_guard_spoke(hub, sid)):
                if (access.same_tenant(registered, tenant) and not any(
                        isinstance(item, dict) and access.same_tenant(registered, item.get("tenant_id"))
                        for item in bindings.values())):
                    await asyncio.to_thread(guard.forget, _dpa_guard_spoke(hub, sid), registered)
        await _console_dpa_refresh_ports(hub, sid)
        _assert_dpa_owner(hub, sid, owner)
        return {"spoke_id": sid, **result}

    @app.post("/api/console/dpa-scoped/revoke")
    async def console_dpa_scoped_revoke(request: Request):
        """Revoke a tenant and clear a conservative pending ownership record."""
        return await _run_guarded_dpa(lambda guard: _console_dpa_scoped_revoke(request, guard))

    async def _console_dpa_scoped_revoke(request: Request, guard):
        """Fence stale scoped binds before removing the hub's ownership record."""
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="global admin only")
        hub = app.state.hub
        try:
            body = await request.json()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid request") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Invalid request")
        sid = _console_dpa_spoke(hub, body)
        tenant = body.get("tenant_id")
        if not sid or not isinstance(tenant, str) or tenant not in guard.tenants(_dpa_guard_spoke(hub, sid)):
            raise HTTPException(status_code=400, detail="Select a registered tenant and connected console")
        owner = hub.state.get_spoke_tenant(sid)
        current = _console_dpa_result(await hub.request_response(sid, "CONSOLE_GET_DPA", {}, timeout=15.0))
        _assert_dpa_owner(hub, sid, owner)
        if current.get("scoped_supported") is not True:
            raise HTTPException(status_code=409, detail="Update the console spoke before revoking shared DPA")
        scope = current.get("scoped")
        bindings = scope.get("bindings") if isinstance(scope, dict) else {}
        if not isinstance(bindings, dict):
            raise HTTPException(status_code=502, detail="Invalid shared DPA state")
        tenants = {tenant}
        for binding in bindings.values():
            bound = binding.get("tenant_id") if isinstance(binding, dict) else None
            if isinstance(bound, str) and access.same_tenant(tenant, bound):
                tenants.add(bound)
        result = _console_dpa_result(await hub.request_response(sid, "CONSOLE_REVOKE_SCOPED_DPA", {
            "expected_generation": scope.get("generation") if isinstance(scope, dict) else None,
            "tenants": sorted(tenants),
        }, timeout=90.0))
        _assert_dpa_owner(hub, sid, owner)
        updated = result.get("scoped")
        remaining = updated.get("bindings") if isinstance(updated, dict) else None
        if not isinstance(remaining, dict) or any(
                not isinstance(binding, dict) or access.same_tenant(tenant, binding.get("tenant_id"))
                for binding in remaining.values()):
            raise HTTPException(status_code=502, detail="Console did not confirm tenant revocation")
        await asyncio.to_thread(guard.forget, _dpa_guard_spoke(hub, sid), tenant)
        await _console_dpa_refresh_ports(hub, sid)
        return {"spoke_id": sid, **result}

    # Pin or clear one port's DPA TCP port.
    @app.post("/api/console/dpa-port")
    async def console_dpa_port(request: Request):
        """Pin (or clear, with port null) the DPA TCP port for one serial port."""
        hub = app.state.hub
        # Read the JSON body (defaulting to {}).
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Anything that isn't a dict becomes {}.
        if not isinstance(body, dict):
            body = {}
        # Find the console spoke and check the caller may act on this port.
        sid = _console_dpa_spoke(hub, body)
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        if not _dpa_manageable(_session_user(request), sid):
            raise HTTPException(status_code=403, detail="admin only")
        owner = hub.state.get_spoke_tenant(sid)
        revision = await _assert_port_tenant(request, sid, body.get("port_id"))
        _assert_dpa_owner(hub, sid, owner)
        # Send the pin (default protocol ssh), then refresh the cached port list.
        payload = {
            "port_id": body.get("port_id"),
            "proto": body.get("proto") or "ssh",
            "port": body.get("port"),
            "expected_owner_revision": revision,
        }
        r = await hub.request_response(sid, "CONSOLE_SET_DPA_PORT", payload, timeout=15.0)
        _assert_dpa_owner(hub, sid, owner)
        result = _console_dpa_result(r)
        await _console_dpa_refresh_ports(hub, sid)
        return result

    # Read a port's recent captured output.
    @app.post("/api/console/capture")
    async def console_capture(request: Request):
        """Return the recent passive-capture buffer for a port — whatever the
        device has emitted (banner/boot/log/prompt), even with no user attached.
        Tenant-guarded exactly like the other per-port actions."""
        hub = app.state.hub
        # Read the JSON body (defaulting to {}).
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Find the console spoke and check the caller may act on this port.
        sid = _console_spoke_or_none(hub, body)
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        revision = await _assert_port_tenant(request, sid, (body or {}).get("port_id"))
        # Ask the spoke for the capture buffer (optionally just the last N bytes).
        r = await hub.request_response(sid, "CONSOLE_GET_CAPTURE", {
            "port_id": (body or {}).get("port_id"),
            "bytes": (body or {}).get("bytes"),
            "expected_owner_revision": revision,
        }, timeout=15.0)
        return _console_unwrap(r)

    # Set or clear a port's tenant override.
    @app.post("/api/console/tenant")
    async def console_set_tenant(request: Request):
        """Serialize a port owner change with scoped DPA and tenant deletion."""
        return await _run_guarded_dpa(lambda guard: _console_set_tenant(request, guard))

    async def _console_set_tenant(request: Request, guard):
        """Bind a single PORT to a tenant (per-port override). Admin-only, like the
        whole-agent tenant assignment. Empty tenant_id clears the override so the
        port falls back to the agent's tenant."""
        # Admins only.
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin only")
        hub = app.state.hub
        fence = await asyncio.to_thread(console_probe_fence.fence_for, hub)
        fence.require_drained()
        # Read the JSON body (defaulting to {}); spoke and port are required.
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Invalid request")
        sid = _console_spoke_or_none(hub, body)
        if not sid or not (body or {}).get("port_id"):
            raise HTTPException(status_code=400, detail="spoke_id/port_id required")
        tenant = body.get("tenant_id", "")
        if not isinstance(tenant, str):
            raise HTTPException(status_code=400, detail="Invalid tenant")
        if tenant:
            try:
                tenant = hub.state.tenant_key(tenant)
            except ValueError as exc:
                raise HTTPException(status_code=409, detail="Tenant is ambiguous") from exc
            if tenant is None or hub.state.get_tenant(tenant) is None:
                raise HTTPException(status_code=404, detail="Tenant not found")
            if guard.deleting(tenant):
                raise HTTPException(status_code=409, detail="Tenant is being deleted")
        owner = hub.state.get_spoke_tenant(sid)
        reply = await hub.request_response(sid, "CONSOLE_LIST_PORTS", {}, timeout=60.0)
        _assert_dpa_owner(hub, sid, owner)
        ports = _console_verified_ports(reply)
        if ports.get("owner_revision_supported") is not True:
            raise HTTPException(status_code=409, detail="Update the console spoke before assigning a port")
        items = ports.get("ports")
        matches = [item for item in items if item.get("port_id") == body.get("port_id")]
        if len(matches) != 1 or not isinstance(matches[0].get("owner_revision"), str):
            raise HTTPException(status_code=409, detail="Console port is missing or ambiguous")
        # Tell the spoke the new tenant ("" clears the override).
        r = await hub.request_response(sid, "CONSOLE_SET_TENANT", {
            "port_id": body.get("port_id"), "tenant_id": tenant,
            "expected_owner_revision": matches[0]["owner_revision"],
        }, timeout=15.0)
        _assert_dpa_owner(hub, sid, owner)
        result = _console_dpa_result(r)
        await _console_dpa_refresh_ports(hub, sid)
        _assert_dpa_owner(hub, sid, owner)
        return result

    # Serial-connection health report.
    @app.get("/api/console/diagnostics")
    async def console_diagnostics(request: Request):
        """Serial-connection health report across every Console spoke: ports that
        keep failing to open (faulty/non-real), get disconnected (device pulled),
        or flap. Open to the console VIEW tier (Global Admin, tenant admin, or any
        ``console`` user); a non-admin sees only the diagnostics for the console
        ports it can see (tenant-scoped exactly like the ports list), while a
        Global Admin sees the infra-wide report in the "All" view and a single
        tenant's report when that tenant is selected in the picker."""
        # Needs console view access.
        sess = _session_user(request)
        if not (_is_admin(sess) or _has_console_access(sess)):
            raise HTTPException(status_code=403, detail="Console access required")
        admin = _is_admin(sess)
        hub = app.state.hub
        all_spokes = hub.get_all_spokes_by_type("console") or []
        # Tenant scoping follows the WebUI picker (``?tenant=<currentTenant>``).
        # ``default`` is the ADMIN tenant scope (unassigned + default-bound +
        # shared), not an "All tenants" view; only ``all``/``__all__`` or an
        # absent ?tenant= gives the fleet-wide report. A Global Admin who picked
        # a specific tenant sees ONLY that tenant's console diagnostics
        # (dedicated agents + shared-infra ports masked to it), exactly like the
        # ports list — never the whole fleet. A non-admin is always scoped.
        explicit = str(request.query_params.get("tenant") or "").strip()
        tid = _resolve_tenant(request, explicit or None)
        sel = tid if (tid and tid not in ("all", "__all__")) else None
        # Unscoped admin: every spoke, no per-row filtering.
        if admin and sel is None:
            spokes = all_spokes
            ded_visible = set(all_spokes)   # every spoke fully visible
            visible_keys = None             # None == no per-row filtering
        # Otherwise only the visible ports and the spokes dedicated to a visible tenant.
        else:
            vis = await _list_visible_console_ports(request)
            visible_keys = {(p.get("spoke_id"), p.get("port_id"))
                            for p in (vis.get("ports") or [])}
            # A spoke DEDICATED to a tenant the caller can see: all its diagnostics
            # belong to that tenant, so include even non-enumerated failing ports.
            ded_visible = {
                sid for sid in all_spokes
                if (lambda st: st and not access.tenant_is_shared(st)
                    and access.spoke_visible_to_session(sess, st)
                    and (sel is None or access.same_tenant(st, sel)))(hub.state.get_spoke_tenant(sid) or "")
            }
            contributing = {k[0] for k in visible_keys}
            spokes = [s for s in all_spokes if s in ded_visible or s in contributing]
        # Re-seed operator credentials into any spoke that (re)connected since the
        # last seed — the console spoke holds them in memory only, so a restart
        # (manual or self-update) wipes them and auto-identify falls back to the
        # factory-default set alone ("auth rejected" for devices whose real creds
        # were saved). Diagnostics is the page an operator opens FIRST when login
        # is failing, so seeding here (like the ports list does) guarantees the
        # fresh process regains its creds instead of the operator having to open
        # the ports tab to trigger it. See _forget_console_creds_seed / #275.
        await _console_seed_credentials(hub, spokes)
        # Ask each spoke for its diagnostics (a failure is recorded per spoke).
        rows, errors, summaries = [], {}, {}
        # All spokes at once, so one slow console doesn't add its 15s to the rest.
        replies = await asyncio.gather(
            *(hub.request_response(sid, "CONSOLE_DIAGNOSTICS", {}, timeout=15.0) for sid in spokes),
            return_exceptions=True)
        for sid, r in zip(spokes, replies):
            agent_name = hub.state.get_module_name(sid)
            stenant = hub.state.get_spoke_tenant(sid) or ""
            if isinstance(r, BaseException):  # one dead console shouldn't blank the rest
                errors[sid] = str(r)
                continue
            # Keep the spoke's summary, then tag and keep each visible row.
            payload = _console_unwrap(r)
            summ = payload.get("summary")
            if summ:
                summaries[sid] = {**summ, "agent_name": agent_name}
            for d in (payload.get("diagnostics") or []):
                if not admin and sid not in ded_visible \
                        and (sid, d.get("port_id")) not in visible_keys:
                    continue  # a shared-spoke port not scoped to this tenant
                d["spoke_id"] = sid
                d["agent_name"] = agent_name
                d["tenant_id"] = d.get("tenant_id") or stenant  # per-port override else agent binding
                rows.append(d)
        # Worst first: currently failing, then most failures/disconnects.
        rows.sort(key=lambda d: (d.get("currently_failing", False),
                                 d.get("open_failures", 0) + d.get("disconnects", 0)), reverse=True)
        # Hub-side credential/seed debug — visible even when a console agent's own
        # summary isn't rendering. Answers the two questions that explain the vast
        # majority of "auth rejected / can't log in" reports without touching the
        # agent: (1) are operator credentials actually SAVED on the hub, and where
        # from; (2) has the hub pushed them to each connected agent (seed marker),
        # or is the agent still on factory-defaults only. Plus the hub's own code
        # version, so a stale hub (the seed/self-update fixes live here, not on the
        # agent) is obvious at a glance. Credentials are reported as COUNTS only —
        # never values.
        seeded = getattr(hub, "_console_creds_seeded", None) or set()
        # Console credential inventory available to the CALLER — a hub-level fact
        # independent of which console spokes are currently connected: the
        # Credential-Vault ``console``- or ``login``-typed secrets (see
        # ``_CONSOLE_CRED_TYPES``) in the buckets the caller can reach (a tenant
        # admin → its own tenants + the admin slot; a Global Admin → every
        # bucket), plus the legacy hub-state / keyvault-ref list. Mirrors what
        # _console_seed_credentials pushes, so the banner never falsely warns
        # "0 saved / factory defaults only" when the creds live in the vault.
        # Counts only — never values.
        # Collect the deduped logins the caller can reach, and whether any came from the vault.
        saved_creds, _seen_c, vault_present = [], set(), False
        try:
            import cred_vault as _cv
            # Unscoped admin: every bucket.
            if admin and sel is None:
                _recs = await _cv.automation_list_by_type(hub, _CONSOLE_CRED_TYPES, None)
            elif admin:
                # Scoped to the picked tenant: its bucket + the shared admin slot.
                _buckets = list(dict.fromkeys([_cv.ADMIN_BUCKET, sel]))
                _recs = await _cv.automation_list_by_type(hub, _CONSOLE_CRED_TYPES, _buckets)
            # Non-admin: the admin slot plus the caller's own tenants.
            else:
                _reach = list((sess or {}).get("user", {}).get("tenants") or [])
                _buckets = list(dict.fromkeys([_cv.ADMIN_BUCKET] + _reach))
                _recs = await _cv.automation_list_by_type(hub, _CONSOLE_CRED_TYPES, _buckets)
            # Add each secret's logins (deduped).
            for _rec in _recs:
                _cc = _console_creds_from_cred_vault(_rec.get("value"))
                if _cc:
                    vault_present = True
                for c in _cc:
                    k = (c.get("username"), c.get("password"))
                    if k not in _seen_c:
                        _seen_c.add(k)
                        saved_creds.append(c)
            # Legacy admin-slot named list secret (backward-compat).
            try:
                for c in _console_creds_from_cred_vault(
                        await _cv.automation_get(hub, _cv.ADMIN_BUCKET, _CONSOLE_VAULT_SECRET)):
                    k = (c.get("username"), c.get("password"))
                    if k not in _seen_c:
                        _seen_c.add(k)
                        saved_creds.append(c)
                        vault_present = True
            except Exception:  # noqa: BLE001 — absent / unreadable
                pass
        except Exception:  # noqa: BLE001 — vault not configured / unavailable
            pass
        # Legacy hub-state / keyvault-ref list (backward-compat).
        try:
            _legacy = _console_load_credentials(hub)
        except Exception:  # noqa: BLE001 - debug must never blank the report
            _legacy = []
        # Add the legacy logins too (deduped).
        legacy_present = bool(_legacy)
        for c in _legacy:
            k = (c.get("username"), c.get("password"))
            if k not in _seen_c:
                _seen_c.add(k)
                saved_creds.append(c)
        # Say where the logins came from.
        if vault_present:
            cred_source = "credential vault" + (" + legacy" if legacy_present else "")
        elif _console_creds_keyvault_backed(hub):
            cred_source = "keyvault:" + _console_credentials_ref(hub)
        else:
            cred_source = "none"
        # Debug block: login count/source, hub version, and per-spoke seed/response state.
        debug = {
            "hub_credentials_saved": len(saved_creds),
            "hub_credentials_source": cred_source,
            "hub_version": (hub._hub_version_str() if hasattr(hub, "_hub_version_str") else "unknown"),
            "hub_head": await _console_hub_git_head(),
            "spokes": {
                sid: {
                    "seeded": (sid in seeded),          # did the hub push creds to it
                    "responded": (sid not in errors),   # did it answer CONSOLE_DIAGNOSTICS
                    "summary_reported": (sid in summaries),
                }
                for sid in spokes
            },
        }
        # Return the report.
        return {"diagnostics": rows, "errors": errors, "consoles": spokes,
                "summaries": summaries, "debug": debug}

    # Clear the collected diagnostics on every console spoke.
    @app.post("/api/console/diagnostics/purge")
    async def console_diagnostics_purge(request: Request):
        """Purge ALL collected serial-health / identify telemetry across every
        Console spoke (failure/disconnect counts, identify attempts, transcript
        tails). Live 'currently failing' state re-derives on the next probe cycle.
        Admin-gated, like the diagnostics report itself."""
        # Admins only.
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin only")
        hub = app.state.hub
        spokes = hub.get_all_spokes_by_type("console") or []
        # Ask each spoke to purge; count what was purged and record failures.
        purged, errors = 0, {}
        for sid in spokes:
            try:
                r = await hub.request_response(sid, "CONSOLE_DIAGNOSTICS_PURGE", {}, timeout=15.0)
                purged += int(_console_unwrap(r).get("purged") or 0)
            except Exception as e:  # noqa: BLE001 - one dead console shouldn't block the rest
                errors[sid] = str(e)
        return {"purged": purged, "errors": errors, "consoles": spokes}

    # List the console auto-login credentials (passwords masked).
    @app.get("/api/console/credentials")
    async def console_get_credentials(request: Request):
        """Return the auto-identify credential list with passwords MASKED
        (usernames + has_password only). Admin-gated by the /api/console/* rule +
        this explicit role check (credentials are privileged).

        Creating credentials here is DISABLED: console logins are managed in the
        Credential Vault (Global Admin slot → ``console-auto-credentials``) and
        pulled unattended by the seed loop. ``creation_disabled`` tells the WebUI
        to show the read-only, vault-managed view (no password entry).

        A **tenant Admin** gets a READ-ONLY, tenant-scoped view: the credentials
        that will actually be pushed to THIS tenant's console spokes (the tenant's
        own vault bucket + the shared global ``__admin__`` slot). They never see
        or manage the global LOCAL legacy passwords — deletion (the POST) stays
        Global-Admin-only; a tenant admin manages its own console logins in the
        Credential Vault (their tenant bucket)."""
        # Global admins and tenant admins only.
        sess = _session_user(request)
        is_global = _is_admin(sess)
        is_ta = (not is_global) and _is_tenant_admin(sess)
        if not is_global and not is_ta:
            raise HTTPException(status_code=403, detail="admin only")
        hub = app.state.hub
        # Resolve the tenant this view is scoped to. A tenant admin is always
        # locked to (one of) their own tenants. A Global Admin follows the WebUI
        # tenant picker: a specific tenant selected there arrives as ?tenant=<id>
        # and scopes the view to THAT tenant's console logins — because those
        # logins live in the per-tenant vault bucket, not the ``__admin__`` slot,
        # so an admin browsing "tenant LRB" must read LRB's bucket. The "all
        # tenants" pick (or none) falls through to the fleet-wide inventory below.
        req_tenant = (request.query_params.get("tenant") or "").strip()
        if is_ta:
            scoped_tenant = _effective_tenant(request, req_tenant or None)
            if not scoped_tenant:
                raise HTTPException(status_code=403,
                                    detail="no tenant scope — select one of your tenants")
        else:
            scoped_tenant = (req_tenant
                             if req_tenant not in ("", "all", "__all__") else None)
        # A specific tenant: show its own logins plus a count of the shared ones.
        if scoped_tenant:
            tenant = scoped_tenant
            import credential_rotation
            current_source = credential_rotation.console_uses_current(hub, tenant)
            # Show ONLY the tenant's own vault-bucket logins (the ones actually
            # managed for THIS tenant). The inherited global ``__admin__`` logins
            # are also pushed to this tenant's console spokes, but a tenant admin
            # may not enumerate that privileged bucket — surface them as an
            # aggregate count only (no usernames), matching the vault's reach
            # model (tenant-admin → own bucket; __admin__ is Global-Admin-only).
            import asyncio
            credential_error = ""
            try:
                own, combined = await asyncio.gather(
                    _console_creds_in_bucket(hub, tenant),
                    _console_creds_for_tenant(hub, tenant),
                )
            except HTTPException as error:
                # Metadata remains editable, but no old credential is substituted.
                credential_error = error.detail
                own, combined = [], []
            own_keys = {(c.get("username", ""), c.get("password", "")) for c in own}
            # ``combined`` is everything actually pushed to this tenant's console
            # spokes (its own bucket + __admin__ + the legacy list secret,
            # already deduped) — subtracting ``own`` leaves just the shared/global
            # count, including the legacy secret that ``_console_creds_in_bucket``
            # deliberately does not read.
            shared_global_count = sum(
                1 for c in combined
                if (c.get("username", ""), c.get("password", "")) not in own_keys)
            # Return the tenant-scoped (editable) view.
            return {"credentials": [{"username": c.get("username", ""),
                                     "has_password": bool(c.get("password"))} for c in own],
                    "source": "current_password" if current_source else "cred_vault",
                    "read_only": current_source, "creation_disabled": current_source,
                    "can_manage": True, "bucket_has_psk": _cv_bucket_has_psk(hub, tenant),
                    "vault_enabled": _vault_enabled(hub),
                    "local_passwords_present": False, "migrate_warning": "",
                    "credential_error": credential_error,
                    "local_credentials": [], "tenant": tenant,
                    "shared_global_count": shared_global_count,
                    "vault_bucket": tenant, "vault_secret": _CONSOLE_VAULT_SECRET}
        # Global Admin, no specific tenant selected: the fleet-wide inventory of
        # every tenant's console logins (all buckets), not just ``__admin__``.
        # Every bucket; fall back to the Key Vault reference list if empty.
        creds = await _console_creds_all_buckets(hub)
        if not creds:
            creds = _console_load_credentials(hub)
        # Note whether logins live in the vault and whether the vault is usable.
        vault_backed = await _console_vault_secret_present(hub)
        vault_on = _vault_enabled(hub)
        # The retired hub-local password blob is dropped on sight (see
        # _console_purge_legacy_credentials) — there is no second, module-private
        # console password store any more, so these stay constant. The keys are
        # kept because the WebUI still reads them; it renders the legacy section
        # only when `local_credentials` is non-empty, so it simply disappears.
        await _console_purge_legacy_credentials(hub)
        # Console logins are edited in the Credential Library
        # (POST /api/console/credentials/set), never here.
        # Return the read-only, fleet-wide view (usernames only).
        kv_backed = _console_creds_keyvault_backed(hub)
        return {"credentials": [{"username": c.get("username", ""),
                                 "has_password": bool(c.get("password"))} for c in creds],
                "source": ("cred_vault" if vault_backed
                           else "keyvault" if kv_backed else "hub"),
                "read_only": True, "creation_disabled": True,
                "vault_enabled": vault_on, "local_passwords_present": False,
                "migrate_warning": "",
                "local_credentials": [],
                "vault_bucket": _cv_admin_bucket(), "vault_secret": _CONSOLE_VAULT_SECRET}

    # Retired: always 409 (admins only).
    @app.post("/api/console/credentials")
    async def console_post_credentials(request: Request):
        """Retired. Admin only.

        This endpoint used to manage a second, module-private console password
        store on the hub (the Fernet blob ``console_credentials_enc``): full
        create/update/delete when no Credential Vault was configured, and
        delete-only once one was. That store is gone — console logins live in
        the Credential Vault on every deployment, so there is nothing here left
        to write. Always 409 with a pointer to the supported endpoint rather
        than accepting a write the hub would silently drop."""
        # Admins only; drop the legacy blob if it can be, then refuse.
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin only")
        await _console_purge_legacy_credentials(app.state.hub)
        raise HTTPException(status_code=409, detail=(
            "The hub no longer stores console passwords locally. Manage console "
            "auto-identify logins in the Credential Library (they are read from "
            "the Credential Vault); this endpoint is retired."))

    # Copy the legacy credential list into the Credential Vault.
    @app.post("/api/console/credentials/to-vault")
    async def console_creds_to_vault(request: Request):
        """Migrate the current auto-identify credential list into the Credential
        Vault (Global Admin slot ``__admin__``, automation-readable) so it's
        managed alongside every other secret and pulled unattended by the seed
        loop. Requires the admin-slot pass-phrase. Admin only.

        Source is the Key Vault *reference* list
        (:func:`_console_load_credentials`) when configured, falling back to
        the retired hub-local blob (``console_credentials_enc``) when that's
        empty — this is the only path that can migrate an install still
        holding creds solely in that blob, which is exactly the population
        :func:`_console_purge_legacy_credentials` refuses to purge until a
        migration happens; without this fallback that guard's own advice
        ("run this endpoint first") was unusable for those installs."""
        # Admins only.
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin only")
        hub = app.state.hub
        # Read the JSON body (defaulting to {}) for the admin-slot pass-phrase.
        try:
            body = await request.json()
        except Exception:
            body = {}
        psk = str((body or {}).get("psk") or "")
        # Take the Key Vault reference list, else the legacy blob; nothing to copy is a 400.
        creds = _console_load_credentials(hub) or _console_load_legacy_blob_credentials(hub)
        if not creds:
            raise HTTPException(status_code=400, detail="no console credentials to migrate")
        # Write the list as one console secret in the admin slot; a vault error is a 400.
        import cred_vault as _cv
        try:
            await _cv.put_secret(hub, _cv.ADMIN_BUCKET, _CONSOLE_VAULT_SECRET,
                                 {"credentials": creds}, mode="hub", sec_type="console",
                                 description="Console auto-identify login list",
                                 psk=psk, actor=(sess.get("user", {}) or {}).get("username", "?"))
        except _cv.CredVaultError as e:
            raise HTTPException(status_code=400, detail=str(e))
        # Log it and return what was written.
        logger.info("console: %d credential(s) migrated into the Credential Vault by %s",
                    len(creds), (sess.get("user", {}) or {}).get("username", "?"))
        return {"status": "ok", "count": len(creds), "bucket": _cv.ADMIN_BUCKET,
                "name": _CONSOLE_VAULT_SECRET}

    # Set the console login list for one vault bucket.
    @app.post("/api/console/credentials/set")
    async def console_set_credentials(request: Request):
        """Set the console auto-identify (device scan) login list for a bucket the
        caller manages, stored in the Credential Vault as a single
        automation-readable (``hub``-mode) ``console``-typed secret
        (``console-auto-credentials``) that the seed loop pushes to that tenant's
        console spokes unattended.

        A **tenant admin** may set ONLY their own tenant bucket — the credentials
        used to scan THIS tenant's console devices — never another tenant's and
        never the shared ``__admin__`` slot. A **Global Admin** sets ``__admin__``
        by default (or a named ``tenant`` bucket). Writing requires the bucket
        pass-phrase only when the bucket has one (``psk``). Passwords are never
        displayed back, so an entry submitted with a BLANK password keeps that
        username's currently-stored password; an empty list clears the bucket's
        console logins. Scoped re-seed pushes the change to the affected console
        spokes immediately."""
        # Global admins and tenant admins only.
        sess = _session_user(request)
        is_global = _is_admin(sess)
        is_ta = (not is_global) and _is_tenant_admin(sess)
        if not is_global and not is_ta:
            raise HTTPException(status_code=403, detail="admin only")
        hub = app.state.hub
        # Read the JSON body (defaulting to {}).
        try:
            body = await request.json()
        except Exception:
            body = {}
        import cred_vault as _cv
        # Pick the bucket: a tenant admin's own tenant, else the posted tenant or the admin slot.
        if is_ta:
            # A tenant admin is locked to their own tenant bucket — never the
            # privileged __admin__ slot, never a sibling tenant.
            bucket = _effective_tenant(request, (body or {}).get("tenant"))
            if not bucket:
                raise HTTPException(status_code=403,
                                    detail="no tenant scope — select one of your tenants")
        else:
            bucket = str((body or {}).get("tenant") or "").strip() or _cv.ADMIN_BUCKET
        psk = str((body or {}).get("psk") or "")
        # Merge blank passwords with the currently-stored login (a kept row
        # submits an empty password because secrets are never echoed back).
        # Build the new list: one row per username, blank passwords keep the stored one.
        existing = await _console_creds_in_bucket(hub, bucket, named_only=True)
        existing_pw = {c.get("username", ""): c.get("password", "") for c in existing}
        creds, seen = [], set()
        for c in ((body or {}).get("credentials") or []):
            if not isinstance(c, dict):
                continue
            u = str(c.get("username", "")).strip()
            if not u or u in seen:
                continue
            seen.add(u)
            p = c.get("password", "")
            if p == "" and u in existing_pw:
                p = existing_pw[u]
            creds.append({"username": u, "password": str(p)})
        # Save the list, or delete the secret when the list is empty; a vault error is a 400.
        actor = (sess.get("user", {}) or {}).get("username", "?")
        try:
            if creds:
                await _cv.put_secret(
                    hub, bucket, _CONSOLE_VAULT_SECRET, {"credentials": creds},
                    mode="hub", sec_type="console",
                    description="Console auto-identify (device scan) login list",
                    psk=psk, actor=actor)
            else:
                # Empty list → remove the bucket's console login secret entirely.
                try:
                    await _cv.delete_secret(hub, bucket, _CONSOLE_VAULT_SECRET,
                                            psk=psk, actor=actor)
                except _cv.CredVaultError:
                    pass  # absent → nothing to clear
        except _cv.CredVaultError as e:
            raise HTTPException(status_code=400, detail=str(e))
        # Re-seed console spokes so the change lands immediately. A tenant bucket
        # only re-seeds that tenant's console spokes; __admin__ re-seeds all
        # (its logins are shared across every tenant's console spoke).
        # Forget who's been seeded; push the new logins to each affected spoke (best effort).
        hub._console_creds_seeded = set()
        for sid in (hub.get_all_spokes_by_type("console") or []):
            try:
                stenant = hub.state.get_spoke_tenant(sid) or ""
            except Exception:  # noqa: BLE001
                stenant = ""
            if bucket != _cv.ADMIN_BUCKET and stenant != bucket:
                continue
            try:
                resolved = await _console_load_credentials_resolved(hub, stenant)
                await hub.send_to_spoke_command(sid, "CONSOLE_SET_CREDENTIALS",
                                                {"credentials": resolved})
                _console_mark_seeded(hub, sid)
            except Exception:  # noqa: BLE001
                pass
        # Log it and return the summary.
        logger.info("console: %d scan credential(s) set in vault bucket %s by %s",
                    len(creds), bucket, actor)
        return {"status": "ok", "count": len(creds), "bucket": bucket,
                "name": _CONSOLE_VAULT_SECRET}

    # List the vault secrets the console sweep can use, with their include flag.
    @app.get("/api/console/credentials/candidates")
    async def console_credentials_candidates(request: Request):
        """List every automation-readable ``console``/``login`` vault secret in
        the caller's tenant bucket (Global Admin: ``?tenant=`` or ``__admin__``
        by default), each flagged whether it's currently included in the
        console auto-identify sweep. Powers a per-secret include/exclude picker
        in the Credential Library — without this, the sweep blindly tries every
        such secret in the bucket (still the default when nothing is
        deselected here). Usernames only; passwords are never returned."""
        # Global admins and tenant admins only.
        sess = _session_user(request)
        is_global = _is_admin(sess)
        is_ta = (not is_global) and _is_tenant_admin(sess)
        if not is_global and not is_ta:
            raise HTTPException(status_code=403, detail="admin only")
        hub = app.state.hub
        import cred_vault as _cv
        # Pick the bucket: a tenant admin's own tenant, else ?tenant or the admin slot.
        req_tenant = (request.query_params.get("tenant") or "").strip()
        if is_ta:
            bucket = _effective_tenant(request, req_tenant or None)
            if not bucket:
                raise HTTPException(status_code=403,
                                    detail="no tenant scope — select one of your tenants")
        else:
            bucket = req_tenant or _cv.ADMIN_BUCKET
        # Read the bucket's candidates and its current selection.
        selection = _console_get_selection(hub, bucket)
        import credential_rotation
        current = {"selected": credential_rotation.console_uses_current(hub, bucket),
                   "available": False, "reason": "Select a current tenant password in Credential Vault"}
        if credential_rotation._current_password(hub, bucket):
            try:
                await _console_current_credentials(hub, bucket)
                current.update(available=True, reason="")
            except HTTPException as error:
                current["reason"] = error.detail
        candidate_error = ""
        try:
            recs = await _cv.automation_list_by_type(hub, _CONSOLE_CRED_TYPES, [bucket])
        except Exception as error:  # noqa: BLE001 -- keep independent current-source metadata usable
            logger.warning("console: named credential candidates unavailable (%s)", type(error).__name__)
            recs = []
            candidate_error = "Named Console credential candidates are unavailable"
        candidates = []
        # Report each secret's name, first username and whether it is selected.
        for r in recs:
            v = r.get("value") or {}
            items = v.get("credentials") if isinstance(v.get("credentials"), list) else None
            username = v.get("username") or (items[0].get("username") if items else "") or ""
            candidates.append({"name": r.get("name"), "username": username,
                               "selected": True if selection is None else (r.get("name") in selection)})
        return {"bucket": bucket, "candidates": candidates, "selection_active": selection is not None,
                "current_password": current, "candidate_error": candidate_error,
                "status": "partial" if candidate_error else "ok"}

    async def _console_commit_selection(hub, bucket, body):
        """Validate then save one source under the tenant's existing rotation lock."""
        import cred_vault as _cv
        import credential_rotation
        # Current Password is an explicit alternative to the old named-account sweep.
        source = body.get("source", "named")
        if source not in ("named", "current_password"):
            raise HTTPException(400, "Invalid Console credential source")
        if "source" in body and set(body) - {"source", "tenant", "selected"}:
            raise HTTPException(400, "Invalid Console source fields")
        if source == "current_password":
            if body.get("selected") not in (None, []):
                raise HTTPException(400, "Current Password cannot include named credentials")
            await _console_current_credentials(hub, bucket)
            config = hub.state.system_state.setdefault("global_config", {})
            sources = config.setdefault("console_credential_sources", {})
            sources.pop(credential_rotation.console_current_tenant(hub, bucket) or bucket, None)
            sources[bucket] = source
            hub.state._mark_dirty()
            refresh = await credential_rotation.refresh_current_bindings(hub, bucket)
            return {"status": "ok", "bucket": bucket, "source": source,
                    "selection_active": True, "module_refresh": refresh}
        # Switching back to named mode is deliberate, not an unavailable-current fallback.
        sources = hub.state.system_state.get("global_config", {}).get("console_credential_sources", {})
        current_key = credential_rotation.console_current_tenant(hub, bucket) or bucket
        was_current = credential_rotation.console_uses_current(hub, bucket)
        if "source" in body and "selected" not in body:
            selection_active = _console_get_selection(hub, bucket) is not None
            result = {"status": "ok", "bucket": bucket, "selection_active": selection_active}
            if was_current:
                sources.pop(current_key, None)
                hub.state._mark_dirty()
                result["module_refresh"] = await _console_refresh_current_credentials(bucket)
            return result
        # No selection clears it back to "use everything".
        selected = body.get("selected", None)
        if selected is None:
            sources.pop(current_key, None)
            _console_set_selection(hub, bucket, [])
            if was_current:
                refresh = await _console_refresh_current_credentials(bucket)
                return {"status": "ok", "bucket": bucket, "selection_active": False,
                        "module_refresh": refresh}
            hub._console_creds_seeded = set()
            return {"status": "ok", "bucket": bucket, "selection_active": False}
        # Keep only names that are real candidates; a list with none valid is a 400.
        if not isinstance(selected, list):
            raise HTTPException(status_code=400, detail="selected must be a list of secret names")
        recs = await _cv.automation_list_by_type(hub, _CONSOLE_CRED_TYPES, [bucket])
        valid_names = {r.get("name") for r in recs}
        names = [str(n) for n in selected if str(n) in valid_names]
        if selected and not names:
            raise HTTPException(status_code=400,
                                detail="none of the selected names are valid console/login "
                                       "secrets in this bucket")
        sources.pop(current_key, None)
        _console_set_selection(hub, bucket, names)
        if was_current:
            refresh = await _console_refresh_current_credentials(bucket)
            return {"status": "ok", "bucket": bucket, "selected": names,
                    "selection_active": True, "module_refresh": refresh}
        # Re-seed this bucket's console spokes so the narrowed/widened selection
        # takes effect immediately (same pattern as /api/console/credentials/set).
        # Forget who's been seeded; push the new logins to each affected spoke (best effort).
        hub._console_creds_seeded = set()
        for sid in (hub.get_all_spokes_by_type("console") or []):
            try:
                stenant = hub.state.get_spoke_tenant(sid) or ""
            except Exception:  # noqa: BLE001
                stenant = ""
            if bucket != _cv.ADMIN_BUCKET and stenant != bucket:
                continue
            try:
                resolved = await _console_load_credentials_resolved(hub, stenant)
                await hub.send_to_spoke_command(sid, "CONSOLE_SET_CREDENTIALS",
                                                {"credentials": resolved})
                _console_mark_seeded(hub, sid)
            except Exception:  # noqa: BLE001
                pass
        return {"status": "ok", "bucket": bucket, "selected": names, "selection_active": True}

    # Save which vault secrets the console sweep may use.
    @app.post("/api/console/credentials/selection")
    async def console_set_credentials_selection(request: Request):
        """Save a named selection or explicit Current Password source for an authorized bucket."""
        sess = _session_user(request)
        is_global = _is_admin(sess)
        is_ta = (not is_global) and _is_tenant_admin(sess)
        if not is_global and not is_ta:
            raise HTTPException(status_code=403, detail="admin only")
        # Validate the request and authorize its bucket before taking the rotation lock.
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(400, "Invalid credential selection JSON") from None
        if not isinstance(body, dict):
            raise HTTPException(400, "Credential selection must be an object")
        import cred_vault as _cv
        import credential_rotation
        if is_ta:
            bucket = _effective_tenant(request, body.get("tenant"))
            if not bucket:
                raise HTTPException(403, "no tenant scope — select one of your tenants")
        else:
            bucket = str(body.get("tenant") or "").strip() or _cv.ADMIN_BUCKET
        async with credential_rotation._lock(app.state.hub, bucket):
            return await _console_commit_selection(app.state.hub, bucket, body)

    # Open a serial console session on a port.
    @app.post("/api/console/open")
    async def console_open(request: Request):
        """Mint a console session + ws_token and open the serial handle on the
        Console spoke (request/response). The reader then pushes CONSOLE_DATA_UP,
        which the browser drains via /ws/console-serial/{session_id}."""
        sess = _session_user(request)
        hub = app.state.hub
        # Read the JSON body (defaulting to {}); get the spoke, port and mode (default "rw").
        try:
            body = await request.json()
        except Exception:
            body = {}
        sid = _console_spoke_or_none(hub, body)
        port_id = str((body or {}).get("port_id", "")).strip()
        mode = str((body or {}).get("mode", "rw")).lower()
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        if not port_id:
            raise HTTPException(status_code=400, detail="port_id is required")
        # Use the same fail-closed tenant check as other per-port operations.
        revision = await _assert_port_tenant(request, sid, port_id)
        # Create the session id and tokens, and register the session on the hub.
        session_id = str(uuid.uuid4())
        ws_token = secrets.token_urlsafe(32)
        relay_token = secrets.token_urlsafe(32)   # edge-proxy relay leg (Phase 2)
        tenant_id = (sess or {}).get("tenant_id") or ""
        hub.register_console_session(session_id, {
            "spoke_id": sid, "tenant_id": tenant_id, "ws_token": ws_token,
            "relay_token": relay_token, "port_id": port_id, "owner_revision": revision,
        })
        # Ask the spoke to open the port; on failure drop the session and return a 502.
        try:
            r = await hub.request_response(sid, "CONSOLE_OPEN", {
                "session_id": session_id, "port_id": port_id, "mode": mode,
                "relay_token": relay_token, "expected_owner_revision": revision,
            }, timeout=15.0)
        except Exception as e:
            hub.unregister_console_session(session_id)
            raise HTTPException(status_code=502, detail=f"failed to open console: {e}")
        # The spoke must report success, otherwise drop the session and return a 502.
        data = _console_unwrap(r)
        if data.get("status") not in ("SUCCESS", "OK"):
            hub.unregister_console_session(session_id)
            raise HTTPException(status_code=502,
                                detail=data.get("message") or "console spoke refused CONSOLE_OPEN")
        # Return the session, its token, the port settings and the relay details.
        return {"session_id": session_id, "ws_token": ws_token,
                "settings": data.get("settings", {}), "read_only": bool(data.get("read_only")),
                "writer": data.get("writer"), "expires_in": 60,
                # Phase 2 edge-proxy relay descriptor (serial: no agent — the console
                # spoke writes DOWN frames to /dev/tty* itself via its down_handler).
                # A proxy relay only works when the console role runs its listener
                # (LM_CONSOLE_RELAY_LISTENER=1); otherwise the proxy falls back to
                # the hub relay.
                # ``tenant_id`` is the TARGET console spoke's owning tenant. A
                # tenant-local edge proxy shortcuts only when this matches its own
                # assigned (non-shared) tenant; otherwise it relays via the hub.
                "relay": {"session_id": session_id, "relay_token": relay_token,
                          "spoke_id": sid, "kind": "serial",
                          "tenant_id": hub.state.get_spoke_tenant(sid) or ""}}

    # Take over write access on an open console session.
    @app.post("/api/console/{session_id}/takeover")
    async def console_takeover(session_id: str, request: Request):
        """Forcibly become the writer for an already-open, read-only serial
        console session, evicting whoever currently holds it. Requires
        edit-tier access — a stronger action than opening a plain ``rw``
        session, which /api/console/open does not itself gate."""
        # Must be logged in, the session must exist, and the caller needs edit access.
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        hub = app.state.hub
        csess = hub.get_console_session(session_id)
        if not csess:
            raise HTTPException(status_code=404, detail="console session not found or expired")
        if not access.has_edit_access(sess):  # covers admin/tenant-admin too
            raise HTTPException(status_code=403, detail="write access required to take over a console")
        # The session must be bound to a port the caller may act on.
        spoke_id = csess.get("spoke_id")
        port_id = csess.get("port_id")
        if not spoke_id or not port_id:
            raise HTTPException(status_code=400, detail="console session has no port bound")
        revision = await _assert_port_tenant(request, spoke_id, port_id)
        if csess.get("owner_revision") != revision:
            raise HTTPException(status_code=409, detail="Console port ownership changed")
        # Ask the spoke to hand over the write lock; a failure is a 502.
        try:
            r = await hub.request_response(spoke_id, "CONSOLE_TAKEOVER",
                                           {"session_id": session_id, "port_id": port_id,
                                            "expected_owner_revision": revision}, timeout=15.0)
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"takeover failed: {e}")
        # The spoke must report success; return who held it before.
        data = _console_unwrap(r)
        if data.get("status") not in ("SUCCESS", "OK"):
            raise HTTPException(status_code=502,
                                detail=data.get("message") or "console spoke refused takeover")
        return {"status": "ok", "session_id": session_id,
                "previous_writer": data.get("previous_writer")}

    # Read a device's running config through its console port.
    @app.post("/api/console/config/get")
    async def console_config_get(request: Request):
        """Read/back up a port's running-config. Gated by console_write (middleware)."""
        hub = app.state.hub
        # Read the JSON body (defaulting to {}).
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Find the console spoke and check the caller may act on this port.
        sid = _console_spoke_or_none(hub, body)
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        revision = await _assert_port_tenant(request, sid, (body or {}).get("port_id"))
        # Make sure the spoke has its logins, then fetch the config (up to 90s).
        await _console_seed_credentials(hub, [sid])
        r = await hub.request_response(sid, "CONSOLE_GET_CONFIG",
                                       {"port_id": (body or {}).get("port_id"),
                                        "expected_owner_revision": revision}, timeout=90.0)
        return _console_unwrap(r)

    # Push config to a device through its console port.
    @app.post("/api/console/config/push")
    async def console_config_push(request: Request):
        """Transactional config push (verify → save-on-pass → rollback-on-fail).
        No post-request approval. Gated by console_write (middleware)."""
        hub = app.state.hub
        # Read the JSON body (defaulting to {}).
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Need a console spoke and some config, and the caller must be allowed on this port.
        sid = _console_spoke_or_none(hub, body)
        if not sid:
            raise HTTPException(status_code=503, detail="No spoke connected")
        if not str((body or {}).get("config", "")).strip():
            raise HTTPException(status_code=400, detail="config is required")
        revision = await _assert_port_tenant(request, sid, (body or {}).get("port_id"))
        # Make sure the spoke has its logins, then push (save by default; up to 180s).
        await _console_seed_credentials(hub, [sid])
        r = await hub.request_response(sid, "CONSOLE_PUSH_CONFIG", {
            "port_id": body.get("port_id"), "config": body.get("config"),
            "save": bool(body.get("save", True)),
            "rollback": body.get("rollback") or "negate",
            "expected_owner_revision": revision,
        }, timeout=180.0)
        return _console_unwrap(r)

    # Browser websocket for a serial console session.
    @app.websocket("/ws/console-serial/{session_id}")
    async def console_serial_ws(websocket: WebSocket, session_id: str):
        """Browser↔serial byte relay for the Console role. Gated by the one-shot
        ws_token from POST /api/console/open. browser keystrokes → CONSOLE_DATA
        (fire-and-forget); queued device output → browser bytes, with
        ready/error/disconnect control tuples (ready must CONTINUE, not return —
        the VNC relay bug). On exit: CONSOLE_CLOSE down + unregister."""
        # Look up the console session; a missing session or wrong token is closed with 4401.
        token = websocket.query_params.get("token") or ""
        hub = app.state.hub
        sess = hub.get_console_session(session_id)
        if not sess or sess.get("ws_token") != token:
            await websocket.accept()
            await websocket.close(code=4401, reason="invalid or expired console session")
            return
        # Mark the session connected, accept the browser and start the two relay directions.
        spoke_id = sess["spoke_id"]
        queue = sess["queue"]
        sess["connected"] = True  # long-lived interactive session; TTL no longer applies
        await websocket.accept()
        relay_tasks: list = []
        try:
            async def browser_to_spoke():
                """Forward browser keystrokes to the serial port."""
                while True:
                    # Read the next frame; stop on disconnect and turn text frames into bytes.
                    msg = await websocket.receive()
                    if msg.get("type") == "websocket.disconnect":
                        raise WebSocketDisconnect(code=msg.get("code", 1000))
                    raw = msg.get("bytes")
                    if raw is None:
                        text = msg.get("text")
                        if not text:
                            continue
                        raw = text.encode()
                    # Send the bytes to the agent (base64-encoded).
                    await hub.send_to_spoke_command(spoke_id, "CONSOLE_DATA", {
                        "session_id": session_id,
                        "data": base64.b64encode(raw).decode(),
                    })

            async def spoke_to_browser():
                """Forward device output to the browser, sending pings while idle."""
                while True:
                    # Idle keepalive: if no device output arrives for the ping
                    # interval, send a control "ping" frame to the browser. A
                    # visible frame every ~20s resets the idle timers on every
                    # hop of the tunnel (browser↔proxy↔hub, plus any LB/nginx in
                    # front) so a quiet serial session is not silently dropped —
                    # and it feeds the browser's liveness watchdog so a
                    # live-but-quiet console is told apart from a dead tunnel.
                    # Sent from THIS coroutine (the sole writer) so it can't race
                    # the byte/downgraded sends below. A failed send means the
                    # browser leg is gone → let the exception unwind to cleanup.
                    try:
                        item = await asyncio.wait_for(queue.get(), timeout=_CONSOLE_WS_PING_SECS)
                    except asyncio.TimeoutError:
                        await websocket.send_text(json.dumps({"type": "ping"}))
                        continue
                    # Raw bytes go straight to the browser; tuples are control messages.
                    if isinstance(item, (bytes, bytearray)):
                        await websocket.send_bytes(bytes(item))
                    elif isinstance(item, tuple) and item:
                        kind = item[0]
                        # Error/disconnect close the browser socket.
                        if kind == "error":
                            await websocket.close(code=1011, reason=str(item[1]))
                            return
                        if kind == "disconnect":
                            await websocket.close(code=1000, reason="console closed")
                            return
                        if kind == "downgraded":
                            # Another session forced a write-lock takeover on
                            # this port — flip the browser's terminal to
                            # read-only without closing the connection.
                            try:
                                await websocket.send_text(json.dumps({"type": "downgraded"}))
                            except Exception:
                                pass
                            continue
                        continue  # "ready": keep the consumer alive (VNC ready-return bug)
                    # Anything else ends the relay.
                    else:
                        return

            # Run both directions until one ends, then cancel the other.
            relay_tasks = [asyncio.create_task(browser_to_spoke()),
                           asyncio.create_task(spoke_to_browser())]
            done, pending = await asyncio.wait(relay_tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*relay_tasks, return_exceptions=True)
            # Re-raise a real error from a finished task (disconnects/cancels are normal).
            for task in done:
                exc = task.exception()
                if exc and not isinstance(exc, (WebSocketDisconnect, asyncio.CancelledError)):
                    raise exc
        # A browser disconnect is normal; other errors are logged.
        except WebSocketDisconnect:
            pass
        except Exception as exc:  # noqa: BLE001
            logger.warning("console-serial ws %s relay failed: %s", session_id, exc)
        finally:
            # Always clean up: drop the session, close the port, stop the tasks, close the socket.
            hub.unregister_console_session(session_id)
            try:
                await hub.send_to_spoke_command(spoke_id, "CONSOLE_CLOSE", {"session_id": session_id})
            except Exception:
                pass
            for task in relay_tasks:
                if not task.done():
                    task.cancel()
            if relay_tasks:
                await asyncio.gather(*relay_tasks, return_exceptions=True)
            if websocket.application_state != WebSocketState.DISCONNECTED:
                try:
                    await websocket.close()
                except Exception:
                    pass
