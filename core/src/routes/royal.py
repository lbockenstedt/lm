"""Tenant-scoped Royal inventory and interactive SSH approval."""
import asyncio
import json
import time
from typing import Optional

from api import HTTPException, Request, _sessions, access
from fastapi.responses import JSONResponse
from royal_broker import broker_for
from royal_config import _DEFAULTS, validate_config
from royal_inventory import (
    device_address,
    device_belongs_to_tenant,
    removal_evidence,
    tenant_device,
    unique_devices,
)


def _authorize_export(hub, request, ctx, tenant):
    """Require a real tenant and the same Network Devices access as its UI."""
    sess = ctx._session_user(request) or {}
    tenants = (hub.state.tenant_state or {}).get("tenants", {}) or {}
    # Exact ids avoid confusing legacy case-twin tenants or duplicate names.
    if (not isinstance(tenant, str) or not tenant.strip()
            or tenant not in tenants or access.tenant_is_shared(tenant)
            or not access.check_tenant_access(sess, tenant)
            or access.read_scope(sess, tenant) != "full"):
        raise HTTPException(status_code=404, detail="tenant not found")
    if not access.has_nw_access(sess):
        raise HTTPException(status_code=403, detail="Network Devices module access required")
    return tenant


def _text(value):
    """Keep scalar text only; never stringify nested records into the response."""
    return value if isinstance(value, str) else ""


def _browser_authorized(request, tenant):
    """Require a non-global, tenant-selected write user with Network Devices access."""
    sess = access.session_user(_sessions, request)
    return bool(
        sess and not sess.get("impersonator") and not access.is_admin(sess) and not access.is_read_only(sess)
        and access.has_nw_access(sess) and access.check_tenant_access(sess, tenant)
        and access.write_scope(sess, tenant) == "full"
        and access.same_tenant(access.acting_tenant(_sessions, request), tenant)
    )


def _require_direct_browser(request):
    """Require a same-origin direct TLS browser session for sensitive writes."""
    if (request.scope.get("scheme") != "https"
            or any(name in request.headers for name in
                   ("forwarded", "x-forwarded-proto", "x-forwarded-for"))
            or request.headers.get("authorization")
            or not request.cookies.get("lm_session")
            or request.headers.get("origin") != f"https://{request.headers.get('host', '')}"
            or request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            != "application/json"):
        raise HTTPException(status_code=403, detail="direct HTTPS browser session required")


async def _json_body(request, limit):
    """Read a bounded JSON object without accepting an unbounded request body."""
    # Bound input before parsing so an authenticated client cannot allocate an arbitrary body.
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise HTTPException(status_code=413, detail="request too large")
        body.extend(chunk)
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="invalid approval request")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="invalid request")
    return data


async def _approval_challenge(request):
    """Accept an interactive, same-origin direct TLS browser request only."""
    _require_direct_browser(request)
    data = await _json_body(request, 512)
    challenge = data.get("challenge")
    if not isinstance(challenge, str):
        raise HTTPException(status_code=400, detail="invalid approval request")
    return challenge


def build_royal_export(hub, tenant_id):
    """Build a secret-free, tenant-scoped Royal device inventory."""
    devices = unique_devices(hub)
    rows = []
    for device_id, device in devices.items():
        if not device_belongs_to_tenant(device, tenant_id):
            continue
        name = _text(device.get("name")).strip()
        address = device_address(device)
        if not name or not address:
            continue
        identity = {}
        cache_get = getattr(hub, "nw_cache_get_device", None)
        if callable(cache_get):
            envelope = cache_get(device_id, "info") or {}
            data = envelope.get("data") if isinstance(envelope, dict) else None
            if isinstance(data, dict):
                identity = data
        rows.append({
            "id": f"lm:{tenant_id}:{device_id}",
            "name": name,
            "address": address,
            "object_type": _text(device.get("object_type")),
            "model": _text(identity.get("model")) or _text(device.get("model")),
            "site": _text(device.get("site")),
            "location": _text(device.get("location")),
            "role": _text(device.get("role")),
            "serial": _text(identity.get("serial")) or _text(device.get("serial")),
        })
    rows.sort(key=lambda row: (row["name"].casefold(), row["id"]))
    return {"tenant": tenant_id, "devices": rows}


def register(app, hub, ctx):
    """Register Royal inventory export and interactive approval routes."""
    def _settings_tenant(request, tenant):
        """Only a global admin can configure a named, dedicated tenant."""
        sess = ctx._session_user(request) or {}
        tenants = (hub.state.tenant_state or {}).get("tenants", {}) or {}
        if not access.is_admin(sess):
            raise HTTPException(status_code=403, detail="global administrator required")
        if not isinstance(tenant, str) or tenant not in tenants or access.tenant_is_shared(tenant):
            raise HTTPException(status_code=404, detail="tenant not found")
        return tenants[tenant]

    def _proxy_targets(tenant):
        """Find approved proxies assigned to this tenant, including offline ones."""
        metadata = hub.state.system_state.get("module_metadata", {}) or {}
        return [sid for sid, approved in hub.approved_modules.items()
                if approved is True and access.same_tenant(hub.state.get_spoke_tenant(sid), tenant)
                and (hub.spoke_module_types.get(sid) or
                     (metadata.get(sid) or {}).get("module_type")) == "proxy"]

    def _real_admin(request, tenant):
        """Bind sensitive settings actions to a live, non-impersonated browser session."""
        record = _settings_tenant(request, tenant)
        session = access.session_user(_sessions, request)
        if not session or session.get("impersonator") or not access.is_admin(session):
            raise HTTPException(status_code=403, detail="direct global administrator session required")
        return record, session

    @app.get("/api/royal/settings")
    async def royal_settings(request: Request, tenant: Optional[str] = None):  # noqa: UP045
        """Return the selected tenant's Royal SSH configuration."""
        record = _settings_tenant(request, tenant)
        config = record.get("royal_sync") if isinstance(record, dict) else None
        return JSONResponse({"config": config if isinstance(config, dict) else dict(_DEFAULTS),
                             "inventory_enabled": isinstance(record, dict)
                             and record.get("royal_inventory_enabled") is True},
                            headers={"Cache-Control": "no-store"})

    @app.post("/api/royal/inventory-settings")
    async def royal_inventory_settings(request: Request, tenant: Optional[str] = None):  # noqa: UP045
        """Enable document inventory separately from the Royal SSH listener."""
        _require_direct_browser(request)
        _real_admin(request, tenant)
        body = await _json_body(request, 512)
        if set(body) != {"enabled"} or type(body["enabled"]) is not bool:
            raise HTTPException(status_code=400, detail="enabled must be a boolean")
        _real_admin(request, tenant)
        hub.state.update_tenant(tenant, {"royal_inventory_enabled": body["enabled"]})
        return JSONResponse({"inventory_enabled": body["enabled"]}, headers={"Cache-Control": "no-store"})

    @app.post("/api/royal/inspect-bindings")
    async def royal_inspect_bindings(request: Request, tenant: Optional[str] = None):  # noqa: UP045
        """Inspect the exact device and user records before explicitly approving them."""
        _require_direct_browser(request)
        _real_admin(request, tenant)
        body = await _json_body(request, 2 * 1024 * 1024)
        try:
            config = validate_config(body.get("config"))
            if not config["enabled"]:
                raise ValueError("enable Royal SSH before inspecting bindings")
            _, session = _real_admin(request, tenant)
            token, approved = broker_for(hub).inspect_bindings(tenant, config, session)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        devices = [{"id": item["device_id"], "address": item["address"],
                    "vault_credential": item["vault_credential"],
                    "name": _text(approved["devices"][item["device_id"]].get("name"))}
                   for item in config["device_bindings"]]
        clients = [{"fingerprint": item["fingerprint"], "user_id": item["user_id"],
                    "name": _text(approved["users"][item["user_id"]].get("name"))}
                   for item in config["authorized_clients"]]
        return JSONResponse({"inspection": token, "devices": devices, "clients": clients},
                            headers={"Cache-Control": "no-store"})

    async def _commit_settings(request, tenant, config, body):
        """Freeze new approvals and wait for tracked approval tasks before saving."""
        broker = broker_for(hub)
        async with broker.settings_lock(tenant):
            _real_admin(request, tenant)
            if broker.restore_pending:
                raise HTTPException(status_code=409, detail="backup restore is in progress")
            broker.frozen_tenants.add(tenant)
            try:
                if not await broker.drain_approvals(tenant, timeout=15):
                    raise HTTPException(status_code=503, detail="Royal approvals are still draining")
                _, session = _real_admin(request, tenant)
                if broker.restore_pending:
                    raise HTTPException(status_code=409, detail="backup restore is in progress")
                approved = (broker.consume_inspection(body.get("inspection"), tenant, config, session)
                            if config["enabled"] else {"devices": {}, "users": {}})
                if approved is None:
                    raise HTTPException(status_code=409, detail="inspect the current bindings again before saving")
                broker.clear_inspections(tenant)
                hub.state.update_tenant(tenant, {"royal_sync": config})
                broker.set_bindings(tenant, config, approved)
                hub.state._mark_dirty()
            finally:
                broker.frozen_tenants.discard(tenant)

    @app.post("/api/royal/settings")
    async def royal_save_settings(request: Request, tenant: Optional[str] = None):  # noqa: UP045
        """Validate, persist and refresh the selected tenant's proxy configuration."""
        _require_direct_browser(request)
        _real_admin(request, tenant)
        body = await _json_body(request, 2 * 1024 * 1024)
        try:
            config = validate_config(body.get("config"))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if config["enabled"]:
            for field, expected in (
                ("confirmed_devices", [binding["device_id"] for binding in config["device_bindings"]]),
                ("confirmed_clients", [client["fingerprint"] for client in config["authorized_clients"]]),
            ):
                confirmed = body.get(field, [])
                if (not isinstance(confirmed, list) or any(not isinstance(item, str) for item in confirmed)
                        or len(confirmed) != len(expected) or set(confirmed) != set(expected)):
                    raise HTTPException(status_code=400, detail=f"explicit confirmation required for every {field[10:]}")
        await _commit_settings(request, tenant, config, body)
        targets = _proxy_targets(tenant)
        sem = asyncio.Semaphore(8)

        async def refresh(sid):
            """Queue a content-free refresh so stale settings are never replayed."""
            async with sem:
                try:
                    result = await hub.push_or_queue_to_spoke(sid, "ROYAL_CONFIG_REFRESH", {}, timeout=15)
                except Exception:  # noqa: BLE001 - report failure without exposing command data
                    return "failed"
                if not isinstance(result, dict):
                    return "failed"
                if result.get("queued"):
                    return "queued"
                reply = access.unwrap_spoke(result.get("result"))
                return "pushed" if isinstance(reply, dict) and reply.get("status") == "SUCCESS" else "failed"

        outcomes = await asyncio.gather(*(refresh(sid) for sid in targets))
        return {"config": config, "pushed": outcomes.count("pushed"),
                "queued": outcomes.count("queued"), "failed": outcomes.count("failed")}

    @app.post("/api/royal/proxy-status")
    async def royal_proxy_status(request: Request, tenant: Optional[str] = None):  # noqa: UP045
        """Explicitly query tenant proxy health and the public SSH host fingerprint."""
        _require_direct_browser(request)
        _settings_tenant(request, tenant)
        sem = asyncio.Semaphore(8)

        async def status(sid):
            """Query one live proxy without exposing arbitrary status payloads."""
            async with sem:
                name = hub.state.get_module_name(sid)
                name = name if isinstance(name, str) and name and name != sid else "Tenant proxy"
                row = {"name": name, "running": False, "fingerprint": "", "error": "Status unavailable"}
                if (hub.spoke_authenticated.get(sid) is not True
                        or sid not in hub.active_connections):
                    return row
                try:
                    reply = access.unwrap_spoke(await hub.request_response(sid, "SPOKE_GET_STATUS", {}, timeout=5))
                except Exception:  # noqa: BLE001 - avoid exposing transport errors
                    return row
                if (sid not in _proxy_targets(tenant) or not isinstance(reply, dict)
                        or reply.get("role") != "proxy"):
                    return row
                row["running"] = reply.get("royal_ssh") is True
                row["fingerprint"] = _text(reply.get("royal_ssh_host_fingerprint"))
                row["error"] = _text(reply.get("royal_ssh_error"))
                return row

        rows = await asyncio.gather(*(status(sid) for sid in _proxy_targets(tenant)))
        _settings_tenant(request, tenant)
        return JSONResponse({"proxies": rows}, headers={"Cache-Control": "no-store"})

    @app.get("/api/royal/export")
    async def royal_export(request: Request, tenant: Optional[str] = None):  # noqa: UP045
        """Return secret-free Royal inventory for one explicitly named tenant."""
        tenant_id = _authorize_export(hub, request, ctx, tenant)
        tenant_record = hub.state.tenant_state["tenants"][tenant_id]
        config = tenant_record.get("royal_sync") if isinstance(tenant_record, dict) else None
        if not isinstance(config, dict) or config.get("enabled") is not True:
            payload = {"tenant": tenant_id, "royal_sync": False, "devices": []}
        else:
            payload = build_royal_export(hub, tenant_id)
            payload["royal_sync"] = True
        return JSONResponse(payload, headers={"Cache-Control": "no-store"})

    @app.get("/api/royal/document-inventory")
    async def royal_document_inventory(request: Request, tenant: Optional[str] = None):  # noqa: UP045
        """Return opted-in document inventory without enabling the SSH broker."""
        tenant_id = _authorize_export(hub, request, ctx, tenant)
        record = hub.state.tenant_state["tenants"][tenant_id]
        enabled = isinstance(record, dict) and record.get("royal_inventory_enabled") is True
        payload = build_royal_export(hub, tenant_id) if enabled else {"tenant": tenant_id, "devices": []}
        if enabled:
            # Lets the sync tell a deleted device from one it cannot export right now.
            prefix = f"lm:{tenant_id}:"
            exported = {row["id"][len(prefix):] for row in payload["devices"]}
            unavailable, complete = removal_evidence(hub, tenant_id, exported)
            payload["unavailable"] = [prefix + device_id for device_id in unavailable]
            payload["complete"] = complete
        payload["inventory_enabled"] = enabled
        return JSONResponse(payload, headers={"Cache-Control": "no-store"})

    @app.get("/api/royal/rjson")
    async def royal_rjson(request: Request, tenant: Optional[str] = None):  # noqa: UP045
        """Return password-free Royal terminal entries pointing at the tenant proxy."""
        tenant_id = _authorize_export(hub, request, ctx, tenant)
        tenant_record = hub.state.tenant_state["tenants"][tenant_id]
        raw = tenant_record.get("royal_sync") if isinstance(tenant_record, dict) else None
        if not isinstance(raw, dict) or raw.get("enabled") is not True:
            return JSONResponse({"Objects": []}, headers={"Cache-Control": "no-store"})
        try:
            config = validate_config(raw)
        except ValueError as exc:
            raise HTTPException(status_code=503, detail="Royal proxy configuration is invalid") from exc
        session = ctx._session_user(request) or {}
        actor = (session.get("user") or {}).get("user_id") or session.get("user_id")
        clients = [client for client in config["authorized_clients"] if client["user_id"] == actor]
        if len(clients) != 1:
            raise HTTPException(status_code=403, detail="no approved Royal client key")
        fingerprint = clients[0]["fingerprint"]
        prefix = f"lm:{tenant_id}:"
        objects = []
        for row in build_royal_export(hub, tenant_id)["devices"]:
            device_id = row["id"][len(prefix):]
            if len(device_id) > 256 or any(ord(char) < 32 or ord(char) == 127 for char in device_id):
                continue
            objects.append({
                "Type": "TerminalConnection", "TerminalConnectionType": "SSH",
                "ID": row["id"], "Name": row["name"], "ComputerName": config["proxy_host"],
                "Port": config["port"], "Username": device_id + "|" + fingerprint,
                "SecureGatewayFromParent": True,
            })
        return JSONResponse({"Objects": objects}, headers={"Cache-Control": "no-store"})

    @app.post("/api/royal/pending")
    async def royal_pending(request: Request):
        """Display a pending target only to an authorized tenant operator."""
        challenge = await _approval_challenge(request)
        pending = broker_for(hub).peek(challenge)
        if not pending or not _browser_authorized(request, pending["tenant"]):
            raise HTTPException(status_code=404, detail="approval request not found")
        session = access.session_user(_sessions, request)
        if (session.get("user") or {}).get("user_id") != pending["actor"]:
            raise HTTPException(status_code=404, detail="approval request not found")
        device = tenant_device(hub, pending["tenant"], pending["device"])
        tenant = hub.state.tenant_state["tenants"][pending["tenant"]]
        proxy_name = hub.state.get_module_name(pending["proxy"])
        return JSONResponse({
            "device": _text(device.get("name")) or "Network device",
            "tenant": _text(tenant.get("name")) or "Selected tenant",
            "proxy": _text(proxy_name) if proxy_name != pending["proxy"] else "Tenant proxy",
            "expires_in": max(0, int(pending["expires"] - time.monotonic())),
        }, headers={"Cache-Control": "no-store"})

    @app.post("/api/royal/approve")
    async def royal_approve(request: Request):
        """Approve a single pending request without returning the device login."""
        challenge = await _approval_challenge(request)
        broker = broker_for(hub)
        pending = broker.peek(challenge)
        if not pending or not _browser_authorized(request, pending["tenant"]):
            raise HTTPException(status_code=404, detail="approval request not found")
        session = access.session_user(_sessions, request)
        actor = (session.get("user") or {}).get("user_id") or ""
        if not await broker.approve(
                challenge, pending, lambda: _browser_authorized(request, pending["tenant"]), actor):
            raise HTTPException(status_code=502, detail="approval could not be delivered")
        return JSONResponse({"approved": True}, headers={"Cache-Control": "no-store"})
