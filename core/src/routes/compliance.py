"""Tenant compliance reports and explicit read-only firewall audits."""
import logging

import access
import compliance
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)


def register(app, hub, ctx):
    """Register report reads and tenant-admin-controlled collection."""
    def authorize(request, tenant, write=False):
        """Require a live explicit tenant; only its admin may initiate SSH."""
        sess = ctx._session_user(request) or {}
        tenants = (hub.state.tenant_state or {}).get("tenants", {})
        if (not isinstance(tenant, str) or not tenant or tenant not in tenants
                or not (access.is_admin(sess) or access.is_tenant_admin(sess))
                or access.read_scope(sess, tenant) != "full"):
            raise HTTPException(404, "tenant not found")
        if write and (access.is_admin(sess) or not access.is_tenant_admin(sess)
                      or access.is_read_only(sess)
                      or tenant not in (sess.get("user", {}).get("tenants") or [])):
            raise HTTPException(403, "An owning tenant admin must initiate the audit")

    @app.get("/tenant/compliance")
    async def get_compliance(request: Request, tenant: str = ""):
        """Read only cached evidence for the selected, authorized tenant."""
        authorize(request, tenant)
        sess = ctx._session_user(request) or {}
        return JSONResponse(compliance.report(hub, tenant, sess.get("user_id")),
                            headers={"Cache-Control": "no-store"})

    @app.post("/tenant/compliance/keys")
    async def track_api_key(request: Request):
        """Save reported key dates only; credentials remain in the tenant vault."""
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(400, "Invalid JSON request") from None
        if not isinstance(body, dict):
            raise HTTPException(400, "Key tracking payload must be an object")
        tenant = body.get("tenant")
        authorize(request, tenant, write=True)
        try:
            await compliance.track_key(hub, tenant, body)
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 -- no internal storage details in the response
            logger.error("Compliance key metadata persistence failed")
            raise HTTPException(503, "Key tracking metadata could not be saved") from None
        return JSONResponse(compliance.report(hub, tenant), headers={"Cache-Control": "no-store"})

    @app.post("/tenant/compliance/audit")
    async def audit_firewall(request: Request):
        """Trigger a read-only collection without accepting commands or credentials."""
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(400, "Invalid JSON request") from None
        if (not isinstance(body, dict) or set(body) != {"tenant", "device_id"}
                or not isinstance(body["tenant"], str)
                or not isinstance(body["device_id"], str) or not body["device_id"]):
            raise HTTPException(400, "tenant and device_id are required")
        authorize(request, body["tenant"], write=True)
        try:
            data = await compliance.audit(hub, body["tenant"], body["device_id"])
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 -- redact vault/transport exception contents
            logger.error("Compliance audit error: state persistence or collection failed")
            raise HTTPException(503, "Audit could not be saved or completed") from None
        return JSONResponse(data, headers={"Cache-Control": "no-store"})
