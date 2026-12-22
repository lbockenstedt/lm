"""Tenant compliance reports and explicit read-only firewall audits."""
import logging

import access
import compliance
import instance_vault
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)


def register(app, hub, ctx):
    """Register tenant-scoped report reads and administrator-controlled collection."""
    def authorize(request, tenant, write=False):
        """Require an authorized live tenant and a writable administrator for changes."""
        sess = ctx._session_user(request) or {}
        tenants = (hub.state.tenant_state or {}).get("tenants", {})
        admin = access.is_admin(sess)
        if (not isinstance(tenant, str) or not tenant or tenant not in tenants
                or not (admin or access.is_tenant_admin(sess))
                or access.read_scope(sess, tenant) != "full"
                or (admin and not access.is_read_only(sess)
                    and tenant != (hub.state.system_state or {}).get("active_tenant"))):
            raise HTTPException(404, "tenant not found")
        if write and (access.is_read_only(sess)
                      or (not admin and (not access.is_tenant_admin(sess)
                          or tenant not in (sess.get("user", {}).get("tenants") or [])))):
            raise HTTPException(403, "An authorized administrator must initiate this action")

    async def account_body(request, fields):
        """Authorize strict account-operation bodies before any vault or vendor access."""
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(400, "Invalid JSON request") from None
        if not isinstance(body, dict) or set(body) != fields:
            raise HTTPException(400, "Invalid account-compliance request fields")
        authorize(request, body["tenant"], write=True)
        if "instance_id" in body and (not isinstance(body["instance_id"], str) or not body["instance_id"]):
            raise HTTPException(400, "Select an account-audit instance")
        return body

    @app.get("/tenant/compliance/accounts")
    async def get_accounts(request: Request, tenant: str = ""):
        """Read this tenant's cached account report without contacting GreenLake."""
        authorize(request, tenant)
        return JSONResponse(hub.account_compliance.report(tenant), headers={"Cache-Control": "no-store"})

    @app.post("/tenant/compliance/accounts/instances")
    async def add_account_instance(request: Request):
        """Link a tenant's existing vault credential; never accept inline secrets."""
        body = await account_body(request, {"tenant", "name", "vault_credential"})
        ref = body["vault_credential"]
        if (not isinstance(ref, dict) or set(ref) != {"bucket", "name"}
                or ref["bucket"] != body["tenant"] or not isinstance(ref["name"], str) or not ref["name"]):
            raise HTTPException(400, "Select a credential in this tenant's vault")
        record = {"vault_credential": ref}
        try:
            sess = ctx._session_user(request)
            await instance_vault.validate_ref(hub, record, sess, is_admin=access.is_admin(sess),
                                              storage_key="compliance_account_instances")
        except HTTPException as exc:
            raise HTTPException(exc.status_code, "Select a usable automation-readable tenant vault credential") from None
        instance_vault.strip_inline_secrets(record, "compliance_account_instances")
        await hub.account_compliance.add(body["tenant"], body["name"], ref)
        return JSONResponse(hub.account_compliance.report(body["tenant"]), headers={"Cache-Control": "no-store"})

    @app.post("/tenant/compliance/accounts/policy")
    async def account_policy(request: Request):
        """Persist protections and explicit approval for future workspace removals."""
        body = await account_body(request, {"tenant", "instance_id", "period_days",
                                           "protected_ids", "auto_purge", "confirm_workspace_removal"})
        if type(body["confirm_workspace_removal"]) is not bool:
            raise HTTPException(400, "Workspace-removal confirmation must be a boolean")
        await hub.account_compliance.set_policy(body["tenant"], body["instance_id"], body)
        return JSONResponse(hub.account_compliance.report(body["tenant"]), headers={"Cache-Control": "no-store"})

    @app.post("/tenant/compliance/accounts/instances/remove")
    async def remove_account_instance(request: Request):
        """Remove a confirmed tenant-owned LM connection without any vendor or vault deletion."""
        body = await account_body(request, {"tenant", "instance_id", "instance_name", "confirm_remove"})
        await hub.account_compliance.remove_instance(
            body["tenant"], body["instance_id"], body["instance_name"], body["confirm_remove"])
        return JSONResponse(hub.account_compliance.report(body["tenant"]), headers={"Cache-Control": "no-store"})

    @app.post("/tenant/compliance/accounts/audit")
    async def account_audit(request: Request):
        """Collect fresh login evidence only; this action never purges users."""
        body = await account_body(request, {"tenant", "instance_id"})
        await hub.account_compliance.audit(body["tenant"], body["instance_id"])
        return JSONResponse(hub.account_compliance.report(body["tenant"]), headers={"Cache-Control": "no-store"})

    @app.post("/tenant/compliance/accounts/purge")
    async def purge_accounts(request: Request):
        """Execute only the named eligible batch explicitly selected by an admin."""
        body = await account_body(request, {"tenant", "instance_id", "user_ids"})
        actor = "Global administrator" if access.is_admin(ctx._session_user(request)) else "Tenant administrator"
        await hub.account_compliance.purge(body["tenant"], body["instance_id"], body["user_ids"], actor=actor)
        return JSONResponse(hub.account_compliance.report(body["tenant"]), headers={"Cache-Control": "no-store"})

    @app.get("/tenant/compliance")
    async def get_compliance(request: Request, tenant: str = ""):
        """Read only cached evidence for the selected, authorized tenant."""
        authorize(request, tenant)
        sess = ctx._session_user(request) or {}
        return JSONResponse(compliance.report(hub, tenant, sess.get("user_id")),
                            headers={"Cache-Control": "no-store"})

    @app.get("/tenant/compliance/credentials")
    async def get_credentials(request: Request, tenant: str = ""):
        """Read only this tenant's cached public API-credential inventory."""
        authorize(request, tenant)
        return JSONResponse(hub.credential_compliance.report(tenant), headers={"Cache-Control": "no-store"})

    @app.post("/tenant/compliance/credentials/audit")
    async def audit_credentials(request: Request):
        """Collect caller-visible credential metadata; never create, reset or delete keys."""
        body = await account_body(request, {"tenant", "instance_id"})
        await hub.credential_compliance.audit(body["tenant"], body["instance_id"])
        return JSONResponse(hub.credential_compliance.report(body["tenant"]), headers={"Cache-Control": "no-store"})

    @app.post("/tenant/compliance/credentials/protection")
    async def protect_credentials(request: Request):
        """Save explicitly selected protections for the authorized tenant."""
        body = await account_body(request, {"tenant", "instance_id", "protected_ids"})
        await hub.credential_compliance.set_protections(body["tenant"], body["instance_id"], body["protected_ids"])
        return JSONResponse(hub.credential_compliance.report(body["tenant"]), headers={"Cache-Control": "no-store"})

    @app.post("/tenant/compliance/credentials/delete")
    async def delete_credential(request: Request):
        """Delete one named, unprotected credential only after explicit integration-impact consent."""
        body = await account_body(request, {"tenant", "instance_id", "credential_id",
                                           "credential_name", "confirm_integration_impact"})
        actor = "Global administrator" if access.is_admin(ctx._session_user(request)) else "Tenant administrator"
        await hub.credential_compliance.delete(body["tenant"], body["instance_id"], body["credential_id"],
                                               body["credential_name"], body["confirm_integration_impact"],
                                               actor=actor)
        return JSONResponse(hub.credential_compliance.report(body["tenant"]), headers={"Cache-Control": "no-store"})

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
        sess = ctx._session_user(request) or {}
        return JSONResponse(compliance.report(hub, tenant, sess.get("user_id")),
                            headers={"Cache-Control": "no-store"})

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
            sess = ctx._session_user(request) or {}
            data = await compliance.audit(hub, body["tenant"], body["device_id"], sess.get("user_id"))
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 -- redact vault/transport exception contents
            logger.error("Compliance audit error: state persistence or collection failed")
            raise HTTPException(503, "Audit could not be saved or completed") from None
        return JSONResponse(data, headers={"Cache-Control": "no-store"})
