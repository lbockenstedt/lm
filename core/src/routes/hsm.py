"""Global-admin, interactive controls for opt-in hub HSM custody.

Same-origin HTTPS JSON is mandatory for changes; bearer tokens, impersonation
and read-only sessions cannot change custody. Provider work is staged off-loop
and the initiating session is checked again immediately before publication.
"""
import asyncio
import json
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from fastapi import HTTPException, Request, Response

import access
from security import hsm, hsm_setup
from security.encryption import hub_encryption


def register(app, hub, ctx):
    """Register HSM controls under the existing /setup global-admin gate."""
    lock = asyncio.Lock()

    def authorize(request):
        """Require a current interactive global-admin session, never impersonation."""
        session = ctx._session_user(request)
        if not session:
            raise HTTPException(401, "Login required")
        if (not ctx._is_admin(session) or session.get("api_token")
                or session.get("impersonator") or access.is_read_only(session)):
            raise HTTPException(403, "Interactive, writable Global Admin session required")
        if not session.get("user_id") or not session.get("sid"):
            raise HTTPException(403, "Identifiable interactive session required")
        return session.get("user_id"), session.get("sid")

    def same_origin(request):
        """Reject cross-origin browser writes, including sibling-site origins."""
        try:
            origin = urlsplit(request.headers.get("origin", ""))
        except ValueError:
            raise HTTPException(403, "Same-origin HTTPS JSON request required") from None
        # Proxy preserves the public Host; do not trust a forwarded Host supplied
        # by a client or infer HTTPS from the backend proxy-to-hub transport.
        if (origin.scheme != "https" or origin.netloc != request.headers.get("host")
                or origin.path or origin.query or origin.fragment
                or request.headers.get("content-type", "").split(";")[0] != "application/json"):
            raise HTTPException(403, "Same-origin HTTPS JSON request required")

    async def read_body(request):
        """Return a JSON object or a safe client error, never a raw parser error."""
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(400, "JSON object required") from None
        if not isinstance(body, dict):
            raise HTTPException(400, "JSON object required")
        return body

    @app.get("/setup/key-vault/hsm")
    async def status(request: Request):
        """Return custody metadata only; never return a plaintext data key."""
        authorize(request)
        document = hub_encryption.hsm_keyring
        return {"active": bool(document), "provider": document["provider"] if document else "",
                "key_id": document["keys"][0]["key_id"] if document else "",
                "key_count": len(document["keys"]) if document else 0}

    @app.post("/setup/key-vault/hsm/test")
    async def test(request: Request):
        """Verify wrapping and unwrapping a disposable DEK without saving state."""
        authorize(request)
        same_origin(request)
        body = await read_body(request)
        try:
            import uuid
            await asyncio.to_thread(hsm.wrap_keyring, [Fernet.generate_key().decode()],
                                    body.get("provider"), body.get("key_id"), uuid.uuid4().hex)
        except hsm.HSMError as exc:
            raise HTTPException(400, str(exc)) from None
        return {"status": "ok", "message": "Disposable HSM wrap/unwrap succeeded; no configuration changed"}

    @app.post("/setup/key-vault/hsm/activate")
    async def activate(request: Request):
        """Activate or rewrap existing DEKs; never rotate data or provision a KEK."""
        principal = authorize(request)
        same_origin(request)
        body = await read_body(request)
        if body.get("confirm") != "activate-hsm":
            raise HTTPException(400, "Explicit HSM activation confirmation required")

        def reauthorize():
            """Reject a changed, expired, revoked or demoted initiating session."""
            if authorize(request) != principal:
                raise HTTPException(403, "Session changed; retry HSM activation")

        async with lock:
            reauthorize()
            try:
                plan = await asyncio.to_thread(hsm_setup.prepare, hub, body.get("provider"), body.get("key_id"))
                try:
                    reauthorize()
                    job = asyncio.create_task(asyncio.to_thread(hsm_setup.commit, plan, reauthorize))
                    try:
                        await asyncio.shield(job)
                    except asyncio.CancelledError:
                        # Do not release the serialization lock while the atomic
                        # commit worker is still running after a client cancels.
                        await job
                        raise
                finally:
                    await asyncio.to_thread(hsm_setup.discard, plan)
            except hsm.HSMError as exc:
                raise HTTPException(400, str(exc)) from None
            except OSError:
                raise HTTPException(500, "HSM boot configuration could not be saved") from None
        return {"status": "ok", "restart_required": True,
                "message": "HSM boot configuration saved; download recovery material before a planned restart"}

    @app.get("/setup/key-vault/hsm/recovery")
    async def recovery(request: Request):
        """Download wrapped recovery material, separately from encrypted archives."""
        authorize(request)
        document = hub_encryption.hsm_keyring
        if not document:
            raise HTTPException(409, "HSM custody is not active")
        return Response(json.dumps(document), media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="lm-hsm-keyring.json"'})
