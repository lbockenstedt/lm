"""Credential Vault routes (``/tenant/cred-vault/*``).

The hub-side secret locker (see :mod:`cred_vault`). Lives under ``/tenant/`` so
the access-control middleware restricts the whole surface to **tenant-admins**
(and Global Admins); this module then enforces per-bucket reach on top of that:

* a **tenant-admin** may only touch buckets that are one of their own tenants;
* a **Global Admin** may touch ANY tenant bucket plus the non-tenant
  ``__admin__`` slot (infrastructure credentials).

Every secret read/write additionally requires the caller to supply the bucket
**pass-phrase (PSK)** — role decides *reach*, the PSK decides *decrypt*.

The reveal endpoint is a POST (PSK travels in the TLS-encrypted body, never a
URL/query) and is served with ``Cache-Control: no-store`` + friends so the
plaintext never lands in any browser/proxy cache, history, or bfcache — the
front-end purges it from memory immediately after showing it once.
"""
from __future__ import annotations

# Keeps the wrapped route's name and signature in _guard.
import functools

# Lets the reveal route set no-cache headers.
from fastapi.responses import JSONResponse

# Shared Hub helpers: HTTP error type, request, role checks and logger.
from api import HTTPException, Request, access, logger
# The vault itself (storage, encryption, audit).
import cred_vault as _cv
import credential_rotation as _rotation
import password_generator as _passwords

# Headers that stop browsers and proxies from caching a revealed secret.
_NO_STORE = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
}


def register(app, hub, ctx):
    """Register the Credential Vault routes on ``app``."""
    # Session lookup from the shared route context.
    _session_user = ctx._session_user

    def _sess(request: Request):
        """Return the caller's session ({} if not logged in)."""
        return _session_user(request) or {}

    def _actor(sess) -> str:
        """Return the caller's login id for audit lines ("?" if unknown)."""
        # Sessions carry the login id as ``user_id`` (routes/auth.py); reading
        # only ``username``/``id`` logged every vault audit line as "?".
        sess = sess or {}
        u = sess.get("user", {}) or {}
        return (u.get("user_id") or sess.get("user_id")
                or u.get("username") or u.get("id") or "?")

    def _acting_tenants(sess):
        """Return the tenant ids the session belongs to."""
        return (sess or {}).get("user", {}).get("tenants") or []

    def _all_tenants(hub):
        """Every known tenant → {tenant_id: label}. Global-Admin-only helper so
        the vault can list a bucket per tenant (even ones with no secrets yet),
        letting a Global Admin add credentials for any tenant.

        ``default`` is INCLUDED. It used to be excluded as "the unassigned/system
        bucket, not a real tenant", but ``default`` is a real tenant that owns
        real spokes (e.g. an nw agent bound to ``default``). Hiding it meant a
        Global Admin could not create a vault entry for that tenant, so they
        could not build a scan-credential set for it either, and the Scan tab
        correctly-but-uselessly reported "no scan credential sets belong to this
        tenant" with no way to fix it. The non-tenant Global Admin slot is
        ``__admin__`` and is listed separately."""
        # Read the tenant table ({} if it can't be read).
        try:
            tenants = (hub.state.tenant_state or {}).get("tenants", {}) or {}
        except Exception:  # noqa: BLE001
            return {}
        # Map each tenant id to its display name (falling back to name, then id).
        out = {}
        for tid, meta in tenants.items():
            if not tid:
                continue
            meta = meta or {}
            out[tid] = meta.get("display_name") or meta.get("name") or tid
        return out

    def _is_global_admin(sess) -> bool:
        """True if the session is a Global Admin."""
        return access.is_admin(sess)

    def _reachable(sess, bucket: str) -> bool:
        """Can this session reach ``bucket``? Global Admin → any bucket + the
        admin slot; tenant-admin → their own tenant buckets plus the shared
        tenant's bucket."""
        # No bucket, no reach; Global Admins reach everything.
        if not bucket:
            return False
        if _is_global_admin(sess):
            return True
        # Tenant-admins can't reach the admin slot, only their own tenants.
        if bucket == _cv.ADMIN_BUCKET:
            return False
        # The shared tenant's bucket is reachable by every vault user: shared
        # resources are fleet-visible (access.spoke_visible_to_session), so a
        # tenant that can see the shared infra must also see its credentials —
        # otherwise shared-tenant passwords are invisible while viewing any
        # named tenant. Reach is not decrypt: every read/write still requires
        # the bucket pass-phrase, so this leaks nothing to a PSK-less caller.
        if access.tenant_is_shared(bucket):
            return True
        # Exact on purpose, unlike access.tenant_among: the bucket is the
        # vault's storage key (cred_vault's "buckets"/"secrets" dicts), so
        # another spelling names a different bucket. Refusing it fails closed.
        return bucket in _acting_tenants(sess)

    def _require_reach(sess, bucket: str):
        """Raise 404 unless the session can reach ``bucket``."""
        # A record in an unreachable bucket is indistinguishable from missing
        # (404) so bucket existence never leaks across tenants.
        if not _reachable(sess, bucket):
            raise HTTPException(status_code=404, detail="bucket not found")

    def _rotation_tenant(request, bucket):
        """Require an assigned tenant admin and an exact live tenant bucket.

        Global-admin vault reach does not grant rotation authority over tenant
        devices. A tenant administrator must own this operation.
        """
        sess = _sess(request)
        if (not access.is_tenant_admin(sess) or access.is_admin(sess) or access.is_read_only(sess)
                or bucket == _cv.ADMIN_BUCKET or bucket not in _acting_tenants(sess)
                or bucket not in _all_tenants(hub)):
            raise HTTPException(status_code=404, detail="tenant not found")
        return sess

    def _current_tenant(request, bucket):
        """Allow global selection only in the active live tenant, not its rotation actions."""
        sess = _sess(request)
        if not access.is_admin(sess):
            return _rotation_tenant(request, bucket)
        if (access.is_read_only(sess) or bucket == _cv.ADMIN_BUCKET
                or bucket not in _all_tenants(hub)
                or bucket != getattr(hub.state, "system_state", {}).get("active_tenant")):
            raise HTTPException(status_code=404, detail="tenant not found")
        return sess

    def _protect_rotation_ref(bucket, name):
        """Refuse ordinary edits that would erase a credential recovery version."""
        if _rotation.managed_ref(hub, bucket, name):
            raise HTTPException(status_code=409, detail="Use Rotation to stage a new credential version")

    async def _body(request: Request) -> dict:
        """Read the JSON body (defaulting to {})."""
        try:
            return await request.json() or {}
        except Exception:
            return {}

    async def _rotation_body(request):
        """Validate rotation payload shape before touching tenant or vault state."""
        body = await _body(request)
        if not isinstance(body, dict) or any(
                key in body and not isinstance(body[key], str)
                for key in ("bucket", "name", "psk", "device_id")):
            raise HTTPException(status_code=400, detail="rotation identity fields must be strings")
        return body

    def _guard(fn):
        """Map domain/vault errors to clean HTTP codes."""
        @functools.wraps(fn)
        async def _wrapped(*a, **k):
            """Run the route, translating vault errors to HTTP errors."""
            # Our HTTP errors pass through; bad input is a 400; anything else is a 502.
            try:
                return await fn(*a, **k)
            except HTTPException:
                raise
            except _cv.CredVaultEngineError as e:
                # Crypto-engine / resource failure — not a client mistake. Surface
                # a meaningful 503 (with the safe message) instead of a 400 that
                # would read as "incorrect pass-phrase".
                logger.error("cred-vault: PSK engine failure: %s", e)
                raise HTTPException(status_code=503, detail=str(e))
            except _cv.CredVaultError as e:
                raise HTTPException(status_code=400, detail=str(e))
            except Exception as e:  # noqa: BLE001 — Key Vault / network
                logger.warning("cred-vault: %s", e)
                raise HTTPException(status_code=502, detail=f"credential vault error: {e}")
        return _wrapped

    # ── discovery ───────────────────────────────────────────────────────────
    # List the buckets the caller can reach.
    @app.get("/tenant/cred-vault/buckets")
    async def cv_buckets(request: Request):
        """Buckets the caller may reach, with pass-phrase + count status. A
        Global Admin sees EVERY tenant bucket (even empty ones with no secrets
        yet) plus the ``__admin__`` slot, so they can add/remove credentials for
        any tenant when they hold that tenant's pass-phrase."""
        # Global Admins reach every tenant plus the admin slot; others only their tenants.
        sess = _sess(request)
        existing = {b["bucket"]: b for b in _cv.list_buckets(hub)}
        labels = {}
        if _is_global_admin(sess):
            labels = _all_tenants(hub)
            reach = set(existing) | set(labels) | {_cv.ADMIN_BUCKET}
        else:
            reach = set(_acting_tenants(sess))
            # The shared tenant's bucket is fleet-visible (its resources are),
            # so include it for every vault user — shared-tenant passwords
            # must be visible when viewing any named tenant. PSK still gates
            # every read/write. Rows stay limited to ``reach``, so no other
            # tenant's name leaks here.
            shared = access.shared_tenant_id()
            if shared:
                reach.add(shared)
            # Judge orphan-ness against the real tenant records: with the
            # label map left empty, a tenant-admin's OWN bucket (or the
            # shared one) would be mislabelled "(orphaned — no matching
            # tenant)" — it is a live tenant bucket, never an orphan.
            labels = _all_tenants(hub)
        # Describe each bucket (missing ones show as empty, without a pass-phrase).
        out = []
        for b in sorted(reach):
            rec = existing.get(b, {"bucket": b, "has_psk": False, "secret_count": 0})
            is_admin_slot = b == _cv.ADMIN_BUCKET
            # A bucket that is neither the Global Admin slot nor a known tenant
            # is ORPHANED: it only shows up because it holds secrets. Nothing
            # tenant-scoped can ever reference it (credential sets are matched by
            # tenant_id), and a tenant-admin can never reach it. Flag it so the
            # UI can say so instead of rendering a bare id like "admin" right
            # next to "Global Admin slot" — which reads like two admin scopes.
            is_orphan = not is_admin_slot and b not in labels
            name = ("Global Admin slot" if is_admin_slot else labels.get(b, b))
            out.append({**rec, "name": name, "is_admin_slot": is_admin_slot,
                        "is_orphan": is_orphan,
                        # The shared tenant's bucket: visible to every user
                        # because shared infra is; the UI labels it as such.
                        "is_shared": access.tenant_is_shared(b),
                        "can_rotate": access.is_tenant_admin(sess) and not access.is_admin(sess)
                                      and not access.is_read_only(sess)
                                      and b in _acting_tenants(sess) and b in _all_tenants(hub),
                        "can_select_current": _is_global_admin(sess) and not access.is_read_only(sess)
                                              and b != _cv.ADMIN_BUCKET and b in labels
                                              and b == getattr(hub.state, "system_state", {}).get("active_tenant"),
                        # Secrets encrypted under the bucket pass-phrase — these
                        # are what a pass-phrase reset would have to discard.
                        "psk_secret_count": _cv.count_psk_secrets(hub, b)})
        # Return them with the caller's role and whether the vault backend is up.
        return {"buckets": out, "is_global_admin": _is_global_admin(sess),
                "admin_slot": _cv.ADMIN_BUCKET, "vault_available": _cv._vault_available(hub)}

    # Reset a lost bucket pass-phrase.
    @app.post("/tenant/cred-vault/reset-psk")
    @_guard
    async def cv_reset_psk(request: Request):
        """Recover a bucket whose pass-phrase was lost (Global Admin only).

        ``/psk`` can only ROTATE — it verifies the old pass-phrase first — so a
        forgotten pass-phrase previously bricked the bucket permanently through
        the UI. This resets the verifier without the old pass-phrase.

        ``hub``-mode secrets are keyed on the hub Fernet key, NOT the
        pass-phrase, so they survive untouched (and keep serving automation). A
        bucket holding only ``hub``-mode secrets therefore resets with zero data
        loss. Any ``psk``-mode secret is already undecryptable and can only be
        discarded, which is refused unless ``confirm_destroy`` is sent."""
        # Global Admins only (others get a 404).
        sess = _sess(request)
        if not _is_global_admin(sess):
            # Not 403: a tenant-admin must not learn that this door exists.
            raise HTTPException(status_code=404, detail="bucket not found")
        # Read the bucket and check reach.
        body = await _body(request)
        bucket = (body.get("bucket") or "").strip()
        _require_reach(sess, bucket)
        # Reset it (PSK-mode secrets are destroyed only if confirmed).
        res = await _cv.reset_bucket_psk(
            hub, bucket, body.get("new_psk") or "",
            destroy_psk_secrets=bool(body.get("confirm_destroy")),
            actor=_actor(sess))
        return {"status": "ok", **res}

    # Move a secret between buckets.
    @app.post("/tenant/cred-vault/move-secret")
    @_guard
    async def cv_move_secret(request: Request):
        """Move a secret to another bucket (Global Admin only).

        The rescue path for a credential stranded in an orphaned bucket: move it
        somewhere tenant-scoped code can actually reference, then delete the
        orphan. ``hub``-mode secrets need no pass-phrase (they are keyed on the
        hub Fernet key, not the bucket); ``psk``-mode secrets need both the
        source ``psk`` and the destination ``to_psk``."""
        # Global Admins only (others get a 404).
        sess = _sess(request)
        if not _is_global_admin(sess):
            raise HTTPException(status_code=404, detail="bucket not found")
        # Read both buckets and check reach to each.
        body = await _body(request)
        bucket = (body.get("bucket") or "").strip()
        to_bucket = (body.get("to_bucket") or "").strip()
        _require_reach(sess, bucket)
        _require_reach(sess, to_bucket)
        _protect_rotation_ref(bucket, (body.get("name") or "").strip())
        # Move it.
        res = await _cv.move_secret(
            hub, bucket, (body.get("name") or "").strip(), to_bucket,
            psk=body.get("psk") or "", to_psk=body.get("to_psk") or "",
            actor=_actor(sess))
        return {"status": "ok", **res}

    # Delete an orphaned bucket.
    @app.post("/tenant/cred-vault/delete-bucket")
    @_guard
    async def cv_delete_bucket(request: Request):
        """Delete a bucket outright (Global Admin only).

        Buckets could be created by typing a free-text name but never removed —
        ``list_buckets`` derives from the pass-phrase records UNION the secret
        records — so a mistyped bucket lingered in every Global Admin's picker
        forever, inviting credentials to be stored somewhere no tenant-scoped
        code can reference and no tenant-admin can reach.

        Refused for the ``__admin__`` slot (infrastructure) and for any bucket
        that belongs to a LIVE tenant — those follow the tenant lifecycle, and
        this endpoint exists to clear up orphans. Destroying leftover secrets
        requires ``confirm_destroy``."""
        # Global Admins only (others get a 404).
        sess = _sess(request)
        if not _is_global_admin(sess):
            raise HTTPException(status_code=404, detail="bucket not found")
        # Read the bucket and check reach.
        body = await _body(request)
        bucket = (body.get("bucket") or "").strip()
        _require_reach(sess, bucket)
        # A live tenant's bucket can't be deleted here.
        if bucket in _all_tenants(hub):
            raise HTTPException(
                status_code=400,
                detail=f"'{bucket}' is a live tenant's bucket — delete the tenant "
                       "instead. This action is for buckets that match no tenant.")
        # Delete it (leftover secrets only if confirmed).
        res = await _cv.delete_bucket(hub, bucket,
                                      confirm_destroy=bool(body.get("confirm_destroy")),
                                      actor=_actor(sess))
        return {"status": "ok", **res}

    # List the secrets in a bucket (names and metadata only).
    @app.get("/tenant/cred-vault/secrets")
    async def cv_secrets(request: Request):
        """Return the bucket's secret list and whether it has a pass-phrase."""
        # Read the bucket from the query and check reach.
        sess = _sess(request)
        bucket = (request.query_params.get("bucket") or "").strip()
        _require_reach(sess, bucket)
        return {"bucket": bucket, "has_psk": _cv.bucket_has_psk(hub, bucket),
                "secrets": _cv.list_secrets(hub, bucket)}

    # List secrets that modules can read without a pass-phrase.
    @app.get("/tenant/cred-vault/automation-secrets")
    async def cv_automation_secrets(request: Request):
        """Picker source for module credential references (LE, Console): every
        AUTOMATION-READABLE (``hub``-mode) secret in the buckets the caller can
        reach — names + non-secret metadata ONLY, never a value. A module stores
        just the ``{bucket, name}`` reference and resolves the value unattended
        via :func:`cred_vault.automation_get` at use-time, so the plaintext is
        never exposed to the browser. Optional ``?type=`` filters by secret type
        (e.g. ``console`` / ``dns`` / ``henet``)."""
        # Work out the reachable buckets as for the bucket list.
        sess = _sess(request)
        want_type = (request.query_params.get("type") or "").strip()
        if _is_global_admin(sess):
            reach = set(b["bucket"] for b in _cv.list_buckets(hub)) | {_cv.ADMIN_BUCKET}
        else:
            reach = set(_acting_tenants(sess))
            # Include the shared tenant's bucket, as for the bucket list: its
            # automation-readable secrets belong to fleet-visible infra.
            shared = access.shared_tenant_id()
            if shared:
                reach.add(shared)
        # Collect each automation-readable secret, optionally of one type only.
        out = []
        for b in sorted(reach):
            for s in _cv.list_secrets(hub, b):
                if not s.get("automation"):
                    continue  # psk-only secrets can't be read unattended
                if want_type and s.get("type") != want_type:
                    continue
                out.append({"bucket": b, "name": s["name"], "type": s.get("type", "generic"),
                            "fields": s.get("fields", []), "description": s.get("description", ""),
                            "is_admin_slot": b == _cv.ADMIN_BUCKET})
        tenants = _all_tenants(hub)
        current_passwords = [{"bucket": bucket, "label": tenants[bucket],
                             "available": bool(_rotation._current_password(hub, bucket))}
                            for bucket in sorted(reach & tenants.keys())]
        return {"secrets": out, "current_passwords": current_passwords,
                "is_global_admin": _is_global_admin(sess),
                "vault_available": _cv._vault_available(hub)}

    # ── pass-phrase ─────────────────────────────────────────────────────────
    @app.post("/tenant/cred-vault/psk")
    @_guard
    async def cv_set_psk(request: Request):
        """Set or change a bucket's pass-phrase (changing needs the old one)."""
        # Read the bucket and check reach.
        sess = _sess(request)
        body = await _body(request)
        bucket = (body.get("bucket") or "").strip()
        _require_reach(sess, bucket)
        # Save the new pass-phrase and log it.
        await _cv.set_bucket_psk(hub, bucket, body.get("new_psk") or "",
                                 old_psk=body.get("old_psk"))
        logger.info("cred-vault: pass-phrase set for bucket %s by %s", bucket, _actor(sess))
        return {"status": "ok", "bucket": bucket}

    # ── secret CRUD ─────────────────────────────────────────────────────────
    @app.post("/tenant/cred-vault/password/generate")
    async def cv_generate_password(request: Request):
        """Generate an unsaved password without reading or changing vault contents."""
        body = await _body(request)
        if (not isinstance(body, dict) or set(body) - {"bucket", "length", "numbers", "specials"}
                or not isinstance(body.get("bucket"), str)):
            raise HTTPException(status_code=400, detail="Invalid password generator options")
        _require_reach(_sess(request), body["bucket"].strip())
        try:
            password = _passwords.generate_password(
                body.get("length", 24), body.get("numbers", True), body.get("specials", True))
        except (TypeError, ValueError) as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        return JSONResponse({"password": password}, headers=_NO_STORE)

    @app.get("/tenant/cred-vault/rotation")
    async def cv_rotation_report(request: Request):
        """Return this tenant's policy and secret-free compliance report."""
        bucket = (request.query_params.get("bucket") or "").strip()
        _rotation_tenant(request, bucket)
        return JSONResponse(_rotation.report(hub, bucket), headers=_NO_STORE)

    @app.post("/tenant/cred-vault/rotation/policy")
    @_guard
    async def cv_rotation_policy(request: Request):
        """Set this tenant's rotation period without initiating device writes."""
        body = await _rotation_body(request)
        bucket = (body.get("bucket") or "").strip()
        sess = _rotation_tenant(request, bucket)
        result = await _rotation.set_policy(
            hub, bucket, body.get("period_days"), body.get("enabled"), _actor(sess))
        return {"status": "ok", "policy": result}

    @app.post("/tenant/cred-vault/rotation/stage")
    @_guard
    async def cv_rotation_stage(request: Request):
        """Stage a new password or API credential in this tenant's vault."""
        body = await _rotation_body(request)
        bucket = (body.get("bucket") or "").strip()
        sess = _rotation_tenant(request, bucket)
        result = await _rotation.stage(
            hub, bucket, body.get("name"), body.get("value"), body.get("psk") or "",
            _actor(sess))
        return {"status": "ok", **result}

    @app.get("/tenant/cred-vault/rotation/current")
    async def cv_current_password_options(request: Request):
        """Return only password names from the authorized tenant bucket."""
        bucket = (request.query_params.get("bucket") or "").strip()
        _current_tenant(request, bucket)
        report = _rotation.report(hub, bucket)
        passwords = {item["name"] for item in _cv.list_secrets(hub, bucket)
                     if item["automation"] and "password" in item["fields"]}
        return JSONResponse({"groups": [{"name": group["name"]} for group in report["groups"]
                                        if group["name"] in passwords],
                             "current_password": report["current_password"]}, headers=_NO_STORE)

    @app.post("/tenant/cred-vault/rotation/current")
    @_guard
    async def cv_rotation_current(request: Request):
        """Select the tenant's immutable scan password without changing devices."""
        body = await _rotation_body(request)
        if set(body) != {"bucket", "name", "psk"}:
            raise HTTPException(400, "Invalid current-password selection fields")
        bucket = (body.get("bucket") or "").strip()
        sess = _current_tenant(request, bucket)
        result = await _rotation.set_current_password(
            hub, bucket, body["name"], body["psk"], _actor(sess),
            refresh=not access.is_admin(sess))
        return {"status": "ok", **result}

    @app.post("/tenant/cred-vault/rotation/check")
    @_guard
    async def cv_rotation_check(request: Request):
        """Verify a tenant-owned NW target, with a bounded login-attempt budget."""
        body = await _rotation_body(request)
        bucket = (body.get("bucket") or "").strip()
        _rotation_tenant(request, bucket)
        result = await _rotation.check(
            hub, bucket, body.get("name"), body.get("device_id"))
        return {"status": "ok", **result}

    @app.post("/tenant/cred-vault/rotation/apply")
    @_guard
    async def cv_rotation_apply(request: Request):
        """Reset a supported own-tenant account to its staged vault password."""
        body = await _rotation_body(request)
        bucket = (body.get("bucket") or "").strip()
        _rotation_tenant(request, bucket)
        result = await _rotation.check(hub, bucket, body.get("name"),
                                       body.get("device_id"), apply=True)
        return {"status": "ok", **result}

    @app.post("/tenant/cred-vault/secret/description")
    @_guard
    async def cv_update_description(request: Request):
        """Edit a reachable credential's description, including retained versions."""
        body = await _body(request)
        if (not isinstance(body, dict) or set(body) != {"bucket", "name", "description", "psk"}
                or any(not isinstance(value, str) for value in body.values())):
            raise HTTPException(400, "Invalid credential description fields")
        sess = _sess(request)
        bucket = body["bucket"].strip()
        _require_reach(sess, bucket)
        # This metadata-only path cannot alter immutable values or recovery references.
        result = await _cv.update_description(
            hub, bucket, body["name"], body["description"],
            psk=body["psk"], actor=_actor(sess))
        logger.info("cred-vault: description updated for %r in %s by %s",
                    result["name"], bucket, _actor(sess))
        return {"status": "ok", **result}

    @app.post("/tenant/cred-vault/secret")
    @_guard
    async def cv_put_secret(request: Request):
        """Create or update a secret in a bucket."""
        # Read the bucket and check reach.
        sess = _sess(request)
        body = await _body(request)
        bucket = (body.get("bucket") or "").strip()
        _require_reach(sess, bucket)
        _protect_rotation_ref(bucket, (body.get("name") or "").strip())
        # The secret value must be an object of fields.
        value = body.get("value")
        if not isinstance(value, dict):
            raise HTTPException(status_code=400, detail="value must be an object")
        # Guard against a blank re-save silently STRIPPING a provider credential:
        # a DNS secret always carries a non-secret ``provider`` marker, so a form
        # that skips the (never-prefilled) password would otherwise overwrite the
        # stored secret with empty fields. Reject when every non-marker field is
        # blank — the caller must re-enter the secret rather than erase it.
        if value.get("provider"):
            cred_keys = [k for k in value if k not in ("provider",)]
            if not cred_keys or all(not str(value[k]).strip() for k in cred_keys):
                raise HTTPException(
                    status_code=400,
                    detail="credential fields are empty — re-enter the secret "
                           "(a blank save would erase the stored credential)")
        # Store it, log it, and return the stored record's details.
        res = await _cv.put_secret(
            hub, bucket, body.get("name") or "", value,
            mode=(body.get("mode") or "psk"), sec_type=(body.get("type") or "generic"),
            description=(body.get("description") or ""), psk=body.get("psk") or "",
            actor=_actor(sess))
        logger.info("cred-vault: secret %r stored in %s (mode=%s) by %s",
                    res["name"], bucket, res["mode"], _actor(sess))
        return {"status": "ok", **res}

    # Show one secret's value.
    @app.post("/tenant/cred-vault/reveal")
    @_guard
    async def cv_reveal(request: Request):
        """Reveal ONE secret's plaintext. PSK required; response is no-store so
        the value is never cached — the UI shows it once then purges it."""
        # Read the bucket and check reach.
        sess = _sess(request)
        body = await _body(request)
        bucket = (body.get("bucket") or "").strip()
        _require_reach(sess, bucket)
        # Decrypt it with the PSK, log the reveal, and return it with no-cache headers.
        value = await _cv.reveal_secret(hub, bucket, body.get("name") or "",
                                        psk=body.get("psk") or "", actor=_actor(sess))
        logger.info("cred-vault: secret %r REVEALED from %s by %s",
                    body.get("name"), bucket, _actor(sess))
        return JSONResponse(content={"status": "ok", "value": value}, headers=_NO_STORE)

    # Delete a secret.
    @app.post("/tenant/cred-vault/delete")
    @_guard
    async def cv_delete(request: Request):
        """Delete one secret from a bucket (PSK required)."""
        # Read the bucket and check reach.
        sess = _sess(request)
        body = await _body(request)
        bucket = (body.get("bucket") or "").strip()
        _require_reach(sess, bucket)
        _protect_rotation_ref(bucket, (body.get("name") or "").strip())
        # Delete it and log it.
        await _cv.delete_secret(hub, bucket, body.get("name") or "",
                                psk=body.get("psk") or "", actor=_actor(sess))
        logger.info("cred-vault: secret %r DELETED from %s by %s",
                    body.get("name"), bucket, _actor(sess))
        return {"status": "ok"}
