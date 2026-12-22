"""Setup: updates, modules, tenants, users routes."""
import asyncio
import copy

import api_tokens
import console_dpa_guard
import console_probe_fence
import console_return
# secrets makes the random tickets that fence a Global Admin's tenant switch.
import secrets
# node_name gives the human-readable name of a spoke/node.
from display_names import node_name  # sibling leaf
# Hub-wide helpers: HTTP errors, password hashing, spoke messaging and unwrapping, logging.
from api import (
    HTTPException, Request, _hash_password, _hub_msg, _invalidate_user_sessions,
    _unwrap_spoke, get_spoke_or_503, get_tenant_scoping,
    logger, time,
)
# Access-control helpers: permission resolution, shared-tenant cache and input validators.
from access import (
    ENFORCED_RIGHTS, SHARED_ACCESS_MODES, _norm_tenant_id, resolve_effective_permissions, refresh_shared_tenant,
    goes_with_deleted_tenant, granted_tenants, match_tenant_id, retired_twin_ids, tenant_among,
    session_effective_tenant,
    valid_display_name as _valid_display_name,
    valid_hostname as _valid_hostname,
    valid_identifier as _valid_identifier,
)
# Drops the cached NAC lists when a tenant write changes who reads the shared ClearPass.
from routes.cppm import drop_nac_caches


def _sharing(hub) -> dict:
    """Each tenant's shared flag and shared-access mode. Together they decide
    which tenants read the shared ClearPass (``get_cppm_spokes_for_tenant``)."""
    tenants = hub.state.tenant_state.get("tenants", {}) or {}
    return {tid: (bool(cfg.get("shared")), cfg.get("shared_access") or "auto")
            for tid, cfg in tenants.items() if isinstance(cfg, dict)}


def _clear_other_shared(hub, tenant_id: str, config: dict) -> None:
    """Single-shared invariant: a write that sets ``shared`` on a tenant
    clears the flag on every OTHER tenant, so exactly one shared tenant
    exists (otherwise the shared tenant would depend on dict order)."""
    if not config.get("shared"):
        return
    for other_tid, other_cfg in (hub.state.tenant_state.get("tenants", {}) or {}).items():
        if other_tid != tenant_id and isinstance(other_cfg, dict) and other_cfg.get("shared"):
            hub.state.update_tenant(other_tid, {"shared": False})


def _after_tenant_write(hub, before: dict) -> None:
    """Refresh the cached shared-tenant id after a tenant write, and drop the
    cached NAC lists when the write changed ``_sharing``. A cached NAC entry
    is served without re-resolving its ClearPass, so a tenant denied shared
    access, or a new shared tenant, would otherwise keep reading the old
    ClearPass's snapshot for as long as refreshes fail."""
    refresh_shared_tenant(hub)
    if _sharing(hub) != before:
        drop_nac_caches(hub)


def register(app, hub, ctx):
    """Register the update, module, spoke-name, tenant and user routes on the Hub app.

    Args: app is the FastAPI app, hub is the running hub, ctx carries shared helpers.
    """
    # Prime the shared-tenant cache at startup so the visibility gate is correct
    # before the first /setup/tenants load (refreshed again on every tenant write).
    try:
        refresh_shared_tenant(hub)
    except Exception:
        pass
    """Register tenants_users routes on the Hub app."""

    def _reauthorize_admin(request):
        """Recheck a global admin after waiting for the identity lock."""
        if not ctx._is_admin(ctx._session_user(request)):
            raise HTTPException(status_code=403, detail="Admin only")

    def _end_sessions(hub, user_id):
        """Invalidate cookies, avoiding a second token write after the durable guard."""
        if api_tokens._durable_enabled:
            _invalidate_user_sessions(hub, user_id, _skip_api_tokens=True)
        else:
            _invalidate_user_sessions(hub, user_id)

    @app.post("/setup/update")
    async def trigger_update(request: Request):
        """Manual "Update now" (footer ↻ Update / Update All).

        This runs the SAME process as the scheduled repo-sync
        (``run_repo_sync_all``) — pull ``provisioning_repos/*`` + version-gated
        hub tree pull + ``SPOKE_UPDATE`` fan-out — just triggered on demand
        instead of on the WebUI-configured interval. There is exactly ONE
        scheduler (Setup → Sync); this button is "run that cycle now".

        A manual click sends ``force_spokes=true`` so the spoke fan-out bypasses
        the per-spoke re-push cooldown/gate (the hub itself still only re-pulls
        its own tree when genuinely behind). It ALSO passes ``force=True`` so any
        resulting hub restart sentinel bypasses the maintenance-window/idle gate —
        the button's name says "Update now", so a click that pulls new code (or
        finds the process stale) restarts the hub immediately, not deferred to
        the 02:00 window. A no-op click (already current, not stale) restarts
        nothing — ``perform_update`` only restarts on ``hub_updated or
        stale_reload``, both False when current.
        """
        # Read whether the caller asked to force the spoke fan-out.
        hub = app.state.hub
        force_spokes = request.query_params.get("force_spokes", "false").lower() == "true"
        logger.info(f"API: Manual update — run_repo_sync_all(force_spokes={force_spokes}, force=True)")
        # Run the same sync cycle the scheduler runs, but right now.
        result = await hub.run_repo_sync_all(force_spokes=force_spokes, force=True)
        # Pull out the hub's own sub-result, defaulting to an empty dict.
        hub_r = result.get("hub") if isinstance(result, dict) else None
        hub_r = hub_r if isinstance(hub_r, dict) else {}
        status = hub_r.get("status") or "checked"
        # Count auxiliary provisioning repos that actually changed.
        prov = (result.get("provisioning_repos") if isinstance(result, dict) else None) or []
        prov_changed = sum(1 for r in prov if r.get("changed"))
        # Build the user-facing message, noting any updated auxiliary repos.
        message = (hub_r.get("message") or (result.get("message") if isinstance(result, dict) else None)
                   or "Update cycle complete.")
        if prov_changed:
            message = f"{message} ({prov_changed} auxiliary repo(s) updated)"
        # run_repo_sync_all is best-effort and never raises; a hub-tree error is
        # reported as status=="error" in its sub-result. Surface that as 500 so
        # the WebUI shows it, but success/checked/no_update stay 200 (avoids the
        # UI "Critical Error:" prefix on a healthy up-to-date outcome).
        if status == "error":
            logger.error("manual update: hub sub-result error: %s", message)
            raise HTTPException(status_code=500, detail=message)
        # Exact-to-the-click version context for the WebUI toast: running = the
        # startup sentinel (what this hub is running NOW), target = /opt/lm/VERSION
        # (the tip just pulled by run_repo_sync_all — what it'll restart into).
        # Same sources as the footer version indicator + the watchdog. Best-effort.
        def _read_ver(path):
            """Return the stripped contents of the file at ``path``, or "" if it cannot be read."""
            try:
                with open(path) as _f:
                    return _f.read().strip()
            except Exception:  # noqa: BLE001
                return ""
        # Report the outcome plus the running and target versions.
        return {"status": status, "message": message,
                "running_version": _read_ver("/var/lib/lm/state/running-version"),
                "target_version": _read_ver("/opt/lm/VERSION")}

    @app.post("/setup/update/spokes")
    async def trigger_spoke_updates(request: Request):
        """Send SPOKE_UPDATE to all approved spokes without restarting the Hub.

        Called by AppBuilder immediately after pushing a fix to GitHub so all deployed
        services pull the latest code before the QA service runs its test suite.
        Returns 200 with a summary once all SPOKE_UPDATE messages have been queued
        (spoke restarts happen asynchronously — poll GET /status for reconnection).
        """
        # Queue SPOKE_UPDATE for every approved spoke and return the summary.
        hub = app.state.hub
        logger.info("API: /setup/update/spokes — queuing SPOKE_UPDATE for all approved spokes")
        result = await hub.update_spokes_only()
        return result

    @app.get("/setup/modules")
    async def get_modules():
        """List installable modules and whether each one is already connected.

        Returns {"single_server_mode": bool, "modules": {id: {path, installed}}}.
        """
        # Read whether the hub runs in single-server mode.
        hub = app.state.hub
        global_config = hub.state.system_state.get("global_config", {})
        is_single_server = global_config.get("single_server_mode", False)

        # Known modules and their installer scripts; all start as not installed.
        modules = {
            "cppm":     {"path": "cppm/install.sh",              "installed": False},
            "cs":       {"path": "cs/install_cs.sh",             "installed": False},
            "dhcp":     {"path": "dhcp/install_dhcp.sh",         "installed": False},
            "dns":      {"path": "dns/install_dns.sh",           "installed": False},
            "henet":    {"path": "henet/install_henet.sh",       "installed": False},
            "ldap":     {"path": "ldap/install_ldap.sh",         "installed": False},
            "netbox":   {"path": "netbox/install.sh",            "installed": False},
            "opnsense": {"path": "opnsense/install_opnsense.sh", "installed": False},
            "pxmx":     {"path": "pxmx/install_pxmx.sh",        "installed": False},
        }

        # A module counts as installed when any connected spoke id contains its name.
        for mod in modules:
            if any(mod in sid for sid in hub.active_connections):
                modules[mod]["installed"] = True

        return {
            "single_server_mode": is_single_server,
            "modules": modules
        }

    @app.post("/setup/install-module")
    async def install_module(request: Request):
        """Install a module on demand in single-server mode by loading its role on the local agent.

        Returns the agent's LOAD_ROLE result.
        """
        # On-demand install is only allowed in single-server mode.
        hub = app.state.hub
        global_config = hub.state.system_state.get("global_config", {})
        if not global_config.get("single_server_mode", False):
            raise HTTPException(status_code=403, detail="On-demand installation is only supported in single-server mode.")

        # Read the requested module and optional fields from the body.
        try:
            data = await request.json()
            module_id = data.get("module_id")
            custom_spoke_id = data.get("spoke_id")
            display_name = data.get("display_name")

            # The module id is required.
            if not module_id:
                raise HTTPException(status_code=400, detail="Missing module_id")

            # Unified agent model: on-demand "install a module" on the
            # co-located node = loading its ROLE on the local generic agent,
            # which self-installs the role's repo + deps + host infra
            # (_install_role / --infra-only). Replaces the old per-module
            # dedicated installer + {module}-spoke-1 registration; reuses the
            # same LOAD_ROLE path as the WebUI Load Role action, so the module
            # runs as a sub-spoke {agent}-{role} (parent-auto-approved).
            _MODULE_ROLE = {
                "cppm": "cppm", "cs": "simulation", "dhcp": "dhcp", "dns": "dns",
                "henet": "henet",
                "ldap": "ldap", "netbox": "netbox", "opnsense": "opnsense",
                "pxmx": "proxmox", "nw": "network", "le": "le", "console": "console",
            }
            # Map the module id to its role name (unknown ids are used as-is).
            role = _MODULE_ROLE.get(module_id, module_id)
            # Find the local generic agent that will host the role.
            agent_id = hub.get_spoke_by_type("agent")
            if not agent_id:
                raise HTTPException(status_code=409,
                    detail="No generic agent connected to host the role — install the "
                           "agent first (install_all.sh / install_agent.sh).")
            # Ask the agent to load the role and unwrap its reply.
            result = await hub.request_response(agent_id, "LOAD_ROLE", {"role": role})
            rdata = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
            return {"status": "ok",
                    "message": f"Loading role '{role}' on agent {agent_id}.",
                    "agent_id": agent_id, "role": role, "result": rdata}
        except HTTPException:
            raise  # 4xx/503 must propagate as-is, not be re-wrapped as 500
        except Exception as e:
            logger.exception("install_module failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/setup/spoke-name")
    async def rename_spoke(request: Request):
        """Rename a spoke and optionally change its OS hostname.

        Returns a status message; the hostname change is queued if the spoke is offline.
        """
        # Read the spoke id, new display name and optional hostname.
        hub = app.state.hub
        try:
            data = await request.json()
            spoke_id = data.get("spoke_id")
            new_name = data.get("display_name")
            display_name_edited = data.get("display_name_edited") is True
            new_hostname = data.get("hostname")

            # Both spoke id and display name are required.
            if not spoke_id or not new_name:
                raise HTTPException(status_code=400, detail="Missing spoke_id or display_name")
            # Validate identifiers/hostnames BEFORE they're stored or sent to a
            # spoke. new_hostname is relayed to the spoke's SPOKE_SET_HOSTNAME,
            # which applies it via a shell ``hostname`` call — a value carrying
            # shell metacharacters would be remote command injection on the
            # spoke. display_name is stored/rendered (no shell), so it gets the
            # softer valid_display_name check (no control/shell chars).
            if not _valid_identifier(spoke_id):
                raise HTTPException(status_code=400, detail="Invalid spoke_id")
            if not _valid_display_name(new_name):
                raise HTTPException(status_code=400, detail="Invalid display_name")
            if new_hostname and not _valid_hostname(new_hostname):
                raise HTTPException(status_code=400, detail="Invalid hostname")

            # The spoke must be one the hub knows about.
            known_modules = hub.state.system_state.get("known_modules", [])
            if spoke_id not in known_modules:
                raise HTTPException(status_code=404, detail="Spoke not found")

            # Only pin the name when the operator changed it, not when this
            # form resubmits the unchanged auto-derived name with a hostname.
            spoke_pk = hub._primary_key(spoke_id)
            current = (hub.state.system_state.get("module_metadata", {})
                       .get(spoke_pk, {}))
            current_name = (current.get("display_name")
                            or hub.state.system_state.get("module_names", {}).get(spoke_pk)
                            or spoke_id)
            if display_name_edited or new_name != current_name:
                hub.state.set_module_name(spoke_pk, new_name)
                hub.state._mark_dirty()

            # Hostname change: send it now if the spoke is connected, else queue it in the mailbox.
            if new_hostname:
                if hub._primary_key(spoke_id) in hub.active_connections:
                    msg = _hub_msg(spoke_id, "SPOKE_SET_HOSTNAME", {"hostname": new_hostname})
                    await hub.send_to_spoke(msg)
                    hostname_status = "Hostname update triggered."
                else:
                    hostname_status = "Spoke not connected; hostname update will be queued."
                    msg = _hub_msg(spoke_id, "SPOKE_SET_HOSTNAME", {"hostname": new_hostname})
                    await hub.mailbox.push(msg, hub.send_to_spoke)
            else:
                hostname_status = ""

            return {"status": "ok", "message": f"Spoke {spoke_id} renamed to {new_name}. {hostname_status}".strip()}
        except HTTPException:
            raise  # 4xx must propagate as-is, not be re-wrapped as 500
        except Exception as e:
            logger.exception("rename_spoke failed")
            raise HTTPException(status_code=500, detail=str(e))

    # ── Tenants + users (/setup/tenants/*, /setup/users/*) ───────────────────
    @app.get("/setup/tenants")
    async def get_tenants():
        """List all tenants for the WebUI, always including the built-in ADMIN tenant.

        Returns {"tenants": [...], "shared_tenant_id": id or None}.
        """
        # Read the stored tenants.
        hub = app.state.hub
        tenants = hub.state.tenant_state.get("tenants", {})
        # Build one display record per tenant.
        tenant_list = [
            {
                "id": tid,
                # The built-in 'default' tenant is the global-admin scope; always
                # display it as 'ADMIN' regardless of any persisted/empty name.
                # (A stored record with name=None would otherwise fall back to the
                # 'default' id AND skip the ADMIN injection below.)
                "name": "ADMIN" if tid == "default" else (cfg.get("name") or tid),
                "slug": cfg.get("netbox_tenant_slug") or tid,
                "netbox_id": cfg.get("netbox_id"),
                "description": cfg.get("description", ""),
                # A shared tenant's spokes/resources are visible to every tenant
                # (objects still subnet-scoped). Exactly one tenant carries it.
                "shared": bool(cfg.get("shared")),
                # Shared-access mode: auto / allow / deny (Global Admin setting).
                "shared_access": cfg.get("shared_access") or "auto",
                # NetBox tenant GROUP: selectable like a tenant, but shows the
                # union of its members. The WebUI badges it and indents the
                # member tenants (tenant_group_slug) underneath it.
                "is_group": bool(cfg.get("is_tenant_group")),
                "group_slug": cfg.get("netbox_tenant_group_slug", "") if cfg.get("is_tenant_group")
                              else cfg.get("tenant_group_slug", ""),
                "members": list(cfg.get("member_tenant_slugs") or []) if cfg.get("is_tenant_group") else [],
                # The form the hub compares tenant ids in, so the WebUI matches
                # a tenant to its bindings as the hub does (Managed Devices).
                "tenant_key": _norm_tenant_id(tid),
            }
            for tid, cfg in tenants.items()
        ]
        # Add the default (ADMIN) tenant if it is not stored.
        if "default" not in [t["id"] for t in tenant_list]:
            tenant_list.insert(0, {"id": "default", "name": "ADMIN", "slug": "default", "netbox_id": None, "description": "", "shared": False, "shared_access": "auto", "is_group": False, "group_slug": "", "members": [], "tenant_key": "default"})
        # Keep the shared-tenant cache fresh whenever the list is loaded.
        shared_id = refresh_shared_tenant(hub)
        return {"tenants": tenant_list, "shared_tenant_id": shared_id}

    @app.post("/setup/sync-tenants")
    async def sync_tenants_from_netbox(request: Request):
        """Pull tenants from NetBox and upsert them into hub tenant state."""
        # NetBox (the ipam spoke) must be connected.
        hub = app.state.hub
        spoke_id = get_spoke_or_503(hub, "ipam", "NetBox")
        # Ask NetBox for its tenants; a non-SUCCESS reply is a 502.
        try:
            result = await hub.request_response(spoke_id, "NETBOX_GET_TENANTS", {})
            data = _unwrap_spoke(result)
            nb_tenants = data.get("tenants", [])
            if data.get("status") != "SUCCESS":
                raise HTTPException(status_code=502, detail=data.get("message", "NetBox error"))

            # Track which tenants were added, updated or skipped.
            added, updated, skipped = [], [], []
            nb_slugs = {t["slug"] for t in nb_tenants}

            # Upsert each NetBox tenant, keeping any extra hub-only fields it
            # already had, with one tenant-cache refresh for the whole loop.
            async with api_tokens.principal_change(
                    hub, authorize=lambda: _reauthorize_admin(request)):
                with hub.state.batch_tenant_writes():
                    for t in nb_tenants:
                        slug = t["slug"]
                        try:
                            exists = hub.state.tenant_key(slug) is not None
                            cfg = hub.state.get_tenant(slug) or {}
                            hub.state.update_tenant(slug, {
                                "name": t["name"],
                                "netbox_tenant_slug": slug,
                                "netbox_id": t["id"],
                                "description": t.get("description", ""),
                                **{k: v for k, v in cfg.items() if k not in ("name", "netbox_tenant_slug", "netbox_id", "description")},
                            })
                        except ValueError as e:
                            logger.warning("sync_tenants_from_netbox: skipped %s: %s", slug, e)
                            skipped.append(slug)
                            continue
                        (updated if exists else added).append(slug)

            # Mark state for saving.
            hub.state._mark_dirty()
            # Report what changed.
            return {
                "status": "ok",
                "added": added, "updated": updated, "skipped": skipped,
                "message": (f"Synced {len(nb_tenants)} tenant(s) from NetBox: {len(added)} added, "
                            f"{len(updated)} updated"
                            + (f", {len(skipped)} skipped (tenant id unavailable: "
                               f"{', '.join(skipped)})" if skipped else "")),
            }
        # Let HTTP errors through unchanged; wrap anything else as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("sync_tenants_from_netbox failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/setup/tenants/{tenant_id}")
    async def get_tenant_details(tenant_id: str):
        """Return one tenant's stored config, or 404 if it does not exist."""
        # Look up the tenant in hub state.
        hub = app.state.hub
        logger.info(f"API: Fetching details for tenant {tenant_id}")
        tenant = hub.state.get_tenant(tenant_id)
        if tenant is None:
            logger.warning(f"API: Tenant {tenant_id} not found in state.")
            raise HTTPException(status_code=404, detail=f"Tenant {tenant_id} not found")
        return {"tenant_id": tenant_id, "config": tenant}

    @app.get("/api/tenant/scoping")
    async def get_current_tenant_scoping(request: Request, tenant: str = None):
        """Return a tenant's spoke scoping (NetBox slug, Proxmox tag, LDAP base DN).

        Scoped to the caller (fleet rule 6.1). A Global Admin may name any
        tenant, and with no ``?tenant=`` gets the hub's active tenant. Anyone
        else gets only a tenant they hold: a ``?tenant=`` they do not hold
        falls back to their own tenant, as every scoped read does
        (session_effective_tenant). A user with no tenant, or whose tenant
        has no record of its own, gets empty scoping: never the hub's active
        tenant (the one a Global Admin last marked active, POST
        /setup/tenant), nor a legacy twin's record.
        """
        hub = app.state.hub
        # The middleware refuses unauthenticated calls; this keeps the route
        # closed if it is ever mounted without it.
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        if ctx._is_admin(sess):
            return get_tenant_scoping(hub, tenant)
        own = session_effective_tenant(sess, tenant)
        # Read the caller's tenant under its stored spelling (a grant may
        # differ from it in case or surrounding spaces), and by that exact key
        # only. get_tenant also ignores surrounding spaces, so it would hand
        # over a legacy twin's record: for a grant that names no one tenant
        # ("ACME" beside " ACME ", where tenant_key raises ValueError), or for
        # the built-in "default", which has no record, beside a " default ".
        try:
            key = hub.state.tenant_key(own) if own else None
        except ValueError:
            key = None
        if key is None or key not in (hub.state.tenant_state.get("tenants") or {}):
            return {"netbox_tenant_slug": "", "proxmox_tag": "", "ldap_base_dn": "", "tenant_id": own}
        return get_tenant_scoping(hub, key)

    @app.post("/setup/tenants")
    async def create_tenant(request: Request):
        """Create an empty tenant record and provision its LDAP OU (best effort).

        Expects JSON {"tenant_id": ...}.
        """
        # Read the tenant id from the body; it is required.
        hub = app.state.hub
        try:
            data = await request.json()
            tenant_id = data.get("tenant_id")
            # A blank id names no tenant (as a scope it would read as no
            # selection), so it is refused like a missing one.
            if not tenant_id or not str(tenant_id).strip():
                raise HTTPException(status_code=400, detail="Missing tenant_id")
            # Tenant ids are not case-sensitive (access._norm_tenant_id): refuse
            # another spelling of a stored tenant or of the built-in default,
            # in case or surrounding spaces, or of several (ValueError). Compared
            # stripped, " ACME " passed, merged nothing into "ACME" and replied
            # "created".
            async with api_tokens.principal_change(
                    hub, authorize=lambda: _reauthorize_admin(request)):
                try:
                    key = hub.state.tenant_key(tenant_id)
                except ValueError as e:
                    # Several stored tenants, or one and a deleted twin.
                    raise HTTPException(status_code=409, detail=str(e))
                if key is not None and str(key) != str(tenant_id):
                    raise HTTPException(status_code=409, detail=(
                        f"Tenant '{key}' already exists (tenant ids are not case-sensitive)"))

                try:
                    hub.state.update_tenant(tenant_id, {})
                except ValueError as exc:
                    raise HTTPException(status_code=409, detail=str(exc)) from exc
                hub.state._mark_dirty()
                refresh_shared_tenant(hub)
            # TENANT == OU (1:1): stand up the tenant's directory OU
            # (ou=<slug>,<base_dn>) on the LDAP mirror. Best-effort — the OU is
            # idempotent (case-insensitive) and re-provisionable via the backfill
            # endpoint, so a disconnected directory spoke doesn't fail tenant
            # creation.
            try:
                await hub.provision_tenant_ou(tenant_id)
            except Exception:  # noqa: BLE001
                logger.debug("create_tenant: OU provisioning skipped", exc_info=True)
            return {"status": "ok", "message": f"Tenant {tenant_id} created."}
        # Let HTTP errors (400, 409) through unchanged; wrap anything else as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("create_tenant failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.delete("/setup/tenants/{tenant_id}")
    async def delete_tenant(tenant_id: str, request: Request):
        """Serialize tenant deletion with shared-console DPA binding changes."""
        try:
            guard = console_dpa_guard.guard_for(app.state.hub)
            async with guard.lock:
                return await _delete_tenant(tenant_id, request, guard)
        except (console_dpa_guard.ConsoleDpaGuardError, console_probe_fence.ConsoleProbeFenceError) as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    async def _delete_tenant(tenant_id: str, request: Request, guard):
        """Remove a tenant's registry record + detach it from every user.

        Global-Admin-only (the whole ``/setup`` prefix is admin-gated by the
        middleware). Guardrails: the built-in ``default`` tenant can't be
        deleted, and a tenant that still owns approved spokes is rejected (the
        operator must re-bind or decommission those spokes first) so we never
        orphan a spoke to a nonexistent tenant. Per-module DATA (NetBox objects,
        simulations, LDAP OU, …) is intentionally left untouched — use Migrate
        Data first if it must be moved/purged; this only removes the tenant
        shell + user assignments.
        """
        # The stored tenant this id names: its exact spelling, else the one
        # tenant it names ignoring case and surrounding spaces (several is a
        # 409, StateManager.tenant_key). The built-in Admin tenant can never be
        # deleted; a legacy record spelt "Default" beside it is a tenant of its
        # own (access._case_collisions), so it can be. So can a legacy record
        # with a blank id, by that exact id (tenant_key names no tenant for a
        # blank id).
        hub = app.state.hub
        stored = set(map(str, hub.state.tenant_state.get("tenants", {}) or {}))
        try:
            clean = tenant_id if tenant_id in stored else hub.state.tenant_key(tenant_id)
        except ValueError as e:
            raise HTTPException(status_code=409, detail=str(e))
        if clean == "default":
            raise HTTPException(status_code=400, detail="The default tenant cannot be deleted.")
        # The tenant must exist.
        if clean is None or hub.state.get_tenant(clean) is None:
            raise HTTPException(status_code=404, detail=f"Tenant {(tenant_id or '').strip()} not found")
        # Refuse while any spoke is still bound to this tenant — deleting would
        # orphan the binding. A tag in another case is bound to it too (the
        # access checks match tags in any case), except the exact id of a
        # remaining twin (goes_with_deleted_tenant); a blank tag is an
        # unassigned spoke, bound to no tenant. List the bound spokes so the UI
        # can name them.
        meta = hub.state.system_state.get("module_metadata", {}) or {}
        remaining = (stored - {clean}) | {"default"}
        bound = [
            node_name(hub.state.system_state, sid)
            for sid, m in meta.items()
            if isinstance(m, dict) and str(m.get("tenant_id") or "").strip()
            and goes_with_deleted_tenant(m.get("tenant_id"), clean, remaining)
        ]
        if bound:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Tenant '{clean}' still has {len(bound)} bound spoke(s): "
                    f"{', '.join(map(str, bound[:8]))}"
                    f"{'…' if len(bound) > 8 else ''}. Re-bind or decommission "
                    "them (Setup → Spokes) before deleting the tenant."
                ),
            )

        def reauthorize():
            """Recheck the caller, tenant and spoke bindings under the lock."""
            _reauthorize_admin(request)
            current = set(map(str, hub.state.tenant_state.get("tenants", {}) or {}))
            if clean not in current or hub.state.get_tenant(clean) is None:
                raise HTTPException(status_code=409, detail="Tenant changed; retry")
            remaining_now = (current - {clean}) | {"default"}
            current_meta = hub.state.system_state.get("module_metadata", {}) or {}
            if any(isinstance(m, dict) and str(m.get("tenant_id") or "").strip()
                   and goes_with_deleted_tenant(m.get("tenant_id"), clean, remaining_now)
                   for m in current_meta.values()):
                raise HTTPException(status_code=409, detail="Tenant has bound spokes; retry")

        def targets():
            """Find detached users and tenant-bound keys before removing the tenant."""
            remaining_now = (set(map(str, hub.state.tenant_state.get("tenants", {}) or {}))
                             - {clean}) | {"default"}
            users = hub.state.system_state.get("users", {}) or {}
            detached = [uid for uid, user in users.items()
                        if any(goes_with_deleted_tenant(t, clean, remaining_now)
                               for t in (user.get("tenants") or []))]
            return detached, [clean]

        async with api_tokens.principal_change(
                hub, authorize=reauthorize, targets=lambda: ([], [])):
            prepared = await console_return.prepare_deletion(hub, clean, guard)
            if prepared and clean not in guard.ready_deletions():
                return {"status": "pending", "message":
                        "Tenant remains active until consoles reconnect and access is revoked."}
            if prepared:
                try:
                    fence = await asyncio.to_thread(console_probe_fence.fence_for, hub)
                    fence.require_drained()
                except console_probe_fence.ConsoleProbeFenceError as exc:
                    logger.warning("Tenant deletion %s remains pending: %s", clean, exc)
                    return {"status": "pending", "message":
                            "Tenant remains active while console sync work is unconfirmed."}
        def recheck_ready():
            """Recheck the accepted intent before revoking any credentials."""
            if prepared:
                fence.require_drained()
                console_return.assert_console_set_unchanged(hub, guard, clean)
                current = set(map(str, hub.state.tenant_state.get("tenants", {}) or {}))
                remaining_now = (current - {clean}) | {"default"}
                metadata = hub.state.system_state.get("module_metadata", {}) or {}
                if any(isinstance(item, dict) and goes_with_deleted_tenant(
                        item.get("tenant_id"), clean, remaining_now) for item in metadata.values()):
                    raise console_dpa_guard.ConsoleDpaGuardError("A spoke is bound to the tenant")

        recheck_ready()
        async with api_tokens.principal_change(hub, authorize=recheck_ready, targets=targets):
            recheck_ready()
            before = _sharing(hub)
            detached = hub.state.delete_tenant(clean)
            if detached is None:
                raise HTTPException(status_code=404, detail=f"Tenant {clean} not found")
            for user_id in detached:
                _end_sessions(hub, user_id)
            if hasattr(hub, "warm_drop"):
                hub.warm_drop("nw_topology", (clean,), exact=False)
            await hub.state.save_state_now()
            if prepared:
                await asyncio.to_thread(guard.commit_deletion, clean)
            # Invoke the budget module's purge hook (wired via register())
            on_tenant_delete = getattr(hub, "on_tenant_delete", None)
            if callable(on_tenant_delete):
                on_tenant_delete(clean)
            _after_tenant_write(hub, before)
        return {"status": "ok", "message": f"Tenant {clean} deleted."}

    @app.post("/setup/ldap/provision-ous")
    async def provision_all_tenant_ous(request: Request):
        """Backfill: (re)provision the per-tenant OU (ou=<slug>,<base_dn>) for
        EVERY existing tenant on the directory mirror. Global-Admin-only (under
        the /setup gate). Idempotent case-insensitively, so it's safe to re-run;
        covers tenants created before the directory spoke existed and the
        sync-tenants path."""
        # Read all stored tenants.
        hub = app.state.hub
        tenants = (hub.state.tenant_state.get("tenants", {}) or {})
        # Provision each tenant's OU, recording success or the error per tenant.
        results = {}
        for tid in list(tenants.keys()):
            try:
                await hub.provision_tenant_ou(tid)
                results[tid] = "ok"
            except Exception as e:  # noqa: BLE001
                results[tid] = f"error: {e}"
        return {"status": "ok", "provisioned": len(results), "results": results}

    def _check_shared_access(config):
        """Reject an unknown shared-access mode (Global-Admin-only field)."""
        if "shared_access" in config and config["shared_access"] not in SHARED_ACCESS_MODES:
            raise HTTPException(status_code=400,
                                detail=f"shared_access must be one of {', '.join(SHARED_ACCESS_MODES)}")

    # The one tenant-switch ticket issued and not used yet (None: there is
    # none). Kept in memory only, so no ticket from before a hub restart works.
    _switch = {"ticket": None}

    @app.post("/setup/tenant/switch-ticket")
    async def tenant_switch_ticket():
        """Issue the ticket for the next tenant switch and name the active tenant.

        Issuing a ticket voids the previous one, so a switch POST still on its
        way under an older ticket can no longer change the active tenant (it
        gets 409). The tenant returned is therefore final for every ticketed
        switch sent before this call.

        Voiding the old ticket and reading the tenant are one step: the hub
        serves every request on one event loop and this handler has no await,
        so no request runs in between. Keep it ``async`` with no await: a plain
        ``def`` would run in the thread pool, beside the switch POST's check.

        A POST, not a GET, because it changes hub state: the middleware then
        keeps it from read-only accounts as well as from anyone but a Global
        Admin (/setup/* is Global-Admin-only).

        Returns {"ticket": ..., "active_tenant": ...}, the tenant id as stored.
        """
        hub = app.state.hub
        _switch["ticket"] = secrets.token_urlsafe(16)
        active = hub.state.system_state.get("active_tenant", "default") or "default"
        return {"ticket": _switch["ticket"], "active_tenant": active}

    @app.post("/setup/tenant")
    async def update_tenant(request: Request):
        """Create or update a tenant's config, optionally making it shared or active.

        Expects JSON {"tenant_id": ..., "config": {...}}. The WebUI's tenant
        switch adds "switch_ticket" (see tenant_switch_ticket): the switch is
        then applied only while that ticket is the latest one issued.
        """
        # Read the tenant id (default: "default") and the config changes.
        hub = app.state.hub
        try:
            data = await request.json()
            async with api_tokens.principal_change(
                    hub, authorize=lambda: _reauthorize_admin(request)):
                # Check the switch ticket only after waiting; no await follows
                # before setting the active tenant.
                if "switch_ticket" in data:
                    if not data["switch_ticket"] or data["switch_ticket"] != _switch["ticket"]:
                        raise HTTPException(
                            status_code=409,
                            detail="This tenant switch was not applied: a newer tenant switch was "
                                   "requested after it. Pick the tenant again.")
                    _switch["ticket"] = None
                tenant_id = data.get("tenant_id", "default")
                if tenant_id is None or not str(tenant_id).strip():
                    raise HTTPException(status_code=400, detail="Missing tenant_id")
                config = data.get("config", {})
                if not isinstance(config, dict):
                    raise HTTPException(status_code=400, detail="Tenant config must be an object")
                if "royal_sync" in config:
                    raise HTTPException(status_code=400, detail="Use Royal SSH settings to change royal_sync")
                _check_shared_access(config)
                tenant_id = hub.state.tenant_key(tenant_id) or tenant_id
                try:
                    console_dpa_guard.check_tenant_creation(hub.state, tenant_id)
                except ValueError as exc:
                    raise HTTPException(status_code=409, detail=str(exc)) from exc
                before = _sharing(hub)
                _clear_other_shared(hub, tenant_id, config)
                hub.state.update_tenant(tenant_id, config)
                if config.get("active"):
                    hub.state.set_active_tenant(tenant_id)
                hub.state._mark_dirty()
                _after_tenant_write(hub, before)

            return {"status": "ok", "message": f"Tenant {tenant_id} updated."}
        # An HTTP error raised above (the 409 and the 400s) keeps its own
        # status and message; any other failure is reported as a bad request.
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Invalid request: {str(e)}")

    @app.post("/setup/generate-secret")
    async def generate_secret(request: Request):
        """Generate a first-connection secret for a spoke so it can enrol.

        Returns {"spoke_id": ..., "secret": ...}.
        """
        # Read the spoke id; it is required.
        hub = app.state.hub
        try:
            data = await request.json()
            spoke_id = data.get("spoke_id")
            if not spoke_id:
                raise HTTPException(status_code=400, detail="Missing spoke_id")

            # Create the secret under the spoke's primary key.
            secret = hub.key_manager.generate_first_secret(hub._primary_key(spoke_id))
            return {"spoke_id": spoke_id, "secret": secret}
        except HTTPException:
            raise  # 400 must propagate as-is, not be re-wrapped as 500
        except Exception as e:
            logger.exception("generate_secret failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/setup/users/assign-tenant")
    async def assign_user_tenant(request: Request):
        """Add a user to a tenant and log out their existing sessions."""
        # Read user and tenant ids; both are required.
        hub = app.state.hub
        try:
            data = await request.json()
            user_id = data.get("user_id")
            tenant_id = data.get("tenant_id")

            if not user_id or not tenant_id or not str(tenant_id).strip():
                raise HTTPException(status_code=400, detail="Missing user_id or tenant_id")

            # The tenant must exist.
            if not hub.state.get_tenant(tenant_id):
                raise HTTPException(status_code=404, detail=f"Tenant {tenant_id} not found")

            # The protected admin account may not be tenant-scoped.
            users = hub.state.system_state.get("users", {})
            if users.get(user_id, {}).get("protected"):
                raise HTTPException(status_code=403, detail="The protected admin account cannot be assigned to a tenant")

            def reauthorize():
                """Recheck the caller and target after waiting for the lock."""
                _reauthorize_admin(request)
                if not hub.state.get_tenant(tenant_id):
                    raise HTTPException(status_code=404, detail=f"Tenant {tenant_id} not found")
                if hub.state.system_state.get("users", {}).get(user_id, {}).get("protected"):
                    raise HTTPException(status_code=403, detail="The protected admin account cannot be assigned to a tenant")

            async with api_tokens.principal_change(hub, [user_id], authorize=reauthorize):
                hub.state.assign_user_to_tenant(user_id, tenant_id)
                _end_sessions(hub, user_id)
            return {"status": "ok", "message": f"User {user_id} assigned to tenant {tenant_id}"}
        except HTTPException:
            raise  # 400/404/403 must propagate as-is, not be re-wrapped as 500
        except Exception as e:
            logger.exception("assign_user_tenant failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/setup/users/remove-tenant")
    async def remove_user_tenant(request: Request):
        """Remove a user from a tenant and log out their existing sessions."""
        # Read user and tenant ids; both are required.
        hub = app.state.hub
        try:
            data = await request.json()
            user_id = data.get("user_id")
            tenant_id = data.get("tenant_id")

            if not user_id or not tenant_id:
                raise HTTPException(status_code=400, detail="Missing user_id or tenant_id")

            async with api_tokens.principal_change(
                    hub, [user_id], authorize=lambda: _reauthorize_admin(request)):
                hub.state.remove_user_from_tenant(user_id, tenant_id)
                _end_sessions(hub, user_id)
            return {"status": "ok", "message": f"User {user_id} removed from tenant {tenant_id}"}
        except HTTPException:
            raise  # 400 must propagate as-is, not be re-wrapped as 500
        except Exception as e:
            logger.exception("remove_user_tenant failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/setup/users/set-tenants")
    async def set_user_tenants(request: Request):
        """Batch tenant-membership change for ONE user in a single call. The User
        edit form sends its full add/remove delta here instead of one
        assign-tenant / remove-tenant POST per changed tenant. Adds + removes are
        applied, then the user's sessions are invalidated ONCE."""
        # Read the user id and the lists of tenants to add and remove.
        hub = app.state.hub
        try:
            data = await request.json()
            user_id = data.get("user_id")
            add = data.get("add") or []
            remove = data.get("remove") or []
            # Validate the input.
            if not user_id:
                raise HTTPException(status_code=400, detail="Missing user_id")
            if not isinstance(add, list) or not isinstance(remove, list):
                raise HTTPException(status_code=400, detail="add/remove must be lists")
            # The protected admin account may not be added to any tenant.
            users = hub.state.system_state.get("users", {})
            if users.get(user_id, {}).get("protected") and add:
                raise HTTPException(status_code=403,
                    detail="The protected admin account cannot be assigned to a tenant")
            def reauthorize():
                """Recheck the caller and protected account after waiting."""
                _reauthorize_admin(request)
                if hub.state.system_state.get("users", {}).get(user_id, {}).get("protected") and add:
                    raise HTTPException(status_code=403,
                                        detail="The protected admin account cannot be assigned to a tenant")

            def targets():
                """Avoid invalidating a user when the request cannot change membership."""
                changes = remove or any(tid is not None and str(tid).strip()
                                        and hub.state.get_tenant(tid) for tid in add)
                return ([user_id] if changes else [], [])

            async with api_tokens.principal_change(hub, authorize=reauthorize, targets=targets):
                assigned, removed, errors = [], [], []
                # Remove before adding: case-variant grants may name the same tenant.
                for tid in remove:
                    hub.state.remove_user_from_tenant(user_id, tid)
                    removed.append(tid)
                for tid in add:
                    if tid is None or not str(tid).strip():
                        errors.append("blank tenant id")
                        continue
                    if not hub.state.get_tenant(tid):
                        errors.append(f"tenant {tid} not found")
                        continue
                    hub.state.assign_user_to_tenant(user_id, tid)
                    assigned.append(tid)
                if assigned or removed:
                    _end_sessions(hub, user_id)
            return {"status": "ok", "assigned": assigned, "removed": removed, "errors": errors}
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("set_user_tenants failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/setup/users")
    async def get_users():
        """List all users without password hashes, with their effective permissions."""
        # Read the stored users.
        hub = app.state.hub
        raw = hub.state.system_state.get("users", {})
        # Strip password hashes; surface the RBAC-resolved effective permissions
        # (group + per-user union) alongside the stored per-user overrides so the
        # UI can show what a user actually gets vs. what's set directly on them.
        safe = {}
        # Copy each user without the hash and add groups and effective permissions.
        for uid, u in raw.items():
            rec = {k: v for k, v in u.items() if k != "password_hash"}
            rec["groups"] = u.get("groups", [])
            rec["effective_permissions"] = resolve_effective_permissions(hub, u)
            safe[uid] = rec
        return {"users": safe}

    @app.post("/setup/users")
    async def update_user(request: Request):
        """Create or update a user: permissions, password, auth type, tenant and groups."""
        # Read the fields from the body; groups=None means leave groups unchanged.
        hub = app.state.hub
        try:
            data = await request.json()
            user_id = data.get("user_id")
            permissions = data.get("permissions", {})
            password = data.get("password", "")
            auth_type = data.get("auth_type", "local")
            tenant_id = data.get("tenant_id")
            groups = data.get("groups")  # None = leave unchanged; list = replace
            # A blank tenant id names no tenant: treat it as none sent.
            if tenant_id is not None and not str(tenant_id).strip():
                tenant_id = None

            # The user id is required.
            if not user_id:
                raise HTTPException(status_code=400, detail="Missing user_id")

            # Get (or create) the users table and this user's current record.
            users = hub.state.system_state.setdefault("users", {})
            was_present = user_id in users
            existing = copy.deepcopy(users.get(user_id, {}))

            # Create vs edit: the WebUI "Add New User" flow sends create=true.
            # Reject an already-existing user_id on create so the modal can't
            # silently upsert — and demote — an existing user (e.g. reusing a
            # non-protected admin's id with System Admin unchecked). The edit
            # modal does not send create, so edits still upsert as before.
            if data.get("create") and user_id in users:
                raise HTTPException(status_code=409, detail="User already exists")

            # Anti-lockout: protected account cannot be demoted or assigned to a tenant
            if existing.get("protected"):
                permissions = existing.get("permissions", {"role": "admin"})
                tenant_id = None  # ignore any tenant assignment attempt

            # Keep the two admin-flag forms (role + boolean) in sync on every
            # write so the WebUI role selector and _is_admin() never diverge —
            # a role-only admin would otherwise show unchecked and an edit could
            # drop the role, silently demoting the user.
            _p = permissions or {}
            if _p.get("admin") or _p.get("role") == "admin":
                permissions = {**_p, "admin": True, "role": "admin"}
            elif _p.get("role") == "tenant_admin" or _p.get("tenant_admin"):
                # Tenant Admin tier: authoritative role, NO admin flag (so
                # is_admin() stays False — the tier is tenant-confined, not
                # system-wide). Clear any stray admin flag so a Global→tenant
                # demotion takes effect rather than leaving a latent Global.
                # Accept both the role form (role:"tenant_admin") and the flag
                # form (tenant_admin:true) the WebUI checkbox sends — normalize
                # to the role form for storage consistency.
                permissions = {**_p}
                permissions.pop("admin", None)
                permissions.pop("tenant_admin", None)
                permissions["role"] = "tenant_admin"

            # Merge the changes into the existing record and stamp the update time.
            entry = {
                **copy.deepcopy(existing),
                "permissions": permissions,
                "auth_type": auth_type,
                "updated_at": time.time(),
            }
            # Group membership (RBAC). Only touched when the caller sends a
            # `groups` list, so older edit payloads that omit it don't wipe it.
            # Protected accounts stay admin regardless, so groups are moot there.
            if groups is not None and not existing.get("protected"):
                # groups must be a list; unknown group names are dropped.
                if not isinstance(groups, list):
                    raise HTTPException(status_code=400, detail="groups must be a list")
                valid = hub.state.system_state.get("permission_groups", {})
                entry["groups"] = [g for g in groups if g in valid]
            # Store a new password hash only when a password was given.
            if password:
                entry["password_hash"] = _hash_password(password)
            # Assigned tenants. Accept a `tenants` LIST (the Add/Edit User modal's
            # multi-select) — authoritative so an edit can also REMOVE tenants —
            # and/or a single legacy `tenant_id` (unioned in). Ignored for
            # protected accounts (anti-lockout; tenant_id was cleared above). This
            # is the Global-admin path, so no ownership filtering — that is the
            # tenant-scoped /tenant/... route's job.
            # The optional tenants list must be a list.
            tenants_list = data.get("tenants")
            if tenants_list is not None and not isinstance(tenants_list, list):
                raise HTTPException(status_code=400, detail="tenants must be a list")
            # Protected accounts keep their tenants untouched.
            if not existing.get("protected"):
                # A tenants list replaces membership (plus any legacy tenant_id);
                # blank entries name no tenant and are dropped.
                if tenants_list is not None:
                    wanted = set(granted_tenants(tenants_list))
                    if tenant_id:
                        wanted.add(tenant_id)
                    entry["tenants"] = sorted(wanted)
                # Only a single tenant_id: add it to the existing list.
                elif tenant_id:
                    entry.setdefault("tenants", [])
                    if tenant_id not in entry["tenants"]:
                        entry["tenants"].append(tenant_id)
            # A Tenant Admin is tenant-confined (check_tenant_access /
            # filter_session deny-by-default for tenantless users since
            # 21d483e); require ≥1 assigned tenant at config time so a
            # misconfigured tenant admin isn't silently created with no access.
            if entry.get("permissions", {}).get("role") == "tenant_admin" and not entry.get("tenants"):
                raise HTTPException(
                    status_code=400,
                    detail="Tenant Admin requires at least one assigned tenant",
                )
            def reauthorize():
                """Reject a stale caller or target after waiting for the lock."""
                _reauthorize_admin(request)
                if (user_id in users) != was_present or users.get(user_id, {}) != existing:
                    raise HTTPException(status_code=409, detail="User changed; retry")

            async with api_tokens.principal_change(hub, [user_id], authorize=reauthorize):
                users[user_id] = entry
                await hub.state.save_state_now()
                _end_sessions(hub, user_id)

            return {"status": "ok", "message": f"User {user_id} updated."}
        # Let HTTP errors through unchanged; wrap anything else as a 500.
        except HTTPException:
            raise  # 400/409 (e.g. "User already exists") must reach the client, not become 500
        except Exception as e:
            logger.exception("update_user failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/setup/users/{user_id}/set-password")
    async def set_user_password(user_id: str, request: Request):
        """Set a new password for an existing user and log out their sessions."""
        # Read the new password; it is required.
        hub = app.state.hub
        try:
            data = await request.json()
            password = data.get("password", "")
            if not password:
                raise HTTPException(status_code=400, detail="Password required")
            # The user must exist.
            users = hub.state.system_state.get("users", {})
            if user_id not in users:
                raise HTTPException(status_code=404, detail="User not found")
            existing = copy.deepcopy(users[user_id])

            def reauthorize():
                """Reject a stale caller or target after waiting for the lock."""
                _reauthorize_admin(request)
                if users.get(user_id) != existing:
                    raise HTTPException(status_code=409, detail="User changed; retry")

            async with api_tokens.principal_change(hub, [user_id], authorize=reauthorize):
                users[user_id]["password_hash"] = _hash_password(password)
                await hub.state.save_state_now()
                _end_sessions(hub, user_id)
            return {"status": "ok"}
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("set_user_password failed")
            raise HTTPException(status_code=500, detail=str(e))

    # ── Tenant-scoped user management (Phase 2) ───────────────────────────────
    # A tenant Admin may manage the operators of its own tenant(s) WITHOUT any
    # system-wide power: it can create a user (force-assigned to an owned
    # tenant), edit a user's module rights / password, set a password, and
    # remove a user from one of its tenants. The /setup/users* routes stay
    # Global-Admin-only (the middleware's /setup/ gate is untouched); these
    # /api/tenant/{tenant}/users* routes are the tenant-scoped path.
    #
    # Safety rules (tenant_admin caller; Global admin is unconstrained):
    #   * the path {tenant} must be in the caller's user.tenants (gate + the
    #     middleware's ?tenant= scoping both enforce this);
    #   * a tenant_admin may only MODIFY a user whose tenants ⊆ the admin's
    #     tenants (so a perm/password change can't bleed into a tenant the
    #     admin doesn't own), and who is NOT an admin-tier user (no editing a
    #     Global admin or another tenant Admin) and NOT protected;
    #   * a tenant_admin may NEVER grant the admin or tenant_admin role
    #     (no privilege escalation via the tenant admin) — only module rights;
    #   * a tenant_admin may only ASSIGN tenants it owns (intersect any body
    #     tenants with its own);
    #   * "delete" here is "remove from my tenant" (non-destructive across
    #     other tenants): the user record survives, minus this tenant. A user
    #     left with no tenants is inert (deny-by-default, 21d483e). Deleting the
    #     user RECORD entirely stays Global-Admin-only.

    def _ta_gate(request: Request, tenant: str):
        """Auth + tier + tenant-ownership gate for the tenant-scoped user and
        tenant routes. Returns ``(session, key)``: ``key`` is the stored id of
        the tenant the path names (StateManager.tenant_key), and the route
        uses it from then on, since a path, a grant and a stored id may spell
        one tenant in different cases. A Global Admin (any existing tenant) or
        a tenant Admin (a tenant it is granted, compared as tenant_among
        compares) passes; a plain authenticated user is blocked — user
        management is an admin operation, even at the tenant tier."""
        sess = ctx._session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        is_global = ctx._is_admin(sess)
        if not (is_global or ctx._is_tenant_admin(sess)):
            raise HTTPException(status_code=403, detail="Admin access required")
        # A blank path tenant names no tenant; a Global Admin passing one
        # would otherwise file users under a blank grant.
        if not str(tenant or "").strip():
            raise HTTPException(status_code=400, detail="Missing tenant")
        # Find the one stored tenant the path names. Several (twins saved
        # before ids were kept unique; the exact id names one) is a 409 for a
        # Global Admin and names no tenant for a tenant Admin.
        try:
            key = app.state.hub.state.tenant_key(tenant)
        except ValueError as e:
            if is_global:
                raise HTTPException(status_code=409, detail=str(e))
            key = None
        # A Global Admin may manage any tenant, a tenant Admin one it is
        # granted. Only then is a tenant with no record a 404, so a tenant
        # Admin learns nothing about tenants it is not granted.
        if not (is_global or tenant_among(tenant if key is None else key, _admin_tenants(sess))):
            raise HTTPException(status_code=403,
                                detail=f"Not authorized for tenant '{tenant}'")
        if key is None:
            raise HTTPException(status_code=404, detail=f"Tenant {tenant} not found")
        return sess, key

    def _admin_tenants(sess) -> set:
        """Return the set of tenant ids assigned to the session's user."""
        return set((sess or {}).get("user", {}).get("tenants") or [])

    def _reauthorize_tenant_user(request, tenant, caller_user, user_id, original):
        """Recheck the tenant-admin session and target under the identity lock."""
        current, current_tenant = _ta_gate(request, tenant)
        if current_tenant != tenant or current.get("user") != caller_user:
            raise HTTPException(status_code=403, detail="Admin session changed; retry")
        users = app.state.hub.state.system_state.get("users", {})
        if users.get(user_id) != original:
            raise HTTPException(status_code=409, detail="User changed; retry")

    def _is_target_admin_tier(target_user: dict) -> bool:
        """Return True if the user is a Global Admin or a Tenant Admin."""
        # Admin tier means the admin flag or an admin/tenant_admin role.
        tp = (target_user or {}).get("permissions", {}) or {}
        return bool(tp.get("admin") or tp.get("role") in ("admin", "tenant_admin"))

    def _reject_role_escalation(permissions: dict):
        """A tenant Admin may only grant module rights, never an admin tier."""
        # Refuse the Global Admin role in either form (flag or role).
        _p = permissions or {}
        if _p.get("admin") or _p.get("role") == "admin":
            raise HTTPException(status_code=400,
                                detail="Tenant admin cannot grant Global Admin")
        # Refuse the Tenant Admin role in either form (flag or role).
        if _p.get("role") == "tenant_admin" or _p.get("tenant_admin"):
            raise HTTPException(status_code=400,
                                detail="Tenant admin cannot grant the tenant Admin role")

    def _normalize_tenant_admin_perms(permissions: dict) -> dict:
        """Drop the admin/tenant_admin keys a client might send and keep only
        the recognised module rights (so a tenant_admin's grant is always a
        plain module-right set, never a tier). Mirrors upsert_group's allowlist."""
        # Copy and drop every admin-tier key.
        _p = dict(permissions or {})
        _p.pop("admin", None)
        _p.pop("tenant_admin", None)
        _p.pop("role", None)
        # Keep only ENFORCED_RIGHTS (+ console_write) — no synthetic keys.
        allowed = set(ENFORCED_RIGHTS)
        return {k: bool(v) for k, v in _p.items() if k in allowed and v}

    @app.get("/api/tenant/{tenant}/users")
    async def ta_get_tenant_users(tenant: str, request: Request):
        """List the users who are members of {tenant} (tenant ∈ their tenants).
        A tenant Admin sees its own tenant's roster; a Global Admin may list
        any. Password hashes are stripped; effective_permissions are resolved."""
        # Check the caller may manage users in this tenant.
        _sess, tenant = _ta_gate(request, tenant)
        hub = app.state.hub
        # Collect members of this tenant, without password hashes, with effective rights.
        raw = hub.state.system_state.get("users", {})
        out = {}
        for uid, u in raw.items():
            if tenant_among(tenant, u.get("tenants")):
                rec = {k: v for k, v in u.items() if k != "password_hash"}
                rec["groups"] = u.get("groups", [])
                rec["effective_permissions"] = resolve_effective_permissions(hub, u)
                out[uid] = rec
        return {"users": out, "tenant": tenant}

    @app.post("/api/tenant/{tenant}/users")
    async def ta_create_tenant_user(tenant: str, request: Request):
        """Create a user force-assigned to {tenant} (an owned tenant). A tenant
        Admin may only grant module rights (never admin/tenant_admin). The new
        user starts with tenants=[{tenant}] — additional owned tenants can be
        added later via the edit route. Reject if the user_id already exists
        (the WebUI Add-User modal sends create=true semantics)."""
        # Check the caller may manage users in this tenant.
        sess, tenant = _ta_gate(request, tenant)
        hub = app.state.hub
        try:
            # Read the new user's fields.
            data = await request.json()
            user_id = data.get("user_id")
            permissions = data.get("permissions", {})
            password = data.get("password", "")
            auth_type = data.get("auth_type", "local")

            # The user id is required, and no admin role may be granted.
            if not user_id:
                raise HTTPException(status_code=400, detail="Missing user_id")
            _reject_role_escalation(permissions)

            # Refuse to overwrite an existing user.
            users = hub.state.system_state.setdefault("users", {})
            if user_id in users:
                raise HTTPException(status_code=409, detail="User already exists")

            # Build the record with only module rights and this tenant.
            perms = _normalize_tenant_admin_perms(permissions)
            entry = {
                "permissions": perms,
                "auth_type": auth_type,
                "tenants": [tenant],
                "created_at": time.time(),
                "updated_at": time.time(),
            }
            # Store a password hash only when a password was given.
            if password:
                entry["password_hash"] = _hash_password(password)
            caller = copy.deepcopy(sess.get("user"))
            async with api_tokens.principal_change(
                    hub, [user_id],
                    authorize=lambda: _reauthorize_tenant_user(request, tenant, caller, user_id, None)):
                users[user_id] = entry
                await hub.state.save_state_now()
                _end_sessions(hub, user_id)
            # Audit log of who created whom.
            logger.info("tenant admin %s created user %s in tenant %s",
                        (sess.get("user") or {}).get("user_id", "?"), user_id, tenant)
            return {"status": "ok", "message": f"User {user_id} created in tenant {tenant}."}
        # Let HTTP errors through unchanged; wrap anything else as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("ta_create_tenant_user failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/tenant/{tenant}/users/{user_id}")
    async def ta_update_tenant_user(tenant: str, user_id: str, request: Request):
        """Edit a user's module rights / password / auth_type. A tenant Admin
        may only edit a user whose tenants ⊆ the admin's tenants and who is not
        an admin-tier/protected user; it may only grant module rights and may
        only assign tenants it owns. A Global Admin is unconstrained but still
        cannot demote the protected account. Tenant membership for the path
        tenant is never removed here — use the DELETE route for that."""
        # Check the caller may manage users in this tenant.
        sess, tenant = _ta_gate(request, tenant)
        hub = app.state.hub
        try:
            # Read the requested changes.
            data = await request.json()
            permissions = data.get("permissions", {})
            password = data.get("password", "")
            auth_type = data.get("auth_type")
            extra_tenants = data.get("tenants")  # list = replace membership (intersect w/ owned)

            # The target user must exist and must not be the protected account.
            users = hub.state.system_state.get("users", {})
            existing = copy.deepcopy(users.get(user_id))
            if not existing:
                raise HTTPException(status_code=404, detail="User not found")
            if existing.get("protected"):
                raise HTTPException(status_code=403,
                                    detail="The protected admin account cannot be modified")
            # Global Admins skip the tenant-admin restrictions.
            is_global = ctx._is_admin(sess)
            if not is_global:
                # Tenant-admin constraints: no touching admin-tier users, and
                # the target's tenant set must be a subset of the admin's own
                # (so a change can't bleed into a tenant the admin doesn't own).
                if _is_target_admin_tier(existing):
                    raise HTTPException(status_code=403,
                                        detail="Tenant admin cannot modify an admin-tier user")
                owned = _admin_tenants(sess)
                if not all(tenant_among(t, owned) for t in existing.get("tenants") or []):
                    raise HTTPException(status_code=403,
                                        detail="User extends beyond your tenants — ask a Global admin")
                _reject_role_escalation(permissions)

            # Normalise the permissions according to the caller's tier.
            _p = dict(permissions or {})
            if is_global:
                # Global admin: reuse the /setup/users normalization so the two
                # admin-flag forms stay in sync and the tenant_admin tier is
                # normalized exactly as the Global user-management route does.
                if _p.get("admin") or _p.get("role") == "admin":
                    permissions = {**_p, "admin": True, "role": "admin"}
                elif _p.get("role") == "tenant_admin" or _p.get("tenant_admin"):
                    permissions = {**_p}
                    permissions.pop("admin", None)
                    permissions.pop("tenant_admin", None)
                    permissions["role"] = "tenant_admin"
            else:
                permissions = _normalize_tenant_admin_perms(_p)

            # Merge the changes into the existing record and stamp the update time.
            entry = {**copy.deepcopy(existing), "permissions": permissions, "updated_at": time.time()}
            # Optional auth type and password changes.
            if auth_type:
                entry["auth_type"] = auth_type
            if password:
                entry["password_hash"] = _hash_password(password)
            # A tenants list replaces membership, limited to tenants the caller owns.
            if extra_tenants is not None:
                if not isinstance(extra_tenants, list):
                    raise HTTPException(status_code=400, detail="tenants must be a list")
                owned = _admin_tenants(sess) if not is_global else None
                # The path tenant is always retained (edit must not drop it; use
                # DELETE to leave the tenant). Each entry is stored as the id of
                # the tenant it names (tenant_key); one that names no tenant, or
                # several, is dropped, as are blank ones. A tenant admin can
                # only ADD tenants it is granted; a Global admin any tenant.
                wanted = {tenant}
                for t in granted_tenants(extra_tenants):
                    try:
                        key = hub.state.tenant_key(t)
                    except ValueError:
                        key = None
                    if key is not None and (owned is None or tenant_among(key, owned)):
                        wanted.add(key)
                entry["tenants"] = sorted(wanted)
            # A Tenant Admin must keep at least one tenant.
            if entry.get("permissions", {}).get("role") == "tenant_admin" and not entry.get("tenants"):
                raise HTTPException(status_code=400,
                                    detail="Tenant Admin requires at least one assigned tenant")
            caller = copy.deepcopy(sess.get("user"))
            async with api_tokens.principal_change(
                    hub, [user_id],
                    authorize=lambda: _reauthorize_tenant_user(request, tenant, caller, user_id, existing)):
                users[user_id] = entry
                await hub.state.save_state_now()
                _end_sessions(hub, user_id)
            return {"status": "ok", "message": f"User {user_id} updated."}
        # Let HTTP errors through unchanged; wrap anything else as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("ta_update_tenant_user failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/tenant/{tenant}/users/{user_id}/set-password")
    async def ta_set_tenant_user_password(tenant: str, user_id: str, request: Request):
        """Set/reset a user's password. The user must be a member of {tenant}
        (an owned tenant). A tenant admin may not reset an admin-tier or
        protected user's password (no credential takeover of admins)."""
        # Check the caller may manage users in this tenant.
        sess, tenant = _ta_gate(request, tenant)
        hub = app.state.hub
        try:
            # Read the new password; it is required.
            data = await request.json()
            password = data.get("password", "")
            if not password:
                raise HTTPException(status_code=400, detail="Password required")
            # The user must exist, not be protected, and belong to this tenant.
            users = hub.state.system_state.get("users", {})
            existing = users.get(user_id)
            if not existing:
                raise HTTPException(status_code=404, detail="User not found")
            if existing.get("protected"):
                raise HTTPException(status_code=403,
                                    detail="The protected admin account cannot be modified")
            if not tenant_among(tenant, existing.get("tenants")):
                raise HTTPException(status_code=403,
                                    detail="User is not a member of this tenant")
            # A Tenant Admin may not reset an admin-tier user's password.
            if not ctx._is_admin(sess) and _is_target_admin_tier(existing):
                raise HTTPException(status_code=403,
                                    detail="Tenant admin cannot reset an admin-tier user's password")
            original = copy.deepcopy(existing)
            caller = copy.deepcopy(sess.get("user"))
            async with api_tokens.principal_change(
                    hub, [user_id],
                    authorize=lambda: _reauthorize_tenant_user(request, tenant, caller, user_id, original)):
                users[user_id]["password_hash"] = _hash_password(password)
                users[user_id]["updated_at"] = time.time()
                await hub.state.save_state_now()
                _end_sessions(hub, user_id)
            return {"status": "ok"}
        # Let HTTP errors through unchanged; wrap anything else as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("ta_set_tenant_user_password failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.delete("/api/tenant/{tenant}/users/{user_id}")
    async def ta_remove_tenant_user(tenant: str, user_id: str, request: Request):
        """Remove a user from {tenant} (the non-destructive "delete from my
        tenant" op): the user record survives minus this tenant. A user left
        with no tenants is inert (deny-by-default). The protected account and
        admin-tier users are never removable by a tenant admin. Deleting the
        user RECORD entirely stays Global-Admin-only (/setup/users)."""
        # Check the caller may manage users in this tenant.
        sess, tenant = _ta_gate(request, tenant)
        hub = app.state.hub
        try:
            # The user must exist and not be protected.
            users = hub.state.system_state.get("users", {})
            existing = users.get(user_id)
            if not existing:
                raise HTTPException(status_code=404, detail="User not found")
            if existing.get("protected"):
                raise HTTPException(status_code=403,
                                    detail="The protected admin account cannot be modified")
            # A Tenant Admin may not remove an admin-tier user.
            if not ctx._is_admin(sess) and _is_target_admin_tier(existing):
                raise HTTPException(status_code=403,
                                    detail="Tenant admin cannot remove an admin-tier user from a tenant")
            original = copy.deepcopy(existing)
            caller = copy.deepcopy(sess.get("user"))
            async with api_tokens.principal_change(
                    hub, [user_id],
                    authorize=lambda: _reauthorize_tenant_user(request, tenant, caller, user_id, original)):
                hub.state.remove_user_from_tenant(user_id, tenant)
                _end_sessions(hub, user_id)
            return {"status": "ok",
                    "message": f"User {user_id} removed from tenant {tenant}",
                    "remaining_tenants": list((users.get(user_id) or {}).get("tenants") or [])}
        # Let HTTP errors through unchanged; wrap anything else as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("ta_remove_tenant_user failed")
            raise HTTPException(status_code=500, detail=str(e))

    # ── Phase 4: tenant CRUD on own tenants (tenant-scoped tenant edit) ──────
    # `/setup/tenants*` (create / delete / sync / cross-tenant) stays
    # Global-Admin-only via the access-control middleware's `/setup/` gate.
    # These `/api/tenant/{tenant}` routes give a tenant Admin a scoped EDIT
    # path for a tenant that is IN its `user.tenants` list. Creating a
    # brand-new tenant, deleting a tenant, or editing a tenant the admin does
    # NOT own stays Global-Admin-only — escalation prevention (a new tenant is
    # a system-wide act; a non-owned tenant is another tenant's data).
    #
    # Editable allowlist for a tenant_admin (own tenant): `name`, `description`,
    # `quotas` — the cosmetic + self-limit fields. The scoping fields
    # (`netbox_tenant_slug`, `netbox_id`, `proxmox_tag`, `ldap_base_dn`) and
    # `active` are deliberately NOT editable here: they re-scope the tenant to a
    # different external-system tenant (NetBox tenant / Proxmox tag / LDAP
    # branch), so a tenant_admin changing them could pull ANOTHER tenant's data
    # into its own view — a cross-tenant escalation. Re-scoping + setting the
    # system-wide active tenant stay Global-Admin-only (`/setup/tenant`).
    # Onboarding-PSK management has its own tenant-scoped routes (Phase 1).
    # Tenant fields a Tenant Admin may edit on its own tenant.
    _TA_TENANT_EDITABLE = ("name", "description", "quotas")

    @app.get("/api/tenant/{tenant}")
    async def ta_get_tenant(tenant: str, request: Request):
        """Tenant-scoped tenant details for the editor. A Global admin gets the
        full record (mirrors `/setup/tenants/{tenant_id}`); a tenant_admin gets
        only its editable fields plus the current scoping values read-only for
        display. The path {tenant} must be in the caller's `user.tenants`
        (enforced by `_ta_gate`)."""
        # Check the caller may manage this tenant, and that the tenant exists.
        sess, tenant = _ta_gate(request, tenant)
        hub = app.state.hub
        tenant_rec = hub.state.get_tenant(tenant)
        if tenant_rec is None:
            raise HTTPException(status_code=404, detail=f"Tenant {tenant} not found")
        # Global Admins get the full record.
        if ctx._is_admin(sess):
            return {"tenant_id": tenant, "config": dict(tenant_rec)}
        # tenant_admin: editable fields + read-only scoping for display.
        view_keys = _TA_TENANT_EDITABLE + ("netbox_tenant_slug", "proxmox_tag", "ldap_base_dn")
        return {"tenant_id": tenant,
                "config": {k: tenant_rec.get(k) for k in view_keys if k in tenant_rec}}

    @app.post("/api/tenant/{tenant}")
    async def ta_update_tenant(tenant: str, request: Request):
        """Tenant-scoped tenant edit. A tenant_admin may merge ONLY the editable
        allowlist (`name`/`description`/`quotas`) into its OWN tenant's record;
        scoping fields + `active` are dropped (cross-tenant re-scope protection).
        A Global admin may set any field (same semantics as `/setup/tenant`),
        so this route is also a valid edit path for Global. The path {tenant}
        must be in the caller's `user.tenants` (enforced by `_ta_gate`)."""
        # Check the caller may manage this tenant.
        sess, tenant = _ta_gate(request, tenant)
        hub = app.state.hub
        try:
            # Read the requested config changes.
            data = await request.json()
            config = data.get("config", {})
            if not isinstance(config, dict):
                raise HTTPException(status_code=400, detail="Tenant config must be an object")
            if "royal_sync" in config:
                raise HTTPException(status_code=400, detail="Use Royal SSH settings to change royal_sync")
            async with api_tokens.principal_change(hub):
                if api_tokens._durable_enabled:
                    sess, tenant = _ta_gate(request, tenant)
                if hub.state.get_tenant(tenant) is None:
                    raise HTTPException(status_code=404,
                                        detail=f"Tenant {tenant} not found")
                if ctx._is_admin(sess):
                    merged = dict(config)
                    _check_shared_access(merged)
                else:
                    merged = {k: v for k, v in config.items() if k in _TA_TENANT_EDITABLE}
                if not merged:
                    raise HTTPException(
                        status_code=400,
                        detail="No editable fields supplied (a tenant admin may only set name, description, quotas)")
                before = _sharing(hub)
                _clear_other_shared(hub, tenant, merged)
                hub.state.update_tenant(tenant, merged)
                hub.state._mark_dirty()
                _after_tenant_write(hub, before)
            return {"status": "ok", "message": f"Tenant {tenant} updated.",
                    "updated": merged}
        # Let HTTP errors through unchanged; an id that names several stored
        # tenants (StateManager.tenant_key) is a 409; wrap anything else as a 500.
        except HTTPException:
            raise
        except ValueError as e:
            raise HTTPException(status_code=409, detail=str(e))
        except Exception as e:
            logger.exception("ta_update_tenant failed")
            raise HTTPException(status_code=500, detail=str(e))

    # ── Permission groups (RBAC) ────────────────────────────────────────────
    # All /setup/* is admin-only via the access-control middleware, so these
    # need no extra gate. A group bundles the same right-keys a user carries;
    # a user's effective perms = union(their groups) OR per-user overrides.

    def _slug_group_id(name: str) -> str:
        """Derive a stable id from a group name (lowercase, non-alnum→-)."""
        # re turns the name into a URL-safe slug.
        import re
        # Replace runs of non-alphanumerics with "-" and trim; fall back to "group".
        base = re.sub(r"[^a-z0-9]+", "-", (name or "").strip().lower()).strip("-")
        return base or "group"

    @app.get("/setup/groups")
    async def get_groups():
        """List permission groups with member counts, plus the list of enforced rights."""
        # Read the stored groups.
        hub = app.state.hub
        groups = hub.state.system_state.get("permission_groups", {})
        # Report membership counts so the UI can warn before deleting a group
        # that still has members.
        # Count members per group across all users.
        users = hub.state.system_state.get("users", {})
        counts = {}
        for u in users.values():
            for gid in u.get("groups", []) or []:
                counts[gid] = counts.get(gid, 0) + 1
        # Add the member count to each group.
        enriched = {gid: {**g, "member_count": counts.get(gid, 0)}
                    for gid, g in groups.items()}
        return {"groups": enriched, "enforced_rights": list(ENFORCED_RIGHTS)}

    @app.post("/setup/groups")
    async def upsert_group(request: Request):
        """Create or update a permission group: name, rights, LDAP group and granted tenants.

        Returns {"status": "ok", "group_id": ...}.
        """
        # Read the group id and name; at least one is required.
        hub = app.state.hub
        try:
            data = await request.json()
            group_id = (data.get("group_id") or "").strip()
            name = (data.get("name") or "").strip()
            if not name and not group_id:
                raise HTTPException(status_code=400, detail="Group name required")
            # Get (or create) the groups table.
            groups = hub.state.system_state.setdefault("permission_groups", {})
            # New group → derive an id from the name (avoid clobbering an
            # existing id); edit → the client sends the existing group_id.
            if not group_id:
                group_id = _slug_group_id(name)
                # Add -2, -3, ... when the derived id is already taken.
                if group_id in groups:
                    n = 2
                    while f"{group_id}-{n}" in groups:
                        n += 1
                    group_id = f"{group_id}-{n}"
            # Current record for an edit (empty for a new group).
            was_present = group_id in groups
            existing = copy.deepcopy(groups.get(group_id, {}))
            # Only persist recognised right-keys (+ admin/tenant_admin tiers) so
            # a group can't smuggle an arbitrary/unknown flag into a user's
            # effective permissions. A group may grant the Global Admin tier
            # (``admin``) or the tenant Admin tier (``tenant_admin``); Global
            # wins if both are set (see resolve_effective_permissions).
            raw_perms = data.get("permissions", {}) or {}
            allowed = set(ENFORCED_RIGHTS) | {"admin", "tenant_admin"}
            perms = {k: True for k, v in raw_perms.items() if v and k in allowed}
            # Set the matching role so both admin forms stay in sync; Global wins.
            if perms.get("admin"):
                perms["role"] = "admin"
            elif perms.get("tenant_admin"):
                perms["role"] = "tenant_admin"
            # Granted tenant scope: a group may carry a ``tenants`` list so a
            # single Entra group grants BOTH RBAC permissions AND tenant scope
            # (the source of truth for Entra-provisioned users). Validate each
            # id is a real tenant (drop unknowns silently — a typo'd id granting
            # a non-existent tenant would otherwise widen scope unexpectedly).
            raw_tenants = data.get("tenants")
            if raw_tenants is None:
                # Not sent → preserve existing (edit flow); only replace on an
                # explicit send (list = replace, empty list = clear).
                group_tenants = existing.get("tenants", [])
            else:
                # Keep only real, distinct tenant ids from the list, each
                # stored as the tenant's own id (match_tenant_id): stripping
                # " ACME " first would grant its legacy twin "ACME", and an
                # id that matches several twins, or a twin and a deleted
                # twin, grants neither.
                known_tenants = set(
                    (hub.state.tenant_state.get("tenants", {}) or {}).keys())
                retired = retired_twin_ids(hub.state.tenant_state)
                group_tenants = []
                for tid in raw_tenants or []:
                    try:
                        t = match_tenant_id(tid, known_tenants, retired)
                    except ValueError:
                        t = None
                    if t and t not in group_tenants:
                        group_tenants.append(t)
            entry = {
                **copy.deepcopy(existing),
                "name": name or existing.get("name", group_id),
                "description": data.get("description", existing.get("description", "")),
                "permissions": perms,
                "ldap_group": (data.get("ldap_group") or existing.get("ldap_group", "")).strip(),
                "tenants": group_tenants,
                "updated_at": time.time(),
            }
            def reauthorize():
                """Reject a stale caller or group after waiting for the lock."""
                _reauthorize_admin(request)
                current = hub.state.system_state.get("permission_groups", {})
                if current is not groups or (group_id in current) != was_present or current.get(group_id, {}) != existing:
                    raise HTTPException(status_code=409, detail="Group changed; retry")

            def targets():
                """Select group members after acquiring the identity lock."""
                return ([uid for uid, user in hub.state.system_state.get("users", {}).items()
                         if group_id in (user.get("groups", []) or [])], [])

            async with api_tokens.principal_change(hub, authorize=reauthorize, targets=targets):
                groups[group_id] = entry
                hub.state._mark_dirty()
                for uid in targets()[0]:
                    _end_sessions(hub, uid)
            return {"status": "ok", "group_id": group_id}
        # Let HTTP errors through unchanged; wrap anything else as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("upsert_group failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.delete("/setup/groups/{group_id}")
    async def delete_group(group_id: str, request: Request):
        """Delete a permission group, detaching it from all members (404/403 for missing/protected).
        """
        # Get the groups table.
        hub = app.state.hub
        try:
            groups = hub.state.system_state.setdefault("permission_groups", {})
            # The group must exist and not be protected.
            if group_id not in groups:
                raise HTTPException(status_code=404, detail="Group not found")
            if groups[group_id].get("protected"):
                raise HTTPException(status_code=403, detail="Group is protected")
            original = copy.deepcopy(groups[group_id])

            def reauthorize():
                """Recheck the caller and group after waiting for the lock."""
                _reauthorize_admin(request)
                current = hub.state.system_state.get("permission_groups", {})
                if current is not groups or current.get(group_id) != original:
                    raise HTTPException(status_code=409, detail="Group changed; retry")

            def targets():
                """Select group members after acquiring the identity lock."""
                return ([uid for uid, user in hub.state.system_state.get("users", {}).items()
                         if group_id in (user.get("groups", []) or [])], [])

            async with api_tokens.principal_change(hub, authorize=reauthorize, targets=targets):
                users = hub.state.system_state.get("users", {})
                member_ids = targets()[0]
                for uid in member_ids:
                    users[uid]["groups"] = [g for g in users[uid]["groups"] if g != group_id]
                del groups[group_id]
                hub.state._mark_dirty()
                for uid in member_ids:
                    _end_sessions(hub, uid)
            return {"status": "ok"}
        # Let HTTP errors through unchanged; wrap anything else as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("delete_group failed")
            raise HTTPException(status_code=500, detail=str(e))
