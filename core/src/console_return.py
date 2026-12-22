"""Reconcile durable shared-console tenant return plans."""

import asyncio
import logging
import uuid

import access
import console_dpa_guard
import console_probe_fence

logger = logging.getLogger("Console")


def _reply(result):
    """Unwrap only an explicit successful spoke reply."""
    if not isinstance(result, dict) or result.get("status") not in (None, "SUCCESS"):
        raise console_dpa_guard.ConsoleDpaGuardError("Console command failed")
    envelope = result.get("payload")
    if envelope is not None:
        if not isinstance(envelope, dict) or envelope.get("status") not in (None, "SUCCESS"):
            raise console_dpa_guard.ConsoleDpaGuardError("Console command failed")
        result = envelope.get("data")
    if not isinstance(result, dict) or result.get("status") != "SUCCESS":
        raise console_dpa_guard.ConsoleDpaGuardError("Console command failed or requires an update")
    return result


def _known_console_ids(hub, guard, tenant):
    """Resolve all known console identities, including potentially offline owners."""
    meta = hub.state.system_state.get("module_metadata", {}) or {}
    types = getattr(hub, "spoke_module_types", {}) or {}
    ids = {sid for sid, entry in meta.items()
           if isinstance(entry, dict) and (types.get(sid) or entry.get("module_type")) == "console"}
    get_connected = getattr(hub, "get_all_spokes_by_type", None)
    if callable(get_connected):
        ids.update(get_connected("console") or [])
    ids.update(guard.consoles(tenant))
    primary = getattr(hub, "_primary_key", None)
    return ids, {primary(sid) if callable(primary) else sid for sid in ids}


def assert_console_set_unchanged(hub, guard, tenant):
    """Refuse finalization if a new console or parent was not covered by the intent."""
    _, canonical = _known_console_ids(hub, guard, tenant)
    pools = guard.deletion_pools(tenant)
    if canonical != set(pools) or any(hub.state.get_spoke_tenant(sid) != pool
                                      for sid, pool in pools.items()):
        raise console_dpa_guard.ConsoleDpaGuardError(
            "Console inventory or parent changed; tenant deletion is paused")


async def prepare_deletion(hub, tenant, guard):
    """Persist all known console identities and subnet evidence before deletion."""
    if not tenant.strip():
        return False
    ids, canonical = _known_console_ids(hub, guard, tenant)
    guard.reserve_deletion(tenant, canonical | ids)
    try:
        pools = {}
        for sid in canonical:
            parent = hub.state.get_spoke_tenant(sid)
            if not isinstance(parent, str) or not parent.strip() or parent == tenant:
                raise console_dpa_guard.ConsoleDpaGuardError(
                    "A console has no stable parent tenant; resolve it before deletion")
            pools[sid] = parent
        prefixes = {}
        if pools:
            try:
                networks = await access._tenant_networks(hub, require_complete=True)
            except access.PrefixSnapshotUnavailable as exc:
                raise console_dpa_guard.ConsoleDpaGuardError("Tenant prefix snapshot is unavailable") from exc
            prefixes = {key: [str(network) for network in values] for key, values in networks.items()}
            if tenant not in prefixes:
                tenant_cfg = hub.state.get_tenant(tenant) or {}
                if not tenant_cfg.get("is_tenant_group"):
                    raise console_dpa_guard.ConsoleDpaGuardError("Tenant prefix snapshot is incomplete")
                prefixes[tenant] = []
        latest_ids, latest_canonical = _known_console_ids(hub, guard, tenant)
        if (latest_ids != ids or latest_canonical != canonical
                or any(hub.state.get_spoke_tenant(sid) != pool for sid, pool in pools.items())):
            raise console_dpa_guard.ConsoleDpaGuardError(
                "Console inventory or parent changed; retry tenant deletion")
        write = asyncio.create_task(asyncio.to_thread(
            guard.begin_deletion, tenant, sorted(canonical), prefixes, pools))
        try:
            await asyncio.shield(write)
        except asyncio.CancelledError:
            while not write.done():
                try:
                    await asyncio.shield(write)
                except asyncio.CancelledError:
                    continue
            write.result()
            raise
    finally:
        guard.release_deletion(tenant)
    return True


async def recover_prepared(hub):
    """Keep accepted intents pending across restarts until returns are confirmed."""
    guard = console_dpa_guard.guard_for(hub)
    async with guard.lock:
        guard.prepared_deletions()


async def reconcile_console(hub, spoke_id):
    """Finish journaled tenant returns on an online console, or leave them pending."""
    guard = console_dpa_guard.guard_for(hub)
    primary = getattr(hub, "_primary_key", None)
    canonical = primary(spoke_id) if callable(primary) else spoke_id
    async with guard.lock:
        for tenant in guard.pending_deletions(canonical):
            fence = await asyncio.to_thread(console_probe_fence.fence_for, hub)
            fence.require_drained()
            context = guard.deletion_context(canonical, tenant)
            pool = context["pool"]
            if not pool or hub.state.get_spoke_tenant(canonical) != pool:
                raise console_dpa_guard.ConsoleDpaGuardError("Console shared pool changed; reconciliation paused")
            try:
                networks = await access._tenant_networks(hub, require_complete=True)
            except access.PrefixSnapshotUnavailable as exc:
                raise console_dpa_guard.ConsoleDpaGuardError("Tenant prefix snapshot is unavailable") from exc
            current = {key: sorted(str(network) for network in values) for key, values in networks.items()}
            if tenant not in current and (hub.state.get_tenant(tenant) or {}).get("is_tenant_group"):
                current[tenant] = []
            saved = {key: sorted(values) for key, values in context["prefixes"].items()}
            if current != saved:
                raise console_dpa_guard.ConsoleDpaGuardError("Tenant prefixes changed; console return paused")
            plan = context["plan"]
            if plan is None:
                inventory = _reply(await hub.request_response(
                    spoke_id, "CONSOLE_RETURN_INVENTORY", {}, timeout=60.0))
                ports = console_dpa_guard.plan_return_ports(
                    tenant, pool, inventory.get("ports"), context["prefixes"])
                operation = uuid.uuid4().hex
                await asyncio.to_thread(guard.record_return_plan, canonical, tenant, operation, ports)
                plan = {"operation": operation, "ports": ports}
            status = _reply(await hub.request_response(spoke_id, "CONSOLE_GET_DPA", {}, timeout=15.0))
            scope = status.get("scoped")
            if scope is not None and (not isinstance(scope, dict) or type(scope.get("generation")) is not int):
                raise console_dpa_guard.ConsoleDpaGuardError("Invalid shared DPA state")
            if scope is not None and scope.get("pool_tenant") != pool:
                raise console_dpa_guard.ConsoleDpaGuardError("Console shared DPA pool changed")
            result = _reply(await hub.request_response(spoke_id, "CONSOLE_RETURN_TENANT_TO_POOL", {
                "tenant_id": tenant, "pool_tenant": pool, "operation": plan["operation"],
                "expected_generation": scope["generation"] if scope else None, "ports": plan["ports"],
            }, timeout=90.0))
            completed = result.get("scoped")
            unscoped_done = (result.get("return_complete") is True and completed is None
                             and isinstance(result.get("config"), dict)
                             and result["config"].get("enabled") is False)
            scoped_done = (isinstance(completed, dict) and completed.get("pending_return") is False
                           and completed.get("phase") == "active" and completed.get("pool_tenant") == pool
                           and isinstance(completed.get("bindings"), dict)
                           and all(isinstance(binding, dict) and binding.get("tenant_id") != tenant
                                   for binding in completed["bindings"].values()))
            if not (unscoped_done or scoped_done):
                raise console_dpa_guard.ConsoleDpaGuardError("Console did not confirm the tenant return")
            await asyncio.to_thread(guard.acknowledge_deletion, canonical, tenant)


async def finalize_ready(hub):
    """Finalize ready tenant deletions after rechecking bindings and revoking sessions."""
    import api_tokens
    from api import _invalidate_user_sessions
    from routes.tenants_users import _after_tenant_write, _sharing

    guard = console_dpa_guard.guard_for(hub)
    async with guard.lock:
        for tenant in guard.ready_deletions():
            cfg = hub.state.get_tenant(tenant)
            if cfg and cfg.get("is_tenant_group"):
                continue
            fence = await asyncio.to_thread(console_probe_fence.fence_for, hub)
            fence.require_drained()

            def recheck():
                """Refuse finalization if a new spoke binding appeared while waiting."""
                fence.require_drained()
                assert_console_set_unchanged(hub, guard, tenant)
                tenants = hub.state.tenant_state.get("tenants", {}) or {}
                remaining = (set(map(str, tenants)) - {tenant}) | {"default"}
                metadata = hub.state.system_state.get("module_metadata", {}) or {}
                if any(isinstance(item, dict) and access.goes_with_deleted_tenant(
                        item.get("tenant_id"), tenant, remaining) for item in metadata.values()):
                    raise console_dpa_guard.ConsoleDpaGuardError(
                        "A spoke is bound to the tenant awaiting deletion")

            def targets():
                """Revoke grants from current users, including assignments made while waiting."""
                tenants = hub.state.tenant_state.get("tenants", {}) or {}
                remaining = (set(map(str, tenants)) - {tenant}) | {"default"}
                users = hub.state.system_state.get("users", {}) or {}
                return ([uid for uid, user in users.items()
                         if any(access.goes_with_deleted_tenant(value, tenant, remaining)
                                for value in (user.get("tenants") or []))], [tenant])

            recheck()
            async with api_tokens.principal_change(hub, authorize=recheck, targets=targets):
                recheck()
                cfg = hub.state.get_tenant(tenant)
                if cfg and cfg.get("is_tenant_group"):
                    continue
                before = _sharing(hub)
                detached = hub.state.delete_tenant(tenant) if cfg else []
                for user_id in detached or []:
                    if api_tokens._durable_enabled:
                        _invalidate_user_sessions(hub, user_id, _skip_api_tokens=True)
                    else:
                        _invalidate_user_sessions(hub, user_id)
                if hasattr(hub, "warm_drop"):
                    hub.warm_drop("nw_topology", (tenant,), exact=False)
                await hub.state.save_state_now()
                on_delete = getattr(hub, "on_tenant_delete", None)
                if callable(on_delete):
                    await asyncio.to_thread(on_delete, tenant)
                _after_tenant_write(hub, before)
                await asyncio.to_thread(guard.commit_deletion, tenant)
