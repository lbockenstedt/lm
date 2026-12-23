"""Proxmox agents/nodes/VMs + aggregate + VM-detail + console-create routes."""
# asyncio for concurrent fan-out to spokes, locks and the fan-out semaphore.
import asyncio
# Deep-copy persisted config snapshots before composing a pairing transaction.
import copy
# USB/IP endpoints are constrained to private IPv4 management addresses.
import ipaddress
import math
# Regex check of Proxmox node names sent by the WebUI.
import re
# Type hints used by the pure validation helpers.
from typing import Any, Optional

# List of every tenant id, used when warming per-tenant caches.
from access import all_tenant_ids, raw_tenant_id, same_tenant, tenant_among
from display_names import node_name
# Request/exception types and shared helpers re-exported by the main API module (access checks,
# tenant scoping, logger, spoke lookup, and the secrets/time/uuid modules).
from api import (
    HTTPException, Request, access, get_tenant_scoping, logger, secrets,
    spoke_or_503, time, uuid,
)
# Spots an older agent's "unknown command" reply.
from static_ip_reservations import is_unknown_command
# Reuse the exact global-plus-tenant certified VID:PID calculation used by CS.
from simulations.helpers import effective_usb_vidpids
# Background warm-cache job type, and the marker meaning "visible to every admin".
from warm_cache import ALL_SCOPE, CacheJob
# iLO <-> hypervisor serial links, for the hardware health on Diagnostics.
import hw_serial_links

# Shared freshest-wins dedup (also used inside pxmx_node_vm_aggregation to
# collapse cluster-mate AGENTS on one spoke) — reused here to collapse
# cluster-mate SPOKES. A Proxmox host can be hosted by its own dedicated
# spoke (the cs/simulation split-topology case), so a real N-node PVE cluster
# can show up as N agent-hosting spokes, each with exactly one connected
# agent. That agent still self-reports the FULL cluster (pvesh get
# /cluster/resources is cluster-wide), so _aggregate_pxmx_nodes/_vms fanning
# GET_NODE_STATS/PXMX_LIST_VMS out to every such spoke and concatenating
# unconditionally reproduced the exact N-agents x N-nodes duplication that was
# already fixed one layer down (within a single spoke's connected_agents) —
# just at the cross-SPOKE layer instead.
try:
    from messaging.pxmx_node_vm_aggregation import _freshest_by_key
except ImportError:  # imported as part of the core.src.routes package
    from ..messaging.pxmx_node_vm_aggregation import _freshest_by_key

# A Proxmox node name the hub will relay to an agent (hostname label; no shell metacharacters).
_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
_USBIP_VIDPID_RE = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{4}$")

# Module-level cache of the aggregated agents payload: data, when it was built, and whether a
# refresh is running.
# ── /api/pxmx/agents cache (stale-while-revalidate) ─────────────────────────
# The Agents tile + the Setup → Spokes & Agents page fans GET_AGENTS out to
# EVERY agent-hosting spoke (hypervisor + simulation) with a 5s request_timeout
# EACH, sequentially — on a slow/stressed lab that's N×5s per page load, and a
# spoke in a reconnect loop (the pxmx agent-spoke churn) blocks the whole tile.
# Cache the aggregated payload and serve stale-while-revalidate: instant
# returns from cache, a single background refresh at the fresh-TTL boundary,
# and a CONCURRENT fan-out (asyncio.gather) so a forced refresh costs
# max(5s) instead of N×5s. One hub per process → a module-level cache is fine.
_AGENTS_CACHE: dict = {"data": None, "ts": 0.0, "refreshing": False}
_AGENTS_SCOPED_CACHE: dict = {}
_AGENTS_FRESH_S = 5.0    # serve cached payload verbatim while younger than this
_AGENTS_STALE_S = 30.0   # still servable (background refresh kicks in here)
# Per-loop lock: a module-level asyncio.Lock() binds to the first event loop
# that acquires it, which breaks across ``asyncio.run()`` (tests) and would
# break a hub that ever recreates its loop. One lock per running loop gives
# correct mutual exclusion within a loop (one uvicorn loop in production)
# without cross-loop coupling.
_agents_locks: dict = {}
_remote_usb_locks: dict = {}

# At most 8 spoke requests in flight at once for the aggregate fan-outs.
# Bounded fan-out for the aggregate /agents, /vms, hypervisor-tile gathers so
# the hub doesn't open N simultaneous request_response calls when the fleet of
# agent-hosting / opnsense / hypervisor spokes grows.
_FANOUT_SEM = asyncio.Semaphore(8)

# Drive-health results per scope: {key: {"data", "ts"}}.
# ── drive-health fresh-TTL memo ──────────────────────────────────────────────
# /api/pxmx/nodes and /api/pxmx/vms are served from the hub data cache
# (warm_cache.cache_read; see pxmx_nodes_job / pxmx_vms_job). Drive health keeps
# its own short TTL memo + 6h background feed (run_pxmx_drive_health_loop).
_DRIVE_HEALTH_CACHE: dict = {}


def _pxmx_readiness_nodes(row: dict, nodes: list) -> "tuple[list, bool]":
    """The hub nodes a Nodes-table row can stand for, and whether the row is a standalone host.

    A clustered node's row comes from whichever member reported last, so its ``agent_id`` may be a
    peer's: match those on spoke, cluster and node name. A row is standalone only when its own agent
    completed a check that reported no cluster; ``cluster == node`` alone doesn't prove it, because a
    failed cluster read and a cluster named after its node look the same."""
    agents = [n for n in nodes if isinstance(n, dict) and n.get("kind") == "agent"
              and (not row.get("spoke_id") or n.get("spoke_id") == row.get("spoke_id"))]
    name, cluster = row.get("node"), row.get("cluster")
    if not name or not cluster:
        return [], False
    clustered = [n for n in agents if (n.get("pve_cluster") or {}).get("node") == name
                 and n["pve_cluster"].get("name") == cluster]
    if clustered or cluster != name or not row.get("agent_id"):
        return clustered, False
    own = [n for n in agents if (n.get("agent_id") or n.get("id")) == row["agent_id"]]
    standalone = (len(own) == 1 and own[0].get("eligible") is True and own[0].get("pve_cluster") == {}
                  and "maintenance" in (own[0].get("features") or []))
    return (own, True) if standalone else ([], False)


def _pxmx_attach_readiness(hub, data: Any, tenant: Any) -> Any:
    """Attach scoped assessments only to uniquely matched agent-owned nodes. A node in maintenance
    is assessed for its reboot, any other for entering maintenance and rebooting. A verified
    standalone host has no cluster to assess and reads ``standalone``. ``tenant`` is empty only in
    the Global Admin's all-tenants view, whose rows are already scoped."""
    if not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
        return data
    snapshot = getattr(hub, "osu_snapshot", None)
    owner = getattr(hub, "_osu_node_tenant_id", None)
    readiness = getattr(hub, "_osu_cluster_readiness", None)
    observation = getattr(hub, "_osu_cluster_observation", None)
    nodes = []
    if all(callable(fn) for fn in (snapshot, owner, readiness, observation)):
        nodes = snapshot().get("nodes", [])
    output = dict(data)
    output["nodes"] = []
    for row in data["nodes"]:
        if not isinstance(row, dict):
            output["nodes"].append(row)
            continue
        copied = {**row, "reboot_readiness": {"state": "unknown"},
                  "evacuation_observation": {"state": "unknown"}}
        matches, standalone = _pxmx_readiness_nodes(row, nodes)
        if (len(matches) == 1 and (not tenant or same_tenant(owner(matches[0]), tenant))
                and row.get("status") == "online" and not data.get("stale")
                and not row.get("stale") and not row.get("offline")):
            if standalone:
                copied["reboot_readiness"] = {"state": "standalone"}
            else:
                verdict = readiness(matches[0], "reboot" if row.get("maintenance") is True else "drain")
                # Telemetry can show a peer in maintenance before the evidence is read again.
                peer = next((other for other in data["nodes"] if isinstance(other, dict)
                             and other.get("maintenance") is True and other.get("node") != row["node"]
                             and other.get("cluster") == row["cluster"]
                             and other.get("spoke_id") == row.get("spoke_id")), None)
                if peer and verdict.get("state") == "ready":
                    verdict = {**verdict, "state": "not_ready",
                               "reason": f"{str(peer.get('node') or '').upper()} is in maintenance mode."}
                copied["reboot_readiness"] = verdict
                copied["evacuation_observation"] = observation(matches[0])
        output["nodes"].append(copied)
    return output


def _remote_usb_private_ipv4(value: Any) -> str:
    """Normalize an RFC1918 IPv4 address or reject an unsafe USB/IP endpoint."""
    try:
        address = ipaddress.ip_address(str(value or "").strip())
    except ValueError as exc:
        raise ValueError("A valid private IPv4 address is required") from exc
    if (address.version != 4 or not address.is_private
            or address.is_loopback or address.is_link_local
            or address.is_multicast or address.is_reserved):
        raise ValueError("USB/IP endpoints must use RFC1918 IPv4 addresses")
    if not any(address in ipaddress.ip_network(network) for network in (
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("USB/IP endpoints must use RFC1918 IPv4 addresses")
    return str(address)


def _remote_usb_canonical_tenant(hub, value: Any) -> str:
    """Resolve a real tenant id and reject blank, shared, admin or unknown values."""
    tenant_id = raw_tenant_id(value)
    if not tenant_id:
        raise ValueError("Agent tenant ownership is unknown")
    try:
        tenant_id = hub.state.tenant_key(tenant_id)
    except (TypeError, ValueError) as exc:
        raise ValueError("Agent tenant ownership is ambiguous") from exc
    if (not tenant_id or access.tenant_is_shared(tenant_id)
            or same_tenant(tenant_id, access.ADMIN_TENANT_ID)):
        raise ValueError("Agent tenant ownership is not a dedicated tenant")
    return tenant_id


def _remote_usb_owner_tenant(hub, agent_pk: str, parent_spoke: str) -> str:
    """Resolve an agent's owner from its explicit pin and verified parent spoke."""
    # Read the saved agent pin and the verified parent-spoke binding.
    store = hub.state.system_state
    entry = (store.get("agent_config", {}) or {}).get(agent_pk, {}) or {}
    cs_cfg = entry.get("client_simulation") or {}
    pinned = cs_cfg.get("tenant_pinned") is True
    pinned_raw = raw_tenant_id(cs_cfg.get("tenant_id"))

    parent_pk = hub._primary_key(parent_spoke)
    parent_raw = hub.state.get_spoke_tenant(parent_pk)
    if not parent_raw:
        raise ValueError("Owning spoke tenant is unknown")
    # Canonicalize the parent before applying inheritance rules.
    try:
        parent_tenant = hub.state.tenant_key(parent_raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("Owning spoke tenant is ambiguous") from exc
    if not parent_tenant or same_tenant(parent_tenant, access.ADMIN_TENANT_ID):
        raise ValueError("Owning spoke tenant is not assigned")

    parent_shared = access.tenant_is_shared(parent_tenant)
    # A pinned agent may differ from its parent only when that parent is shared.
    if pinned:
        agent_tenant = _remote_usb_canonical_tenant(hub, pinned_raw)
        if not parent_shared and not same_tenant(agent_tenant, parent_tenant):
            raise ValueError("Agent tenant conflicts with its dedicated owning spoke")
        return agent_tenant

    if pinned_raw:
        try:
            inherited_tenant = hub.state.tenant_key(pinned_raw)
        except (TypeError, ValueError) as exc:
            raise ValueError("Agent tenant ownership is ambiguous") from exc
        if not inherited_tenant or not same_tenant(inherited_tenant, parent_tenant):
            raise ValueError("Unpinned agent tenant conflicts with its owning spoke")
    # Shared spokes require explicit per-agent tenant ownership.
    if parent_shared:
        raise ValueError("An agent on a shared spoke must have an explicit tenant pin")
    return _remote_usb_canonical_tenant(hub, parent_tenant)


def _remote_usb_saved_config_for_tenant(
        hub, agent_pk: str, item: Optional[dict],  # noqa: UP045 -- Python 3.9
        entry: dict, tenant_id: str) -> dict:
    """Expose pairing data only when its saved parent and tenant owner are verified."""
    if not isinstance(entry, dict):
        return {}
    remote = entry.get("remote_usb")
    if not isinstance(remote, dict) or not remote.get("owner_tenant_id"):
        return {}
    parent_spoke = str(remote.get("owner_spoke_id") or "")
    if not parent_spoke or not _remote_usb_spoke_is_valid(hub, parent_spoke):
        return {}
    if item is not None:
        current_spoke = str(item.get("spoke_id") or "")
        if (not current_spoke
                or hub._primary_key(current_spoke) != hub._primary_key(parent_spoke)):
            return {}
    try:
        owner = _remote_usb_owner_tenant(hub, agent_pk, parent_spoke)
    except ValueError:
        return {}
    if (same_tenant(owner, tenant_id)
            and same_tenant(remote["owner_tenant_id"], owner)):
        return remote
    return {}


def _remote_usb_visible_peers(hub, peers: Any, remote_configs: dict,
                              store: dict, tenant_id: str,
                              roster_agent_pks: set,
                              unavailable_peer_ids: dict) -> list:
    """Keep verified same-tenant peers visible even when their agents are offline."""
    if not isinstance(peers, list):
        return []
    visible = []
    for peer in peers:
        if not isinstance(peer, dict) or not peer.get("agent_id"):
            continue
        agent_pk = hub._agent_primary_key(str(peer["agent_id"]))
        # Never replace a failed current-owner check with the saved owner.
        if agent_pk not in remote_configs and agent_pk not in roster_agent_pks:
            entry = store.get(agent_pk, {}) or {}
            remote = _remote_usb_saved_config_for_tenant(
                hub, agent_pk, None, entry, tenant_id)
            if remote:
                remote_configs[agent_pk] = remote
        if agent_pk in remote_configs:
            if agent_pk not in roster_agent_pks:
                unavailable_peer_ids[agent_pk] = str(peer["agent_id"])
            visible.append(peer)
    return visible


def _remote_usb_spoke_is_valid(hub, spoke_id: str) -> bool:
    """Check that a stored USB/IP parent is an approved agent-hosting spoke."""
    spoke_pk = hub._primary_key(spoke_id)
    approved = getattr(hub, "approved_modules", {}) or {}
    if approved.get(spoke_pk) is not True:
        return False
    metadata = hub.state.system_state.get("module_metadata", {}) or {}
    module = metadata.get(spoke_pk) or metadata.get(spoke_id) or {}
    module_type = (
        (getattr(hub, "spoke_module_types", {}) or {}).get(spoke_pk)
        or module.get("module_type")
    )
    return module_type in {"hypervisor", "simulation"}


async def _find_live_remote_usb_agent(hub, agent_id: str, tenant_id: str,
                                      spokes=None) -> dict:
    """Find one current agent parent using only spokes visible to the tenant."""
    agent_pk = hub._agent_primary_key(agent_id)
    spokes = list(dict.fromkeys(spokes if spokes is not None else (
        hub.get_hypervisor_spokes_for_tenant(tenant_id) or []
    )))
    matches = []
    failures = []

    async def _read_agents(spoke_id):
        """Fetch the live agent list from one connected parent spoke."""
        try:
            async with _FANOUT_SEM:
                response = await hub.request_response(
                    spoke_id, "GET_AGENTS", {}, timeout=15.0)
            data = (response.get("payload", {}).get("data", response)
                    if isinstance(response, dict) else {})
            if not isinstance(data, dict) or data.get("status") == "ERROR":
                raise RuntimeError("GET_AGENTS returned an invalid response")
            return spoke_id, data.get("agents", []) or []
        except Exception as exc:  # noqa: BLE001 — incomplete discovery cannot prove uniqueness
            return spoke_id, exc

    results = await asyncio.gather(*(_read_agents(spoke) for spoke in spokes))
    for spoke_id, result in results:
        if isinstance(result, Exception):
            failures.append(spoke_id)
            continue
        for item in result:
            if not isinstance(item, dict):
                continue
            reported_id = str(item.get("agent_id") or "")
            if reported_id and hub._agent_primary_key(reported_id) == agent_pk:
                matches.append({
                    "agent_pk": agent_pk,
                    "agent_id": reported_id,
                    "spoke_id": hub._primary_key(spoke_id),
                    "agent": item,
                })
    if failures:
        raise HTTPException(
            status_code=503,
            detail="Could not verify every connected Proxmox agent spoke",
        )
    if len(matches) > 1:
        raise HTTPException(status_code=409, detail="Agent identity is ambiguous across spokes")
    if not matches:
        raise HTTPException(status_code=404, detail="Agent is not currently connected")
    match = matches[0]
    if not _remote_usb_spoke_is_valid(hub, match["spoke_id"]):
        raise HTTPException(status_code=409, detail="Agent parent is not an approved Proxmox spoke")
    entry = (hub.state.system_state.get("agent_config", {}) or {}).get(agent_pk, {}) or {}
    remote = entry.get("remote_usb") or {}
    previous_spoke = remote.get("owner_spoke_id")
    active = bool((remote.get("exporter") or {}).get("enabled"))
    active = active or bool((remote.get("importer") or {}).get("sources"))
    if active and previous_spoke and hub._primary_key(previous_spoke) != match["spoke_id"]:
        raise HTTPException(
            status_code=409,
            detail="Agent moved from its saved USB/IP parent; unpair it before reconfiguring",
        )
    return match


def _remote_usb_runtime_config(entry: dict) -> dict:
    """Project only persisted runtime settings into an agent config push."""
    config = {
        key: entry[key]
        for key in ("client_simulation", "remote_usb", "managed_crontab")
        if key in entry
    }
    if "remote_usb_revision" in entry:
        config["remote_usb_revision"] = entry["remote_usb_revision"]
    return config


def _remote_usb_update_lock() -> asyncio.Lock:
    """Return a lock scoped to the current event loop for USB config writes."""
    loop = asyncio.get_running_loop()
    lock = _remote_usb_locks.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _remote_usb_locks[loop] = lock
    return lock


def _next_remote_usb_revision(entry: dict) -> int:
    """Advance the persisted per-agent revision used to reject stale queued configs."""
    current = entry.get("remote_usb_revision", 0)
    if isinstance(current, bool) or not isinstance(current, int) or current < 0:
        raise ValueError("Saved Remote USB config revision is invalid")
    revision = current + 1
    entry["remote_usb_revision"] = revision
    return revision


def _remote_usb_compensation_entry(entry: dict, roles: set[str]) -> dict:
    """Build a rollback push that clears roles absent from the previous config."""
    # Snapshot the saved config without changing the caller's transaction state.
    result = copy.deepcopy(entry)
    remote = result.get("remote_usb")
    remote = copy.deepcopy(remote) if isinstance(remote, dict) else {}
    # Supply explicit neutral role values so receivers clear partially applied state.
    defaults = {
        "exporter": {
            "enabled": False, "address": "", "allowed_clients": [],
            "vidpids": [], "paired_importers": [],
        },
        "importer": {"sources": []},
    }
    # Restore any prior settings for each role, then return the compensation config.
    for role in roles:
        previous = remote.get(role)
        role_config = dict(defaults[role])
        if isinstance(previous, dict):
            role_config.update(previous)
        remote[role] = role_config
    result["remote_usb"] = remote
    return result


async def push_remote_usb_agent_config(hub, agent_id: str, entry: dict,
                                       owning_spoke: str, *,
                                       bump_revision: bool = True,
                                       remote_usb_override: Optional[dict] = None) -> dict:
    """Deliver Remote USB settings to the exact persisted parent, with honest status."""
    if bump_revision:
        try:
            _next_remote_usb_revision(entry)
        except ValueError as exc:
            return {"status": "failed", "queued": False, "acknowledged": False,
                    "message": str(exc)}
    hub.state._mark_dirty()
    runtime_config = _remote_usb_runtime_config(entry)
    if remote_usb_override is not None:
        runtime_config["remote_usb"] = copy.deepcopy(remote_usb_override)
    payload = {
        "agent_id": agent_id,
        "config": runtime_config,
    }
    try:
        push = getattr(hub, "push_or_queue_to_spoke", None)
        if callable(push):
            outcome = await push(owning_spoke, "SET_AGENT_CONFIG", payload)
            queued = bool(outcome.get("queued"))
            response = outcome.get("result") or {}
        else:
            response = await hub.request_response(
                owning_spoke, "SET_AGENT_CONFIG", payload)
            queued = False
        data = (response.get("payload", {}).get("data", response)
                if isinstance(response, dict) else {})
        if queued:
            return {"status": "queued", "queued": True, "acknowledged": False}
        if isinstance(data, dict) and data.get("status") == "SUCCESS":
            return {"status": "acknowledged", "queued": False, "acknowledged": True}
        message = str((data or {}).get("message") or "Spoke rejected Remote USB config")
        if "agent not connected" in message.lower():
            return {"status": "saved_for_reconnect", "queued": False,
                    "acknowledged": False}
        logger.warning("Remote USB config push failed for agent %s via %s: %s",
                       agent_id, owning_spoke, message)
        return {"status": "failed", "queued": False, "acknowledged": False,
                "message": message[:240]}
    except Exception as exc:  # noqa: BLE001 — report failed delivery to the caller
        logger.warning("Remote USB config push failed for agent %s via %s: %s",
                       agent_id, owning_spoke, exc)
        return {"status": "failed", "queued": False, "acknowledged": False,
                "message": str(exc)[:240]}


async def _apply_remote_usb_config_changes(hub, changes: list[dict]) -> list[dict]:
    """Persist and deliver a multi-agent USB config change with compensation."""
    async with _remote_usb_update_lock():
        store = hub.state.system_state.setdefault("agent_config", {})
        # Reject stale candidates instead of overwriting another config update.
        for change in changes:
            current = store.get(change["agent_pk"])
            if current != change["previous"]:
                raise HTTPException(
                    status_code=409,
                    detail="Agent config changed while Remote USB was being updated; retry",
                )
            revision = (change["candidate"] or {}).get("remote_usb_revision", 0)
            if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
                raise HTTPException(status_code=409, detail="Saved Remote USB config revision is invalid")
        for change in changes:
            store[change["agent_pk"]] = copy.deepcopy(change["candidate"])
        hub.state._mark_dirty()

        deliveries = await asyncio.gather(*(
            push_remote_usb_agent_config(
                hub, change["agent_id"], store[change["agent_pk"]],
                change["spoke_id"])
            for change in changes
        ))
        if not any(result["status"] == "failed" for result in deliveries):
            hub.state._mark_dirty()
            return deliveries

        # Restore only fields this transaction changed, retaining other updates
        # and the higher revision needed to invalidate any queued old command.
        for change in changes:
            current = dict(store.get(change["agent_pk"]) or {})
            previous = change["previous"] or {}
            for field in change["changed_fields"]:
                if field in previous:
                    current[field] = copy.deepcopy(previous[field])
                else:
                    current.pop(field, None)
            store[change["agent_pk"]] = current
        hub.state._mark_dirty()

        compensation_entries = []
        compensation_errors = {}
        for change in changes:
            current = store[change["agent_pk"]]
            try:
                _next_remote_usb_revision(current)
            except ValueError as exc:
                compensation_errors[change["agent_id"]] = {
                    "status": "failed",
                    "queued": False,
                    "acknowledged": False,
                    "message": str(exc),
                }
                continue
            compensation_entries.append((
                change,
                _remote_usb_compensation_entry(current, change["roles"]),
            ))
        hub.state._mark_dirty()
        compensation_results = await asyncio.gather(*(
            push_remote_usb_agent_config(
                hub,
                change["agent_id"],
                store[change["agent_pk"]],
                change["spoke_id"],
                bump_revision=False,
                remote_usb_override=entry["remote_usb"],
            )
            for change, entry in compensation_entries
        ))
        compensation_by_agent = {
            change["agent_id"]: result
            for (change, _entry), result in zip(compensation_entries, compensation_results)
        }
        compensation_by_agent.update(compensation_errors)
        hub.state._mark_dirty()
        if any(result["status"] == "failed" for result in compensation_by_agent.values()):
            rollback_status = "rollback_failed"
        elif any(result["status"] in {"queued", "saved_for_reconnect"}
                 for result in compensation_by_agent.values()):
            rollback_status = "rollback_pending"
        else:
            rollback_status = "rolled_back"
        raise HTTPException(
            status_code=502,
            detail={
                "status": rollback_status,
                "delivery": {
                    change["agent_id"]: result
                    for change, result in zip(changes, deliveries)
                },
                "compensation": compensation_by_agent,
            },
        )


async def refresh_remote_usb_allowlist(hub, tenant_id: Optional[str] = None) -> list[dict]:
    """Refresh active Remote USB agents after platform or tenant certification changes."""
    config_store = hub.state.system_state.get("agent_config", {}) or {}
    tenants: dict[str, list[tuple[str, dict, dict]]] = {}
    failures = []

    # Group active exporter/importer configs by their previously validated tenant.
    for agent_pk, entry in config_store.items():
        if not isinstance(entry, dict):
            continue
        remote = entry.get("remote_usb") or {}
        exporter = remote.get("exporter") or {}
        importer = remote.get("importer") or {}
        if not exporter.get("enabled") and not importer.get("sources"):
            continue
        try:
            owner_tenant = _remote_usb_canonical_tenant(
                hub, remote.get("owner_tenant_id"))
        except ValueError as exc:
            failures.append({
                "agent_id": remote.get("agent_id") or agent_pk,
                "status": "failed",
                "message": str(exc),
            })
            continue
        if tenant_id and not same_tenant(owner_tenant, tenant_id):
            continue
        tenants.setdefault(owner_tenant, []).append((
            agent_pk, copy.deepcopy(entry), copy.deepcopy(remote)))

    # Rebuild each tenant's effective certified list from the same shared helper.
    deliveries = list(failures)
    for owner_tenant, agents in tenants.items():
        approvals = await effective_usb_vidpids(hub.simulations_store, owner_tenant)
        vidpids = sorted({
            str(item.get("vidpid") or "").strip().lower()
            for item in approvals
            if isinstance(item, dict)
            and _USBIP_VIDPID_RE.fullmatch(str(item.get("vidpid") or "").strip().lower())
        })
        for agent_pk, entry, remote in agents:
            updated = dict(remote)
            changed = False
            exporter = dict(updated.get("exporter") or {})
            if exporter.get("enabled") and exporter.get("vidpids") != vidpids:
                exporter["vidpids"] = vidpids
                updated["exporter"] = exporter
                changed = True
            importer = dict(updated.get("importer") or {})
            sources = copy.deepcopy(importer.get("sources") or [])
            if not isinstance(sources, list) or any(not isinstance(item, dict) for item in sources):
                deliveries.append({
                    "agent_id": updated.get("agent_id") or agent_pk,
                    "status": "failed",
                    "message": "Saved importer source state is invalid",
                })
                continue
            for source in sources:
                if source.get("vidpids") != vidpids:
                    source["vidpids"] = vidpids
                    changed = True
            if changed and sources:
                importer["sources"] = sources
                updated["importer"] = importer
            if not changed:
                continue

            spoke_id = str(updated.get("owner_spoke_id") or "")
            if not spoke_id or not _remote_usb_spoke_is_valid(hub, spoke_id):
                deliveries.append({
                    "agent_id": updated.get("agent_id") or agent_pk,
                    "status": "failed",
                    "message": "Saved parent spoke is no longer approved",
                })
                continue
            async with _remote_usb_update_lock():
                if config_store.get(agent_pk) != entry:
                    deliveries.append({
                        "agent_id": updated.get("agent_id") or agent_pk,
                        "status": "failed",
                        "message": "Agent config changed during allowlist refresh",
                    })
                    continue
                updated_entry = copy.deepcopy(entry)
                updated_entry["remote_usb"] = updated
                config_store[agent_pk] = updated_entry
                hub.state._mark_dirty()
                result = await push_remote_usb_agent_config(
                    hub, updated.get("agent_id") or agent_pk,
                    updated_entry, spoke_id)
                if result.get("status") == "failed":
                    # Keep the old policy so a failed revocation remains retryable.
                    # Preserve the bumped revision in case the spoke applied it.
                    updated_entry["remote_usb"] = copy.deepcopy(remote)
                    hub.state._mark_dirty()
            deliveries.append({
                "agent_id": updated.get("agent_id") or agent_pk,
                **result,
            })

    return deliveries


class _SpokeConnectionError(RuntimeError):
    """Raised when a spoke cannot be reached for a request."""
    pass
# Node/VM live results are reused for 10 seconds before refetching.
_PXMX_FRESH_S = 10.0
# Drive health is reused for 60 seconds before refetching.
_DRIVE_HEALTH_FRESH_S = 60.0
# Per-(loop, cache, key) locks so concurrent identical fetches collapse into one.
_ttl_locks: dict = {}
# Every _ttl_* structure is keyed per warm_key (tenant/agent scope), so a hub
# serving many tenants would otherwise accumulate one entry per scope forever.
# _ttl_locks is the worse of the two: it is ALSO keyed by id(loop), and CPython
# recycles id() values once a loop is collected, so a never-pruned table can
# alias a stale lock onto an unrelated loop. Bound both by LRU-ish eviction of
# the oldest-touched entry.
_TTL_CACHE_MAX = 64


def _prune(d: dict, max_entries: int, ts_of, keep=None) -> None:
    """Evict oldest-``ts_of`` entries until ``len(d) <= max_entries``.

    ``keep`` (optional) marks entries that must not be evicted — an in-flight
    lock, for instance. If everything left is kept, stop rather than spin.
    Never raises: a pruning failure must not fail the request that triggered it.
    """
    # Any failure is swallowed (see docstring).
    try:
        # Keep evicting until the dict is small enough.
        while len(d) > max_entries:
            victim = None
            victim_ts = None
            # Find the oldest entry that is not protected by keep().
            for k, v in d.items():
                if keep is not None and keep(v):
                    continue
                ts = ts_of(v)
                if victim_ts is None or ts < victim_ts:
                    victim, victim_ts = k, ts
            # Everything left is protected; give up rather than loop forever.
            if victim is None:
                return
            # Remove the oldest entry and check again.
            del d[victim]
    except Exception:  # noqa: BLE001
        pass


def bust_pxmx_agents_cache():
    """Cold-invalidate ``_AGENTS_CACHE`` so the next ``GET /api/pxmx/agents``
    (or ``GET /tenant/{tenant}/agents``, which shares the same cache via
    ``pxmx_agents_payload``) recomputes instead of serving a payload from
    before the mutation. Mirrors the existing bust-on-mutation sites
    (decommission/restore/delete below) — extracted so approve/config-save
    mutations (previously left the cache stale for up to
    ``_AGENTS_STALE_S`` = 30s, e.g. a just-toggled CS enable/disable not
    reflecting on an immediate page refresh) get the same treatment without
    duplicating the try/except at each call site. Never raises."""
    # Clearing data and resetting the timestamp forces the next read to rebuild.
    try:
        _AGENTS_CACHE["data"] = None
        _AGENTS_CACHE["ts"] = 0.0
        for scoped_cache in _AGENTS_SCOPED_CACHE.values():
            scoped_cache["data"] = None
            scoped_cache["ts"] = 0.0
    except Exception:  # noqa: BLE001
        pass


def _agents_cache_for_scope(scope_key):
    """Return the full or tenant-specific agent roster cache."""
    # Keep unscoped callers on the persisted full-roster cache.
    if scope_key is None:
        return _AGENTS_CACHE
    # Normalize the key and reuse an existing per-tenant entry.
    key = str(scope_key)
    cache = _AGENTS_SCOPED_CACHE.get(key)
    if cache is None:
        # Seed a cold tenant entry from the complete warm-start cache when available.
        cache = {
            "data": _AGENTS_CACHE["data"],
            "ts": _AGENTS_CACHE["ts"],
            "refreshing": False,
        }
        _AGENTS_SCOPED_CACHE[key] = cache
        # Bound cache growth without evicting entries with a refresh in flight.
        _prune(
            _AGENTS_SCOPED_CACHE,
            _TTL_CACHE_MAX,
            lambda value: value["ts"],
            keep=lambda value: value["refreshing"],
        )
    return cache


def _agents_lock() -> "asyncio.Lock":
    """Return the agents-cache lock for the currently running event loop (created on first use)."""
    # Look up this loop's lock by the loop's id.
    loop = asyncio.get_running_loop()
    lk = _agents_locks.get(id(loop))
    # First use on this loop: create and remember a lock.
    if lk is None:
        lk = asyncio.Lock()
        _agents_locks[id(loop)] = lk
    return lk


def _ttl_lock(cache_name: str, key: str) -> "asyncio.Lock":
    """Return the lock serialising fetches for one cache key on the current loop (created on first
    use).
    """
    # Locks are per loop, per cache and per key.
    loop = asyncio.get_running_loop()
    lk_key = (id(loop), cache_name, key)
    entry = _ttl_locks.get(lk_key)
    # New key: create the lock, stamp it, and prune old entries (never one currently held).
    if entry is None:
        entry = {"lock": asyncio.Lock(), "ts": time.time()}
        _ttl_locks[lk_key] = entry
        _prune(_ttl_locks, _TTL_CACHE_MAX, lambda v: v["ts"],
               keep=lambda v: v["lock"].locked())
    # Existing key: refresh its last-used time so it is not pruned.
    else:
        entry["ts"] = time.time()
    return entry["lock"]


async def _ttl_cached(cache: dict, cache_name: str, key: str, fetch, ttl: float = _PXMX_FRESH_S, force_refresh: bool = False):
    """Serve ``cache[key]`` verbatim while younger than ``ttl``;
    otherwise fetch live (serialized per-key so concurrent requests for the
    same scope collapse into one fan-out) and refresh the entry. Raises
    whatever ``fetch`` raises on a cold/expired entry — callers already fall
    back to ``hub.warm_get`` for that, same as before this cache existed."""
    # Fast path: a fresh enough entry is returned without taking the lock.
    if not force_refresh:
        entry = cache.get(key)
        if entry is not None and (time.time() - entry["ts"]) < ttl:
            return entry["data"]
    # Slow path: one fetch per key at a time.
    async with _ttl_lock(cache_name, key):
        # Another request may have refreshed the entry while we waited for the lock.
        if not force_refresh:
            entry = cache.get(key)
            if entry is not None and (time.time() - entry["ts"]) < ttl:
                return entry["data"]
        # Fetch live, store with a timestamp and keep the cache bounded.
        data = await fetch()
        cache[key] = {"data": data, "ts": time.time()}
        _prune(cache, _TTL_CACHE_MAX, lambda v: v["ts"])
        return data


async def _aggregate_agents(hub, agent_spokes):
    """Fan GET_AGENTS out to every agent-hosting spoke CONCURRENTLY and merge
    the responses into one tile payload. One dead/slow spoke (the pxmx
    agent-spoke reconnect loop) no longer blocks the others — each request
    still has its 5s request_timeout, but with ``asyncio.gather`` the
    wall-clock cost is max(5s), not N×5s. Never raises; a per-spoke failure
    logs a warning and is skipped so the tile stays populated.

    Module-level (not a route closure) so it depends only on ``hub`` and the
    spoke list, and is unit-testable with a stub hub.
    """
    # Per-agent config, display names and the current time, used to enrich each row.
    agent_cfg = hub.state.system_state.get("agent_config", {})
    names = hub.state.system_state.get("agent_display_names", {})
    now = time.time()

    def _agent_identity_change_for(hub, parent_spoke, aid, cfg):
        """Latest unacked rename/reimage event for an agent.

        Agent identity events are recorded on the PARENT spoke's timeline
        (with ``"agent "`` in the detail), so scan that and return the newest
        one newer than the agent's ``change_acked_ts``.
        """
        # Only events newer than the last acknowledgement count.
        acked_ts = float(cfg.get("change_acked_ts") or 0.0)
        # Scan the parent spoke's recent events for a rename/reimage that mentions this agent.
        for ev in hub.get_spoke_events(parent_spoke, limit=30):
            if ev.get("event") in ("identity_changed", "hostname_changed", "reimaged"):
                detail = ev.get("detail", "") or ""
                if "agent " in detail and aid in detail and ev.get("ts", 0) > acked_ts:
                    return ev
        return None

    async def _one(parent_spoke):
        """Ask one spoke for its agents (at most 8 in flight); returns None on any failure."""
        try:
            async with _FANOUT_SEM:
                return await hub.request_response(parent_spoke, "GET_AGENTS", {}, timeout=30.0)
        except Exception as exc:  # noqa: BLE001 — one dead spoke shouldn't blank the tile
            logger.warning("GET_AGENTS failed for spoke %s: %s", parent_spoke, exc)
            return None

    # Query every spoke at once, then merge the results.
    results = await asyncio.gather(*[_one(s) for s in agent_spokes])
    all_agents: list = []
    all_pending: list = []
    # Walk each spoke's reply in the same order as the spoke list.
    for parent_spoke, result in zip(agent_spokes, results):
        # Skip spokes that failed or returned something that is not a dict.
        if result is None:
            continue
        data = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
        if not isinstance(data, dict):
            continue
        # Enrich every live agent with its parent spoke, ids, config and liveness.
        for a in data.get("agents", []) or []:
            aid = a["agent_id"]
            a["spoke_id"] = parent_spoke
            a["spoke_name"] = node_name(hub.state.system_state, hub._primary_key(parent_spoke))
            # B2: agent_config / agent_display_names / the {spoke}:{agent}
            # composite heartbeat are guid-keyed post-arm; resolve the agent +
            # spoke primary keys so reads land on the guid-keyed state. Pre-arm
            # the aliases are empty → identity (same as today).
            agent_pk = hub._agent_primary_key(aid)
            spoke_pk = hub._primary_key(parent_spoke)
            a["spoke_guid"] = spoke_pk
            # Display name: the configured one wins, then the stored name.
            cfg = agent_cfg.get(agent_pk, {})
            if cfg.get("display_name"):
                a["display_name"] = cfg["display_name"]
            elif agent_pk in names:
                a["display_name"] = names[agent_pk]
            # Attach the agent's client-simulation settings when configured.
            if cfg.get("client_simulation"):
                a["client_simulation"] = cfg["client_simulation"]
            # Hub-tracked per-agent heartbeat (keyed spoke_pk:agent_pk, fed by
            # the owning spoke relaying AGENT_HEARTBEAT up).
            hb_key = f"{spoke_pk}:{agent_pk}"
            hb_last = hub.heartbeat.last_seen.get(hb_key)
            hb_status_s = str(hub.heartbeat.get_status(hb_key).value)  # GREEN/YELLOW/RED
            # Fallback liveness: agent_info[agent_pk]["last_seen"] is stamped on
            # EVERY relayed frame (log/telemetry/CS_*/heartbeat — main.py
            # _dispatch_relayed_agent_frame), so an agent that's actively relaying
            # but whose AGENT_HEARTBEAT frames never landed under the composite key
            # (e.g. dropped during a no-hub-relay startup window) must NOT read as
            # "Never connected". Take the freshest of the two signals and, when the
            # fallback wins, re-derive status using the SAME 120s/300s GREEN/YELLOW/
            # RED bands as HeartbeatManager.get_status. agent_info[pk] is evicted on
            # spoke disconnect, so a genuinely-dead agent still ages out to RED.
            ai_last = (getattr(hub, "agent_info", {}) or {}).get(agent_pk, {}).get("last_seen")
            if isinstance(ai_last, (int, float)) and (
                    not isinstance(hb_last, (int, float)) or ai_last > hb_last):
                hb_last = ai_last
                _el = now - ai_last
                hb_status_s = "GREEN" if _el < 120 else ("YELLOW" if _el < 300 else "RED")
            # Seconds since last contact (None if never seen) and the matching colour status.
            a["heartbeat_age_s"] = max(0, int(now - hb_last)) if isinstance(hb_last, (int, float)) else None
            a["heartbeat_status"] = hb_status_s
            # Hostname (config, then the agent's own report, then the id), install id, identity
            # change and decommission flag.
            a["hostname"] = cfg.get("hostname", "") or a.get("hostname", "") or aid
            a["install_uuid"] = cfg.get("install_uuid", "")
            a["identity_change"] = _agent_identity_change_for(hub, parent_spoke, aid, cfg)
            a["decommissioned"] = bool(hub.state.is_agent_decommissioned(agent_pk))
            # Collect the enriched agent.
            all_agents.append(a)
        # Pending (unapproved) agents just get tagged with their parent spoke.
        for p in data.get("pending_agents", []) or []:
            p["spoke_id"] = parent_spoke
            p["spoke_name"] = node_name(hub.state.system_state, hub._primary_key(parent_spoke))
            all_pending.append(p)
    # Return the merged lists; spoke_connected tells the UI at least one spoke answered.
    return {"agents": all_agents, "pending_agents": all_pending, "spoke_connected": True}


def _offline_relay_agents(hub, live_ids):
    """Reconstruct a last-known roster of relayed node agents (Proxmox / cs)
    that are NOT currently live — so an operator can still SEE and DELETE an
    agent whose parent spoke is offline.

    Relayed agents are deliberately kept OUT of ``known_modules`` (they connect
    through a parent spoke, not the hub), so they vanish the moment that spoke
    drops — with no row to delete (the reported gap). We rebuild them from the
    persisted side-data that DOES survive a disconnect:
      * composite heartbeat keys ``{spoke_pk}:{agent_pk}`` (persisted via
        ``spoke_last_seen``) → the agent↔parent-spoke link + last-seen age,
      * ``agent_config`` (guid-keyed per-agent config) → hostname / display /
        install_uuid / client_simulation,
      * ``agent_display_names``.
    ``live_ids`` = agent ids already returned live (skipped). ``known_modules``
    ids (true spokes / generic hub-direct agents — they have their own offline
    handling) are excluded. Never raises."""
    # Any failure returns what we have (see docstring).
    try:
        # Persisted state: per-agent config, names, the known hub-direct modules and their metadata.
        ss = hub.state.system_state
        agent_cfg = ss.get("agent_config", {}) or {}
        names = ss.get("agent_display_names", {}) or {}
        known = set(ss.get("known_modules", []) or [])
        meta = ss.get("module_metadata", {}) or {}
        now = time.time()

        # agent_pk → (parent spoke_pk, last_seen) from the composite heartbeat keys.
        parent_of, last_of = {}, {}
        for key, ts in (hub.heartbeat.last_seen or {}).items():
            if ":" not in key:
                continue
            spoke_pk, agent_pk = key.split(":", 1)
            parent_of[agent_pk] = spoke_pk
            last_of[agent_pk] = ts

        # Any agent we know something about is a candidate.
        candidate_pks = set(parent_of) | set(agent_cfg) | set(names)
        live = set(live_ids or [])
        out = []
        # Build an offline row for each candidate that is not live and not a real spoke.
        for apk in candidate_pks:
            if not apk or apk in known:
                continue  # true spoke / generic hub agent — handled elsewhere
            # The agent's stored config and raw id (falls back to the key).
            cfg = agent_cfg.get(apk, {}) or {}
            raw = cfg.get("agent_id") or apk
            if apk in live or raw in live:
                continue  # already represented by a live/pending row
            # The parent spoke this agent was last seen through.
            spoke_pk = parent_of.get(apk, "")
            # Only surface agents whose parent spoke is currently OFFLINE — a
            # live parent already lists its agents via GET_AGENTS.
            if spoke_pk and hub.is_spoke_in_contact(spoke_pk):
                continue
            # How long ago (seconds) this agent was last heard from, and its parent spoke's
            # metadata.
            last = last_of.get(apk)
            age = max(0, int(now - last)) if isinstance(last, (int, float)) else None
            spoke_meta = meta.get(spoke_pk, {}) or {}
            # Effective tenant, same precedence as the live tile's ``_agent_tid``
            # (get_pxmx_agents): the agent's OWN pinned client_simulation.tenant_id
            # wins, else it INHERITS its parent spoke's module_metadata binding.
            # Without this fallback an offline agent bound at the spoke level (not
            # pinned per-agent) reconstructed with an empty client_simulation and
            # rendered "no tenant" — disagreeing with the live row + the spoke's
            # real binding. Stamp the resolved tenant into client_simulation (the
            # field the UI reads for the editable binding) AND top-level tenant_id
            # (what ``_tenantOf`` reads for the display label) so the offline row
            # shows the SAME tenant the agent had while connected.
            cs = dict(cfg.get("client_simulation") or {})
            eff_tid = raw_tenant_id(cs.get("tenant_id")) \
                or raw_tenant_id(spoke_meta.get("tenant_id"))
            if eff_tid:
                cs["tenant_id"] = eff_tid
            # The offline row, shaped like a live row so the same UI renders it.
            out.append({
                "agent_id": raw,
                "spoke_id": spoke_pk,
                "spoke_name": node_name(ss, spoke_pk),
                "spoke_guid": spoke_pk,
                "spoke_hostname": spoke_meta.get("hostname", ""),
                "display_name": (cfg.get("display_name") or names.get(apk)
                                 or cfg.get("hostname") or raw),
                "hostname": cfg.get("hostname", "") or raw,
                "install_uuid": cfg.get("install_uuid", ""),
                "client_simulation": cs,
                "tenant_id": eff_tid,
                "heartbeat_age_s": age,
                "heartbeat_status": "OFFLINE",
                "last_seen": last if isinstance(last, (int, float)) else None,
                "offline": True,
                "decommissioned": bool(hub.state.is_agent_decommissioned(apk)),
            })
        # Every reconstructed offline agent.
        return out
    # Any failure is logged and an empty roster returned (see docstring).
    except Exception:  # noqa: BLE001 — the offline roster must never blank the tile
        logger.exception("offline relay-agent reconstruction failed")
        return []


def _purge_agent_state(hub, agent_id):
    """Drop ALL persisted + in-memory hub-side state for a relayed agent, so a
    DELETE removes an OFFLINE agent for good (parent spoke down) and it never
    re-appears as a ghost offline row. Mirrors ``_evict_spoke`` for the agent-
    relay path. Best-effort; returns True if anything was removed."""
    # Match the agent by both its primary (guid) key and the raw id given.
    ss = hub.state.system_state
    apk = hub._agent_primary_key(agent_id)
    keys = {apk, agent_id}
    dirty = False
    # Remove the agent's config and display name.
    for store in ("agent_config", "agent_display_names"):
        d = ss.get(store, {}) or {}
        for k in keys:
            if k in d:
                d.pop(k, None)
                dirty = True
    # Remove every composite heartbeat entry ending in this agent, in memory and on disk.
    # composite heartbeat keys {spoke_pk}:{agent_pk} — in-mem + persisted
    for k in list((hub.heartbeat.last_seen or {}).keys()):
        if ":" in k and k.split(":", 1)[1] in keys:
            hub.heartbeat.last_seen.pop(k, None)
            # Persisted copy cleanup is best effort.
            try:
                hub.state.clear_spoke_last_seen(k)
            except Exception:  # noqa: BLE001
                pass
            dirty = True
    # Remove any approval record for the agent.
    for k in list((getattr(hub, "approved_modules", {}) or {}).keys()):
        if k in keys:
            hub.approved_modules.pop(k, None)
            dirty = True
    # Match by key or by the agent_id recorded inside the entry.
    # in-memory agent_info (evicted on disconnect, but purge if the hub restarted
    # with a stale entry or the agent is somehow still half-tracked)
    for k in list((getattr(hub, "agent_info", {}) or {}).keys()):
        info = hub.agent_info.get(k) or {}
        if k in keys or info.get("agent_id") == agent_id:
            hub.agent_info.pop(k, None)
    # agent_id_alias (name→guid) entries resolving to this agent — else a
    # reconnect could resurrect the guid (same hazard _evict_spoke guards).
    for _name, _guid in list(getattr(hub, "agent_id_alias", {}).items()):
        if _guid in keys or _name in keys:
            hub.agent_id_alias.pop(_name, None)
            dirty = True
    # Only flag state for saving when something was actually removed.
    if dirty:
        hub.state._mark_dirty()
    return dirty


async def cached_agents(hub, agent_spokes, scope_key=None):
    """Serve the full or tenant-specific agent roster with stale-while-revalidate."""
    cache = _agents_cache_for_scope(scope_key)
    # Age of the cached payload (None when there is none).
    cached = cache["data"]
    age = (time.time() - cache["ts"]) if cached is not None else None
    # Inside the stale window → serve instantly; past fresh-TTL, kick ONE
    # background refresh (the ``not refreshing`` guard avoids a pile-up).
    if cached is not None and age is not None and age < _AGENTS_STALE_S:
        if age >= _AGENTS_FRESH_S and not cache["refreshing"]:
            asyncio.create_task(_maybe_refresh_agents(
                hub, agent_spokes, scope_key=scope_key))
        return cached
    # No servable cache → forced refresh. The lock serializes concurrent
    # first-loaders into a single fan-out; each re-checks under the lock.
    return await _maybe_refresh_agents(
        hub, agent_spokes, force=True, scope_key=scope_key) \
        or {"agents": [], "pending_agents": [], "spoke_connected": True}


async def _maybe_refresh_agents(hub, agent_spokes, force=False, scope_key=None):
    """Under ``_agents_lock``: serve the cached payload if it's still fresh
    (unless ``force``); otherwise recompute it concurrently and store.
    Serializing here collapses N simultaneous page-loads into a single
    GET_AGENTS fan-out — later waiters re-check under the lock and return the
    just-refreshed payload instead of re-fanning. Returns the served payload
    (fresh, recomputed, or stale-on-failure). Tenant-scoped calls use a
    separate entry and refresh only their visible spokes.

    ``force`` means "the caller already decided the cache is unservable and
    wants a refresh" — but it does NOT bypass a genuinely-fresh result. If a
    concurrent caller refreshed while this one waited on the lock, the cache
    is now fresh and serving it (rather than re-fanning) is the whole point
    of serializing here. So the fresh-cache re-check below is unconditional."""
    # Only one refresh at a time (per event loop).
    async with _agents_lock():
        cache = _agents_cache_for_scope(scope_key)
        # A fresh enough cached payload is served as-is.
        cached = cache["data"]
        age = (time.time() - cache["ts"]) if cached is not None else None
        if cached is not None and age is not None and age < _AGENTS_FRESH_S:
            return cached
        # Flag the refresh so other callers do not start another one.
        cache["refreshing"] = True
        try:
            # Rebuild the payload from every spoke and store it with a timestamp.
            result = await _aggregate_agents(hub, agent_spokes)
            cache["data"] = result
            cache["ts"] = time.time()
            if scope_key is None:
                try:  # warm-start snapshot for the full fleet roster
                    from tenant_sharded import snapshot_save
                    from security.encryption import hub_encryption
                    import os as _os
                    await asyncio.to_thread(
                        snapshot_save,
                        _os.path.join(hub.state.data_dir, "pxmx", "agents_cache.json"),
                        {"data": result, "ts": cache["ts"]},
                        encrypt=lambda s: hub_encryption.encrypt(s))
                except Exception:  # noqa: BLE001 — snapshot only affects warm start
                    pass
            return result
        # A failed refresh is logged and the previous (stale) payload is served instead.
        except Exception:
            logger.exception("agents cache refresh failed")
            return cached  # serve stale rather than blanking the tile
        # Always clear the refreshing flag, whatever happened.
        finally:
            cache["refreshing"] = False


async def push_pxmx_agent_config(hub, agent_id, push_cfg, owning_spoke=None):
    """Best-effort push of a ``SET_AGENT_CONFIG`` payload down to a pxmx-
    relayed agent's owning spoke. ``SET_AGENT_CONFIG`` persists spoke-side
    (``proxmox_spoke.py``'s ``self.agent_configs[agent_id] = cfg``) even when
    the agent itself is offline — the spoke re-pushes it as ``UPDATE_CONFIG``
    the next time that agent registers (``_on_agent_registered``), so a
    failure here just means the config applies on the agent's next connect/
    reconnect. Uses ``push_or_queue_to_spoke`` (mailbox-backed) when
    available so a momentarily-unreachable SPOKE (mid self-update restart,
    brief reconnect blip) still gets it delivered the moment it returns,
    instead of the command being dropped outright. Returns ``(pushed,
    queued)``. Module-level (not a route closure) so it's shared by the
    admin config route, the tenant-self-service CS toggle (onboarding.py),
    and the CS-spoke auto-enable-on-approval path (routes/setup.py).

    ``owning_spoke``, when given, is used verbatim instead of the default
    resolution — the approval path already knows the CORRECT owning spoke
    (freshly resolved, possibly before the agent's first relayed frame, so
    ``get_spoke_for_agent`` can't yet resolve it and the default's hypervisor
    fallback would be wrong for a cs-dialed agent)."""
    # Track whether the config was delivered live or queued for later.
    pushed = False
    queued = False
    # Preserve Remote USB and other managed runtime keys when an older config
    # route sends only a partial update.
    agent_pk = hub._agent_primary_key(agent_id)
    stored = (hub.state.system_state.get("agent_config", {}) or {}).get(agent_pk, {}) or {}
    runtime_cfg = _remote_usb_runtime_config(stored)
    for key, value in (push_cfg or {}).items():
        if isinstance(value, dict) and isinstance(runtime_cfg.get(key), dict):
            runtime_cfg[key] = {**runtime_cfg[key], **value}
        else:
            runtime_cfg[key] = value
    # A configured USB/IP agent always uses its saved parent; never fall back
    # to an unrelated hypervisor when the live association is missing.
    remote = stored.get("remote_usb") or {}
    if remote.get("owner_spoke_id"):
        saved_parent = remote.get("owner_spoke_id")
        if (not saved_parent or not _remote_usb_spoke_is_valid(hub, saved_parent)
                or (owning_spoke and hub._primary_key(owning_spoke)
                    != hub._primary_key(saved_parent))):
            logger.warning("Refusing config push for Remote USB agent %s without its exact saved parent",
                           agent_id)
            return pushed, queued
        owning_spoke = saved_parent
    else:
        # Otherwise use the current agent parent, falling back only for legacy
        # config writes that predate the authoritative Remote USB binding.
        owning_spoke = owning_spoke or hub.get_spoke_for_agent(agent_id, fallback_hypervisor=False) \
            or hub.get_hypervisor_spoke()
    # Nothing to push to when no spoke can be found.
    if owning_spoke:
        try:
            # Prefer the mailbox-backed push (queues for an offline spoke) when the hub supports it.
            push = getattr(hub, "push_or_queue_to_spoke", None)
            if callable(push):
                outcome = await push(owning_spoke, "SET_AGENT_CONFIG", {
                    "agent_id": agent_id,
                    "config": runtime_cfg,
                })
                # Unwrap the reply; a queued push or a SUCCESS reply both count as delivered.
                queued = bool(outcome.get("queued"))
                rdata = outcome.get("result") or {}
                rdata = rdata.get("payload", {}).get("data", rdata) if isinstance(rdata, dict) else rdata
                pushed = queued or (isinstance(rdata, dict) and rdata.get("status") == "SUCCESS")
            # Older hubs: a plain request/response, delivered only on a SUCCESS reply.
            else:
                res = await hub.request_response(owning_spoke, "SET_AGENT_CONFIG", {
                    "agent_id": agent_id,
                    "config": runtime_cfg,
                })
                rdata = res.get("payload", {}).get("data", res) if isinstance(res, dict) else res
                pushed = rdata.get("status") == "SUCCESS"
        # Delivery failed: log it; the spoke re-pushes on the agent's next connect.
        except Exception as e:
            logger.info(f"SET_AGENT_CONFIG push for '{agent_id}' failed (will re-push on reconnect): {e}")
    return pushed, queued


async def pxmx_agents_payload(hub, tid):
    """Aggregate GET_AGENTS from the global or tenant-visible agent spokes.
    For a selected tenant, query only approved hypervisor/simulation spokes
    visible to it, including shared spokes allowed by its shared-access mode.
    A Proxmox host agent can dial a cs spoke's ``/ws/agent`` directly, so both
    module types still contribute to the tenant's roster. Each agent is tagged
    with its owning spoke so approve/revoke route correctly regardless of
    topology. ``tid`` is an ALREADY-RESOLVED tenant id (``None`` means the
    unscoped programmatic roster); the caller owns picking it.

    The full roster and each tenant roster use stale-while-revalidate cache
    entries; the full cache remains the persisted warm-start snapshot. A
    tenant's scoped cache may seed from that complete snapshot, then refreshes
    only spokes visible to that tenant.
    """
    # Scope the fan-out before any spoke receives GET_AGENTS.
    if tid:
        agent_spokes = list(dict.fromkeys(
            hub.get_hypervisor_spokes_for_tenant(tid) or []
        ))
        cache_scope = str(tid)
    else:
        agent_spokes = list(dict.fromkeys(
            hub.get_all_spokes_by_type("hypervisor")
            + hub.get_all_spokes_by_type("simulation")
        ))
        cache_scope = None

    if not agent_spokes:
        # Empty live roster, flagged as "no spoke connected".
        # No agent-hosting spoke connected → no live roster, but STILL surface
        # any relayed agents whose parent spoke is offline so they can be
        # seen + deleted (was: empty, agents invisible/undeletable).
        live = {"agents": [], "pending_agents": [], "spoke_connected": False}
    else:
        live = await cached_agents(hub, agent_spokes, scope_key=cache_scope)

    # Ids already shown as live or pending, so the offline roster skips them.
    # Append the offline relayed-agent roster (reconstructed from persisted
    # side-data) without mutating the shared SWR cache object.
    live_ids = {a.get("agent_id") for a in live.get("agents", []) if a.get("agent_id")}
    live_ids |= {a.get("agent_id") for a in live.get("pending_agents", []) if a.get("agent_id")}
    # Copy so the shared cache object is not modified.
    out = dict(live)
    out["offline_agents"] = _offline_relay_agents(hub, live_ids)
    # Resolve which tenants this request may see (None = unfiltered).
    # Tenant scope (picker): an explicit tenant shows ONLY agents EFFECTIVELY
    # scoped to it — the agent's OWN pinned tenant (per-agent Tenant button →
    # agent_config.client_simulation.tenant_id, the same value the tile
    # DISPLAYS via _tenantOf) wins over its owning spoke's module_metadata
    # binding. A Proxmox agent pinned to LRB on a SHARED spoke must appear
    # under LRB (matching its shown tenant), not under the shared spoke's
    # tenant — otherwise the roster filtered by the spoke binding disagreed
    # with the tenant label rendered next to each agent.
    #
    # ``default`` is the ADMIN tenant, NOT "All tenants": under it the roster
    # is UNASSIGNED + explicitly-default + shared agents, never another
    # tenant's (the reported accumulation — ADMIN/Default listed every
    # tenant's hypervisor agents). Only a tenantless resolve (tid None — a
    # programmatic call, not the picker, which always sends ?tenant=) is
    # unfiltered. The SWR cache stays the full roster; we filter this
    # per-request copy.
    scope = access.tenant_scope_ids(tid)
    if scope is not None:
        # Spoke metadata, for tenants inherited from the parent spoke.
        md = hub.state.system_state.get("module_metadata", {}) or {}
        visible_spokes = {
            hub._primary_key(str(spoke_id)) for spoke_id in agent_spokes
        }

        def _agent_tid(a):
            """Effective tenant of an agent: its own pinned tenant, else its parent spoke's tenant.
            """
            pin = raw_tenant_id((a.get("client_simulation") or {}).get("tenant_id"))
            if pin:
                return pin
            return (md.get(a.get("spoke_id"), {}) or {}).get("tenant_id")

        # A tenant cache can be seeded from the full cache; recheck live rows
        # against the currently allowed spokes after shared access changes.
        for _k in ("agents", "pending_agents"):
            if isinstance(out.get(_k), list):
                out[_k] = [a for a in out[_k]
                           if access.in_tenant_scope(_agent_tid(a), scope)
                           and hub._primary_key(str(
                               a.get("spoke_id") or a.get("spoke_guid") or ""
                           )) in visible_spokes]
        if isinstance(out.get("offline_agents"), list):
            out["offline_agents"] = [
                a for a in out["offline_agents"]
                if access.in_tenant_scope(_agent_tid(a), scope)
            ]
    # Return the (possibly filtered) roster.
    return out


def _spoke_data_or_raise(sid, cmd, res):
    """Unwrap one spoke's reply. A spoke timeout / self-update /
    ERROR, FAILED or FAILURE state can arrive in ``status`` or ``result`` on
    the returned envelope or its data, rather than as an exception. Raise it
    so fan-out counts that spoke as failed instead of replacing cached
    inventory with an empty list."""
    # Unwrap the spoke envelope to its data.
    data = res.get("payload", {}).get("data", res) if isinstance(res, dict) else res
    # Raise if either the envelope or the data reports an explicit failure in
    # ``status`` or ``result`` (a failure inside a 200 is still a failure).
    for env in (res, data):
        if isinstance(env, dict) and any(
                str(env.get(field, "")).upper() in ("ERROR", "FAILED", "FAILURE")
                for field in ("status", "result")):
            raise RuntimeError(f"{cmd} on {sid}: {env.get('message') or env.get('error') or 'error'}")
    # Otherwise the data is a good answer.
    return data


def _filter_pxmx_inventory(hub, data, tid, visible_spokes):
    """Re-authorize cached node/VM rows against CURRENT host ownership.

    A tenant cache key proves only who requested a past fetch. A shared
    bridge can still return a retired agent alias from its disk cache after
    that host moves to a dedicated tenant. Never infer ownership from a
    hostname (different installations reuse names), nor from subnet/tag
    attribution, which cannot override a dedicated host's tenant.
    """
    if not isinstance(data, dict):
        return data
    ss = getattr(getattr(hub, "state", None), "system_state", {}) or {}
    configs = ss.get("agent_config", {}) or {}
    infos = getattr(hub, "agent_info", {}) or {}
    metadata = ss.get("module_metadata", {}) or {}
    primary = getattr(hub, "_primary_key", lambda value: value)
    agent_primary = getattr(hub, "_agent_primary_key", lambda value: value)
    aliases = {}
    for apk, cfg in configs.items():
        name = cfg.get("agent_id") if isinstance(cfg, dict) else None
        if isinstance(name, str) and name:
            aliases[name] = apk if name not in aliases or aliases[name] == apk else None
    aliases.update(getattr(hub, "agent_id_alias", {}) or {})
    scope = access.tenant_scope_ids(tid)
    visible = {primary(sid) for sid in visible_spokes or ()}

    # Latest durable parent wins after a move, even while the new spoke is
    # offline. The live relay index, when present, is more authoritative.
    parents = {}
    heartbeats = dict(ss.get("spoke_last_seen", {}) or {})
    heartbeats.update(getattr(getattr(hub, "heartbeat", None), "last_seen", {}) or {})
    for key, ts in heartbeats.items():
        if not isinstance(key, str) or ":" not in key or not isinstance(ts, (int, float)):
            continue
        sid, apk = key.split(":", 1)
        if apk not in parents or ts > parents[apk][0]:
            parents[apk] = (ts, primary(sid))
    for apk, info in infos.items():
        if isinstance(info, dict) and info.get("spoke_id"):
            parents[apk] = (float("inf"), primary(info["spoke_id"]))

    def allowed(row, strict_source=False):
        """A known agent's pin/current parent wins over cached source metadata."""
        if not isinstance(row, dict):
            return False
        aid = row.get("agent_id") or ""
        source = row.get("spoke_id") or ""
        if not isinstance(aid, str) or not isinstance(source, str):
            return False
        if strict_source and not aid:
            return False
        apk = aliases.get(aid, agent_primary(aid))
        if apk is None:
            return False
        parent = parents.get(apk, (0, None))[1]
        if not parent and aid and hasattr(hub, "get_spoke_for_agent"):
            parent = hub.get_spoke_for_agent(aid, fallback_hypervisor=False)
        if strict_source and parent and primary(source) != primary(parent):
            return False
        if not tid:
            return True
        # An unknown named agent is not shared infrastructure. This is the
        # legacy-alias leak: assigning its new installation must not leave an
        # independently visible old copy on a shared bridge.
        if aid and apk not in configs and apk not in infos and not parent:
            return False
        parent = primary(parent or source)
        if not parent:
            return False
        binding = raw_tenant_id((metadata.get(parent, {}) or {}).get("tenant_id"))
        cfg = (configs.get(apk, {}) or {}).get("client_simulation") or {}
        pin = raw_tenant_id(cfg.get("tenant_id")) if cfg.get("tenant_pinned") is True else ""
        owner = pin or binding
        # An anonymous legacy row can use a dedicated/unbound source, but a
        # shared source requires an identifiable agent before exposing data.
        if not aid and access.tenant_is_shared(binding):
            return False
        if owner:
            if not access.in_tenant_scope(owner, scope):
                return False
            return not (access.tenant_is_shared(owner) and access.tenant_left_shared(
                hub, tid, access.spoke_module_type(hub, parent)))
        # Retain the existing genuinely-unbound-spoke fallback, but only
        # while that source is currently eligible for this tenant.
        return access.in_tenant_scope("", scope) or parent in visible

    # Copy only the envelope/lists: the raw warm entry belongs to other
    # requests too, including the unscoped global-admin diagnostic view.
    out = dict(data)
    for field in ("nodes", "vms", "_pxmx_empty_cache_agents"):
        if not tid and field != "_pxmx_empty_cache_agents":
            continue
        if isinstance(data.get(field), list):
            out[field] = [row for row in data[field]
                          if allowed(row, strict_source=field == "_pxmx_empty_cache_agents")]
            dropped = len(data[field]) - len(out[field])
            if dropped:
                logger.debug("pxmx inventory scope tenant=%s: excluded %d unverified/foreign %s",
                             tid, dropped, field)
    return out


def _pxmx_spoke_inventory(hub, data, sid, tid, spokes):
    """Stamp authenticated source provenance and scope rows BEFORE de-duplication."""
    out = dict(data)
    for field in ("nodes", "vms", "_pxmx_empty_cache_agents"):
        if isinstance(data.get(field), list):
            out[field] = [{**row, "spoke_id": sid} for row in data[field]
                          if isinstance(row, dict)]
    return _filter_pxmx_inventory(hub, out, tid, spokes)


def _pxmx_vm_key(vm):
    """Return the identity used to merge VM inventory."""
    return vm.get("unique_id") or (vm.get("node"), vm.get("vmid"))


def _pxmx_freshest_rows(rows, stale_spokes):
    """Prefer live rows on timestamp ties and report retained cached rows."""
    ordered = sorted(rows, key=lambda row: row[2].get("spoke_id") in stale_spokes)
    selected = _freshest_by_key(ordered)
    return selected, any(row.get("spoke_id") in stale_spokes for row in selected)


def _pxmx_hide_empty_cache_agents(data, hidden):
    """Exclude hidden or unidentifiable hosts from empty-cache warnings."""
    if not hidden or not isinstance(data, dict):
        return data
    owners = data.get("_pxmx_empty_cache_agents")
    if not isinstance(owners, list):
        return data
    hidden_names = {str(name).strip().lower() for name in hidden}
    # Disk cache substitutes the agent ID when the hostname was not reported.
    return {**data, "_pxmx_empty_cache_agents": [
        row for row in owners
        if isinstance(row, dict) and row.get("node") and str(row["node"]).strip()
        and str(row["node"]).strip().lower() not in hidden_names
        and str(row["node"]).strip().lower() != str(row.get("agent_id") or "").strip().lower()
    ]}


def _pxmx_visible_stale(data, fields, pinned_stale=None):
    """Recompute visible staleness using pinned-reply overrides when present."""
    if not isinstance(data, dict):
        return data
    pinned_stale = pinned_stale or {}
    data = dict(data)
    empty_owners = data.pop("_pxmx_empty_cache_agents", [])
    if "_pxmx_stale_spokes" not in data:
        # Older cached envelopes have no provenance: retain their stale flag.
        if "vms" in fields and any(pinned_stale.get(_pxmx_vm_key(vm)) is True
               for vm in data.get("vms", []) or [] if isinstance(vm, dict)):
            return {**data, "stale": True}
        return data

    out = dict(data)
    stale_spokes = set(out.pop("_pxmx_stale_spokes"))
    if (empty_owners and not any(
            not (field == "nodes" and row.get("offline") and not row.get("spoke_id"))
            for field in fields
            for row in data.get(field, []) or [] if isinstance(row, dict))) or any(
           pinned_stale.get(_pxmx_vm_key(row), row.get("spoke_id") in stale_spokes)
           if field == "vms" else row.get("spoke_id") in stale_spokes
           for field in fields for row in out.get(field, []) or []
           if isinstance(row, dict)):
        out["stale"] = True
    else:
        out.pop("stale", None)
    return out


async def _aggregate_pxmx_vms(hub, spokes, payload, timeout=30.0, failed=None, tenant=None):
    """Fan ``PXMX_LIST_VMS`` out to EVERY given agent-hosting spoke CONCURRENTLY
    and merge the responses into one ``{vms, nodes, spoke_connected}`` envelope.

    A Proxmox host can be hosted by a hypervisor (pxmx) spoke OR a simulation
    (cs) spoke — a CS-enabled box dials the cs spoke's ``/ws/agent`` directly
    yet must still appear in the Hypervisors VM list (it can run a MIX of infra
    + sim-client VMs). The old single-``get_hypervisor_spoke()`` path preferred
    the pxmx spoke and silently hid every sim-hosted host in a mixed deployment;
    fanning out mirrors the Agents tile (``_aggregate_agents``) so both host
    kinds show up. Tenant isolation is unchanged — the caller still runs the
    merged list through ``_filter_tenant`` (subnet / tag scoping per reader).

    One slow / dead spoke never blocks the others (bounded ``_FANOUT_SEM`` +
    per-request timeout) and never drops the rest — a per-spoke failure is
    logged and skipped so a still-reachable host stays visible. Raises only if
    EVERY spoke fails, so the caller's warm-cache fallback still triggers.
    When ``failed`` (a list) is given, failed or incomplete spoke ids are
    appended so a caller that deletes "missing" VMs can detect partial answers.
    Failed, stale or partial replies mark the merged envelope ``partial: true``.
    A stale reply is retained for display unless ``failed`` is given, in which
    case it is skipped so cached data is not treated as live inventory.
    Healthy-only results carry no ``partial`` flag.
    Module-level (depends only on ``hub`` + the spoke list) for testability.
    """
    async def _one(sid):
        """Ask one spoke for its VMs (at most 8 in flight) and unwrap or raise on error."""
        async with _FANOUT_SEM:
            request = {**payload, "include_empty_cache_owners": True}
            res = await hub.request_response(sid, "PXMX_LIST_VMS", request, timeout=timeout)
        return _spoke_data_or_raise(sid, "PXMX_LIST_VMS", res)

    # Query every spoke at once; failures come back as exception objects rather than raising.
    results = await asyncio.gather(*(_one(sid) for sid in spokes), return_exceptions=True)
    # Merged VM and node rows, extra keys, and whether any spoke answered.
    vm_rows: list = []
    node_rows: list = []
    extras: dict = {}
    stale_spokes: set = set()
    empty_owners: list = []
    any_ok = False
    any_failed = False
    last_err = None
    # Merge each spoke's answer.
    for sid, r in zip(spokes, results):
        # A failed spoke (raised, or explicit failure reply) is logged,
        # recorded in failed (if asked) and skipped.
        if isinstance(r, Exception):
            last_err = r
            any_failed = True
            logger.warning("PXMX_LIST_VMS fan-out: spoke %s failed: %s", sid, r)
            if failed is not None:
                failed.append(sid)
            continue
        # A partial reply keeps its live rows but the aggregate is incomplete.
        if isinstance(r, dict) and r.get("partial") is True:
            any_failed = True
            if failed is not None and sid not in failed:
                failed.append(sid)
        # A stale reply makes the aggregate incomplete; with a failed
        # collector it is not trusted as live inventory and is skipped.
        if isinstance(r, dict) and r.get("stale") is True:
            any_failed = True
            if failed is not None:
                if sid not in failed:
                    failed.append(sid)
                logger.warning("PXMX_LIST_VMS fan-out: spoke %s reported stale inventory", sid)
                continue
        # At least one spoke answered.
        any_ok = True
        # A partial inventory is not safe for a caller's replace-delete, even
        # if a fresher duplicate from another spoke wins the display merge.
        if failed is not None:
            inventory = r.get("vms") if isinstance(r, dict) else None
            # Missing or malformed inventory is incomplete; an empty list is authoritative.
            if (not isinstance(inventory, list)
                    or any(not isinstance(vm, dict) or not str(vm.get("unique_id") or "").strip()
                           for vm in inventory)):
                if sid not in failed:
                    failed.append(sid)
        # Successful answer: collect its VMs and nodes.
        if isinstance(r, dict):
            if r.get("stale") is True:
                stale_spokes.add(sid)
            r = _pxmx_spoke_inventory(hub, r, sid, tenant, spokes)
            vms = r.get("vms")
            owners = r.get("_pxmx_empty_cache_agents")
            if r.get("stale") is True and vms == [] and isinstance(owners, list):
                empty_owners.extend(owners)
            # Each VM row is (identity key, telemetry timestamp, row) so the freshest copy can win.
            if isinstance(vms, list):
                for vm in vms:
                    if not isinstance(vm, dict):
                        continue
                    # unique_id ("<cluster>/<node>/<vmid>") is stamped on every
                    # VM one layer down and is the reliable identity — a bare
                    # (node, vmid) key collides every VM missing BOTH fields
                    # (e.g. minimal test/mock payloads) into one, silently
                    # dropping genuinely distinct VMs from different hosts.
                    key = _pxmx_vm_key(vm)
                    vm_rows.append((key, vm.get("telemetry_ts", 0) or 0, vm))
            # Node rows likewise, keyed by hostname.
            nodes = r.get("nodes")
            if isinstance(nodes, list):
                for node in nodes:
                    if not isinstance(node, dict):
                        continue
                    # id() fallback: never let two distinct nodes both missing
                    # a hostname collide into one (same hazard as the VM key
                    # above) — a real pvesh payload always carries "node".
                    key = node.get("node") or id(node)
                    node_rows.append((key, node.get("telemetry_ts", 0) or 0, node))
            # Preserve any other top-level scalars (e.g. proxmox_tag echo) from
            # the first spoke that set them, without letting a later spoke clobber.
            for k, v in r.items():
                if k not in ("vms", "nodes", "spoke_connected", "stale",
                             "_pxmx_stale_spokes", "_pxmx_empty_cache_agents"):
                    extras.setdefault(k, v)
    if not any_ok:
        # Every spoke failed → re-raise so the caller falls back to the warm cache.
        raise last_err if last_err else RuntimeError(
            "no agent-hosting spoke answered PXMX_LIST_VMS")
    # Start from the extra keys, then add the de-duplicated (freshest) VMs and nodes.
    # Cluster-mate spokes (a real N-node PVE cluster split across N
    # dedicated/cs-hosted spokes) each self-report the FULL cluster, so a
    # naive extend() here reproduces the N-spokes x N-nodes duplication
    # already fixed one layer down within a single spoke's own agents.
    out = dict(extras)
    out["vms"], stale_vms = _pxmx_freshest_rows(vm_rows, stale_spokes)
    merged_nodes, stale_nodes = _pxmx_freshest_rows(node_rows, stale_spokes)
    if merged_nodes:
        out["nodes"] = merged_nodes
    # A failed sibling means these rows are a subset of the inventory, not all of it.
    if any_failed:
        out["partial"] = True
    if empty_owners:
        out["_pxmx_empty_cache_agents"] = empty_owners
    if stale_vms or stale_nodes or (empty_owners and not out["vms"] and not merged_nodes):
        out["stale"] = True
    if stale_vms or stale_nodes or empty_owners:
        out["_pxmx_stale_spokes"] = sorted(stale_spokes)
    out["spoke_connected"] = True
    return out


async def _merge_pinned_agent_vms(hub, data, tid, visible_spokes, timeout=10.0,
                                  agent_id=None, pinned_stale=None):
    """Union in VMs from Proxmox hosts explicitly PINNED to ``tid``
    (``agent_config[agent].client_simulation.tenant_id == tid``) even when
    they dial an otherwise-SHARED spoke — mirrors the Dashboard's whole-host
    ownership merge (``routes/dashboard.py::_compute_tenant_counts``).

    ``_filter_tenant``'s subnet/tag matching correctly SPLITS a genuinely
    shared host's VMs among tenants by IP/Proxmox-tag, but a host the admin
    deliberately PINNED (per-agent Tenant button) to one tenant is WHOLLY that
    tenant's — every VM on it belongs regardless of subnet/tag. Without this,
    an untagged/off-subnet VM on a pinned-but-shared-spoke host silently drops
    off that tenant's Hypervisors page (the reported "only a few VMs showing"
    gap for hosts pinned to a tenant — including admin/default, which was
    previously excluded from the Dashboard's equivalent merge and has none
    here at all). A ``visible_spokes`` of ``None`` means no spoke restriction
    (admin, no tenant scope); otherwise an agent's spoke must be in that set
    or its VMs are skipped (never widens tenant/spoke visibility).

    ``agent_id``, when given, scopes the merge to that ONE pinned agent —
    matching the caller's ``?agent_id=`` request. Without this the merge
    always unioned every agent pinned to ``tid``, so a single-agent request
    could return VMs from other agents pinned to the same tenant, violating
    the endpoint's documented single-agent contract.

    ``pinned_stale``, when supplied, receives the freshness of each winning
    pinned reply without persisting or exposing that per-request metadata.
    """
    # Nothing to merge without a tenant or a usable dict.
    if not tid or not isinstance(data, dict):
        return data
    # Compared as the access checks compare tenant ids (tenant_among): a pin
    # recorded as "ACME" matches a scope of "acme", a blank pin matches
    # nothing, and legacy ids that differ only by case or spaces never match
    # each other, so an agent pinned to a tenant is neither dropped by a
    # capitalisation mismatch nor shown to another tenant.
    # Collect (agent, spoke) pairs for every agent pinned to this tenant.
    acfg = hub.state.system_state.get("agent_config", {}) or {}
    reqs = []
    for apk, cfg in acfg.items():
        # When a single agent was requested, ignore all others.
        if agent_id and apk != agent_id:
            continue
        # The agent's pinned tenant (blank when not pinned).
        cs_cfg = (cfg or {}).get("client_simulation") or {}
        pin = cs_cfg.get("tenant_id") if cs_cfg.get("tenant_pinned") is True else None
        if not tenant_among(pin, [tid]):
            continue
        # The agent's spoke must be known and visible to the caller.
        sp = hub.get_spoke_for_agent(apk, fallback_hypervisor=False)
        if sp and (visible_spokes is None or sp in visible_spokes):
            reqs.append((apk, sp))
    # No pinned agents: nothing to add.
    if not reqs:
        return data

    async def _one(apk, sp):
        """Fetch one pinned agent's VMs from its spoke; returns {} on failure."""
        # agent_config is keyed by the hub-side guid, but the spoke indexes its
        # connected agents by the agent's raw name — sending the guid made the
        # spoke answer "not connected" and every pinned host's VMs were dropped.
        wire_id = hub._agent_relay_name(apk)
        # prefer_cache: answer from the agent's fresh telemetry instead of a
        # live 10-15s PVE query on every page load (same as the Dashboard).
        try:
            r = await hub.request_response(sp, "PXMX_LIST_VMS",
                                           {"agent_id": wire_id, "prefer_cache": True},
                                           timeout=timeout)
        except Exception as e:
            logger.warning("pinned-agent VM merge: agent %s (spoke %s) failed: %s",
                           apk, sp, e)
            return {}
        # Unwrap the reply; an ERROR status is logged (its empty VM list simply adds nothing).
        env = r.get("payload", {}).get("data", r) if isinstance(r, dict) else {}
        if isinstance(env, dict) and env.get("status") == "ERROR":
            logger.warning("pinned-agent VM merge: agent %s (as %r, spoke %s) returned error: %s",
                           apk, wire_id, sp, env.get("message") or env.get("error"))
        return env

    # Fetch all pinned agents' VMs in parallel and index them by VM identity.
    envs = await asyncio.gather(*(_one(apk, sp) for apk, sp in reqs))
    owned: dict = {}
    owned_stale: dict = {}
    for (apk, sp), env in zip(reqs, envs):
        for vm in (env.get("vms") or []) if isinstance(env, dict) else []:
            if isinstance(vm, dict):
                key = _pxmx_vm_key(vm)
                owned[key] = {**vm, "agent_id": hub._agent_relay_name(apk), "spoke_id": sp}
                owned_stale[key] = env.get("stale") is True
    # Nothing came back: keep the original data.
    if not owned:
        return data
    # Index the existing VMs the same way, then let the pinned agents' copies win.
    merged = {_pxmx_vm_key(v): v
             for v in (data.get("vms") or []) if isinstance(v, dict)}
    merged.update(owned)
    if pinned_stale is not None:
        pinned_stale.update(owned_stale)
    # Return a copy with the merged VM list.
    out = dict(data)
    out["vms"] = list(merged.values())
    return out


async def _aggregate_pxmx_nodes(hub, spokes, timeout=30.0, tenant=None):
    """Fan ``GET_NODE_STATS`` out to every given agent-hosting spoke and merge
    the ``nodes`` lists into one ``{nodes, spoke_connected}`` envelope — the
    Overview twin of ``_aggregate_pxmx_vms``. Without this, a CS/sim-hosted host
    lists its VMs (via the fanned-out VM list) but shows a BLANK Overview
    (the classic 'VMs present, Overview empty' asymmetry) because node stats came
    from a single spoke. Callers pass an ALREADY tenant-scoped spoke list (only
    spokes bound to the reader's tenant, or the global set for an admin) so this
    never widens tenant visibility. One slow/dead spoke is logged and skipped;
    raises only if EVERY spoke fails so the caller's warm-cache fallback fires.
    Failed, stale or partial replies mark the envelope ``partial: true`` while
    preserving their existing stale provenance; healthy-only results carry no
    ``partial`` flag.
    """
    async def _one(sid):
        """Ask one spoke for its node stats (at most 8 in flight) and unwrap or raise on error."""
        async with _FANOUT_SEM:
            res = await hub.request_response(
                sid, "GET_NODE_STATS", {"include_empty_cache_owners": True}, timeout=timeout)
        return _spoke_data_or_raise(sid, "GET_NODE_STATS", res)

    # Query every spoke at once; failures come back as exception objects rather than raising.
    results = await asyncio.gather(*(_one(sid) for sid in spokes), return_exceptions=True)
    # Merged node rows, extra keys, and whether any spoke answered.
    node_rows: list = []
    extras: dict = {}
    stale_spokes: set = set()
    empty_owners: list = []
    any_ok = False
    any_failed = False
    last_err = None
    # Merge each spoke's answer; failed spokes are logged and skipped.
    for sid, r in zip(spokes, results):
        if isinstance(r, Exception):
            last_err = r
            any_failed = True
            logger.warning("GET_NODE_STATS fan-out: spoke %s failed: %s", sid, r)
            continue
        # Stale or partial replies keep their rows but make the aggregate incomplete.
        if isinstance(r, dict) and (r.get("stale") is True or r.get("partial") is True):
            any_failed = True
        # At least one spoke answered.
        any_ok = True
        # Collect each node as (hostname key, telemetry timestamp, row).
        if isinstance(r, dict):
            if r.get("stale") is True:
                stale_spokes.add(sid)
            r = _pxmx_spoke_inventory(hub, r, sid, tenant, spokes)
            nodes = r.get("nodes")
            owners = r.get("_pxmx_empty_cache_agents")
            if r.get("stale") is True and nodes == [] and isinstance(owners, list):
                empty_owners.extend(owners)
            if isinstance(nodes, list):
                for node in nodes:
                    if not isinstance(node, dict):
                        continue
                    # id() fallback: never let two distinct nodes both missing
                    # a hostname collide into one (same hazard as the VM key
                    # above) — a real pvesh payload always carries "node".
                    key = node.get("node") or id(node)
                    node_rows.append((key, node.get("telemetry_ts", 0) or 0, node))
            # Keep other top-level keys from the first spoke that set them.
            for k, v in r.items():
                if k not in ("nodes", "spoke_connected", "stale",
                             "_pxmx_stale_spokes", "_pxmx_empty_cache_agents"):
                    extras.setdefault(k, v)
    # Every spoke failed: raise so the caller falls back to the warm cache.
    if not any_ok:
        raise last_err if last_err else RuntimeError(
            "no agent-hosting spoke answered GET_NODE_STATS")
    # Return the extras plus the de-duplicated node list.
    # Cluster-mate spokes each self-report the FULL cluster (see
    # _aggregate_pxmx_vms above for the full explanation) — dedup by node
    # hostname, keeping whichever spoke's report is freshest.
    out = dict(extras)
    out["nodes"], stale_nodes = _pxmx_freshest_rows(node_rows, stale_spokes)
    # A failed sibling means these rows are a subset of the inventory, not all of it.
    if any_failed:
        out["partial"] = True
    if empty_owners:
        out["_pxmx_empty_cache_agents"] = empty_owners
    if stale_nodes or (empty_owners and not out["nodes"]):
        out["stale"] = True
    if stale_nodes or empty_owners:
        out["_pxmx_stale_spokes"] = sorted(stale_spokes)
    out["spoke_connected"] = True
    return out


def register(app, hub, ctx):
    """Register pxmx routes on the Hub app."""
    # Pull the shared session helpers out of ctx once for the route closures below.
    _session_user = ctx._session_user
    _is_admin = ctx._is_admin
    # Warm-start the aggregated agents cache so the Agents tile seeds on restart
    # instead of blanking until every agent spoke reconnects (stale-while-revalidate).
    try:
        # Snapshot loader and hub encryption for the encrypted cache snapshot.
        from tenant_sharded import snapshot_load
        from security.encryption import hub_encryption
        import os as _os
        # Load the snapshot written by the last refresh.
        _snap = snapshot_load(
            _os.path.join(hub.state.data_dir, "pxmx", "agents_cache.json"),
            decrypt=lambda b: hub_encryption.decrypt(b))
        # Seed the cache only from a valid snapshot.
        if isinstance(_snap, dict) and _snap.get("data") is not None:
            _AGENTS_CACHE["data"] = _snap["data"]
            _AGENTS_CACHE["ts"] = float(_snap.get("ts", 0) or 0)
    # A missing or unreadable snapshot just means a cold start.
    except Exception:  # noqa: BLE001
        pass
    # Tenant resolution and tenant filtering helpers.
    _resolve_tenant = ctx._resolve_tenant
    _filter_tenant = ctx._filter_tenant

    async def _assert_vm_owned(request, unique_id="", vmid=None, node="", agent_id=""):
        """VM-ownership gate for the VNC console. Global Admin → any VM. Otherwise
        the caller must be a write-user or above (access.has_edit_access) AND own
        the VM — its ips/tags (GET_VM_INFO) must survive the hypervisor tenant
        filter, the same attribution as the VM list + /vm/{id}/details. FAIL-CLOSED
        (403) on an unattributable VM. Mirrors _assert_vm_control in pxmx_vm.py.
        Console is a control-tier action (full keyboard/mouse), so view users are
        rejected even for their own VM."""
        # Global Admins may console any VM.
        sess = _session_user(request)
        if _is_admin(sess):
            return
        # View-only users may never use the console.
        if not access.has_edit_access(sess):
            raise HTTPException(status_code=403, detail="Edit access required for VM console")
        # The spoke hosting this VM: the agent's own spoke, else the default hypervisor spoke.
        hub = app.state.hub
        spoke = (hub.get_spoke_for_agent(agent_id, fallback_hypervisor=False)
                 if agent_id else None) or hub.get_hypervisor_spoke()
        # Whole-host ownership: if this VM's hypervisor is BOUND to one of the
        # caller's tenants, they own every VM on it → allow (a stopped / guest-
        # agentless VM has no live IP to attribute, yet the tenant still owns it,
        # and the host shell already gates this way). A shared/unbound host falls
        # through to strict per-VM tag/subnet attribution below.
        if access.hypervisor_owned_by_caller(hub, sess, spoke):
            return
        # Operator opt-in: on a SHARED/unbound (or own) hypervisor a Tenant Admin
        # may console any VM when Setup → Hypervisors enables it (tenant_console_
        # enabled, or host_shell_enabled which is strictly more powerful). Covers a
        # flat lab whose VMs aren't tagged / subnet-attributed to the tenant, so
        # per-VM attribution below can't prove ownership. OFF by default (safe).
        if await access.tenant_admin_console_allowed(hub, sess, spoke):
            return
        # Ask the spoke for the VM's IPs, tags and pool; any failure leaves it empty (and so denied
        # below).
        info = {}
        if spoke:
            try:
                raw = await hub.request_response(
                    spoke, "GET_VM_INFO", {"vm_id": unique_id, "vmid": vmid, "node": node})
                info = raw.get("payload", {}).get("data", {}) if isinstance(raw, dict) else {}
            except Exception:  # noqa: BLE001 — fail-closed below
                info = {}
        # The facts used to attribute the VM to a tenant.
        vm_record = {"ips": info.get("ips") or [], "tags": info.get("tags") or [],
                     "pool": info.get("pool") or ""}
        # A stopped / guest-agent-silent VM reports no live IP, so a subnet-owned
        # VM the tenant SEES in their list would be denied. Recover its last-known
        # ips/tags from the pxmx_vms warm cache (attributed below against the
        # CALLER's own prefixes, so this never authorizes another tenant's VM).
        if not vm_record["ips"] or not vm_record["tags"]:
            lk = access.last_known_vm_record(hub, unique_id=unique_id, vmid=vmid, node=node)
            if lk:
                if not vm_record["ips"]:
                    vm_record["ips"] = lk.get("ips") or []
                if not vm_record["tags"]:
                    vm_record["tags"] = lk.get("tags") or []
                if not vm_record["pool"]:
                    vm_record["pool"] = lk.get("pool") or ""
        # Toggle-independent, fail-closed ownership (subnet or tenant tag) — NOT
        # _filter_tenant, which fails OPEN when the hypervisor display filter is off.
        if not await access.vm_in_tenant_scope(hub, sess, vm_record, spoke_id=spoke):
            # Log enough detail for an admin to see why access was denied (never fails the request).
            try:
                _u = (sess or {}).get("user", {}) or {}
                logger.warning(
                    "pxmx console DENY vm=%s user=%s role=%s tenants=%s spoke=%s "
                    "spoke_tenant=%s vm_tags=%s vm_ips=%s — enable Setup→Hypervisors "
                    "tenant console, tag the VM, or add the tenant's subnet",
                    unique_id, _u.get("username") or _u.get("user_id"),
                    (_u.get("permissions") or {}).get("role"),
                    _u.get("tenants") or _u.get("tenant_id"), spoke,
                    (hub.state.get_spoke_tenant(spoke) or "") if spoke else "",
                    vm_record["tags"], vm_record["ips"])
            except Exception:  # noqa: BLE001
                pass
            # Deny.
            raise HTTPException(status_code=403, detail="not authorized for this VM's tenant")

    @app.get("/vm/{vm_id}/details")
    async def get_vm_details(request: Request, vm_id: str):
        """Return a VM's combined details: hub metadata, Proxmox info, OPNsense rules/DHCP lease and
        ClearPass policy.
        """
        # Any logged-in user; tenant ownership is checked below.
        hub = app.state.hub
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        # The hub's cached record for this VM and its known IP.
        res_info = hub.state.system_state.get("resources", {}).get(vm_id, {})
        ip = res_info.get("metadata", {}).get("ip")

        # Start with every source marked OFFLINE; each section is filled in if its spoke answers.
        details = {
            "vm_id": vm_id,
            "ip": ip,
            "metadata": res_info,
            "proxmox": {"status": "OFFLINE"},
            "opnsense": {"status": "OFFLINE", "rules": [], "dhcp": None},
            "cppm": {"status": "OFFLINE", "policy": "Unknown"}
        }

        # Ask the hypervisor spoke for the VM's live info.
        pxmx_spoke = hub.get_hypervisor_spoke()
        px_res: dict = {}
        if pxmx_spoke:
            px_res_raw = await hub.request_response(pxmx_spoke, "GET_VM_INFO", {"vm_id": vm_id})
            px_res = px_res_raw.get("payload", {}).get("data", {}) if isinstance(px_res_raw, dict) else {}
            details["proxmox"] = px_res if px_res.get("status") == "SUCCESS" else {"status": "ERROR", "error": px_res.get("message", "Unknown error")}

        # SECURITY: a non-admin may only read a VM they could see in the
        # tenant-filtered /api/pxmx/vms list. The resources cache tenant_id is
        # not reliably populated (map_tenant_resource is currently never
        # called), so ownership is decided the same way the list endpoint does:
        # the VM record (ips/tags/pool from GET_VM_INFO, plus the cached IP)
        # must survive the hypervisor tenant filter (subnet + tag + template-
        # pool). Fail-closed (403) when the VM can't be attributed. Admins
        # bypass. Prevents enumerating another tenant's VM proxmox/opnsense/
        # cppm data by vm_id.
        if not _is_admin(sess):
            # The facts used to attribute the VM to a tenant.
            vm_record = {
                "ips": (px_res.get("ips") or ([ip] if ip else [])),
                "tags": px_res.get("tags") or [],
                "pool": px_res.get("pool") or "",
            }
            kept = await _filter_tenant(request, [vm_record], "hypervisor", ["ips"],
                                        spoke_id=pxmx_spoke)
            if not kept:
                raise HTTPException(status_code=403,
                                    detail="not authorized for this VM's tenant")

        # Look up the VM's firewall rules and DHCP lease on the OPNsense spokes (needs an IP).
        opn_spokes = hub.get_all_spokes_by_type("firewall")
        if opn_spokes and ip:
            rules_data = None
            lease = None

            # Try each firewall spoke until one knows this IP.
            for spoke_id in opn_spokes:
                try:
                    # Fetch the rules that match the IP and the full DHCP lease table.
                    rules_raw, dhcp_raw = await asyncio.gather(
                        hub.request_response(spoke_id, "OPNSENSE_GET_RULES_BY_IP", {"ip": ip}),
                        hub.request_response(spoke_id, "OPNSENSE_GET_DHCP_LEASES", {}))

                    rules_res = rules_raw.get("payload", {}).get("data", {}) if isinstance(rules_raw, dict) else {}
                    dhcp_res = dhcp_raw.get("payload", {}).get("data", []) if isinstance(dhcp_raw, dict) else []

                    # Matching rules found: use this spoke.
                    if rules_res.get("status") == "SUCCESS" and rules_res.get("rules"):
                        rules_data = rules_res
                        break

                    # Otherwise, a DHCP lease for the IP also identifies the right firewall.
                    if isinstance(dhcp_res, list):
                        lease = next((l for l in dhcp_res if l.get("ip") == ip), None)
                        if lease:
                            rules_data = rules_res
                            break
                except Exception as e:
                    logger.error(f"Error querying OPNsense spoke {spoke_id} for VM {vm_id}: {e}")

            # Record what was found, or mark OPNsense offline.
            if rules_data:
                details["opnsense"] = {
                    "status": "ONLINE",
                    "rules": rules_data.get("rules", []),
                    "dhcp": lease
                }
            else:
                details["opnsense"] = {"status": "OFFLINE", "rules": [], "dhcp": None}

        # Look up the VM's ClearPass policy on the caller's NAC source (needs an
        # IP). A tenant gets its own or the shared ClearPass, an admin with no
        # tenant selected the global one, and never another tenant's appliance:
        # the same IP can exist in several tenants' VRFs.
        cppm_spoke = hub.get_cppm_spoke_for_scope(
            access.request_effective_tenant(sess, request))
        if cppm_spoke and ip:
            cppm_res_raw = await hub.request_response(cppm_spoke, "CPPM_GET_POLICY_BY_IP", {"ip": ip})
            cppm_res = cppm_res_raw.get("payload", {}).get("data", {}) if isinstance(cppm_res_raw, dict) else {}
            details["cppm"] = cppm_res if cppm_res.get("status") == "SUCCESS" else {"status": "ERROR", "error": cppm_res.get("message", "Unknown error")}

        # Return the combined details.
        return details

    @app.get("/api/aggregate/opnsense")
    async def aggregate_opnsense(request: Request):
        """Fleet-wide OPNsense health + interfaces across every firewall spoke.
        Admin-only: it returns every firewall's interface topology (IPs/uplinks)
        across all tenants, not a per-tenant view — a non-admin enumerating this
        would see other tenants' infra. The per-tenant firewall view is
        /api/firewall/{fwId}/... (already tenant-scoped)."""
        # Admins only (see docstring).
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="Admin only")
        hub = app.state.hub
        opn_spokes = hub.get_all_spokes_by_type("firewall")

        async def _one(sid):
            """Fetch one firewall's health and interface status, or an ERROR row if it fails."""
            try:
                # Health + interface status are independent — fetch both at once
                # per spoke, and all spokes run concurrently so the dashboard
                # latency is one round-trip, not N×2.
                async with _FANOUT_SEM:
                    health_raw, int_raw = await asyncio.gather(
                        hub.request_response(sid, "GET_SYSTEM_HEALTH", {}),
                        hub.request_response(sid, "GET_INTERFACE_STATUS", {}),
                    )
                health_data = health_raw.get("payload", {}).get("data", {}) if isinstance(health_raw, dict) else {}
                int_data = int_raw.get("payload", {}).get("data", {}) if isinstance(int_raw, dict) else {}
                return {"spoke_id": sid, "spoke_online": True,
                        "health": health_data, "interfaces": int_data, "status": "ONLINE"}
            except Exception as e:
                return {"spoke_id": sid, "spoke_online": False, "status": "ERROR", "error": str(e)}

        # Query every firewall at once.
        results = await asyncio.gather(*(_one(sid) for sid in opn_spokes))
        return {"hosts": list(results)}

    @app.get("/api/aggregate/proxmox")
    async def aggregate_proxmox(request: Request):
        """Fleet-wide Proxmox VM inventory (GET_VM_INFO{vm_id:'all'} per
        hypervisor spoke). Admin-only: it returns every VM on every hypervisor
        across all tenants — a non-admin enumerating this would see other
        tenants' full VM lists. The per-tenant view is /api/pxmx/vms (already
        tenant-scoped)."""
        # Admins only (see docstring).
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="Admin only")
        hub = app.state.hub
        # Every hypervisor and simulation spoke, de-duplicated in order.
        pxmx_spokes = list(dict.fromkeys(
            hub.get_all_spokes_by_type("hypervisor")
            + hub.get_all_spokes_by_type("simulation")))

        async def _one(sid):
            """Fetch one spoke's full VM inventory, or an ERROR row if it fails."""
            try:
                async with _FANOUT_SEM:
                    res_raw = await hub.request_response(sid, "GET_VM_INFO", {"vm_id": "all"})
                res_data = res_raw.get("payload", {}).get("data", {}) if isinstance(res_raw, dict) else {}
                return {"spoke_id": sid, "spoke_online": True, "data": res_data, "status": "ONLINE"}
            except Exception as e:
                return {"spoke_id": sid, "spoke_online": False, "status": "ERROR", "error": str(e)}

        # Query every spoke at once.
        results = await asyncio.gather(*(_one(sid) for sid in pxmx_spokes))
        return {"hosts": list(results)}

    @app.get("/api/pxmx/agent-install-cmd")
    async def get_pxmx_agent_install_cmd(request: Request):
        """Return a ready-to-paste install command for the pxmx node agent.

        NOTE — this is the **co-located / all-in-one (loopback)** path: it points
        the agent at THIS hub box's `/ws/agent` route, which the hub byte-proxies
        to a co-located pxmx spoke's loopback listener (``agent → hub → spoke``).
        For a **standalone** pxmx spoke on a separate box (``agent → spoke →
        hub``, the default), do NOT use this command — run ``install_pxmx.sh``
        on the spoke box and use the ``--spoke-ip <spoke>`` command it prints (a
        standalone spoke does not broadcast ``_lm-hub`` mDNS, so the agent cannot
        auto-discover it). See docs/pxmx.md.

        The command hands the agent just ``--spoke-ip <host>``; the agent probes
        that host's known ``/ws/agent`` endpoints and auto-determines the scheme
        + port + path (see the pxmx agent's discovery.resolve_agent_url). We
        still compute the expected URL below for the modal to display.
        """
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        import socket as _socket
        # The host the browser used to reach the hub, else this machine's own IP.
        host = request.headers.get("host", "").split(":")[0] or _socket.gethostbyname(_socket.gethostname())
        hub = app.state.hub
        # Co-located/all-in-one: the pxmx agent listener on the hub box is wss on
        # LM_PXMX_AGENT_PORT (8443 loopback; 443 if the hub box also serves it
        # directly); omit the port when it's 443. Without TLS, legacy plaintext
        # :8766. (Standalone spokes serve their own :443 — not reflected here.)
        # Display-only: the agent re-derives this itself from --spoke-ip.
        if getattr(hub, "tls_enabled", False):
            agent_port = int(getattr(hub, "pxmx_agent_port", 8443))
            spoke_url = f"wss://{host}" if agent_port == 443 else f"wss://{host}:{agent_port}"
        else:
            spoke_url = f"ws://{host}:8766"
        # The one-line installer command shown in the modal.
        cmd = (
            f"curl -sSL https://raw.githubusercontent.com/lbockenstedt/pxmx/main/agent/install_agent.sh "
            f"| sudo bash -s -- "
            f"--spoke-ip {host}"
        )
        return {"cmd": cmd, "spoke_url": spoke_url, "spoke_ip": host}

    @app.get("/api/pxmx/agents")
    async def get_pxmx_agents(request: Request, tenant: str = None):
        """Agents tile data source. See ``pxmx_agents_payload`` (module-level,
        reused by the tenant-self-service ``/tenant/{tenant}/agents`` route in
        onboarding.py) for the aggregation + tenant-scoping logic itself."""
        # Resolve the tenant scope and build the payload. A None scope lists
        # every tenant's agents, so (as for the nodes view) a non-admin with
        # no tenant is refused rather than shown the whole roster.
        hub = app.state.hub
        sess = _session_user(request)
        tid = _resolve_tenant(request, tenant)
        if not tid and not _is_admin(sess):
            raise HTTPException(status_code=403, detail="Select a tenant to view its hypervisor agents")
        return await pxmx_agents_payload(hub, tid)

    @app.post("/api/pxmx/agents/{agent_id}/revoke")
    async def revoke_pxmx_agent(agent_id: str, request: Request):
        """Disconnect a pxmx node agent by telling its spoke to revoke it (admin only)."""
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        hub = app.state.hub
        # Resolve the spoke that actually owns this agent (may be a cs spoke
        # in the split-topology case, not necessarily pxmx) rather than
        # always targeting the hypervisor spoke.
        owning_spoke = hub.get_spoke_for_agent(agent_id, fallback_hypervisor=False) \
            or hub.get_hypervisor_spoke()
        # No spoke to send the revoke through.
        if not owning_spoke:
            raise HTTPException(status_code=503, detail="No spoke connected")
        # Relay REVOKE_AGENT to the agent through its spoke.
        try:
            result = await hub.request_response(owning_spoke, "SPOKE_RELAY", {
                "target_agent_id": hub._agent_relay_name(agent_id),
                "command": "REVOKE_AGENT",
            })
            # Unwrap the reply; anything but SUCCESS becomes a 502.
            data = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
            if data.get("status") != "SUCCESS":
                raise HTTPException(status_code=502, detail=data.get("message", "Relay failed"))
            return {"status": "ok", "message": f"Agent '{agent_id}' disconnected"}
        # Pass HTTP errors through; anything else becomes a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("revoke_pxmx_agent failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/pxmx/agents/{agent_id}/ack-change")
    async def ack_agent_identity_change(agent_id: str, request: Request):
        """Dismiss the amber "renamed" banner for a pxmx node agent (idempotent)."""
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        hub = app.state.hub
        # Record when the change was acknowledged, which hides the banner.
        try:
            agent_pk = hub._agent_primary_key(agent_id)
            cfg = hub.state.system_state.setdefault("agent_config", {}).setdefault(agent_pk, {})
            cfg["change_acked_ts"] = time.time()
            hub.state._mark_dirty()
            return {"status": "ok", "agent_id": agent_id}
        except Exception as e:
            logger.exception("ack_agent_identity_change failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/pxmx/agents/{agent_id}/rename")
    async def rename_pxmx_agent(agent_id: str, request: Request):
        """Set a pxmx agent's display name (admin only)."""
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        hub = app.state.hub
        # A non-blank display name is required.
        data = await request.json()
        display_name = (data.get("display_name") or "").strip()
        if not display_name:
            raise HTTPException(status_code=400, detail="display_name required")
        # Store it under the agent's primary key.
        hub.state.system_state.setdefault("agent_display_names", {})[hub._agent_primary_key(agent_id)] = display_name
        hub.state._mark_dirty()
        return {"status": "ok", "message": f"Agent '{agent_id}' renamed to '{display_name}'"}

    def _remote_usb_selected_tenant(request, body, *, write=False):
        """Resolve Remote USB scope from the session or the admin tenant switch."""
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        requested_tenant = str(body.get("tenant_id") or "").strip()
        if _is_admin(sess):
            # A global admin must switch tenants; never trust the request body alone.
            selected_tenant = (hub.state.system_state.get("active_tenant") or "").strip()
            if not selected_tenant or not requested_tenant or not same_tenant(
                    selected_tenant, requested_tenant):
                raise HTTPException(
                    status_code=403,
                    detail="Switch to the tenant before managing Remote USB",
                )
        elif access.is_tenant_admin(sess):
            # Resolve the tenant from the session and enforce its write/read scope.
            selected_tenant = _resolve_tenant(request, requested_tenant)
            scope = (access.write_scope if write else access.read_scope)(
                sess, selected_tenant)
            if (not requested_tenant or not selected_tenant
                    or not same_tenant(selected_tenant, requested_tenant)
                    or scope != "full"):
                raise HTTPException(
                    status_code=403,
                    detail="You may only manage Remote USB in your own tenant",
                )
        else:
            raise HTTPException(status_code=403, detail="Tenant admin access required")
        try:
            return _remote_usb_canonical_tenant(hub, selected_tenant)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    async def _remote_usb_pair_agent(agent_id, tenant_id):
        """Verify live parent and tenant ownership before changing an agent."""
        # Restrict live discovery to the selected tenant's visible parent spokes.
        match = await _find_live_remote_usb_agent(hub, agent_id, tenant_id)
        try:
            owner = _remote_usb_owner_tenant(
                hub, match["agent_pk"], match["spoke_id"])
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if not same_tenant(owner, tenant_id):
            raise HTTPException(status_code=403, detail="Agent is not owned by the selected tenant")
        # Reject stale saved pair ownership before writing new config.
        store = hub.state.system_state.get("agent_config", {}) or {}
        entry = store.get(match["agent_pk"], {}) or {}
        if not isinstance(entry, dict):
            raise HTTPException(status_code=409, detail="Saved agent config is invalid")
        saved = entry.get("remote_usb") or {}
        saved_tenant = saved.get("owner_tenant_id")
        if saved_tenant and not same_tenant(saved_tenant, owner):
            raise HTTPException(
                status_code=409,
                detail="Saved USB/IP ownership changed; unpair the existing configuration first",
            )
        return match, owner, copy.deepcopy(entry), copy.deepcopy(entry) if match["agent_pk"] in store else None

    @app.get("/api/pxmx/remote-usb")
    async def get_remote_usb(request: Request, tenant_id: str = ""):
        """Return the selected tenant's certified USBs and agent pairing roster."""
        tenant_id = _remote_usb_selected_tenant(
            request, {"tenant_id": tenant_id})
        approvals = await effective_usb_vidpids(hub.simulations_store, tenant_id)
        roster = await pxmx_agents_payload(hub, tenant_id)
        store = hub.state.system_state.get("agent_config", {}) or {}
        roster_items = list(roster.get("agents", []) or [])
        live_ids = {
            str(item.get("agent_id") or "")
            for item in roster_items if item.get("agent_id")
        }
        # Keep saved pairings visible when their parent spoke is offline.
        for item in roster.get("offline_agents", []) or []:
            agent_id = str(item.get("agent_id") or "")
            if not agent_id or agent_id in live_ids:
                continue
            agent_pk = hub._agent_primary_key(agent_id)
            entry = store.get(agent_pk, {}) or {}
            remote = _remote_usb_saved_config_for_tenant(
                hub, agent_pk, item, entry, tenant_id)
            if not remote:
                continue
            exporter = remote.get("exporter") or {}
            importer = remote.get("importer") or {}
            if (exporter.get("enabled") or exporter.get("paired_importers")
                    or importer.get("sources")):
                roster_items.append(item)
        agents = []
        remote_configs = {}
        for item in roster_items:
            agent_pk = hub._agent_primary_key(str(item.get("agent_id") or ""))
            entry = store.get(agent_pk, {}) or {}
            remote = _remote_usb_saved_config_for_tenant(
                hub, agent_pk, item, entry, tenant_id)
            if remote:
                remote_configs[agent_pk] = remote
        roster_agent_pks = {
            hub._agent_primary_key(str(item.get("agent_id") or ""))
            for item in roster_items if item.get("agent_id")
        }
        unavailable_peer_ids = {}
        for item in roster_items:
            agent_pk = hub._agent_primary_key(str(item.get("agent_id") or ""))
            entry = store.get(agent_pk, {}) or {}
            cs_config = entry.get("client_simulation") or {}
            info = (getattr(hub, "agent_info", {}) or {}).get(agent_pk, {}) or {}
            remote = remote_configs.get(agent_pk, {})
            runtime = item.get("remote_usb")
            if not isinstance(runtime, dict):
                runtime = {}
            exported = runtime.get("exported")
            imported = runtime.get("imported")
            exporter = remote.get("exporter") or {}
            importer = remote.get("importer") or {}
            paired_importers = _remote_usb_visible_peers(
                hub, exporter.get("paired_importers"), remote_configs,
                store, tenant_id, roster_agent_pks, unavailable_peer_ids)
            sources = _remote_usb_visible_peers(
                hub, importer.get("sources"), remote_configs, store, tenant_id,
                roster_agent_pks, unavailable_peer_ids)
            agents.append({
                "agent_id": item.get("agent_id"),
                "name": item.get("display_name") or item.get("hostname") or "Proxmox agent",
                "hostname": item.get("hostname") or "",
                "offline": item.get("offline") is True,
                "remote_ip": item.get("remote_ip") or info.get("remote_ip") or "",
                "client_simulation_enabled": cs_config.get("enabled") is True,
                "remote_usb": {
                    "runtime_status": runtime.get("status"),
                    "runtime_message": runtime["message"][:1000]
                    if isinstance(runtime.get("message"), str) else "",
                    "exported": exported if isinstance(exported, int)
                    and not isinstance(exported, bool) and exported >= 0 else 0,
                    "imported": imported if isinstance(imported, int)
                    and not isinstance(imported, bool) and imported >= 0 else 0,
                    "exporter_enabled": bool(exporter.get("enabled")),
                    "exporter_address": exporter.get("address") or "",
                    "paired_importers": [
                        {
                            "agent_id": str(source.get("agent_id") or ""),
                            "address": str(source.get("address") or ""),
                        }
                        for source in paired_importers
                    ],
                    "paired_importer_ids": [
                        str(source.get("agent_id") or "")
                        for source in paired_importers
                    ],
                    "importer_sources": len(sources),
                    "sources": [
                        {
                            "agent_id": str(source.get("agent_id") or ""),
                            "address": str(source.get("address") or ""),
                        }
                        for source in sources
                    ],
                    "source_agent_ids": [
                        str(source.get("agent_id") or "")
                        for source in sources
                    ],
                },
            })
        # Preserve unpairable links by adding verified, unavailable peers as rows.
        pending_peer_ids = list(unavailable_peer_ids.items())
        queued_peer_pks = set(unavailable_peer_ids)
        included_agent_pks = set(roster_agent_pks)
        cursor = 0
        while cursor < len(pending_peer_ids):
            agent_pk, agent_id = pending_peer_ids[cursor]
            cursor += 1
            if agent_pk in included_agent_pks:
                continue
            remote = remote_configs.get(agent_pk)
            if not remote:
                continue
            entry = store.get(agent_pk, {}) or {}
            if not isinstance(entry, dict):
                continue
            cs_config = entry.get("client_simulation") or {}
            exporter = remote.get("exporter") or {}
            importer = remote.get("importer") or {}
            paired_importers = _remote_usb_visible_peers(
                hub, exporter.get("paired_importers"), remote_configs,
                store, tenant_id, roster_agent_pks, unavailable_peer_ids)
            sources = _remote_usb_visible_peers(
                hub, importer.get("sources"), remote_configs, store, tenant_id,
                roster_agent_pks, unavailable_peer_ids)
            agents.append({
                "agent_id": agent_id,
                "name": entry.get("display_name") or entry.get("hostname") or "Agent unavailable",
                "hostname": entry.get("hostname") or "",
                "offline": True,
                "remote_ip": "",
                "client_simulation_enabled": cs_config.get("enabled") is True,
                "remote_usb": {
                    "runtime_status": "unavailable",
                    "exported": 0,
                    "imported": 0,
                    "exporter_enabled": bool(exporter.get("enabled")),
                    "exporter_address": exporter.get("address") or "",
                    "paired_importers": [
                        {
                            "agent_id": str(source.get("agent_id") or ""),
                            "address": str(source.get("address") or ""),
                        }
                        for source in paired_importers
                    ],
                    "paired_importer_ids": [
                        str(source.get("agent_id") or "")
                        for source in paired_importers
                    ],
                    "importer_sources": len(sources),
                    "sources": [
                        {
                            "agent_id": str(source.get("agent_id") or ""),
                            "address": str(source.get("address") or ""),
                        }
                        for source in sources
                    ],
                    "source_agent_ids": [
                        str(source.get("agent_id") or "")
                        for source in sources
                    ],
                },
            })
            included_agent_pks.add(agent_pk)
            # A missing peer may itself have configured links to other missing peers.
            for peer_pk, peer_id in unavailable_peer_ids.items():
                if peer_pk not in queued_peer_pks:
                    pending_peer_ids.append((peer_pk, peer_id))
                    queued_peer_pks.add(peer_pk)
        return {
            "tenant_id": tenant_id,
            "certified_devices": approvals,
            "agents": agents,
        }

    @app.post("/api/pxmx/remote-usb/pair")
    async def pair_remote_usb(request: Request):
        """Pair a certified USB/IP exporter with a Client-Sim importer."""
        data = await request.json()
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="A JSON object is required")
        tenant_id = _remote_usb_selected_tenant(request, data, write=True)
        exporter_id = str(data.get("exporter_agent_id") or "").strip()
        importer_id = str(data.get("importer_agent_id") or "").strip()
        if not exporter_id or not importer_id:
            raise HTTPException(status_code=400, detail="Exporter and importer agent ids are required")
        exporter_pk = hub._agent_primary_key(exporter_id)
        importer_pk = hub._agent_primary_key(importer_id)
        if exporter_pk == importer_pk:
            raise HTTPException(status_code=400, detail="Exporter and importer must be different agents")
        try:
            exporter_address = _remote_usb_private_ipv4(data.get("exporter_address"))
            importer_address = _remote_usb_private_ipv4(data.get("importer_address"))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if exporter_address == importer_address:
            raise HTTPException(status_code=400, detail="Exporter and importer addresses must differ")

        # Both endpoints must have one live, tenant-validated parent spoke.
        exporter, exporter_tenant, exporter_entry, previous_exporter = await _remote_usb_pair_agent(
            exporter_id, tenant_id)
        importer, importer_tenant, importer_entry, previous_importer = await _remote_usb_pair_agent(
            importer_id, tenant_id)
        if not same_tenant(exporter_tenant, importer_tenant):
            raise HTTPException(status_code=403, detail="USB/IP endpoints belong to different tenants")
        # Persist inherited ownership with the config so the host can fail closed
        # if a later hub update moves either agent to another tenant.
        for owner, entry in (
                (exporter_tenant, exporter_entry), (importer_tenant, importer_entry)):
            cs_config = dict(entry.get("client_simulation") or {})
            if not cs_config.get("tenant_pinned"):
                cs_config["tenant_id"] = owner
            entry["client_simulation"] = cs_config
        cs_config = importer_entry.get("client_simulation") or {}
        if cs_config.get("enabled") is not True:
            raise HTTPException(status_code=409, detail="The importer must have Client Simulation enabled")

        # Export only devices currently certified for the selected tenant.
        approvals = await effective_usb_vidpids(hub.simulations_store, tenant_id)
        vidpids = sorted({
            str(item.get("vidpid") or "").strip().lower()
            for item in approvals
            if isinstance(item, dict)
            and _USBIP_VIDPID_RE.fullmatch(str(item.get("vidpid") or "").strip().lower())
        })
        if not vidpids:
            raise HTTPException(status_code=409, detail="No USB devices are certified for this tenant")

        exporter_remote = dict(exporter_entry.get("remote_usb") or {})
        importer_remote = dict(importer_entry.get("remote_usb") or {})
        exporter_cfg = dict(exporter_remote.get("exporter") or {})
        importer_cfg = dict(importer_remote.get("importer") or {})
        paired = exporter_cfg.get("paired_importers") or []
        if not isinstance(paired, list) or any(not isinstance(item, dict) for item in paired):
            raise HTTPException(status_code=409, detail="Saved exporter pairing state is invalid")
        paired = [
            item for item in paired
            if hub._agent_primary_key(str(item.get("agent_id") or "")) != importer_pk
        ]
        paired.append({"agent_id": importer["agent_id"], "address": importer_address})
        try:
            paired_clients = sorted({
                _remote_usb_private_ipv4(item.get("address"))
                for item in paired
            })
        except ValueError as exc:
            raise HTTPException(status_code=409, detail="Saved exporter client address is invalid") from exc
        exporter_cfg.update({
            "enabled": True,
            "address": exporter_address,
            "allowed_clients": paired_clients,
            "vidpids": vidpids,
            "paired_importers": paired,
        })

        sources = importer_cfg.get("sources") or []
        if not isinstance(sources, list) or any(not isinstance(item, dict) for item in sources):
            raise HTTPException(status_code=409, detail="Saved importer source state is invalid")
        exporter_pk = exporter["agent_pk"]
        sources = [
            item for item in sources
            if hub._agent_primary_key(str(item.get("agent_id") or "")) != exporter_pk
        ]
        # Preserve other sources only after validating their network endpoints.
        try:
            for source in sources:
                _remote_usb_private_ipv4(source.get("address"))
                source["vidpids"] = vidpids
        except ValueError as exc:
            raise HTTPException(status_code=409, detail="Saved importer source address is invalid") from exc
        sources.append({
            "agent_id": exporter["agent_id"],
            "address": exporter_address,
            "vidpids": vidpids,
        })
        importer_cfg["sources"] = sources
        exporter_remote.update({
            "agent_id": exporter["agent_id"],
            "owner_tenant_id": tenant_id,
            "owner_spoke_id": exporter["spoke_id"],
            "exporter": exporter_cfg,
        })
        importer_remote.update({
            "agent_id": importer["agent_id"],
            "owner_tenant_id": tenant_id,
            "owner_spoke_id": importer["spoke_id"],
            "importer": importer_cfg,
        })
        exporter_entry["remote_usb"] = exporter_remote
        importer_entry["remote_usb"] = importer_remote
        # Persist only when both endpoint configs are ready for a paired update.
        deliveries = await _apply_remote_usb_config_changes(hub, [
            {
                "agent_id": exporter["agent_id"],
                "agent_pk": exporter_pk,
                "spoke_id": exporter["spoke_id"],
                "previous": previous_exporter,
                "candidate": exporter_entry,
                "changed_fields": {"client_simulation", "remote_usb"},
                "roles": {"exporter"},
            },
            {
                "agent_id": importer["agent_id"],
                "agent_pk": importer_pk,
                "spoke_id": importer["spoke_id"],
                "previous": previous_importer,
                "candidate": importer_entry,
                "changed_fields": {"client_simulation", "remote_usb"},
                "roles": {"importer"},
            },
        ])
        delivery = {
            exporter["agent_id"]: deliveries[0],
            importer["agent_id"]: deliveries[1],
        }
        statuses = {result["status"] for result in deliveries}
        overall = (
            "acknowledged" if statuses == {"acknowledged"}
            else "partial_success" if "failed" in statuses
            else "saved_pending_delivery"
        )
        return {"status": overall, "tenant_id": tenant_id, "delivery": delivery}

    @app.post("/api/pxmx/remote-usb/unpair")
    async def unpair_remote_usb(request: Request):
        """Disable one saved USB/IP pairing using its recorded exact owners."""
        data = await request.json()
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="A JSON object is required")
        tenant_id = _remote_usb_selected_tenant(request, data, write=True)
        exporter_id = str(data.get("exporter_agent_id") or "").strip()
        importer_id = str(data.get("importer_agent_id") or "").strip()
        if not exporter_id or not importer_id:
            raise HTTPException(status_code=400, detail="Exporter and importer agent ids are required")
        exporter_pk = hub._agent_primary_key(exporter_id)
        importer_pk = hub._agent_primary_key(importer_id)
        if exporter_pk == importer_pk:
            raise HTTPException(status_code=400, detail="Exporter and importer must be different agents")
        store = hub.state.system_state.setdefault("agent_config", {})
        previous_exporter = copy.deepcopy(store.get(exporter_pk))
        previous_importer = copy.deepcopy(store.get(importer_pk))
        if (previous_exporter is None or previous_importer is None
                or not isinstance(previous_exporter, dict)
                or not isinstance(previous_importer, dict)):
            raise HTTPException(status_code=404, detail="Saved pairing was not found for this tenant")
        exporter_entry = copy.deepcopy(previous_exporter)
        importer_entry = copy.deepcopy(previous_importer)
        exporter_remote = dict(exporter_entry.get("remote_usb") or {})
        importer_remote = dict(importer_entry.get("remote_usb") or {})
        if (not exporter_remote or not importer_remote
                or not same_tenant(exporter_remote.get("owner_tenant_id"), tenant_id)
                or not same_tenant(importer_remote.get("owner_tenant_id"), tenant_id)):
            raise HTTPException(status_code=404, detail="Saved pairing was not found for this tenant")
        exporter_spoke = str(exporter_remote.get("owner_spoke_id") or "")
        importer_spoke = str(importer_remote.get("owner_spoke_id") or "")
        if (not exporter_spoke or not importer_spoke
                or not _remote_usb_spoke_is_valid(hub, exporter_spoke)
                or not _remote_usb_spoke_is_valid(hub, importer_spoke)):
            raise HTTPException(status_code=409, detail="Saved parent spoke is no longer approved")
        connected_spokes = [
            spoke for spoke in hub.get_hypervisor_spokes_for_tenant(tenant_id) or []
            if hub.is_spoke_in_contact(spoke)
        ]
        for agent_id, agent_pk, remote, saved_spoke in (
                (exporter_id, exporter_pk, exporter_remote, exporter_spoke),
                (importer_id, importer_pk, importer_remote, importer_spoke)):
            current = None
            if connected_spokes:
                try:
                    current = await _find_live_remote_usb_agent(
                        hub, agent_id, tenant_id, spokes=connected_spokes)
                except HTTPException as exc:
                    if exc.status_code != 404:
                        raise
            if current:
                if hub._primary_key(current["spoke_id"]) != hub._primary_key(saved_spoke):
                    raise HTTPException(
                        status_code=409,
                        detail="Agent moved from its saved USB/IP parent",
                    )
                owner_spoke = current["spoke_id"]
            else:
                owner_spoke = saved_spoke
            try:
                owner = _remote_usb_owner_tenant(hub, agent_pk, owner_spoke)
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            if (not same_tenant(owner, tenant_id)
                    or not same_tenant(remote.get("owner_tenant_id"), owner)):
                raise HTTPException(
                    status_code=404,
                    detail="Saved pairing was not found for this tenant",
                )

        exporter_cfg = dict(exporter_remote.get("exporter") or {})
        importer_cfg = dict(importer_remote.get("importer") or {})
        paired = exporter_cfg.get("paired_importers") or []
        sources = importer_cfg.get("sources") or []
        if (not isinstance(paired, list) or any(not isinstance(item, dict) for item in paired)
                or not isinstance(sources, list) or any(not isinstance(item, dict) for item in sources)):
            raise HTTPException(status_code=409, detail="Saved USB/IP pairing state is invalid")
        remaining_pairs = [
            item for item in paired
            if hub._agent_primary_key(str(item.get("agent_id") or "")) != importer_pk
        ]
        remaining_sources = [
            item for item in sources
            if hub._agent_primary_key(str(item.get("agent_id") or "")) != exporter_pk
        ]
        if len(remaining_pairs) == len(paired) and len(remaining_sources) == len(sources):
            raise HTTPException(status_code=404, detail="Saved pairing was not found")
        exporter_cfg["paired_importers"] = remaining_pairs
        try:
            exporter_cfg["allowed_clients"] = sorted({
                _remote_usb_private_ipv4(item.get("address"))
                for item in remaining_pairs
            })
        except ValueError as exc:
            raise HTTPException(status_code=409, detail="Saved exporter client address is invalid") from exc
        exporter_cfg["enabled"] = bool(remaining_pairs)
        importer_cfg["sources"] = remaining_sources
        exporter_remote["exporter"] = exporter_cfg
        importer_remote["importer"] = importer_cfg
        # The persisted owner-spoke ids are authoritative for revocation,
        # including while either agent is offline.
        exporter_target = exporter_remote.get("agent_id") or exporter_id
        importer_target = importer_remote.get("agent_id") or importer_id
        exporter_entry["remote_usb"] = exporter_remote
        importer_entry["remote_usb"] = importer_remote
        deliveries = await _apply_remote_usb_config_changes(hub, [
            {
                "agent_id": exporter_target,
                "agent_pk": exporter_pk,
                "spoke_id": exporter_spoke,
                "previous": previous_exporter,
                "candidate": exporter_entry,
                "changed_fields": {"remote_usb"},
                "roles": {"exporter"},
            },
            {
                "agent_id": importer_target,
                "agent_pk": importer_pk,
                "spoke_id": importer_spoke,
                "previous": previous_importer,
                "candidate": importer_entry,
                "changed_fields": {"remote_usb"},
                "roles": {"importer"},
            },
        ])
        delivery = {exporter_target: deliveries[0], importer_target: deliveries[1]}
        statuses = {result["status"] for result in deliveries}
        overall = (
            "acknowledged" if statuses == {"acknowledged"}
            else "partial_success" if "failed" in statuses
            else "saved_pending_delivery"
        )
        return {"status": overall, "tenant_id": tenant_id, "delivery": delivery}

    @app.get("/api/pxmx/agents/{agent_id}/config")
    async def get_pxmx_agent_config(agent_id: str, request: Request):
        """Return the stored per-agent config (display name + Client Simulation mode)."""
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        hub = app.state.hub
        # The stored config for this agent (empty when none).
        agent_pk = hub._agent_primary_key(agent_id)
        cfg = hub.state.system_state.get("agent_config", {}).get(agent_pk, {})
        # Fall back to the legacy display-name override if agent_config has none yet.
        if not cfg.get("display_name"):
            legacy = hub.state.system_state.get("agent_display_names", {}).get(agent_pk)
            if legacy:
                cfg = dict(cfg)
                cfg["display_name"] = legacy
        if cfg.get("display_name_source"):
            cfg = dict(cfg)
            cfg.pop("display_name_source", None)
        return {"config": cfg}

    @app.post("/api/pxmx/agents/{agent_id}/config")
    async def set_pxmx_agent_config(agent_id: str, request: Request):
        """Persist per-agent config (display name + Client Simulation mode) and push
        the client_simulation config down to the agent via the pxmx spoke.
        Reuses the spoke's SET_AGENT_CONFIG command, which persists in the spoke and
        re-pushes UPDATE_CONFIG to the agent on reconnect (see proxmox_spoke.py:55-64)."""
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        hub = app.state.hub
        try:
            # Read the requested display name, Client Simulation settings and tenant.
            data = await request.json()
            display_name_edited = data.get("display_name_edited") is True
            display_name = (data.get("display_name") or "").strip()
            if display_name_edited and not display_name:
                display_name = agent_id
            display_name = display_name or None
            cs = data.get("client_simulation") or {}
            # Stored as picked (unstripped): " ACME " is a legacy twin of "ACME".
            tenant_in = raw_tenant_id(cs.get("tenant_id")) or None
            # Merge onto any existing client_simulation so a tenant/enabled-only
            # save from the UI doesn't wipe usb_config / protected_vmids the CS
            # bridge stored.
            store = hub.state.system_state.setdefault("agent_config", {})
            agent_pk = hub._agent_primary_key(agent_id)
            entry = dict(store.get(agent_pk, {}))
            cs_cfg = dict(entry.get("client_simulation") or {})
            remote_cfg = entry.get("remote_usb") or {}
            remote_active = bool((remote_cfg.get("exporter") or {}).get("enabled"))
            remote_active = remote_active or bool((remote_cfg.get("importer") or {}).get("sources"))
            if remote_active and not same_tenant(
                    remote_cfg.get("owner_tenant_id"), tenant_in):
                raise HTTPException(
                    status_code=409,
                    detail="Unpair Remote USB before changing this agent's tenant",
                )
            if (remote_active and not bool(cs.get("enabled"))
                    and (remote_cfg.get("importer") or {}).get("sources")):
                raise HTTPException(
                    status_code=409,
                    detail="Unpair Remote USB before disabling Client Simulation on this importer",
                )
            cs_cfg["enabled"] = bool(cs.get("enabled"))
            cs_cfg["tenant_id"] = tenant_in
            # Pin a manually-set tenant so the periodic spoke-tenant inheritance
            # (_inherit_agent_tenant, which runs on every relayed frame) can't
            # roll a shared spoke's tenant back over the operator's override.
            # Clearing the tenant unpins it → inheritance resumes for a genuinely
            # auto-assigned agent.
            cs_cfg["tenant_pinned"] = bool(tenant_in)
            # Managed crontab (optional): the operator-pasted crontab content this
            # node's agent keeps root's crontab in sync with. Only touched when the
            # key is present in the request so a client_simulation-only save (or a
            # node that never uses crontab) leaves it alone; sending "" clears it.
            has_cron = "managed_crontab" in data
            cron_val = data.get("managed_crontab")
            if has_cron:
                cron_val = "" if cron_val is None else str(cron_val)

            # Persist (merge with any existing entry so partial updates keep fields).
            if display_name and (display_name_edited
                                 or display_name != entry.get("display_name")):
                entry["display_name"] = display_name
                entry["display_name_source"] = "operator"
            entry["client_simulation"] = cs_cfg
            if has_cron:
                entry["managed_crontab"] = cron_val
            store[agent_pk] = entry
            hub.state._mark_dirty()

            # The config pushed down to the agent — include managed_crontab only
            # when this save carried it (the agent applies it on UPDATE_CONFIG).
            push_cfg = {"client_simulation": cs_cfg}
            if has_cron:
                push_cfg["managed_crontab"] = cron_val

            # Best-effort push to a live agent — see push_pxmx_agent_config's
            # docstring for the persist-spoke-side / mailbox-queue contract.
            pushed, queued = await push_pxmx_agent_config(hub, agent_id, push_cfg)
            # So the Agents tile reflects this save immediately instead of a
            # cached pre-save snapshot for up to _AGENTS_STALE_S (30s).
            bust_pxmx_agents_cache()

            # Report whether the config was pushed, queued or only saved.
            return {
                "status": "ok" if pushed else "partial_success",
                "message": ("Config queued — spoke temporarily unreachable, will apply on reconnect." if queued
                            else "Config saved and pushed to agent." if pushed
                            else "Config saved; agent will receive it on next connect/reconnect."),
                "pushed": pushed,
                "queued": queued,
                # Read the SAME key we wrote (agent_pk = the guid-primary key), not
                # the raw agent_id — post guid-migration they differ, so store[agent_id]
                # KeyError'd and 500'd the save even though the config had persisted.
                "config": store.get(agent_pk, entry),
            }
        # Preserve deliberate route errors; surface unexpected failures as 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("set_pxmx_agent_config failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/pxmx/agents/{agent_id}/cs-command")
    async def pxmx_agent_cs_command(agent_id: str, request: Request):
        """Admin/debug: send a Client-Simulation fast command to a Proxmox agent
        — start/stop/reboot/snapshot_vm, the start_vms/stop_vms/snapshot_vms
        batches, unlock_template, clear_provision_lock, clear_usb_quarantine.

        Relays through the pxmx spoke as SPOKE_RELAY {command: CS_COMMAND}; the
        agent returns SUCCESS or ERROR (a cs_guard refusal — e.g. vmid below the
        90000 floor or a protected container — comes back as ERROR with the
        guard's message). Sync only: long ops (delete/reclone/reseed/backup) are
        not exposed here (they'd exceed the spoke's 15s relay window)."""
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        hub = app.state.hub
        # Read the JSON body; a bad body counts as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # The command name is required.
        action = (body.get("action") or "").strip()
        if not action:
            raise HTTPException(status_code=400, detail="missing 'action'")
        # The hypervisor spoke, or a 503 when none is connected.
        pxmx_spoke = spoke_or_503(hub.get_hypervisor_spoke(), "hypervisor")
        try:
            # Relay the command to the agent through the spoke and return the agent's reply.
            result = await hub.request_response(pxmx_spoke, "SPOKE_RELAY", {
                "target_agent_id": hub._agent_relay_name(agent_id),
                "command": "CS_COMMAND",
                "data": body,
            })
            data = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
            return data
        # A failed relay is a 502.
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"CS command relay failed: {e}")

    @app.delete("/api/pxmx/agents/{agent_id}")
    async def delete_pxmx_agent(agent_id: str, request: Request):
        """Remove a Proxmox node agent: best-effort disconnect of a live agent
        (relayed through the hypervisor spoke) plus removal of any persisted
        display-name override. If the agent is already dead / the hypervisor
        spoke is offline, the relay is skipped and we still clear the override."""
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        hub = app.state.hub
        # Try a live disconnect first, if the hypervisor spoke is connected.
        relayed = False
        pxmx_spoke = hub.get_hypervisor_spoke()
        if pxmx_spoke:
            try:
                result = await hub.request_response(pxmx_spoke, "SPOKE_RELAY", {
                    "target_agent_id": hub._agent_relay_name(agent_id),
                    "command": "REVOKE_AGENT",
                })
                data = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
                relayed = data.get("status") == "SUCCESS"
            except Exception as e:
                # Agent may already be disconnected — non-fatal for a delete.
                logger.info(f"Revoke relay for delete of agent '{agent_id}' skipped/failed (may be dead): {e}")
        # Purge ALL persisted + in-memory hub state for this agent so an OFFLINE
        # agent (parent spoke down) is removed for good and never re-appears as a
        # ghost offline row — not just the display-name override as before.
        _purge_agent_state(hub, agent_id)
        # Report whether the agent was live when removed.
        msg = ("Agent disconnected and removed." if relayed else "Agent removed (was not connected).")
        return {"status": "ok", "message": msg}

    @app.post("/api/pxmx/agents/{agent_id}/decommission")
    async def decommission_pxmx_agent(request: Request, agent_id: str):
        """Soft-retire a Proxmox node-agent: keep its persisted record so it
        stays visible (and re-onboardable) but flag it decommissioned so the UI
        badged it grey and (for relayed agents surfaced out-of-contact) it's a
        don't-alert marker. Works while the parent spoke is offline — the whole
        point of cleanup. Reversible via /restore; for a full wipe use DELETE."""
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        hub = app.state.hub
        try:
            # Flag the agent's record as decommissioned.
            apk = hub._agent_primary_key(agent_id)
            changed = hub.state.decommission_agent(apk)
            if changed:
                logger.info("Agent '%s' decommissioned (soft-retire).", agent_id)
            bust_pxmx_agents_cache()
            # Report whether anything actually changed.
            return {"status": "ok", "decommissioned": True, "changed": changed}
        # Any failure is logged and returned as a 500.
        except Exception as e:
            logger.exception("decommission_pxmx_agent failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/pxmx/agents/{agent_id}/restore")
    async def restore_pxmx_agent(request: Request, agent_id: str):
        """Un-decommission a soft-retired Proxmox node-agent. The record was
        never removed."""
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        hub = app.state.hub
        try:
            # Clear the decommissioned flag.
            apk = hub._agent_primary_key(agent_id)
            changed = hub.state.restore_agent(apk)
            if changed:
                logger.info("Agent '%s' restored from decommission.", agent_id)
            bust_pxmx_agents_cache()
            # Report whether anything actually changed.
            return {"status": "ok", "decommissioned": False, "changed": changed}
        # Any failure is logged and returned as a 500.
        except Exception as e:
            logger.exception("restore_pxmx_agent failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.delete("/api/pxmx/server")
    async def delete_pxmx_server(request: Request):
        """Remove a hypervisor SERVER (pxmx host) from the Hypervisors →
        Overview / Virtual Machines view: purge its agent's hub state and clear
        the cached VM list so its now-stale VMs + node stop showing. For a host
        that's been intentionally shut down. Body: ``{agent_id?, node?, hostname?,
        cluster?}`` — agent_id preferred (UI resolves it from the node's VMs);
        else the agent whose hostname matches ``node`` is used. VM data is served
        live from connected agents, so a server that's STILL online will
        re-appear on the next poll — this is for removing dead/stale ones."""
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        hub = app.state.hub
        # Read the JSON body; a bad body counts as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # The agent id and node hostname from the body.
        agent_id = str((body or {}).get("agent_id") or "").strip()
        node = str((body or {}).get("node") or (body or {}).get("hostname") or "").strip()
        # Resolve the agent by hostname when the UI couldn't map the node → agent.
        if not agent_id and node:
            # First look for a configured agent whose hostname matches.
            ss = hub.state.system_state
            for pk, cfg in (ss.get("agent_config", {}) or {}).items():
                if str((cfg or {}).get("hostname", "")).strip().lower() == node.lower():
                    agent_id = pk
                    break
            # Then look among connected agents.
            if not agent_id:
                for pk, info in (getattr(hub, "agent_info", {}) or {}).items():
                    if str((info or {}).get("hostname", "")).strip().lower() == node.lower():
                        agent_id = (info or {}).get("agent_id") or pk
                        break
        # The agent that was purged (None when none was found).
        purged = None
        if agent_id:
            # Best-effort live disconnect through the owning spoke (mirrors
            # delete_pxmx_agent), then purge ALL persisted + in-mem agent state.
            try:
                # The agent's own spoke, else the default hypervisor spoke.
                owning = hub.get_spoke_for_agent(agent_id, fallback_hypervisor=False) \
                    or hub.get_hypervisor_spoke()
                if owning:
                    try:
                        await hub.request_response(owning, "SPOKE_RELAY", {
                            "target_agent_id": hub._agent_relay_name(agent_id),
                            "command": "REVOKE_AGENT"}, timeout=8.0)
                    except Exception:  # noqa: BLE001 — agent may be dead already
                        pass
                # Remove everything the hub stores for this agent.
                _purge_agent_state(hub, agent_id)
                purged = agent_id
            # A failed purge is logged but does not fail the request.
            except Exception as e:  # noqa: BLE001
                logger.info("delete_pxmx_server: purge of '%s' failed: %s", agent_id, e)
        # Add the node to the hidden list (once).
        # HIDE the node persistently — the Hypervisors nodes come from a LIVE
        # GET_NODE_STATS, and a shut-down host is still reported (status=offline)
        # by its cluster peers, so purging the agent + clearing the cache alone
        # would let it re-appear on the next poll (the reported bug: "success
        # toast but it doesn't delete"). get_pxmx_nodes/_with_tpl filter this set;
        # a node that comes back ONLINE is auto-unhidden there.
        hidden_added = False
        if node:
            try:
                ss = hub.state.system_state
                hidden = ss.setdefault("pxmx_hidden_nodes", [])
                if node not in hidden:
                    hidden.append(node)
                    hub.state._mark_dirty()
                    hidden_added = True
            except Exception:  # noqa: BLE001
                pass
        # Clear the cached VM list (so the dead server's VMs vanish immediately;
        # the next live poll repopulates from connected agents only) + the agents
        # SWR cache (so it drops from the Agents tile too).
        try:
            hub.warm_drop("pxmx_vms", ("",))  # memory + on-disk file
        except Exception:  # noqa: BLE001
            pass
        bust_pxmx_agents_cache()
        # Report what was done.
        return {"status": "ok", "purged_agent": purged, "hidden": hidden_added or bool(node),
                "message": ("Server hidden from the Hypervisors view + cached VMs cleared"
                            + (f"; agent {purged} purged" if purged else "")
                            + ". It re-appears automatically only if the host comes back online.")}

    async def _pxmx_node_target(request: Request, tenant, body: dict):
        """Resolve a Nodes-table write to ``(node, row, spoke, agent_id)``.
        Global Admin only (gated like Delete). ``node`` must match the strict
        name rule and be in the caller's tenant-scoped node list, fetched live
        (never a stale cached copy) and minus operator-hidden nodes;
        ``cluster`` (optional) must match the row's cluster. The row names the
        agent that reports the node; its spoke relays the command."""
        # Admins only, same as Delete.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="Admin access required")
        hub = app.state.hub
        node = body.get("node")
        cluster = str(body.get("cluster") or "")
        if not isinstance(node, str) or not _NODE_NAME_RE.fullmatch(node):
            raise HTTPException(status_code=400, detail="Invalid node name")
        # Find the node in this scope's node list (the same list the Nodes
        # table shows), fetched live so a write never trusts an old copy.
        tid = _resolve_tenant(request, tenant)
        row = None
        if pxmx_node_spokes(tid, True) is not None:
            job = pxmx_nodes_job(tid, True)
            try:
                data = await hub.cache_fetch_now(job.ns, job.key, job.fetch,
                                                 tenants=job.tenants, lane=job.lane)
            except Exception as e:  # noqa: BLE001
                raise HTTPException(status_code=503, detail=f"Hypervisor nodes unavailable: {e}")
            nodes = data.get("nodes") if isinstance(data, dict) else None
            # Operator-hidden (deleted) nodes are not in the table, so not here either.
            hidden = set(hub.state.system_state.get("pxmx_hidden_nodes") or [])
            row = next((n for n in (nodes or []) if isinstance(n, dict) and node not in hidden
                        and n.get("node") == node and n.get("agent_id")
                        and (not cluster or str(n.get("cluster") or "") == cluster)), None)
        if not row:
            raise HTTPException(status_code=404, detail=f"Node {node} not found")
        agent_id = str(row["agent_id"])
        spoke = hub.get_spoke_for_agent(agent_id, fallback_hypervisor=False)
        if not spoke:
            raise HTTPException(status_code=503,
                                detail=f"The Proxmox agent for {node} is not connected")
        return node, row, spoke, agent_id

    async def _pxmx_node_relay(spoke, agent_id: str, command: str, data: dict,
                               what: str, timeout: float) -> dict:
        """Relay ``command`` to the agent through its spoke (SPOKE_RELAY) and
        return its reply; any failure becomes a 502 carrying the agent's
        message (or "too old" when the agent doesn't know the command)."""
        hub = app.state.hub
        try:
            res = await hub.request_response(spoke, "SPOKE_RELAY", {
                "target_agent_id": hub._agent_relay_name(agent_id),
                "command": command, "data": data}, timeout=timeout)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"{what} request failed: {e}")
        res = res.get("payload", {}).get("data", res) if isinstance(res, dict) else res
        res = res if isinstance(res, dict) else {}
        if res.get("status") != "SUCCESS":
            msg = str(res.get("message") or res.get("error") or "no response from agent")
            if is_unknown_command(res):
                msg = f"The Proxmox agent for this node is too old for {what.lower()}; update it"
            raise HTTPException(status_code=502, detail=msg)
        return res

    def _pxmx_readiness_changed(spoke, row: dict) -> None:
        """Drop the cluster's readiness evidence: LM is changing one of its nodes."""
        changed = getattr(app.state.hub, "osu_cluster_safety_changed", None)
        if callable(changed):
            changed(spoke, row.get("cluster"))

    def _pxmx_nodes_refresh_soon(delay: float = 20.0) -> None:
        """Refresh the cached node lists shortly after a node write, once the
        agent has had time to act, so the Nodes table confirms it sooner."""
        hub = app.state.hub
        try:
            asyncio.get_running_loop().call_later(delay, hub.cache_refresh, "pxmx_nodes")
        except RuntimeError:
            pass

    async def _json_body(request: Request) -> dict:
        """The request's JSON object body, or {} when it is missing or not an object."""
        try:
            body = await request.json()
        except Exception:
            body = {}
        return body if isinstance(body, dict) else {}

    @app.post("/api/pxmx/server/maintenance")
    async def pxmx_node_maintenance(request: Request, tenant: str = None):
        """Put a Proxmox node into (or take it out of) HA maintenance mode —
        the Hypervisors → Nodes "Maintenance" switch. Body: ``{node, enable,
        cluster?}``. Same gating and lookup as every node write
        (``_pxmx_node_target``); the reporting agent runs ``ha-manager
        crm-command node-maintenance enable|disable <node>``
        (PXMX_NODE_MAINTENANCE). The cached state is NOT changed here: the
        switch shows the agent-reported state once telemetry confirms it."""
        body = await _json_body(request)
        enable = body.get("enable")
        if not isinstance(enable, bool):
            raise HTTPException(status_code=400, detail="'enable' must be true or false")
        node, row, spoke, agent_id = await _pxmx_node_target(request, tenant, body)
        # Before and after: a failed or timed-out request may still have changed the node.
        _pxmx_readiness_changed(spoke, row)
        try:
            await _pxmx_node_relay(spoke, agent_id, "PXMX_NODE_MAINTENANCE",
                                   {"node": node, "enable": enable}, "Maintenance mode", 45.0)
        finally:
            _pxmx_readiness_changed(spoke, row)
        _pxmx_nodes_refresh_soon()
        logger.warning("Hypervisor node %s: HA maintenance %s requested by %s", node,
                       "enable" if enable else "disable",
                       ((_session_user(request) or {}).get("user") or {}).get("username") or "admin")
        return {"status": "ok", "node": node, "maintenance": enable,
                "message": f"{node}: {'entering' if enable else 'leaving'} maintenance mode "
                           "(the status updates within a minute)"}

    @app.post("/api/pxmx/server/reboot")
    async def pxmx_node_reboot(request: Request, tenant: str = None):
        """Reboot a Proxmox node that is in HA maintenance mode — the
        Hypervisors → Nodes "Reboot" button. Body: ``{node, cluster?}``. Same
        gating and lookup as Maintenance; the live node row must report
        ``maintenance: true`` (409 otherwise). The agent (PXMX_NODE_REBOOT)
        re-checks maintenance and running guests itself right before it
        reboots, and refuses if either fails."""
        body = await _json_body(request)
        node, row, spoke, agent_id = await _pxmx_node_target(request, tenant, body)
        if row.get("maintenance") is not True:
            raise HTTPException(status_code=409,
                                detail=f"{node} is not in maintenance mode; enable it first")
        # Decide on evidence read now, not on what the badge last showed.
        refresh = getattr(app.state.hub, "_osu_refresh_cluster_safety", None)
        if callable(refresh) and row.get("cluster"):
            await refresh(only=(str(spoke), str(row["cluster"])))
        scoped = _pxmx_attach_readiness(app.state.hub, {"nodes": [{**row, "spoke_id": spoke}]},
                                        _resolve_tenant(request, tenant))
        evidence = scoped["nodes"][0]["reboot_readiness"]
        checked, expires = evidence.get("checked_at"), evidence.get("expires_at")
        now = time.time()
        if evidence.get("state") == "standalone":
            # No peers to check, but the stored classification may be old: ask the agent now. The
            # agent itself still refuses while guests run.
            own, _ = _pxmx_readiness_nodes({**row, "spoke_id": spoke}, app.state.hub.osu_snapshot().get("nodes", []))
            doubt = (await app.state.hub.osu_standalone_doubt(own[0]) if len(own) == 1
                     else "The host changed while it was being checked; try again.")
            if doubt:
                raise HTTPException(status_code=409, detail=f"Reboot safety is not verified. {doubt}")
        elif (evidence.get("state") != "ready"
                or type(checked) not in (int, float) or not 0 < checked <= now
                or type(expires) not in (int, float) or not now < expires < 1e12
                or not math.isfinite(checked) or not math.isfinite(expires)):
            why = evidence.get("reason") if evidence.get("state") != "ready" else ""
            raise HTTPException(status_code=409,
                                detail=f"Reboot safety is not verified. {why or ''}".strip())
        _pxmx_readiness_changed(spoke, row)
        try:
            res = await _pxmx_node_relay(spoke, agent_id, "PXMX_NODE_REBOOT",
                                         {"node": node}, "Reboot", 90.0)
        finally:
            _pxmx_readiness_changed(spoke, row)
        _pxmx_nodes_refresh_soon(60.0)
        logger.warning("Hypervisor node %s: reboot requested by %s", node,
                       ((_session_user(request) or {}).get("user") or {}).get("username") or "admin")
        return {"status": "ok", "node": node,
                "message": str(res.get("message") or f"{node}: reboot requested")}

    def pxmx_node_spokes(tid, admin: bool):
        """Agent-hosting spokes whose nodes THIS scope may see, resolved from
        the CURRENT connections (called on every fetch, so the background
        refresher follows spokes coming and going). Returns None when the only
        candidate is a global spoke bound to ANOTHER tenant — the caller must
        then show a clean empty list (never another tenant's cached nodes)."""
        # Which spokes apply depends on the tenant scope.
        hub = app.state.hub
        if tid:
            # Every agent-hosting spoke (pxmx AND cs) BOUND to this tenant — a
            # CS-enabled box on a cs spoke must contribute its node to the tenant's
            # Overview too. Strictly tenant-scoped (no cross-tenant host leak). Fall
            # back to the GLOBAL hypervisor spoke when nothing is bound so a
            # connected-but-unbound host's Overview still matches its (subnet-
            # filtered) VM list — the pre-existing behavior, unchanged.
            #
            # ``tid == "default"`` (ADMIN) is included here, not special-cased
            # below: get_hypervisor_spokes_for_tenant already scopes "default"
            # to UNASSIGNED + explicitly-"default"-bound/pinned + shared hosts
            # (access.tenant_scope_ids), so a Proxmox host the admin actually
            # assigned to the ADMIN tenant shows up here — it no longer gets
            # blanked by a blanket "select a tenant" response (the reported
            # "servers I just added don't show up" bug).
            node_spokes = hub.get_hypervisor_spokes_for_tenant(tid)
            if not node_spokes:
                # The global hypervisor spoke and the tenant it is bound to (if any).
                # Fall back to the global hypervisor spoke ONLY when it is
                # UNBOUND (no tenant): an unbound host's Overview should still
                # match its (subnet-filtered) VM list. A spoke BOUND to a
                # DIFFERENT real tenant must NEVER surface its nodes here — the
                # global fallback otherwise leaked that tenant's Proxmox host
                # into every OTHER tenant's Overview (reported cross-tenant
                # leak). Bound-to-this-tenant and shared hosts are already
                # returned by get_hypervisor_spokes_for_tenant above, so they
                # never reach this fallback.
                gs = hub.get_hypervisor_spoke()
                gs_tid = ((hub.state.system_state.get("module_metadata", {}) or {})
                          .get(gs, {}) or {}).get("tenant_id") if gs else None
                if gs and not gs_tid and not access.tenant_left_shared(
                        hub, tid, access.spoke_module_type(hub, gs)):
                    node_spokes = [gs]
                else:
                    # No spoke visible to this tenant. If a global spoke exists
                    # but is bound to ANOTHER tenant, return a CLEAN empty
                    # envelope rather than _warm_or_empty() — the per-tenant
                    # warm cache may still hold that other tenant's nodes from a
                    # pre-fix leaky fetch, and serving it would re-leak them.
                    node_spokes = []
                    if gs:
                        return None
        elif admin:
            # No tenant scope AT ALL (tid is None — a truly unscoped/
            # programmatic admin call, not the picker, which always sends
            # ?tenant= including "default") → every node across every
            # agent-hosting spoke. "default" (ADMIN picker selection) is
            # handled in the ``if tid:`` branch above, scoped like any other
            # tenant rather than blanked.
            node_spokes = list(dict.fromkeys(
                hub.get_all_spokes_by_type("hypervisor")
                + hub.get_all_spokes_by_type("simulation")))
        # Non-admins without a tenant cannot list nodes.
        else:
            raise HTTPException(status_code=403, detail="Select a tenant to view its hypervisor nodes")
        return node_spokes

    def pxmx_nodes_job(tid, admin: bool) -> CacheJob:
        """Hub-cache job for the Hypervisors Overview node list of one scope
        (key = tenant id, or ``_all_`` for the unscoped admin view). The RAW
        aggregate is cached; hidden-node and offline-host merges are applied
        per read."""
        async def fetch():
            """Aggregate node stats from every spoke in scope; raises when none is available."""
            # Spokes visible to this scope; None or empty means none to ask.
            spokes = pxmx_node_spokes(tid, admin)
            if not spokes:
                raise _SpokeConnectionError("No spoke connected")
            # 30s: a cold telemetry cache makes the spoke orchestrate live
            # per-agent pvesh round-trips.
            data = await _aggregate_pxmx_nodes(app.state.hub, spokes, timeout=30.0, tenant=tid)
            # A reply without a node list counts as a failure.
            if not (isinstance(data, dict) and isinstance(data.get("nodes"), list)):
                raise _SpokeConnectionError("hypervisor spokes returned no node list")
            return data
        # Cached per tenant (or _all_) in the pxmx lane.
        return CacheJob("pxmx_nodes", tid or "_all_", fetch,
                        (tid,) if tid else (ALL_SCOPE,), lane="pxmx")

    def pxmx_visible_spokes(tid, admin: bool):
        """Which agent-hosting spokes this scope may query AT ALL — SPOKE-level
        tenant isolation, not just the post-fetch subnet/tag filter. Without
        it a tenant with no NetBox prefixes (or the hypervisor subnet filter
        off) saw EVERY tenant's VMs, because access.filter_tenant's hypervisor
        branch fails OPEN. Mirrors pxmx_node_spokes: tenant-bound + shared
        spokes, plus the global spoke only when it is itself unbound. None =
        no restriction (admin with no tenant scope at all)."""
        # Tenant view: the spokes bound to (or shared with) this tenant.
        hub = app.state.hub
        if tid:
            visible = set(hub.get_hypervisor_spokes_for_tenant(tid))
            # Plus the global hypervisor spoke when it is unbound and the tenant has no spoke of its
            # own.
            gs = hub.get_hypervisor_spoke()
            gs_tid = ((hub.state.system_state.get("module_metadata", {}) or {})
                      .get(gs, {}) or {}).get("tenant_id") if gs else None
            if gs and not gs_tid and not access.tenant_left_shared(
                    hub, tid, access.spoke_module_type(hub, gs)):
                visible.add(gs)
            return visible
        # Admins without a tenant see everything (no restriction).
        if admin:
            return None
        # Non-admins without a tenant cannot list VMs.
        raise HTTPException(status_code=403, detail="Select a tenant to view its hypervisor VMs")

    def pxmx_vms_job(tid, agent_id, admin: bool) -> CacheJob:
        """Hub-cache job for the VM list of one scope. Key
        ``<tid|_all_>|agent=<agent_id>`` — keyed by tenant id, NOT proxmox tag,
        because two tenants can both have an empty tag and must never share an
        entry. Spokes are resolved on every fetch (current connections)."""
        # Cache key: tenant (or _all_) plus the requested agent.
        key = f"{tid or '_all_'}|agent={agent_id or ''}"

        async def fetch():
            """Aggregate the VM list from every spoke visible to this scope; raises when none is
            available.
            """
            hub = app.state.hub
            # Spokes this scope may query (None = all).
            visible = pxmx_visible_spokes(tid, admin)
            # A Proxmox host can sit behind a hypervisor (pxmx) spoke OR a
            # simulation (cs) spoke, so fan out across every agent-hosting
            # spoke visible to this scope. ?agent_id= narrows to that agent's
            # spoke — only if that spoke is itself visible (no guessing an
            # agent_id to reach another tenant's VMs).
            if agent_id:
                # The agent's own spoke, else the default hypervisor spoke.
                one = hub.get_spoke_for_agent(agent_id, fallback_hypervisor=False) \
                    or hub.get_hypervisor_spoke()
                spokes = [one] if one and (visible is None or one in visible) else []
            else:
                # Every hypervisor and simulation spoke, limited to the visible ones.
                all_spokes = list(dict.fromkeys(
                    hub.get_all_spokes_by_type("hypervisor")
                    + hub.get_all_spokes_by_type("simulation")))
                spokes = all_spokes if visible is None else [x for x in all_spokes if x in visible]
            # No spoke to ask.
            if not spokes:
                raise _SpokeConnectionError("No spoke connected")
            # Build the request: the agent filter and the tenant's Proxmox tag filter.
            payload: dict = {}
            if agent_id:
                payload["agent_id"] = agent_id
            tag = get_tenant_scoping(hub, tid).get("proxmox_tag")
            if tag:
                payload["tag_filter"] = tag
            # 30s: a large fleet with guest-IP annotation routinely exceeds 5s.
            return await _aggregate_pxmx_vms(hub, spokes, payload, timeout=30.0, tenant=tid)

        # Cached per tenant and agent in the pxmx lane; agent-specific entries count as detail.
        return CacheJob("pxmx_vms", key, fetch, (tid,) if tid else (ALL_SCOPE,),
                        lane="pxmx", detail=bool(agent_id))

    def pxmx_cache_feed(_hub):
        """Feed: VM list + node list for every tenant and the admin view."""
        # The admin view (None) first, then every tenant.
        for tid in [None] + all_tenant_ids(app.state.hub):
            yield pxmx_vms_job(tid, None, True)
            yield pxmx_nodes_job(tid, True)

    # Register the feed with the hub cache (when supported).
    if hasattr(hub, "cache_register_feed"):
        hub.cache_register_feed("pxmx", pxmx_cache_feed)

    @app.get("/api/pxmx/nodes")
    async def get_pxmx_nodes(request: Request, tenant: str = None):
        """Return the Hypervisors Overview node list for the selected tenant, with hidden nodes
        removed and offline hosts added.
        """
        hub = app.state.hub
        sess = _session_user(request)
        # Node stats are per-SPOKE (the whole cluster behind the hypervisor spoke).
        # Scope by the tenant picker: prefer that tenant's BOUND hypervisor spoke
        # (isolation when one exists), but fall back to the GLOBAL hypervisor spoke
        # — exactly what get_pxmx_vms does — instead of returning an empty node
        # list. The per-tenant VM list scopes by proxmox_tag + subnet filter, NOT
        # by refusing an unbound spoke, so a connected-but-unbound Proxmox host
        # still lists its VMs; the Overview must match that or the page shows VMs
        # with an empty Overview (the reported bug). An admin with no tenant
        # selected ("All") → the global spoke (every node). A non-admin with no
        # resolvable tenant still fails closed rather than the old flat 403.
        tid = _resolve_tenant(request, tenant)
        # Non-admins must have a tenant.
        if not tid and not _is_admin(sess):
            raise HTTPException(status_code=403, detail="Select a tenant to view its hypervisor nodes")
        if pxmx_node_spokes(tid, _is_admin(sess)) is None:
            # A global spoke bound to ANOTHER tenant: return a CLEAN empty
            # envelope — the cache may still hold that tenant's nodes from a
            # pre-fix leaky fetch, and serving it would re-leak them.
            return {"nodes": [], "spoke_connected": False}
        def _apply_hidden(data):
            """Remove operator-hidden nodes from the data, unhiding any that are back online."""
            # Operator-hidden (deleted) servers: filter them out of the feed so a
            # shut-down host that cluster peers still report as offline stays
            # gone. AUTO-UNHIDE any hidden node that reports back ONLINE (the host
            # returned) so a live node is never permanently hidden. Applied to
            # LIVE and warm-cached data alike.
            if isinstance(data, dict) and isinstance(data.get("nodes"), list):
                # The current hidden-node list.
                ss = hub.state.system_state
                hidden = list(ss.get("pxmx_hidden_nodes", []) or [])
                if hidden:
                    hset = set(hidden)
                    # Hidden nodes that now report online.
                    back = {str(n.get("node") or "") for n in data["nodes"]
                            if isinstance(n, dict) and str(n.get("status") or "").lower() == "online"
                            and str(n.get("node") or "") in hset}
                    if back:
                        # Unhide those and save.
                        remaining = [h for h in hidden if h not in back]
                        ss["pxmx_hidden_nodes"] = remaining
                        hub.state._mark_dirty()
                        hset -= back
                    # Drop the still-hidden nodes from a copy of the data.
                    data = dict(data)
                    data["nodes"] = [n for n in data["nodes"]
                                     if not (isinstance(n, dict) and str(n.get("node") or "") in hset)]
                    data = _pxmx_hide_empty_cache_agents(data, hset)
            return data

        async def _merge_offline_hosts(data):
            """Fold known-but-OFFLINE hosts into the node list so a host whose
            agent (and its co-located parent spoke) is down still appears in the
            Overview — marked offline — instead of vanishing.

            The node aggregation only sees CONNECTED agents: a host reported by
            no live cluster peer (a standalone box, or one whose own spoke is
            down) produces no node row, so the online spokes answer
            GET_NODE_STATS and the Overview silently drops the dead host — even
            though it stays visible (offline) in the Agents / Simulations roster
            (the reported gap: '05 is offline; it shows in the CS module but not
            the Hypervisor module'). We source those hosts from the SAME
            persisted offline roster the Agents tile shows
            (``_offline_relay_agents``, tenant-filtered here the same way), dedup
            by hostname against the live/cached nodes, and honor
            ``pxmx_hidden_nodes`` (an
            operator-deleted host stays gone). Never raises — a roster failure
            leaves the live node list untouched."""
            # Nothing to merge into without a node list.
            if not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
                return data
            # The offline roster; any failure leaves the data unchanged.
            try:
                offline = _offline_relay_agents(hub, set())
            except Exception:  # noqa: BLE001
                logger.debug("merge offline hosts: roster unavailable", exc_info=True)
                return data
            # No offline agents: nothing to add.
            if not offline:
                return data
            # Tenant scope: mirror pxmx_agents_payload's per-agent filter (the
            # offline record already carries its effective ``tenant_id``: the
            # agent's own pin, else its parent spoke's binding). ``default`` is
            # the ADMIN tenant scope (unassigned + default-bound + shared), not
            # "All"; only a tenantless resolve keeps the full roster.
            scope = access.tenant_scope_ids(tid)
            if scope is not None:
                offline = [a for a in offline
                           if access.in_tenant_scope((a or {}).get("tenant_id"), scope)]
                if not offline:
                    return data
            # Hostnames already shown, and hidden hostnames, both lowercased.
            present = {str(n.get("node") or "").strip().lower()
                       for n in data["nodes"] if isinstance(n, dict)}
            hidden = {str(h).strip().lower() for h in
                      (hub.state.system_state.get("pxmx_hidden_nodes", []) or [])}
            # Build an offline node row for each offline host not already shown or hidden.
            added = []
            for a in offline:
                if not isinstance(a, dict):
                    continue
                # The host's name: hostname, else display name, else agent id.
                host = str(a.get("hostname") or a.get("display_name")
                           or a.get("agent_id") or "").strip()
                if not host:
                    continue
                hl = host.lower()
                if hl in present or hl in hidden:
                    continue
                present.add(hl)
                # The offline node row, using the last-seen time as its telemetry time.
                last = a.get("last_seen")
                added.append({
                    "node": host,
                    "cluster": str(a.get("cluster_name") or a.get("cluster") or "").strip(),
                    "status": "offline",
                    "offline": True,
                    "agent_id": a.get("agent_id"),
                    "telemetry_ts": last if isinstance(last, (int, float)) else 0,
                })
            # Return a copy with the offline rows appended.
            if not added:
                return data
            out = dict(data)
            out["nodes"] = list(data["nodes"]) + added
            return out

        # Read the node list through the hub cache.
        job = pxmx_nodes_job(tid, _is_admin(sess))
        try:
            data = await hub.cache_read(job.ns, job.key, job.fetch, tenants=job.tenants,
                                        lane=job.lane)
        except Exception as e:  # noqa: BLE001 - first read and the spokes are down
            logger.warning("get_pxmx_nodes: no cached nodes and fetch failed: %s", e)
            # Still surface offline hosts (from the Agents roster) rather than
            # a bare error when that roster is all we know of this fleet.
            merged = await _merge_offline_hosts({"nodes": [], "spoke_connected": False})
            if isinstance(merged, dict) and merged.get("nodes"):
                merged = dict(merged)
                merged["stale"] = True
            return _pxmx_attach_readiness(hub, _filter_pxmx_inventory(
                hub, merged, tid, pxmx_node_spokes(tid, _is_admin(sess))), tid)
        # Mark cache status, remove hidden nodes, and add offline hosts.
        out = _filter_pxmx_inventory(hub, await _merge_offline_hosts(_apply_hidden(data)), tid,
                                     pxmx_node_spokes(tid, _is_admin(sess)))
        annotated = hub.cache_annotate(_pxmx_visible_stale(out, ("nodes",)), job.ns, job.key)
        return _pxmx_attach_readiness(hub, annotated, tid)

    def _normalize_drive_summary(raw_summary: dict, drives: list) -> dict:
        """Return a drive summary (counts by health) from the agent's summary, else computed from
        the drives.
        """
        # Use the agent's own summary when it has any counts (accepting both key spellings).
        if isinstance(raw_summary, dict) and any(
            raw_summary.get(k) is not None for k in ("healthy", "healthy_drives", "total_drives")
        ):
            return {
                "total_drives": int(raw_summary.get("total_drives") or len(drives)),
                "healthy": int(raw_summary.get("healthy", raw_summary.get("healthy_drives", 0)) or 0),
                "warning": int(raw_summary.get("warning", raw_summary.get("warning_drives", 0)) or 0),
                "critical": int(raw_summary.get("critical", raw_summary.get("critical_drives", 0)) or 0),
                "unknown": int(raw_summary.get("unknown", raw_summary.get("unknown_drives", 0)) or 0),
            }
        # Otherwise count each drive by its health status.
        s = {"total_drives": len(drives), "healthy": 0, "warning": 0, "critical": 0, "unknown": 0}
        for d in drives:
            st = str(d.get("health_status") or "").lower()
            wear = d.get("wear_level")
            if st in ("healthy", "ok", "good"):
                s["healthy"] += 1
            elif st in ("warning", "warn"):
                s["warning"] += 1
            elif st in ("critical", "crit", "error", "failed"):
                s["critical"] += 1
            # No status: judge by SSD wear level (90%+ critical, 80%+ warning).
            elif isinstance(wear, (int, float)):
                if wear >= 90:
                    s["critical"] += 1
                elif wear >= 80:
                    s["warning"] += 1
                else:
                    s["healthy"] += 1
            else:
                s["unknown"] += 1
        return s

    async def _collect_drive_health(hub, spokes, target_nodes, warm_key):
        """Poll PXMX_DRIVE_HEALTH on every (spoke, node), aggregate, and store the
        result in the warm cache. Shared by the route and the 6h background feed."""
        # Collected nodes, nodes with a real answer, error-only placeholders, and overall status.
        aggregated_nodes = []
        seen_nodes = set()
        error_nodes = {}  # node -> placeholder entry, used only if no real reply ever arrives
        spoke_connected = False
        last_err = None

        # One request per (spoke, node) pair, all in flight together — each
        # already carries its own 30s bound via `timeout`, so N agents no
        # longer serialize into an N*30s wall-clock wait.
        requests = [(sid, target_node) for sid in spokes for target_node in target_nodes]
        responses = await asyncio.gather(
            *(hub.request_response(sid, "PXMX_DRIVE_HEALTH", {"node": target_node}, timeout=30.0)
              for sid, target_node in requests),
            return_exceptions=True,
        )

        # Process each answer.
        for (sid, target_node), res in zip(requests, responses):
            if isinstance(res, Exception):
                last_err = res
                logger.debug("PXMX_DRIVE_HEALTH failed for spoke %s node %s: %s", sid, target_node, res)
                continue

            # Unwrap the reply; anything but a dict is skipped.
            data = res.get("payload", {}).get("data", res) if isinstance(res, dict) else res
            if not isinstance(data, dict):
                continue

            # At least one spoke answered.
            spoke_connected = True

            # Shared details from the reply envelope.
            diagnostics = data.get("diagnostics") or {}
            agent_version = data.get("agent_version")
            error_msg = data.get("message") if data.get("status") == "ERROR" else None

            # Multi-node reply: one entry per node.
            if isinstance(data.get("nodes"), list):
                for n in data["nodes"]:
                    if not isinstance(n, dict):
                        continue
                    # Skip nodes that already have a real answer.
                    n_name = n.get("node") or target_node or "default"
                    if n_name in seen_nodes:
                        continue
                    # Build the node's entry.
                    drives = n.get("drives") or []
                    summary = _normalize_drive_summary(n.get("summary"), drives)
                    entry = {
                        "node": n_name,
                        "cluster": n.get("cluster") or data.get("cluster") or "",
                        "drives": drives,
                        "summary": summary,
                        "status": n.get("status", "UNKNOWN"),
                        "error": n.get("message") if n.get("status") == "ERROR" else None,
                        "envelope_error": error_msg,
                        "agent_version": n.get("agent_version", agent_version),
                        "diagnostics": n.get("diagnostics") or diagnostics,
                    }
                    if n.get("status") == "ERROR":
                        # Don't let a spoke that doesn't own this node claim
                        # it — a later spoke's real reply must still win.
                        error_nodes.setdefault(n_name, entry)
                    else:
                        seen_nodes.add(n_name)
                        aggregated_nodes.append(entry)
            # Single-node reply: the reply itself describes one node.
            else:
                n_name = data.get("node") or target_node or "default"
                if n_name in seen_nodes:
                    continue
                drives = data.get("drives") or []
                summary = _normalize_drive_summary(data.get("summary"), drives)
                entry = {
                    "node": n_name,
                    "cluster": data.get("cluster") or "",
                    "drives": drives,
                    "summary": summary,
                    "status": data.get("status", "UNKNOWN"),
                    "error": data.get("message") if data.get("status") == "ERROR" else None,
                    "envelope_error": None,
                    "agent_version": agent_version,
                    "diagnostics": diagnostics,
                }
                # Error answers are held back as placeholders; real answers win.
                if data.get("status") == "ERROR":
                    error_nodes.setdefault(n_name, entry)
                else:
                    seen_nodes.add(n_name)
                    aggregated_nodes.append(entry)

        # A node that got ONLY error replies (e.g. every owning spoke is
        # down) still needs to surface — merge it in now that we know no
        # real reply ever arrived for it.
        for n_name, entry in error_nodes.items():
            if n_name not in seen_nodes:
                aggregated_nodes.append(entry)
                seen_nodes.add(n_name)

        # No spoke answered at all.
        if not spoke_connected:
            msg = str(last_err) if last_err is not None else "No hypervisor spoke answered PXMX_DRIVE_HEALTH"
            raise _SpokeConnectionError(msg)

        # Fleet-wide totals across every node.
        total_summary = {
            "total_drives": 0,
            "healthy": 0,
            "warning": 0,
            "critical": 0,
            "unknown": 0,
        }
        for n in aggregated_nodes:
            ns = n.get("summary") or {}
            for k in ("total_drives", "healthy", "warning", "critical", "unknown"):
                total_summary[k] += int(ns.get(k, 0) or 0)

        # The result, stamped with when it was collected.
        now_ts = time.time()
        res = {
            "nodes": aggregated_nodes,
            "summary": total_summary,
            "spoke_connected": True,
            "cached_at": now_ts,
        }
        # Error-only results (every node timed out / failed) must not be warm-
        # cached: they'd be served as fresh for 6h and the background feed
        # would not retry, pinning the tab to "Timed out" long after the
        # spokes recovered.
        if _has_real_drive_data(res):
            await hub.warm_set("pxmx_drive_health", warm_key, res)
        return res

    def _has_real_drive_data(res):
        """True when at least one node in the result has real (non-error) drive data."""
        nodes = (res or {}).get("nodes") if isinstance(res, dict) else None
        return any(isinstance(n, dict) and n.get("status") != "ERROR" for n in (nodes or []))

    # Drive health/SSD wear changes slowly: the hub polls it in the background
    # every 6h per tenant scope and the Diagnostics tab is served from that cache
    # (no live spoke round-trip on tab open).
    _DRIVE_HEALTH_FEED_S = 6 * 3600.0

    async def _drive_health_feed_once():
        """Refresh every tenant scope whose cached drive health is >=6h old (or
        missing). Called every few minutes by hub.run_pxmx_drive_health_loop; the
        warm cache is persisted, so a hub restart doesn't re-poll fresh scopes.
        Best-effort; never raises."""
        # Every tenant id (empty if the tenant list cannot be read).
        try:
            tenants = {str(t) for t in (hub.state.tenant_state.get("tenants", {}) or {})}
        except Exception:  # noqa: BLE001
            tenants = set()
        # Results already collected this cycle, keyed by the set of spokes polled.
        done = {}
        # Every tenant, plus the admin "default" scope.
        for tid in sorted(tenants | {"default"}):
            warm_key = f"{tid}|node="
            # Skip scopes whose cached data is under 6h old and real.
            fetched = hub.warm_fetched_at("pxmx_drive_health", warm_key)
            if (fetched and time.time() - fetched < _DRIVE_HEALTH_FEED_S
                    and _has_real_drive_data(hub.warm_get("pxmx_drive_health", warm_key))):
                continue
            try:
                # The spokes for this tenant; none means nothing to poll.
                spokes = list(hub.get_hypervisor_spokes_for_tenant(tid) or [])
                if not spokes:
                    continue
                # Several tenants sharing the same spokes reuse one poll.
                sig = tuple(sorted(spokes))
                if sig in done:  # shared spokes: reuse this cycle's poll
                    await hub.warm_set("pxmx_drive_health", warm_key, done[sig])
                    continue
                # Poll and cache this scope.
                done[sig] = await _collect_drive_health(hub, spokes, [""], warm_key)
            # One tenant's failure must not stop the others.
            except Exception as e:  # noqa: BLE001
                logger.debug("drive-health feed for tenant %s failed: %s", tid, e)

    # Expose the feed on the hub so its background loop can call it.
    hub.pxmx_drive_health_feed_once = _drive_health_feed_once

    def _attach_hw_health(request: Request, tenant: str, out):
        """Add each node's iLO hardware health (``hw_health``) to a drive-health
        answer, read from the hub caches through the chassis-serial link — no
        spoke call at render time. Only controllers in the caller's tenant
        scope are used; nodes without a linked iLO get no key, and if the
        lookup itself fails every node gets ``{"unavailable": true}``. Returns
        a copy; the cached answer is never modified."""
        nodes = out.get("nodes") if isinstance(out, dict) else None
        if not isinstance(nodes, list) or not nodes:
            return out
        try:
            # The effective tenant: a non-admin's ?tenant= is honoured only for
            # tenants they belong to, so iLO names/addresses never leak across.
            sess = _session_user(request)
            tid = access.session_effective_tenant(sess, tenant)
            if not str(tid or "").strip():
                # No tenant resolved (None, "" or only spaces): an admin falls
                # back to the ADMIN scope and anyone else sees no controllers.
                # tenant_scope_ids would read None or "" as "everything" and
                # only spaces as the shared scope alone.
                if not _is_admin(sess):
                    return out
                tid = access.ADMIN_TENANT_ID
            scope = access.tenant_scope_ids(tid)
            hide_shared = access.tenant_left_shared(app.state.hub, tid, "nw")

            def _visible(ctl_tenant):
                """Whether a controller record (by tenant) is in this caller's scope."""
                if hide_shared and access.tenant_is_shared(ctl_tenant):
                    return False
                return access.in_tenant_scope(ctl_tenant, scope)

            names = [str(n.get("node")) for n in nodes if isinstance(n, dict) and n.get("node")]
            linked = hw_serial_links.hw_health_for_nodes(app.state.hub, names, _visible)
        except Exception as e:  # noqa: BLE001 - hardware health must never break drive diagnostics
            logger.warning("drive-health: iLO hardware health attach failed: %s", e)
            # Say so per node, so the UI doesn't show "no controller linked".
            linked = {str(n["node"]): {"unavailable": True} for n in nodes
                      if isinstance(n, dict) and n.get("node")}
        return {**out, "nodes": [{**n, "hw_health": linked[n["node"]]}
                                 if isinstance(n, dict) and n.get("node") in linked else n
                                 for n in nodes]}

    @app.get("/api/pxmx/drive-health")
    async def get_pxmx_drive_health(request: Request, tenant: str = None, node: str = None, refresh: bool = False):
        """Retrieve drive health and SSD wear diagnostics across hypervisor nodes,
        plus each node's linked iLO hardware health (``hw_health``).

        Results are cached in memory for up to 60 seconds; passing refresh=True
        bypasses the cache to guarantee a live poll.
        """
        # Any logged-in user.
        if not _session_user(request):
            raise HTTPException(status_code=401, detail="Authentication required")
        out = await _drive_health_payload(request, tenant, node, refresh)
        return _attach_hw_health(request, tenant, out)

    async def _drive_health_payload(request: Request, tenant: str, node: str, refresh: bool):
        """The drive-health answer for this scope: the hub cache first, then the
        spokes, then the last known data (see get_pxmx_drive_health)."""
        hub = app.state.hub

        # Resolve the tenant and the hypervisor spokes in its scope.
        tid = _resolve_tenant(request, tenant)
        # ``default`` is the ADMIN tenant, not "All" — scoped like any other
        # tenant via get_hypervisor_spokes_for_tenant (UNASSIGNED + explicitly
        # "default"-bound/pinned + shared hosts), NOT forced to an empty
        # "select a tenant" prompt. That used to blank even a Proxmox host the
        # admin deliberately assigned to the ADMIN tenant (the reported bug).
        # Only a truly tenantless resolve (tid is None — not the picker, which
        # always sends ?tenant=) keeps the global fallback.
        select_tenant = False
        if tid:
            spokes = hub.get_hypervisor_spokes_for_tenant(tid)
        else:
            spokes = [hub.get_hypervisor_spoke()] if hub.get_hypervisor_spoke() else []

        # Scope key for the warm cache: diagnostics vary by tenant AND by the
        # optional single-node filter, so they must not share one entry.
        warm_key = f"{tid or '_all_'}|node={(node or '').strip()}"

        def _cached_diagnostics():
            """Last-known diagnostics for this scope, marked stale, or None.

            The spoke goes away for a minute or two during a hub/agent update,
            and Diagnostics used to answer that with an empty drive table (or
            'Timed out waiting for spoke response') even though it had just
            rendered the same data seconds earlier. Nodes and VMs already warm-
            start this way; this is the tab that was missing it.

            ``expired`` (24h, per the shared StalenessPolicy) is the point where
            silence stops being a blip and the data is no longer worth showing.
            """
            # Nothing cached for this scope.
            state = hub.warm_state("pxmx_drive_health", warm_key)
            if state == "missing":
                return None
            cached = hub.warm_get("pxmx_drive_health", warm_key)
            if not isinstance(cached, dict):
                return None
            # Return a copy marked stale and disconnected, with when it was collected.
            out = dict(cached)
            out["stale"] = True
            out["spoke_connected"] = False
            out["cached_at"] = hub.warm_fetched_at("pxmx_drive_health", warm_key)
            return out

        if not spokes:
            # No spoke in scope. When the operator simply hasn't picked a tenant
            # that's a prompt, not an outage — never answer it with cached data
            # from whatever tenant was last viewed.
            if not select_tenant:
                cached = _cached_diagnostics()
                if cached is not None:
                    return cached
            # An empty result with zero counts.
            empty = {
                "nodes": [],
                "spoke_connected": False,
                "summary": {
                    "total_drives": 0,
                    "healthy": 0,
                    "warning": 0,
                    "critical": 0,
                    "unknown": 0,
                },
            }
            if select_tenant:
                # ``spoke_connected`` answers "is a hypervisor spoke attached?"
                # and the honest answer here is no — there are zero spokes in
                # scope. It used to be forced True purely to suppress the UI's
                # "spoke offline" banner, which made every other consumer of
                # the field read a connected spoke that does not exist. The UI
                # now branches on ``select_tenant`` first, so this can stay
                # truthful.
                empty["select_tenant"] = True
            return empty

        # Cache-first: drive health is polled in the background every 6h, so the
        # tab (and its Diagnose button) loads from the hub cache with no live
        # spoke round-trip. Only an explicit ?refresh=true, or a scope that has
        # never been polled, goes to the spoke.
        if not refresh:
            state = hub.warm_state("pxmx_drive_health", warm_key)
            if state != "missing":
                cached = hub.warm_get("pxmx_drive_health", warm_key)
                if isinstance(cached, dict) and _has_real_drive_data(cached):
                    out = dict(cached)
                    if state == "expired":
                        # >24h: the 6h background poll has been failing the
                        # whole time, not just missing one cycle. Reporting
                        # spoke_connected=True here was pure state conflation
                        # — the UI showed a healthy "connected" badge next to
                        # data we can no longer vouch for at all.
                        out["spoke_connected"] = False
                        out["stale"] = True
                    else:
                        out["spoke_connected"] = True
                    out["cached_at"] = hub.warm_fetched_at("pxmx_drive_health", warm_key)
                    return out

        # The nodes to poll: the one requested, else every online node visible to this tenant.
        target_nodes = [node.strip()] if node and node.strip() else []
        if not target_nodes:
            try:
                nodes_res = await get_pxmx_nodes(request, tenant=tenant)
                if isinstance(nodes_res, dict):
                    for n in (nodes_res.get("nodes") or []):
                        if isinstance(n, dict):
                            n_name = n.get("node")
                            if n_name and str(n.get("status") or "").lower() != "offline" and n_name not in target_nodes:
                                target_nodes.append(str(n_name))
            except Exception as e:
                logger.debug("get_pxmx_drive_health visible nodes resolution: %s", e)
        # No known nodes: send one request with no node filter.
        if not target_nodes:
            target_nodes = [""]

        async def _fetch_drive_health():
            """Poll the spokes and cache the result."""
            return await _collect_drive_health(hub, spokes, target_nodes, warm_key)

        # Fetch through the short in-memory cache (forced live on refresh).
        try:
            return await _ttl_cached(
                _DRIVE_HEALTH_CACHE, "drive_health", warm_key, _fetch_drive_health,
                ttl=_DRIVE_HEALTH_FRESH_S, force_refresh=refresh)
        # No spoke answered: serve the last known data, else an empty result.
        except _SpokeConnectionError as e:
            logger.debug("get_pxmx_drive_health fetch failed: %s", e)
            cached = _cached_diagnostics()
            if cached is not None:
                return cached
            return {
                "nodes": [],
                "spoke_connected": False,
                "summary": {
                    "total_drives": 0,
                    "healthy": 0,
                    "warning": 0,
                    "critical": 0,
                    "unknown": 0,
                },
            }

    # ── pxmx / Proxmox: VMs + agent commands (/api/pxmx/*) ───────────────────
    @app.get("/api/pxmx/vms")
    async def get_pxmx_vms(request: Request, agent_id: str = None, tenant: str = None):
        """
        Aggregate VM/CT list from all connected pxmx agents.
        Each VM includes unique_id ("<cluster>/<node>/<vmid>"), agent_id, cluster, node, vmid.
        Pass ?agent_id=<id> to scope to a single agent.
        Pass ?tenant=<id> to filter by that tenant's proxmox_tag setting AND to
        subnet-filter the returned VMs by that tenant's NetBox prefixes (each VM
        carries an ``ips`` list; VMs whose ``ips`` all fall outside the tenant's
        prefixes are dropped). The subnet filter is applied on all three return
        paths (tenant cache hit / spoke-down cache / live) via
        ``_filter_tenant`` so an admin acting as a tenant sees only that
        tenant's VMs — the toggle is the ``hypervisor`` subnet-filter module.
        """
        # The hub; the request is logged for debugging.
        hub = app.state.hub
        # see _netbox_list_get (variant: hypervisor spoke, proxmox_tag payload, and
        # a non-503 spoke-down shape {vms:[], spoke_connected:False} — inline).
        logger.debug("relay %s %s tenant=%s agent_id=%s", request.method, request.url.path, tenant, agent_id)
        # Template-pool names are advertised to the UI so it can mark which VMs
        # are clonable templates (clone-from-template). Computed once, merged into
        # the response envelope on every return path below.
        template_pools = access._template_pools(hub)
        # Delete-protection safeguard (union across all tenants) — stamped on
        # each VM as ``protected`` so the UI can lock the Delete button. Computed
        # once; every return path goes through _with_tpl so the flag is set on
        # live, warm, and cached reads alike.
        protected_set = hub.simulations_store.get_all_protected_vms()

        # Hostnames of operator-hidden (deleted) servers.
        _hidden_nodes = set(hub.state.system_state.get("pxmx_hidden_nodes", []) or [])

        def _with_tpl(data):
            """Return a copy of the data with template pools added, hidden-node VMs removed and each
            VM flagged protected or not.
            """
            if isinstance(data, dict):
                data = dict(data)
                data["template_pools"] = template_pools
                vms = data.get("vms")
                if isinstance(vms, list):
                    # Drop VMs on operator-hidden (deleted) servers so a removed
                    # host's stale VMs don't re-appear from the live/cluster feed.
                    if _hidden_nodes:
                        vms = [v for v in vms if not (isinstance(v, dict)
                               and str(v.get("node") or "") in _hidden_nodes)]
                        data["vms"] = vms
                    # Copy each VM before stamping: the list may be the hub
                    # data cache's own rows, which must never be changed.
                    data["vms"] = [
                        {**v, "protected": v.get("unique_id") in protected_set}
                        if isinstance(v, dict) else v
                        for v in vms
                    ]
            return _pxmx_hide_empty_cache_agents(data, _hidden_nodes)

        sess = _session_user(request)
        # Served from the hub data cache (see pxmx_vms_job). Spoke-level
        # isolation is checked here on every read too (403 for a non-admin
        # with no tenant), and the tenant subnet/tag filter + pinned-host
        # merge are re-applied to the cached RAW list on every read.
        tid = _resolve_tenant(request, tenant)
        visible_spokes = pxmx_visible_spokes(tid, _is_admin(sess))
        job = pxmx_vms_job(tid, agent_id, _is_admin(sess))
        # Read the VM list through the hub cache; no spoke connected returns an empty list.
        try:
            data = await hub.cache_read(job.ns, job.key, job.fetch, tenants=job.tenants,
                                        lane=job.lane, detail=job.detail)
        except _SpokeConnectionError:
            return _with_tpl({"vms": [], "spoke_connected": False})
        # Pass HTTP errors through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("get_pxmx_vms failed")
            raise HTTPException(status_code=500, detail=str(e))
        # VMs from a tenant-dedicated spoke are that tenant's whole; the rest
        # are tag/subnet attributed.
        data = _filter_pxmx_inventory(hub, data, tid, visible_spokes)
        empty_owners = data.get("_pxmx_empty_cache_agents") if isinstance(data, dict) else None
        filtered_data = ({k: v for k, v in data.items() if k != "_pxmx_empty_cache_agents"}
                         if isinstance(data, dict) else data)
        out = await _filter_tenant(request, filtered_data, "hypervisor", ["ips"], tenant,
                                   spoke_of=lambda vm: hub.get_spoke_for_agent(
                                       vm.get("agent_id"), fallback_hypervisor=False)
                                   if vm.get("agent_id") else None)
        if empty_owners is not None:
            out = {**out, "_pxmx_empty_cache_agents": empty_owners}
        # Add every VM from hosts pinned to this tenant.
        pinned_stale = {}
        out = await _merge_pinned_agent_vms(hub, out, tid, visible_spokes,
                                            agent_id=agent_id, pinned_stale=pinned_stale)
        out = _filter_pxmx_inventory(hub, out, tid, visible_spokes)
        # Hidden-node VMs are removed first so their stale flags cannot badge the
        # list; hub-cache age/refresh failure is annotated last so it still shows.
        return hub.cache_annotate(_pxmx_visible_stale(_with_tpl(out), ("vms",), pinned_stale),
                                  job.ns, job.key)

    @app.post("/api/pxmx/shell")
    async def pxmx_create_shell(request: Request):
        """Interactive host shell (xterm terminal) on a Proxmox node — spawns a
        root PTY bash on the host via the agent. GATED: opt-in toggle
        (global_config['pxmx']['host_shell_enabled'], OFF by default) + Global
        Admin (any host) or Tenant Admin (own tenant's hypervisor only) + audit.
        Mints a session + ws_token; the browser connects to
        /ws/console-shell/{session_id}?token=."""
        # Must be logged in, and a Global or Tenant Admin.
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        hub = app.state.hub
        is_ga = _is_admin(sess)
        if not (is_ga or access.is_tenant_admin(sess)):
            raise HTTPException(status_code=403, detail="Global or Tenant Admin required for the host shell")
        # Read the JSON body; a bad body counts as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # The target agent and VM.
        agent_id = str((body or {}).get("agent_id") or "").strip()
        unique_id = str((body or {}).get("unique_id") or "").strip()
        # The agent's spoke, else the default hypervisor spoke (503 when none).
        pxmx_spoke = spoke_or_503((hub.get_spoke_for_agent(agent_id, fallback_hypervisor=False)
                                   if agent_id else None) or hub.get_hypervisor_spoke(),
                                  "Hypervisor")
        # A Tenant Admin may only open a shell on their own tenant's hypervisor.
        tenant_id = sess.get("tenant_id") or ""
        spoke_tenant = hub.state.get_spoke_tenant(pxmx_spoke) or ""
        if not is_ga and spoke_tenant and not same_tenant(spoke_tenant, tenant_id):
            raise HTTPException(status_code=403, detail="not your tenant's hypervisor")
        # Opt-in gate: the target hypervisor's tenant config must enable the shell
        # (Setup → Hypervisors → "Enable host terminal"). OFF by default.
        try:
            hv = await hub.simulations_store.get_hypervisors_config(spoke_tenant)
        except Exception:  # noqa: BLE001
            hv = {}
        if not (hv or {}).get("host_shell_enabled", False):
            raise HTTPException(status_code=403,
                                detail="Host terminal is disabled for this hypervisor — enable it in Setup → Hypervisors")
        # New session id, browser websocket token and relay token.
        session_id = str(uuid.uuid4())
        ws_token = secrets.token_urlsafe(32)
        relay_token = secrets.token_urlsafe(32)   # edge-proxy relay leg (Phase 2)
        # Register the session so the websocket route can find it.
        hub.register_shell_session(session_id, {
            "spoke_id": pxmx_spoke, "tenant_id": tenant_id,
            "agent_id": agent_id, "ws_token": ws_token, "relay_token": relay_token,
        })
        # Audit log: who opened a shell where.
        logger.info("AUDIT host-shell OPEN user=%s tenant=%s spoke=%s agent=%s session=%s",
                    sess.get("username") or sess.get("user_id"), tenant_id or "-",
                    pxmx_spoke, agent_id or "-", session_id)
        # Ask the agent (through its spoke) to start the shell; on failure drop the session.
        try:
            res = await hub.request_response(pxmx_spoke, "SHELL_START", {
                "session_id": session_id, "unique_id": unique_id,
                "agent_id": agent_id, "target_agent_id": hub._agent_relay_name(agent_id),
                "relay_token": relay_token,
            }, timeout=30.0)
        except Exception as e:
            hub.unregister_shell_session(session_id)
            logger.exception("pxmx_create_shell SHELL_START failed")
            raise HTTPException(status_code=502, detail=f"failed to start shell: {e}")
        # An ERROR reply also drops the session.
        data = res.get("payload", {}).get("data", res) if isinstance(res, dict) else res
        if isinstance(data, dict) and data.get("status") == "ERROR":
            hub.unregister_shell_session(session_id)
            raise HTTPException(status_code=502, detail=data.get("message", "agent refused SHELL_START"))
        # Return what the browser needs to connect.
        return {"session_id": session_id, "ws_token": ws_token,
                "ws_url": f"/ws/console-shell/{session_id}",
                # Phase 2 edge-proxy relay descriptor (shell reuses the VNC relay path).
                "relay": {"session_id": session_id, "relay_token": relay_token,
                          "spoke_id": pxmx_spoke, "agent_id": agent_id, "kind": "shell",
                          "tenant_id": hub.state.get_spoke_tenant(pxmx_spoke) or ""}}

    @app.post("/api/pxmx/console")
    async def pxmx_create_console(request: Request):
        """Hypervisors view VNC console — create a console session for a VM.

        Body: ``{unique_id, vmid, node, type}``. Mints a one-shot ``session_id``
        + ``ws_token`` and tells the pxmx spoke→agent to open a Proxmox
        vncwebsocket locally (agent-terminates-WSS) and relay frames over the
        existing WS legs. Authorized by _assert_vm_owned: admin any, else a
        write-user/tenant-admin who OWNS the VM (console is control-tier). The
        browser then connects to ``/ws/console/{session_id}?token=<ws_token>`` for the
        noVNC byte relay. Fire-and-forget VNC_START — the agent emits
        VNC_READY/VNC_ERROR up, which the browser WS picks up."""
        # Must be logged in.
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        # Read the JSON body; a bad body counts as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Split unique_id into cluster, node and vmid (all required).
        unique_id = str((body or {}).get("unique_id", "")).strip()
        parts = unique_id.split("/")
        if len(parts) < 3:
            raise HTTPException(status_code=400, detail="invalid unique_id (expect <cluster>/<node>/<vmid>)")
        cluster, node, vmid_s = parts[0], parts[1], parts[2]
        # The vmid must be a number.
        try:
            vmid = int(vmid_s)
        except ValueError:
            raise HTTPException(status_code=400, detail="invalid vmid in unique_id")
        # Admin → any VM; a write-user/tenant-admin → only a VM in their tenant.
        await _assert_vm_owned(request, unique_id=unique_id, vmid=vmid, node=node,
                               agent_id=str((body or {}).get("agent_id") or "").strip())
        hub = app.state.hub
        # Route to the spoke that actually relays the VM's host agent (hosts are
        # not clustered — a vncwebsocket must open on the VM's own host or it
        # fails → "agent refused VNC_START"). Mirrors the revoke/ack-change
        # routes: get_spoke_for_agent(agent_id) with target_agent_id in the
        # payload so a multi-agent spoke relays to the right agent. Falls back to
        # the global hypervisor spoke when agent_id is absent (single-host).
        agent_id = str((body or {}).get("agent_id") or "").strip()
        pxmx_spoke = spoke_or_503((hub.get_spoke_for_agent(agent_id, fallback_hypervisor=False)
                                   if agent_id else None) or hub.get_hypervisor_spoke(),
                                  "Hypervisor")
        # New session id and browser websocket token.
        session_id = str(uuid.uuid4())
        ws_token = secrets.token_urlsafe(32)
        # Edge-proxy relay token (Phase 2): scopes an edge proxy's /ws/console-relay
        # leg to THIS session (never the shared agent_secret). Passed to the spoke so
        # it can validate the proxy leg, and returned in the `relay` descriptor for
        # the proxy to dial the spoke directly (hub out of the console byte path).
        # Purely additive — the browser flow ignores `relay` and still works via the hub.
        relay_token = secrets.token_urlsafe(32)
        # Register the session so the websocket route can find it. The agent
        # is stored with the VM: a unique_id names no agent, and the write
        # lock, the viewer list and a takeover key on both (_vnc_lock_key).
        tenant_id = sess.get("tenant_id") or ""
        hub.register_vnc_session(session_id, {
            "spoke_id": pxmx_spoke,
            "agent_id": agent_id,
            "tenant_id": tenant_id,
            "ws_token": ws_token,
            "relay_token": relay_token,
            "vmid": vmid,
            "node": node,
            "unique_id": unique_id,
            "username": sess.get("username") or sess.get("user_id") or "",
        })
        # Write lock: first viewer of this VM (on its agent) becomes the
        # writer; everyone else opens read-only (their VNC_FRAME_DOWN input is
        # dropped by the relay below) until they force a takeover. QEMU still
        # multiplexes the SCREEN to every viewer regardless — only
        # mouse/keyboard input is gated.
        is_writer = hub.vnc_attach(unique_id, session_id, agent_id)
        try:
            # request_response (NOT send_to_spoke_command): the spoke→agent
            # opens the Proxmox vncwebsocket synchronously and returns the
            # Proxmox ticket, which doubles as the RFB VNC password noVNC must
            # present during the security handshake. We pass it to the browser
            # so noVNC authenticates with it; without it noVNC sends an empty
            # password and Proxmox drops the RFB session → "Security failure" /
            # blank console. 30s covers spoke→agent (25s) + the WSS open.
            vnc_res = await hub.request_response(pxmx_spoke, "VNC_START", {
                "session_id": session_id,
                "unique_id": unique_id,
                "vmid": vmid,
                "node": node,
                "type": str((body or {}).get("type", "qemu")),
                "target_agent_id": hub._agent_relay_name(agent_id),
                "relay_token": relay_token,   # spoke stores it to auth the proxy relay leg
            }, timeout=50.0)
        except Exception as e:
            hub.unregister_vnc_session(session_id)
            logger.exception("pxmx_create_console VNC_START failed")
            raise HTTPException(status_code=502, detail=f"failed to start console: {e}")
        # request_response returns the ENVELOPE ({header, payload:{type, data}});
        # status/ticket/message live in payload.data (spoke→agent may nest twice
        # in the relay topology). Peel payload.data layers until we reach the
        # status-bearing dict — reading the envelope's top-level .status was
        # always None, so the "agent refused VNC_START" branch fired no matter
        # what the agent actually returned. Mirrors aggregate_proxmox's unwrap.
        for _ in range(3):
            if isinstance(vnc_res, dict) and "status" not in vnc_res and "payload" in vnc_res:
                vnc_res = vnc_res.get("payload", {}).get("data", vnc_res)
            else:
                break
        # The Proxmox ticket (VNC password) from the reply.
        ticket = ""
        if isinstance(vnc_res, dict):
            # Anything but SUCCESS/OK drops the session and is reported as a 502.
            if vnc_res.get("status") not in ("SUCCESS", "OK"):
                hub.unregister_vnc_session(session_id)
                # "ACCEPTED" (no ticket) = the agent is on the OLD VNC code that
                # acked fire-and-forget and never returned the Proxmox ticket —
                # i.e. the agent hasn't self-updated to match the spoke/hub yet.
                if vnc_res.get("status") == "ACCEPTED":
                    detail = ("agent returned ACCEPTED (no ticket) — the pxmx agent "
                              "on the Proxmox host is still on the old VNC code; "
                              "wait for its self-update or restart lm-pxmx-agent")
                else:
                    detail = vnc_res.get("message") or vnc_res.get("error") or "agent refused VNC_START"
                raise HTTPException(status_code=502, detail=f"failed to start console: {detail}")
            ticket = str(vnc_res.get("ticket") or "")
        # Return what the browser needs to connect.
        return {"session_id": session_id, "ws_token": ws_token,
                "ticket": ticket, "expires_in": 60, "read_only": not is_writer,
                # Phase 2 edge-proxy relay descriptor. A co-located proxy snoops this
                # to relay console bytes straight to the spoke (browser↔proxy↔spoke↔
                # agent↔Proxmox), keeping the hub out of the byte path. Ignored by the
                # default WebUI (which relays through the hub).
                "relay": {"session_id": session_id, "relay_token": relay_token,
                          "spoke_id": pxmx_spoke, "agent_id": agent_id, "kind": "vnc",
                          "tenant_id": hub.state.get_spoke_tenant(pxmx_spoke) or "",
                          "ticket": ticket}}

    @app.get("/api/pxmx/console/viewers")
    async def pxmx_console_viewers(request: Request):
        """Multiuser presence: who is currently on a VM's VNC console.

        Query: ``?unique_id=<cluster>/<node>/<vmid>&agent_id=<agent>``. Each
        viewer holds their OWN VNC session (QEMU multiplexes the clients so they
        share one screen); this returns the connected roster so the console
        dock can show a live viewer count. Only the viewers of the VM on that
        agent are listed: a unique_id names no agent, so another tenant's VM
        can share it (``_vnc_lock_key``). Authorized exactly like opening the
        console — admin sees any VM, otherwise the caller must OWN the VM (same
        _assert_vm_owned gate, on the same agent), so a tenant cannot enumerate
        viewers on another tenant's VM."""
        # Must be logged in.
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        # Split unique_id into node and vmid (all parts required).
        unique_id = str(request.query_params.get("unique_id", "")).strip()
        parts = unique_id.split("/")
        if len(parts) < 3:
            raise HTTPException(status_code=400, detail="invalid unique_id")
        node = parts[1]
        # The vmid must be a number.
        try:
            vmid = int(parts[2])
        except ValueError:
            raise HTTPException(status_code=400, detail="invalid vmid in unique_id")
        # The agent the VM is on: checked for ownership and used for the list.
        agent_id = str(request.query_params.get("agent_id") or "").strip()
        # Same ownership check as opening the console.
        await _assert_vm_owned(request, unique_id=unique_id, vmid=vmid, node=node,
                               agent_id=agent_id)
        # Return the current viewers of this VM on this agent.
        hub = app.state.hub
        viewers = hub.vnc_viewers(unique_id, agent_id)
        return {"unique_id": unique_id, "count": len(viewers), "viewers": viewers}

    @app.post("/api/pxmx/console/{session_id}/takeover")
    async def pxmx_console_takeover(session_id: str, request: Request):
        """Forcibly become the write-lock holder for an already-open, read-only
        VNC console session, evicting whoever currently holds it. Same
        ownership gate as opening a console (control-tier, _assert_vm_owned) —
        a viewer who can open the console read-only is not automatically
        allowed to force a takeover from someone else. The VM and its agent
        are the ones stored in the session when it was opened; the request
        body is not read (the WebUI still sends ``{agent_id}``)."""
        # Must be logged in.
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Authentication required")
        # The session must still exist.
        hub = app.state.hub
        vsess = hub.get_vnc_session(session_id)
        if not vsess:
            raise HTTPException(status_code=404, detail="console session not found or expired")
        # Its VM's node and vmid, from the stored unique_id.
        unique_id = str(vsess.get("unique_id") or "")
        parts = unique_id.split("/")
        if len(parts) < 3:
            raise HTTPException(status_code=400, detail="console session has no valid unique_id")
        node = parts[1]
        # The vmid must be a number.
        try:
            vmid = int(parts[2])
        except ValueError:
            raise HTTPException(status_code=400, detail="invalid vmid in unique_id")
        # The agent stored with the session, not one the caller names: the
        # session is bound to the VM it was opened on, so ownership is checked
        # against that VM, and the lock taken is that VM's (_vnc_lock_key).
        agent_id = str(vsess.get("agent_id") or "")
        # Same ownership check as opening the console.
        await _assert_vm_owned(request, unique_id=unique_id, vmid=vmid, node=node,
                               agent_id=agent_id)
        # Take the write lock and tell the previous writer they are now read-only.
        previous_writer = hub.vnc_takeover(unique_id, session_id, agent_id)
        if previous_writer:
            await hub.notify_vnc_downgraded(previous_writer)
        return {"status": "ok", "session_id": session_id, "previous_writer": previous_writer}
