"""Shared VM snapshot service (hub side).

One place that knows how to snapshot a Proxmox VM and prune its old snapshots,
used by every module that needs it:

  * ``take_snapshot(hub, vm, prefix, keep)`` — snapshot one VM through the pxmx
    spoke (``PXMX_VM_ACTION snapshot``), then delete the oldest snapshots whose
    name starts with ``prefix`` so at most ``keep`` remain. Snapshots made by
    hand or by another prefix are never touched.
  * ``find_vm(hub, names, ips)`` — the VM a host runs in, matched by hostname
    and (optionally) IP against the hub's VM list.
  * Snapshot schedules — snapshot chosen VMs, or groups of VMs (Proxmox tag or
    pool), every N hours, keeping the last K. Stored in
    ``global_config["vm_snapshot_schedules"]`` and run by ``run_loop``.

OS Updates uses ``find_vm`` + ``take_snapshot`` for its pre-patch snapshots.
The VM list comes from the hub's warm cache (``pxmx_vms``), which the pxmx
cache feed keeps fresh for the all-tenants scope and for every tenant. Each
schedule belongs to one tenant and only ever sees that tenant's VMs
(``tenant_vms``, the same attribution as the Hypervisors page).
"""
from __future__ import annotations

# asyncio; logging; re validates prefixes; time for names and schedules; uuid for ids.
import asyncio
import logging
import re
import time
import uuid
from typing import Any, Dict, Iterable, List, Optional, Tuple

# Log to the hub's logger.
logger = logging.getLogger("Hub")

# Config key, loop tick, and spoke action timeouts.
SCHEDULES_KEY = "vm_snapshot_schedules"
_TICK_S = 300.0
_ACTION_TIMEOUT_S = 60.0
_DELETE_TIMEOUT_S = 130.0
# Stuck-delete recovery. A snapshot delete that did not remove the snapshot (a
# locked guest, a half-finished task) is recorded in global_config under
# _STUCK_KEY. Once an entry has been stuck for _STUCK_AFTER_S — 30 minutes, the
# window the fleet verified — the sweep unlocks the guest and force-deletes the
# snapshot on its node (pve_cmd_builder.unlock_and_force_delete_cmd). Entries
# are dropped when the snapshot is gone (deleted by hand, or a later delete
# stuck), or after _STUCK_MAX_ATTEMPTS failed recoveries.
_STUCK_KEY = "stuck_snapshot_deletions"
_STUCK_AFTER_S = 1800.0
_STUCK_MAX_ATTEMPTS = 5
# Proxmox snapshot names: a letter, then letters/digits/_/-, at most 40 chars.
# The timestamp suffix is 14 chars, so a prefix may be up to 26.
_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,25}$")
# Schedule ids currently running.
_running: set = set()


# ── VM lookup ─────────────────────────────────────────────────────────────────
def all_vms(hub, scope: str = "_all_") -> List[Dict[str, Any]]:
    """Every VM/container in one warm-cache scope (default: all tenants),
    templates excluded."""
    # Cached VM list for this scope, if the hub has a warm cache.
    data = hub.warm_get("pxmx_vms", f"{scope}|agent=") if hasattr(hub, "warm_get") else None
    # Unwrap a data envelope.
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]
    # The vms list (or the data itself if it is a list).
    vms = data.get("vms") if isinstance(data, dict) else data
    # Real VMs only: dicts with a vmid that are not templates.
    return [vm for vm in (vms or []) if isinstance(vm, dict) and vm.get("vmid") is not None
            and not vm.get("template")]


async def tenant_vms(hub, tenant: str) -> List[Dict[str, Any]]:
    """The VMs a tenant sees on its Hypervisors page: its spokes / Proxmox tag
    (the tenant's warm-cache entry), narrowed to its subnets when the
    hypervisor subnet filter is on, plus every VM on a host pinned to it."""
    # No tenant: every VM.
    if not tenant:
        return all_vms(hub)
    # Lazy import of access helpers; this tenant's cached VMs.
    import access
    vms = all_vms(hub, tenant)
    # A VM on a tenant-dedicated spoke is that tenant's (never subnet/tag
    # attributed); the rest go through the hypervisor filter.
    owned, rest = [], []
    # Split each VM into owned (dedicated spoke) or rest (shared spoke).
    for vm in vms:
        # Resolve the VM's spoke and that spoke's owner.
        aid = vm.get("agent_id")
        sid = hub.get_spoke_for_agent(aid, fallback_hypervisor=False) \
            if aid and hasattr(hub, "get_spoke_for_agent") else None
        owner = access.spoke_owner_tenant(hub, sid)
        # Shared spoke: keep unless masked for this tenant.
        if not owner:
            if not access._shared_spoke_masked(hub, sid, tenant):
                rest.append(vm)
        # Dedicated spoke owned by this tenant.
        elif access.tenant_in(owner, tenant):
            owned.append(vm)
    # Subnet filter on: narrow the shared VMs to the tenant's prefixes.
    if access.filter_enabled(hub, "hypervisor"):
        raw = await access.resolve_prefixes_for_tenant(hub, tenant)
        if raw:
            # Own-VRF prefixes can't match a shared host's VMs; tags/templates still can.
            rest = access.filter_hypervisor_vms(
                rest, access.shared_slice_prefixes(hub, tenant, raw, "hypervisor"),
                template_pools=access._template_pools(hub),
                tenant_tags=access._tenant_tag_set(hub, tenant), empty_keeps_all=False)
    # Keep only VMs that survived, in original order.
    keep = {id(vm) for vm in owned + rest}
    vms = [vm for vm in vms if id(vm) in keep]
    # Hosts whose agent is pinned to this tenant, compared as the access
    # checks compare ids (a blank pin matches nothing).
    pinned_hosts = set()
    for apk, cfg in (hub.state.system_state.get("agent_config") or {}).items():
        pin = ((cfg or {}).get("client_simulation") or {}).get("tenant_id")
        if access.tenant_among(pin, [tenant]):
            pinned_hosts.add(str((hub.agent_info.get(apk) or {}).get("hostname") or ""))
    # Add VMs on pinned hosts that are not already listed.
    pinned_hosts.discard("")
    if pinned_hosts:
        have = {vm.get("unique_id") for vm in vms}
        vms = vms + [vm for vm in all_vms(hub) if vm.get("node") in pinned_hosts
                     and vm.get("unique_id") not in have]
    return vms


def _short(name: Any) -> str:
    """Return name as a lowercase short hostname (text before the first dot)."""
    # First label, trimmed and lowercased.
    return str(name or "").split(".")[0].strip().lower()


def find_vm(hub, names: Iterable[str], ips: Iterable[str] = (),
            vms: Optional[List[Dict[str, Any]]] = None) -> Tuple[Optional[Dict[str, Any]], str]:
    """``(vm, "")`` for the one VM a host runs in, else ``(None, reason)``.
    A VM matches when its name equals one of the host's short names; when
    several do, the one that also has one of ``ips`` wins. An IP alone is never
    enough (a NATed spoke reports its gateway's address), and two equally good
    candidates are never guessed between."""
    # Normalise names and IPs; default to all VMs.
    names = {_short(n) for n in names} - {""}
    ips = {str(i) for i in ips if i}
    vms = all_vms(hub) if vms is None else vms
    # Match by short name.
    by_name = [vm for vm in vms if _short(vm.get("name")) in names]
    # Several matches: prefer those with a matching IP.
    if len(by_name) > 1 and ips:
        by_ip = [vm for vm in by_name if ips & set(vm.get("ips") or [])]
        by_name = by_ip or by_name
    # Exactly one: found.
    if len(by_name) == 1:
        return by_name[0], ""
    # Still ambiguous: list a few.
    if by_name:
        return None, "several VMs match: " + ", ".join(
            f"{vm.get('name')} ({vm.get('vmid')}@{vm.get('node')})" for vm in by_name[:4])
    # No match.
    return None, "no VM with this hostname"


def vm_ref(vm: Dict[str, Any]) -> Dict[str, Any]:
    """The fields needed to act on a VM later (stored on nodes/schedules)."""
    # The identifying fields only.
    return {k: vm.get(k) for k in ("unique_id", "name", "vmid", "node", "type", "cluster",
                                   "agent_id")}


# ── snapshot + prune ──────────────────────────────────────────────────────────
def snapshot_name(prefix: str, now: Optional[float] = None) -> str:
    """Return the snapshot name: prefix plus a UTC timestamp (YYYYmmddHHMMSS)."""
    # Prefix plus UTC time.
    return prefix + time.strftime("%Y%m%d%H%M%S", time.gmtime(now or time.time()))


def _route(hub, vm: Dict[str, Any]) -> Tuple[Optional[str], str]:
    """``(spoke_id, agent_id)`` for the agent on the VM's own node, so ``qm``
    runs where the VM lives. Next, the agent that reported the VM: it is in the
    VM's cluster and the spoke snapshots through the cluster API. Last, any
    hypervisor spoke (it then picks an agent in the VM's cluster)."""
    # Agent on the VM's own node first.
    node = _short(vm.get("node"))
    for info in (getattr(hub, "agent_info", None) or {}).values():
        if isinstance(info, dict) and info.get("spoke_id") and node and node in (
                _short(info.get("hostname")), _short(info.get("agent_id"))):
            return info["spoke_id"], str(info.get("agent_id") or "")
    # Then the agent that reported the VM.
    reporter = str(vm.get("agent_id") or "")
    if reporter and hasattr(hub, "get_spoke_for_agent"):
        spoke = hub.get_spoke_for_agent(reporter, fallback_hypervisor=False)
        if spoke:
            return spoke, reporter
    # Finally any hypervisor spoke.
    return hub.get_hypervisor_spoke(), ""


def _unwrap(resp: Any) -> Dict[str, Any]:
    """Return the data dict from a spoke reply, unwrapping payload/data envelopes; {} if not a dict."""
    # Try payload.data, then data, then the reply itself.
    if isinstance(resp, dict):
        inner = resp.get("payload")
        if isinstance(inner, dict) and "data" in inner:
            return inner["data"] or {}
        if isinstance(resp.get("data"), dict):
            return resp["data"]
        return resp
    # Not a dict.
    return {}


async def _vm_action(hub, vm: Dict[str, Any], action: str, name: str = "",
                     timeout: float = _ACTION_TIMEOUT_S) -> Dict[str, Any]:
    """Send a PXMX_VM_ACTION for vm through its routed spoke and return the reply data."""
    # Pick the spoke and agent; none means an error.
    spoke, agent = _route(hub, vm)
    if not spoke:
        return {"status": "ERROR", "message": "no Proxmox spoke connected"}
    # Action payload, with the agent when known.
    payload = {"unique_id": vm.get("unique_id", ""), "vmid": vm.get("vmid"),
               "node": vm.get("node", ""), "type": vm.get("type") or "qemu",
               "action": action, "snapshot_name": name or None}
    if agent:
        payload["agent_id"] = agent
    # Send it; an exception becomes an error reply.
    try:
        d = _unwrap(await hub.request_response(spoke, "PXMX_VM_ACTION", payload, timeout=timeout))
    except Exception as exc:  # noqa: BLE001 — reported to the caller
        d = {"status": "ERROR", "message": str(exc)}
    # Guard against a malformed reply.
    if not isinstance(d, dict):
        d = {"status": "ERROR", "message": "malformed response"}
    # No agent for this node: say which host.
    msg = str(d.get("message") or "")
    if not agent and d.get("status") != "SUCCESS" and (
            "No agents connected" in msg or "not connected" in msg):
        # No connected agent is on, or reported, this VM's Proxmox node: that
        # host's agent is offline. Say which host.
        d = {**d, "message": f"no LM agent connected for Proxmox node "
                             f"'{vm.get('node')}' ({msg})"}
    # The reply.
    return d


def _stuck_store(hub) -> Dict[str, Dict[str, Any]]:
    """Return the stuck-delete map in global_config, creating it if missing."""
    # global_config, then the stuck-delete map.
    gc = hub.state.system_state.setdefault("global_config", {})
    return gc.setdefault(_STUCK_KEY, {})


def _note_stuck_delete(hub, vm: Dict[str, Any], name: str) -> None:
    """Record a snapshot delete that did not stick, so the sweep can recover it
    once it has been stuck for _STUCK_AFTER_S. The 30-minute clock starts at the
    FIRST sighting and is never reset by later prune attempts."""
    try:
        store = _stuck_store(hub)
    except Exception:  # noqa: BLE001 — a state problem must not break pruning
        return
    key = f"{vm.get('unique_id') or vm.get('vmid')}|{name}"
    entry = store.get(key) or {}
    if not entry.get("first_at"):
        entry["first_at"] = time.time()
    entry["attempts"] = int(entry.get("attempts") or 0)
    # The VM ref carries everything the sweep needs to act later (node, type,
    # cluster, agent_id); refresh it so a moved VM is recovered where it lives.
    entry.update(name=name, vmid=vm.get("vmid"), vm=vm_ref(vm))
    store[key] = entry
    try:
        hub.state._mark_dirty()
    except Exception:  # noqa: BLE001 — best-effort persistence mark
        pass


async def take_snapshot(hub, vm: Dict[str, Any], prefix: str, keep: int = 0,
                        actor: str = "") -> Dict[str, Any]:
    """Snapshot ``vm`` as ``<prefix><UTC timestamp>``, then prune the oldest
    ``<prefix>*`` snapshots beyond ``keep`` (0 = keep all). Returns
    ``{status, snapshot, pruned, message}``; a failed prune is reported in
    ``message`` but does not fail the snapshot."""
    # Reject invalid prefixes.
    if not _PREFIX_RE.match(prefix):
        return {"status": "ERROR", "message": f"bad snapshot prefix {prefix!r}"}
    # Label for logs and the new snapshot name.
    label = f"{vm.get('name')} ({vm.get('vmid')}@{vm.get('node')})"
    name = snapshot_name(prefix)
    # Take the snapshot; on failure return the error. Not logged here: each
    # caller logs the failure once, with this message and what it did about it.
    d = await _vm_action(hub, vm, "snapshot", name)
    if d.get("status") != "SUCCESS":
        return {"status": "ERROR", "message": d.get("message") or "snapshot failed"}
    # Success.
    logger.info("[vm-snapshot] %s: took %s by %s", label, name, actor or "?")
    res = {"status": "SUCCESS", "snapshot": name, "pruned": [], "message": ""}
    # keep 0: no pruning.
    if keep <= 0:
        return res
    # List snapshots; if that fails, report it and stop.
    listing = await _vm_action(hub, vm, "list_snapshots")
    if listing.get("status") != "SUCCESS":
        res["message"] = f"old snapshots not pruned: {listing.get('message', '')}"
        return res
    # Our snapshots, oldest first.
    ours = [s["name"] for s in listing.get("snapshots") or []
            if str(s.get("name", "")).startswith(prefix)]
    # Delete the oldest beyond keep; failures are noted in message and recorded
    # for the recovery sweep. A delete can report SUCCESS yet leave the snapshot
    # behind (a locked guest, a half-finished task): the spoke re-lists after
    # deleting and reports `deleted`. Spokes older than this field omit it —
    # treat success as deleted, so an undeployed agent changes nothing.
    for old in ours[:max(0, len(ours) - keep)]:
        r = await _vm_action(hub, vm, "delete_snapshot", old, timeout=_DELETE_TIMEOUT_S)
        if r.get("status") == "SUCCESS" and r.get("deleted", True):
            res["pruned"].append(old)
        else:
            why = r.get("message") or (
                "snapshot still present after delete"
                if r.get("status") == "SUCCESS" else "delete failed")
            res["message"] = f"could not delete {old}: {why}"
            _note_stuck_delete(hub, vm, old)
    # Log what was pruned.
    if res["pruned"]:
        logger.info("[vm-snapshot] %s: pruned %s", label, ", ".join(res["pruned"]))
    return res


async def recover_stuck_deletions(hub) -> int:
    """Recover snapshot deletes that did not stick; returns how many were
    recovered. Called from the schedule loop every _TICK_S:

      * the snapshot is gone (deleted by hand, or a later delete stuck) — drop
        the entry;
      * stuck for less than _STUCK_AFTER_S (30 minutes) — leave it alone and
        give the normal delete its window;
      * stuck for 30 minutes or more — one recovery: unlock the guest and force
        the delete on its node;
      * recovery keeps failing — drop the entry after _STUCK_MAX_ATTEMPTS so a
        permanently broken guest cannot be retried forever.

    Never raises: one bad entry must not stop the sweep."""
    # No state, nothing to sweep.
    try:
        store = _stuck_store(hub)
    except Exception:  # noqa: BLE001
        return 0
    recovered = 0
    now = time.time()
    for key in list(store):
        entry = store.get(key) or {}
        vm = entry.get("vm") or {}
        name = str(entry.get("name") or "")
        # Malformed entry: drop rather than choke on it every tick.
        if not vm or not name:
            store.pop(key, None)
            continue
        try:
            # Already gone? Drop. A failed listing is not proof either way —
            # fall through to the time check and let recovery decide.
            listing = await _vm_action(hub, vm, "list_snapshots")
            if listing.get("status") == "SUCCESS":
                names = {str(s.get("name")) for s in listing.get("snapshots") or []}
                if name not in names:
                    store.pop(key, None)
                    hub.state._mark_dirty()
                    continue
            # Not stuck long enough yet.
            if now - float(entry.get("first_at") or now) < _STUCK_AFTER_S:
                continue
            attempts = int(entry.get("attempts") or 0)
            # Too many failed recoveries: give up, loudly.
            if attempts >= _STUCK_MAX_ATTEMPTS:
                logger.error("[vm-snapshot] %s (%s): giving up on stuck delete of %s "
                             "after %d recovery attempts", vm.get("name"), vm.get("vmid"),
                             name, attempts)
                store.pop(key, None)
                hub.state._mark_dirty()
                continue
            # The recovery: unlock the guest, force the delete, verify it is gone.
            r = await _vm_action(hub, vm, "recover_snapshot", name,
                                 timeout=_DELETE_TIMEOUT_S)
            entry["attempts"] = attempts + 1
            if r.get("status") == "SUCCESS" and r.get("deleted", True):
                logger.info("[vm-snapshot] %s (%s): recovered stuck delete of %s "
                            "(unlock + force)", vm.get("name"), vm.get("vmid"), name)
                store.pop(key, None)
                recovered += 1
            else:
                logger.warning("[vm-snapshot] %s (%s): recovery of stuck delete %s "
                               "failed (attempt %d/%d): %s", vm.get("name"),
                               vm.get("vmid"), name, entry["attempts"],
                               _STUCK_MAX_ATTEMPTS, r.get("message", ""))
            hub.state._mark_dirty()
        except Exception as exc:  # noqa: BLE001 — keep sweeping the rest
            logger.warning("[vm-snapshot] stuck-delete sweep error for %s: %s", key, exc)
    return recovered


# ── schedules ─────────────────────────────────────────────────────────────────
def _store(hub) -> Dict[str, Dict[str, Any]]:
    """Return the schedules dict in global_config, creating it if missing."""
    # global_config, then the schedules dict.
    gc = hub.state.system_state.setdefault("global_config", {})
    return gc.setdefault(SCHEDULES_KEY, {})


def _schedule_of(sched: Dict[str, Any], tenant: str) -> bool:
    """Whether ``tenant`` may see and change schedule ``sched``: it is the
    tenant's own, compared as access.same_tenant compares (so one saved under
    "acme" is ACME's too), or it has no tenant (made before schedules had one)."""
    # Lazy import, as tenant_vms does.
    import access
    owner = sched.get("tenant", "")
    return not owner or access.same_tenant(owner, tenant)


def list_schedules(hub, tenant: Optional[str] = None) -> List[Dict[str, Any]]:
    """All schedules, or one tenant's. A schedule made before schedules had a
    tenant (``tenant`` "") covers all VMs and is listed for every tenant until
    it is edited, which moves it to the tenant it was edited from."""
    # Read the stored schedules; no state gives {}.
    try:
        store = hub.state.system_state.get("global_config", {}).get(SCHEDULES_KEY) or {}
    except Exception:  # noqa: BLE001 — hub without state (tests)
        store = {}
    # This tenant's (or untenanted) schedules, sorted by name.
    out = [s for s in store.values() if tenant is None or _schedule_of(s, tenant)]
    return sorted(out, key=lambda s: s.get("name", "").lower())


def _clean_list(value: Any) -> List[str]:
    """Return the non-empty strings of list value, de-duplicated and sorted; ValueError if not a list."""
    # Must be a list.
    if not isinstance(value, list):
        raise ValueError("vms, tags and pools must be lists")
    # Trimmed, non-empty, unique, sorted.
    return sorted({str(v).strip() for v in value if str(v).strip()})


def save_schedule(hub, body: Dict[str, Any], sid: str = "", tenant: str = "") -> Dict[str, Any]:
    """Create (no ``sid``) or replace a schedule of ``tenant``. ValueError on
    bad input; KeyError for an unknown ``sid`` or one of another tenant.

    ``{name, enabled, vms: [unique_id], tags: [...], pools: [...],
    every_hours, keep}`` — a VM is included if it is listed, or carries one of
    the tags, or is in one of the pools."""
    # Existing sid must exist and belong to this tenant.
    store = _store(hub)
    if sid and (sid not in store or not _schedule_of(store[sid], tenant)):
        raise KeyError(sid)
    # Name is required.
    name = str(body.get("name") or "").strip()
    if not name:
        raise ValueError("name is required")
    # Interval and keep must be numbers, within range.
    try:
        every = float(body.get("every_hours"))
        keep = int(body.get("keep"))
    except (TypeError, ValueError):
        raise ValueError("every_hours and keep must be numbers") from None
    if not 1 <= every <= 8760:
        raise ValueError("every_hours must be between 1 and 8760")
    if not 1 <= keep <= 100:
        raise ValueError("keep must be between 1 and 100")
    # Targets: VMs, tags, and pools; at least one is required.
    targets = {k: _clean_list(body.get(k) or []) for k in ("vms", "tags", "pools")}
    if not any(targets.values()):
        raise ValueError("pick at least one VM, tag or pool")
    # Keep the prefix and last-run info from the existing schedule.
    old = store.get(sid, {})
    sid = sid or uuid.uuid4().hex[:6]
    # Store the schedule and mark state dirty. An edit keeps the owner's
    # stored spelling; only an untenanted schedule moves to the editing tenant.
    store[sid] = {"id": sid, "tenant": old.get("tenant") or tenant, "name": name,
                  "enabled": bool(body.get("enabled", True)),
                  **targets, "every_hours": every, "keep": keep,
                  "prefix": old.get("prefix") or f"lms-{sid}-",
                  "last_run": old.get("last_run", 0.0), "last_result": old.get("last_result")}
    hub.state._mark_dirty()
    return store[sid]


def delete_schedule(hub, sid: str) -> None:
    """Delete schedule sid; KeyError if unknown."""
    # Remove it, or fail if missing.
    if _store(hub).pop(sid, None) is None:
        raise KeyError(sid)
    # Persist.
    hub.state._mark_dirty()


def schedule_vms(sched: Dict[str, Any], vms: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return the VMs in vms that schedule sched covers (listed id, tag, or pool)."""
    # Wanted VM ids, tags, and pools.
    want_vms, tags, pools = set(sched.get("vms") or []), set(sched.get("tags") or []), \
        set(sched.get("pools") or [])
    # VMs matching any of them.
    return [vm for vm in vms if vm.get("unique_id") in want_vms
            or tags & set(vm.get("tags") or []) or (vm.get("pool") and vm.get("pool") in pools)]


def _not_started(sid: str, message: str) -> Dict[str, Any]:
    """Log a run that could not begin, and return its error result."""
    # The only place this is logged, so the periodic loop and a Run-now (whose
    # background task nobody reads) each leave exactly one line.
    logger.warning("[vm-snapshot] schedule %s: %s", sid, message)
    return {"status": "ERROR", "message": message}


async def run_schedule(hub, sid: str, actor: str = "schedule") -> Dict[str, Any]:
    """Snapshot every VM of one schedule now (one at a time)."""
    # Unknown schedule fails; a running one is refused.
    sched = _store(hub).get(sid)
    if sched is None:
        raise KeyError(sid)
    if sid in _running:
        return _not_started(sid, "this schedule is already running")
    # The tenant's VMs; none loaded yet is an error.
    known = await tenant_vms(hub, sched.get("tenant", ""))
    if not known:
        return _not_started(sid, "the VM list hasn't loaded yet")
    # VMs this schedule covers.
    vms = schedule_vms(sched, known)
    # Mark running for the duration.
    _running.add(sid)
    try:
        # Snapshot each VM in turn.
        results = []
        for vm in vms:
            r = await take_snapshot(hub, vm, sched["prefix"], sched["keep"], actor)
            results.append({"vm": vm.get("name"), "vmid": vm.get("vmid"), **r})
    # Always clear the running mark.
    finally:
        _running.discard(sid)
    # Failures and up to 10 error lines.
    failed = [r for r in results if r["status"] != "SUCCESS"]
    errors = [f"{r['vm']}: {r['message']}" for r in failed][:10]
    # No matching VMs is an error.
    if not vms:
        errors = ["no VMs match this schedule"]
    # Summary, saved on the schedule.
    summary = {"at": time.time(), "ok": len(results) - len(failed), "failed": len(failed),
               "errors": errors}
    sched.update(last_run=summary["at"], last_result=summary)
    hub.state._mark_dirty()
    # The one log line for a failed run, with each VM's reason: take_snapshot does
    # not log them, and this covers both the periodic loop and a Run-now.
    if errors:
        logger.error("[vm-snapshot] schedule %s: %s", sid, "; ".join(errors))
    # Overall status, summary, and per-VM results.
    return {"status": "SUCCESS" if not errors else "ERROR", **summary, "results": results}


def due_schedules(hub, now: float) -> List[str]:
    """Return ids of enabled, not-running schedules whose interval has elapsed by now."""
    # Enabled, not running, and past the interval.
    return [s["id"] for s in list_schedules(hub)
            if s.get("enabled") and s["id"] not in _running
            and now - float(s.get("last_run") or 0) >= s["every_hours"] * 3600]


def is_running(sid: str) -> bool:
    """Return True if schedule sid is running right now."""
    # Look it up in the running set.
    return sid in _running


async def run_loop(hub) -> None:
    """Every few minutes, run the schedules that are due. Never raises."""
    # Shared loop runner.
    from sync_loop import run_sync_loop  # sibling leaf

    async def _tick():
        """Run each due schedule once, then sweep stuck snapshot deletes."""
        # run_schedule logs its own failures, whether the run finished or never started.
        for sid in due_schedules(hub, time.time()):
            await run_schedule(hub, sid)
        # Stuck deletes are recovered here (30-minute window, unlock + force);
        # recover_stuck_deletions never raises and logs its own outcomes.
        await recover_stuck_deletions(hub)

    # Start after 2 minutes, then tick on the interval.
    await run_sync_loop(stagger=120, body=_tick, delay=lambda: _TICK_S,
                        error_label="vm snapshot schedule loop failed")
