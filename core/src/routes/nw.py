"""Network-devices routes + multi-instance product CRUD (_instance_crud)."""
import asyncio
import copy
import hashlib
import ipaddress
import json
import time

import cred_vault
import instance_vault
import nw_exclusions
import nw_ownership
import nw_seen_hosts
from hub_spoke_registry import CONFIG_FAILED, CONFIG_PENDING, spoke_config_state
from api import (
    HTTPException, Request, _hub_msg, _unwrap_spoke, access, get_spoke_or_503,
    logger, uuid,
)
from nw_topology import build_topology, netbox_lldp_links
from nw_discovery_sync import nw_short_name
from routes import directory_ad
from routes.role_pool import PRODUCT_ROLE, ensure_role_loaded, maybe_unload_orphaned_role
from warm_cache import CacheJob, CacheSkipped


# ── cache-first (stale-while-revalidate) read path ───────────────────────────
# The Network Devices read routes serve the local nw cache FIRST (the JSON-
# persisted store warmed continuously by spoke poll telemetry — apply_nw_auto_
# poll) instead of blocking every page load on live SSH. A cached hit returns
# immediately; if the data is older than _NW_SERVE_MAX_AGE_S and a spoke is
# connected, a single background revalidate is kicked off (deduped) so the NEXT
# load is fresh — the spoke's own poll cadence is the primary revalidator. Only
# a cold miss (or an explicit ?refresh=1) falls through to a blocking live
# fetch. This trades a bounded staleness window for an instant, poll-free UI.
# Five minutes (the caching contract's floor): the spoke's own poll refreshes a
# device far more often than a page needs, and a minute made every viewed device
# re-send NW_GET_DEVICE_INFO each minute (nw#294: ~684 calls/h).
_NW_SERVE_MAX_AGE_S = 300.0

# The map's NetBox inventory (whole fleet, unfiltered) lives in the hub cache:
# the full device list takes 5-40 s, and every map load used to wait on it.
# Each reader's tenant filter still runs on every build.
_NW_TOPO_NB_NS = "nw_topo_netbox"
_NW_TOPO_NB_CMDS = {"devices": "NETBOX_GET_DEVICES", "cables": "NETBOX_GET_CABLES"}
# Owner-set: the environment changes little, so NetBox is asked for these
# lists at most once an hour (failed attempts included).
_NW_TOPO_NB_FLOOR_S = 3600.0

# Each tenant's map is pre-built in the hub cache (namespace below, one entry
# per tenant, keyed by the tenant id) and kept warm by the cache refresher, so
# the Topology tab opens without building anything. See nw_topology_feed.
_NW_TOPO_NS = "nw_topology"
# The "infer off" view has its own namespace rather than a key suffix: tenant
# ids are free text, so a "<tid>|noinfer" key could equal another tenant's id.
# warm_drop matches namespaces by prefix, so dropping _NW_TOPO_NS drops both.
_NW_TOPO_OFF_NS = "nw_topology_off"
# Owner-set: a map is rebuilt in the background at most hourly. Refresh from
# devices, a manual edit and any access change (the digest) still rebuild it
# at once.
_NW_TOPO_REFRESH_S = 3600.0
# nw device fields that change what the map draws (never credentials).
_NW_TOPO_DEV_FIELDS = ("id", "tenant_id", "spoke_id", "name", "hostname", "address",
                       "ip", "mgmt_ip", "mac", "base_mac", "object_type", "model",
                       "site", "role", "serial", "chassis", "primary_ip", "manual",
                       "remote_chassis", "remote_name", "remote_mgmt_ip", "remote_port")


async def _observe_scan_password(*args, **kwargs):
    """Surface unavailable vault evidence explicitly after a completed NW scan."""
    import credential_rotation
    try:
        await credential_rotation.observe_scan(*args, **kwargs)
    except credential_rotation.ScanEvidenceUnavailable:
        return ("Current-password evidence is unavailable and was recorded as Unknown. "
                "Check the selected vault password and retry.")
    except Exception:
        logger.error("NW scan current-password evidence could not be persisted")
        raise


def _nb_rows(resp, key):
    """The ``key`` list from a NetBox reply, or None when the call failed
    (an exception or an error reply, as opposed to an empty list)."""
    if isinstance(resp, BaseException):
        return None
    data = access.unwrap_spoke(resp)
    rows = data.get(key) if isinstance(data, dict) else None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else None


def _nw_netbox_job(hub, key):
    """Hub-cache job for one whole-fleet NetBox list the map uses
    (``devices`` or ``cables``). Its fetch raises when the call fails, so an
    error is never cached; a hard floor keeps NetBox to one list call per
    hour (fleet rule 4.8)."""
    cmd = _NW_TOPO_NB_CMDS[key]

    async def fetch():
        """Fetch the list from the NetBox (ipam) spoke connected now."""
        # Owner ruling: the hub has one NetBox spoke. A tenant given its own
        # NetBox loses the shared one, so there is no second spoke to pick.
        netbox = hub.get_spoke_by_type("ipam")
        if not netbox:
            # Not a NetBox call (say, right after a hub restart, before the
            # spoke reconnects), so it must not start the hourly floor.
            raise CacheSkipped("no NetBox spoke connected")
        # Not yet sent its config (just reconnected), or its push failed: it
        # would ask its default server, fail, and start the hourly floor with
        # NetBox never asked. Skip until a push lands (the failed push is
        # logged by push_config_to_spoke); the next tick then fetches.
        state = spoke_config_state(hub, netbox)
        if state == CONFIG_PENDING:
            raise CacheSkipped("NetBox spoke not yet sent its config")
        if state == CONFIG_FAILED:
            raise CacheSkipped("NetBox spoke's config push failed")
        rows = _nb_rows(await hub.request_response(netbox, cmd, {}, timeout=60.0), key)
        if rows is None:
            raise RuntimeError(f"{cmd} failed")
        return rows

    return CacheJob(_NW_TOPO_NB_NS, key, fetch, None, lane=_NW_TOPO_NB_NS,
                    refresh_s=_NW_TOPO_NB_FLOOR_S, min_interval_s=_NW_TOPO_NB_FLOOR_S)


async def _nw_netbox_inventory(hub, fresh=False, used=None):
    """(devices, cables) from NetBox for the map, served from the hub cache.

    The full device list takes 5-40 s, and every map load used to wait on it.
    The cache refreshes it in the background; only the first read after a
    cold start waits. A list that can't be had (no NetBox spoke, a failed
    call inside the floor) comes back empty: the map then shows no NetBox
    gear, never an error. The rows are shared, so callers must copy them.

    ``fresh`` (the background pre-build only) waits for a list refresh that
    is due or running, so an hourly map is not built from the hour-old list
    the same tick is replacing, which would keep it for another hour.

    ``used`` (a dict, optional) gets each list's fetch time as it is read,
    0 for a list that could not be had or was invalidated."""
    read = hub.cache_read_fresh if fresh else hub.cache_read

    async def one(key):
        """One cached list, or [] when it can't be had."""
        job = _nw_netbox_job(hub, key)
        try:
            rows = await read(job.ns, job.key, job.fetch, lane=job.lane,
                              min_interval_s=job.min_interval_s, refresh_s=job.refresh_s)
        except Exception as e:  # noqa: BLE001 - incl. CacheFloorError: degrade, never 500
            logger.info("nw_topology: NetBox %s unavailable (%s)", key, e)
            rows = None
        # Stamped with no await after the read, so it is the copy just read.
        if used is not None:
            used[key] = (hub.warm_fetched_at(job.ns, job.key) or 0) if rows is not None else 0
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []

    devices, cables = await asyncio.gather(one("devices"), one("cables"))
    return devices, cables


def _nw_topo_visible(tid, acting, hide_shared):
    """Whether a device of tenant ``tid`` is on the map of a reader acting as
    tenant ``acting``: the tenant's own devices and shared ones (unless the
    tenant has its own nw spoke), plus unassigned devices in the ADMIN
    (``default``) scope. The route and the pre-built map both use this."""
    if hide_shared and access.tenant_is_shared(tid):
        return False
    if acting == "default" and not str(tid or "").strip():
        return True
    return access.tenant_among(tid, [acting]) or access.tenant_is_shared(tid)


def _nw_topology_cfg(hub, tid):
    """Operator-declared devices + links for one tenant.

    These are the whole point of the feature: a lot of lab gear (unmanaged
    switches, media converters, PDUs, older APs) speaks no LLDP and would
    otherwise be invisible on the map."""
    # This tenant's saved topology config.
    gc = hub.state.system_state.get("global_config", {}) or {}
    cur = (((gc.get("nw_tenant_cfg") or {}).get(tid) or {}).get("topology") or {})
    # Only dict entries are kept.
    return {
        "devices": [d for d in (cur.get("devices") or []) if isinstance(d, dict)],
        "links": [l for l in (cur.get("links") or []) if isinstance(l, dict)],
    }


def _nw_cached_rows(hub, device_id, endpoint):
    """Rows from the warm per-device cache, or [] on a cold miss."""
    # The cached envelope's data rows, if it is a list.
    env = hub.nw_cache_get_device(device_id, endpoint)
    rows = env.get("data") if isinstance(env, dict) else None
    return rows if isinstance(rows, list) else []


async def _nw_topology_assemble(hub, fleet, infer, tenant_id, scoped, filter_netbox,
                                fresh_netbox=False, nb_used=None):
    """Build the map for ``fleet`` from the warm caches. The live route and
    the pre-built map share it; only the tenant filters differ:
    ``scoped(dev, endpoint, rows)`` narrows one device's LLDP/MAC rows and
    ``filter_netbox(rows)`` narrows the NetBox device list.
    ``fresh_netbox`` and ``nb_used`` are passed to ``_nw_netbox_inventory``
    as ``fresh`` and ``used``."""
    # Each device's cached (and tenant-filtered) LLDP and MAC rows.
    lldp_by_device, macs_by_device = {}, {}
    for dev in fleet:
        did = dev["id"]
        lldp_by_device[did] = await scoped(dev, "lldp", _nw_cached_rows(hub, did, "lldp"))
        if infer:
            macs_by_device[did] = await scoped(dev, "macs", _nw_cached_rows(hub, did, "macs"))

    # NetBox inventory: gear the nw fleet never logs into (PDUs, patch
    # panels, APs) still belongs on the map. Cables carry no IP of their own
    # and are resolved purely by device NAME against nodes already on the
    # map, so a cable whose end was filtered out below (another tenant's
    # gear) harmlessly fails to resolve rather than needing its own filter.
    rows, crows = await _nw_netbox_inventory(hub, fresh=fresh_netbox, used=nb_used)
    netbox_devices = [dict(r) for r in rows]
    netbox_cables = [dict(r) for r in crows]
    if netbox_devices:
        # NetBox is a FLEET-WIDE inventory with no LM tenant stamp, so it is
        # the one input that could leak another tenant's gear onto a scoped
        # reader's map. Narrow it to the reader's prefixes by IP; a row with
        # no IP can't be placed in a tenant and is dropped (fails closed).
        for row in netbox_devices:
            row["ip"] = str(row.get("primary_ip") or "").split("/")[0]
        netbox_devices = await filter_netbox(netbox_devices)

    # Build the map from every source, off the event loop: a big tenant's
    # MAC tables take a noticeable time to fold, and every other request
    # waits while the loop is busy.
    manual = _nw_topology_cfg(hub, tenant_id)
    graph = await asyncio.to_thread(
        build_topology,
        fleet=fleet,
        lldp_by_device=lldp_by_device,
        macs_by_device=macs_by_device,
        netbox_devices=netbox_devices,
        netbox_cables=netbox_cables,
        manual_devices=manual["devices"],
        manual_links=manual["links"],
        infer_from_macs=infer,
    )
    graph["status"] = "SUCCESS"
    graph["tenant_id"] = tenant_id
    graph["netbox"] = bool(netbox_devices)
    return graph


def _nw_topo_ns(infer):
    """Hub-cache namespace of the pre-built maps for one inference setting
    (the key is the tenant id)."""
    return _NW_TOPO_NS if infer else _NW_TOPO_OFF_NS


async def _nw_topology_authz(hub, tid, fleet, infer, known_only=False):
    """Digest of every input that decides what tenant ``tid``'s map may
    show: the devices on it (and their owners and spokes), the tenant's
    subnet filter state and prefixes, the shared-tenant rules and the
    declared gear. A pre-built map is served only while this still matches,
    so a map built (or restored from disk) before a prefix, owner or tenant
    change is never shown. Device display fields are included so a rename
    shows at once. Secrets are not: only the listed fields are read.

    A page read passes ``known_only``, so the tenant's prefixes are the ones
    the hub already holds and the read never waits on NetBox. The background
    build passes nothing: it refreshes an expired copy, so the next read
    sees the new prefixes and a changed list fails the match."""
    # The devices, their owners and how the tenant filter treats each spoke.
    devs = sorted(
        [[str(d.get(f) or "") for f in _NW_TOPO_DEV_FIELDS]
         + [access.tenant_is_shared(d.get("tenant_id", ""))]
         for d in fleet], key=json.dumps)
    spokes = sorted({str(d.get("spoke_id") or "") for d in fleet} - {""})
    state = await access.nw_tenant_filter_state(hub, tid, [None] + spokes,
                                                known_only=known_only)
    blob = json.dumps([tid, bool(infer), access.tenant_left_shared(hub, tid, "nw"),
                       devs, state, _nw_topology_cfg(hub, tid)],
                      sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def _nw_netbox_behind(used):
    """The list fetch times a map was built from (``_nw_netbox_inventory``
    ``used``) when any list was missing, invalidated or past its hourly
    refresh, else None. Only such a map is checked for newer lists."""
    if any(time.time() - at >= _NW_TOPO_NB_FLOOR_S for at in used.values()):
        return dict(used)
    return None


def _nw_netbox_newer(hub, behind):
    """Whether the hub now holds a NetBox list newer than the one a map was
    built from (``behind``, from ``_nw_netbox_behind``)."""
    return any((hub.warm_fetched_at(_NW_TOPO_NB_NS, k) or 0) > at
               for k, at in behind.items())


def _nw_topology_fleet(hub, tid):
    """The nw devices on tenant ``tid``'s map (see ``_nw_topo_visible``)."""
    hide_shared = access.tenant_left_shared(hub, tid, "nw")
    devices = (hub.state.system_state.get("global_config", {}) or {}).get("nw_devices", []) or []
    return [d for d in devices if isinstance(d, dict) and d.get("id")
            and _nw_topo_visible(d.get("tenant_id", ""), tid, hide_shared)]


async def _nw_topology_build_for(hub, tid, infer):
    """Pre-build tenant ``tid``'s map with no request or session: what a
    logged-in reader acting as ``tid`` would get from the live route. The
    tenant filter is ``access.filter_nw_for_tenant``, the same one the
    route's filter delegates to for such a reader. The digest is taken
    BEFORE the rows are read, so a change during the build makes the map
    fail its check rather than pass it. ``_nb_behind`` records the fetch
    times of NetBox lists that were missing or out of date when the build
    read them (see ``_nw_topology_prebuilt``)."""
    # The devices and the authorization digest, first.
    fleet = _nw_topology_fleet(hub, tid)
    authz = await _nw_topology_authz(hub, tid, fleet, infer)

    async def scoped(dev, endpoint, rows):
        """A dedicated device's rows are its tenant's; others are filtered."""
        dtid = dev.get("tenant_id", "")
        if not (dtid and not access.tenant_is_shared(dtid)):
            out = await access.filter_nw_for_tenant(hub, {"data": rows}, endpoint, tid,
                                                    dev.get("spoke_id"))
            rows = out.get("data") if isinstance(out, dict) else None
        return [r for r in (rows or []) if isinstance(r, dict)]

    async def filter_netbox(rows):
        """NetBox devices inside the tenant's prefixes."""
        out = await access.filter_nw_for_tenant(hub, {"data": rows}, "netbox_devices", tid)
        got = out.get("data") if isinstance(out, dict) else None
        return [r for r in (got or []) if isinstance(r, dict)]

    used = {}
    graph = await _nw_topology_assemble(hub, fleet, infer, tid, scoped, filter_netbox,
                                        fresh_netbox=True, nb_used=used)
    graph["_authz"] = authz
    graph["_nb_behind"] = _nw_netbox_behind(used)
    graph["_source_at"] = min([at for at in used.values() if at] or [time.time()])
    return graph


def _nw_topology_job(hub, tid, infer=True):
    """Hub-cache job for tenant ``tid``'s pre-built map."""
    detail = not (tid in _nw_topology_tenants(hub))
    return CacheJob(_nw_topo_ns(infer), tid,
                    lambda: _nw_topology_build_for(hub, tid, infer),
                    (tid,), lane=_NW_TOPO_NS, refresh_s=_NW_TOPO_REFRESH_S,
                    detail=detail)


def nw_topology_rebuild(hub, tid):
    """Rebuild tenant ``tid``'s cached maps after its data changed (a live
    gather, a manual edit). The keys are dropped first, because
    ``cache_refresh`` alone joins a build already running, which may have
    read the old rows and would store them. A dropped build stores nothing,
    and the next read builds from the new data."""
    if not tid or not hasattr(hub, "warm_drop"):
        return
    # The infer-off map is not fed: it lives only as a read job, which
    # warm_drop also removes, so cache_refresh would not find it. Rebuild it
    # explicitly when it was cached, so its next load is not a cold build.
    had_off = tid in hub.cache_keys(_NW_TOPO_OFF_NS)
    # Drops the tenant's entry in both namespaces (matched by prefix).
    hub.warm_drop(_NW_TOPO_NS, (tid,), exact=True)
    hub.cache_refresh(_NW_TOPO_NS, (tid,), exact=True)
    if had_off:
        _nw_topology_rebuild_off(hub, tid)


def _nw_topology_rebuild_off(hub, tid):
    """Queue a background build of tenant ``tid``'s infer-off map, which also
    re-registers its read job (a no-op with no running event loop). It runs
    in the map lane, so a shared device's refresh that rebuilds every
    tenant's map builds at most two at a time; a failure is recorded on the
    entry and the next load builds it."""
    job = _nw_topology_job(hub, tid, False)
    hub.cache_fetch_later(job.ns, job.key, job.fetch, tenants=job.tenants,
                          lane=job.lane, refresh_s=job.refresh_s)


def _nw_topology_tenants(hub):
    """Every tenant with a pre-built map: ADMIN (often no stored record, so
    added by name) and every stored tenant and tenant group."""
    seen = []
    for tid in [access.ADMIN_TENANT_ID] + access.all_tenant_ids(hub):
        if tid and tid not in seen:
            seen.append(tid)
    try:
        tenants = (getattr(hub, "state", None) and hub.state.tenant_state.get("tenants")) or {}
        for tid, cfg in tenants.items():
            if isinstance(cfg, dict) and cfg.get("is_tenant_group"):
                slug = str(cfg.get("netbox_tenant_group_slug") or cfg.get("tenant_group_slug") or "").strip()
                if slug:
                    gid = f"{access.TENANT_GROUP_PREFIX}{slug}"
                    if gid not in seen:
                        seen.append(gid)
    except Exception:
        pass
    return seen


def nw_topology_rebuild_showing(hub, devices, also=()):
    """Rebuild the map of every tenant that shows any of ``devices`` (their
    rows were just gathered live), plus the tenants in ``also``. Shared
    devices are on many tenants' maps, and a refresh without ``?tenant=``
    names none, so the tenants are worked out from the devices."""
    targets = [t for t in also if t]
    for tid in _nw_topology_tenants(hub):
        hide = access.tenant_left_shared(hub, tid, "nw")
        if tid not in targets and any(
                _nw_topo_visible(d.get("tenant_id", ""), tid, hide) for d in devices):
            targets.append(tid)
    for tid in targets:
        nw_topology_rebuild(hub, tid)


# A NetBox device or IP written from LM's NetBox pages reaches every map
# without waiting for the hourly refresh: the map's NetBox lists are re-read
# once, this long after the last such write. The netbox spoke caches each list
# for 300 s, and a list read racing the write can cache the old rows, so the
# re-read waits that cache out. Changes made in NetBox itself, or by the
# discovery syncs (which re-send every record each cycle, changed or not, so
# re-reading on them would undo the hourly floor), show at the hourly refresh:
# the owner ruled the lab changes little and NetBox must not carry the load.
_NW_TOPO_NB_WRITE_DELAY_S = 330.0


def nw_topology_netbox_changed(hub):
    """Note a NetBox device or IP write made through LM. One background task
    per hub waits until ``_NW_TOPO_NB_WRITE_DELAY_S`` after the latest write
    (a burst of writes moves the deadline, so it costs one re-read), then
    drops the cached NetBox lists, floor included, and rebuilds every
    tenant's map from fresh ones. A device moved or readdressed out of a
    tenant's prefixes leaves that tenant's map then, not up to an hour later.
    No running event loop (sync test path): nothing to do."""
    if not hasattr(hub, "warm_drop"):
        return
    state = vars(hub).setdefault("_nw_topo_nb_write", {"due": 0.0})
    pending = state["due"] > 0
    state["due"] = time.time() + _NW_TOPO_NB_WRITE_DELAY_S
    if pending:
        return   # the waiting task picks up the new deadline
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        state["due"] = 0.0
        return

    async def _run():
        """Wait out the deadline, then re-read the lists and rebuild the maps."""
        try:
            while (left := state["due"] - time.time()) > 0:
                await asyncio.sleep(left)
            hub.warm_drop(_NW_TOPO_NB_NS, tuple(_NW_TOPO_NB_CMDS), exact=True)
            for tid in _nw_topology_tenants(hub):
                nw_topology_rebuild(hub, tid)
        except Exception as e:  # noqa: BLE001 - the hourly refresh still runs
            logger.warning("nw_topology: rebuild after a NetBox write failed: %s", e)
        finally:
            state["due"] = 0.0

    task = loop.create_task(_run())
    _NW_BG_TASKS.add(task)
    task.add_done_callback(_NW_BG_TASKS.discard)


def nw_topology_feed(hub):
    """Feed: the two NetBox lists, and every tenant's map (with MAC
    inference, the default view), so the Topology tab opens from the cache."""
    yield _nw_netbox_job(hub, "devices")
    yield _nw_netbox_job(hub, "cables")
    for tid in _nw_topology_tenants(hub):
        yield _nw_topology_job(hub, tid)


# In-flight guard so rapid navigation coalesces to at most one background
# revalidate per key (fleet: "__fleet__"; device: "<id>:<endpoint>"). The task
# set keeps a strong ref so the fire-and-forget tasks aren't GC'd mid-flight.
_NW_BG_INFLIGHT: set = set()
# tenant -> IPs waiting for the seen-hosts NetBox push (drained by one task).
_NW_SEEN_PENDING: dict = {}
_NW_BG_TASKS: set = set()
# key -> when its last background revalidate started. A failed fetch never
# stamps the cache, so without this every page poll of a device whose ARP keeps
# failing re-sent the command (nw#233: ~770 NW_GET_ARP/h to one spoke).
_NW_BG_LAST_START: dict = {}
# key -> when its last revalidate FAILED. A device that does not answer (SSH/SNMP
# timeout) is retried no sooner than _NW_BG_FAIL_FLOOR_S, not every refresh gap.
_NW_BG_LAST_FAIL: dict = {}
_NW_BG_FAIL_FLOOR_S = 900.0
# Per-device background cache refreshes running against the nw spoke at once.
_NW_BG_REFRESH_AT_ONCE = 4


def _nw_truthy(v) -> bool:
    """True when a query-string style value means yes ("1", "true", "yes" or "on")."""
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def _nw_spawn_refresh(key, coro_factory, min_gap_s: float = 0.0) -> None:
    """Fire ONE background revalidate for ``key`` (deduped). ``coro_factory`` is
    a zero-arg callable returning the coroutine — built INSIDE the guard so a
    skipped spawn never leaves an un-awaited coroutine. No running loop (sync
    test path) → no-op. ``min_gap_s`` > 0 (cache revalidates only) also skips
    a key whose last refresh started less than that many seconds ago."""
    # A refresh for this key is already running, or one started too recently.
    if key in _NW_BG_INFLIGHT:
        return
    if min_gap_s and time.time() - _NW_BG_LAST_START.get(key, 0.0) < min_gap_s:
        return
    if min_gap_s and time.time() - _NW_BG_LAST_FAIL.get(key, 0.0) < _NW_BG_FAIL_FLOOR_S:
        return
    # No running event loop (sync test path): do nothing.
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    # Mark the key as in flight before starting.
    _NW_BG_INFLIGHT.add(key)
    _NW_BG_LAST_START[key] = time.time()

    async def _run():
        """Run the refresh, log any failure, and always clear the in-flight mark."""
        try:
            await coro_factory()
            _NW_BG_LAST_FAIL.pop(key, None)
        except Exception as e:  # noqa: BLE001 - best-effort revalidate
            _NW_BG_LAST_FAIL[key] = time.time()
            logger.debug("nw bg refresh [%s] failed: %s", key, e)
        finally:
            _NW_BG_INFLIGHT.discard(key)

    # Start the task and keep a reference until it finishes.
    t = loop.create_task(_run())
    _NW_BG_TASKS.add(t)
    t.add_done_callback(_NW_BG_TASKS.discard)


# A device a scan auto-adds is polled as part of that discovery (MAC/ARP/LLDP,
# hostname, interfaces) rather than waiting hours for its first scheduled poll.
_NW_DISCOVERY_POLL_CONCURRENCY = 4
_NW_DISCOVERY_POLL_ATTEMPTS = 3
_NW_DISCOVERY_POLL_RETRY_S = 5.0


async def _nw_poll_discovered(hub, device_ids) -> None:
    """Poll each newly discovered device through the same path as POLL NOW
    (``hub.poll_nw_device``): renames it to the polled hostname, pushes it to
    NetBox, and warms the nw cache. Retries "not found" briefly in case the
    spoke hasn't applied the UPDATE_CONFIG carrying the new device yet."""
    # Limit how many devices are polled at once.
    sem = asyncio.Semaphore(_NW_DISCOVERY_POLL_CONCURRENCY)

    async def _one(did):
        """Poll one device, retrying briefly while the spoke does not know it yet, then cache the
        result.
        """
        async with sem:
            res = None
            # Retry only on "not found" errors, up to the attempt limit.
            for attempt in range(_NW_DISCOVERY_POLL_ATTEMPTS):
                try:
                    res = await hub.poll_nw_device(did)
                except Exception as e:  # noqa: BLE001 - best-effort per device
                    logger.warning("nw discovery poll %s failed: %s", did, e)
                    return
                errs = " ".join(str(x) for x in (res or {}).get("errors") or [])
                if "not found" in errs and attempt + 1 < _NW_DISCOVERY_POLL_ATTEMPTS:
                    await asyncio.sleep(_NW_DISCOVERY_POLL_RETRY_S)
                    continue
                break
            # Store the poll result in the nw cache.
            if isinstance(res, dict):
                await hub.nw_cache_set_poll(did, res)
                logger.info("nw discovery poll %s -> %s", did, res.get("message"))

    # Poll every device in parallel.
    await asyncio.gather(*(_one(d) for d in device_ids), return_exceptions=True)


async def _nw_bg_refresh_fleet(hub) -> None:
    """Whole-fleet revalidate: query every connected+approved nw spoke for the
    full inventory ({} = no tenant filter) and refresh the global fleet cache.
    Server-side (no session) — writes only the authoritative whole-fleet
    snapshot the offline/cache-first read path filters per-reader."""
    # Connected and approved nw spokes; none means nothing to refresh.
    spokes = [s for s in (hub.get_all_spokes_by_type("nw") or [])
              if s in hub.active_connections and hub.approved_modules.get(s, False)]
    if not spokes:
        return
    # Merged device rows, ids already seen, and how many spokes answered.
    merged, seen, answered = [], set(), 0
    # Ask each spoke for its device list and merge the rows, de-duplicated by id.
    # All spokes at once; merged in spoke order, so duplicates resolve as before.
    results = await asyncio.gather(
        *(hub.request_response(sid, "NW_LIST_DEVICES", {}, timeout=20.0) for sid in spokes),
        return_exceptions=True)
    for sid, result in zip(spokes, results):
        try:
            if isinstance(result, BaseException):
                raise result
            env = access.unwrap_spoke(result)
            rows = env.get("data") if isinstance(env, dict) else None
            if isinstance(rows, list):
                answered += 1
                for r in rows:
                    if isinstance(r, dict) and r.get("id") and r["id"] not in seen:
                        seen.add(r["id"])
                        merged.append(r)
        except Exception as e:  # noqa: BLE001
            logger.debug("nw bg fleet refresh: spoke %s failed: %s", sid, e)
    if not answered:
        # Every spoke errored (e.g. draining for an update): keep the
        # last-known snapshot rather than caching an empty fleet.
        logger.info("nw bg fleet refresh: no spoke answered — keeping cached fleet")
        # Raised so the refresh wrapper applies the failure floor (it only logs this).
        raise RuntimeError("no nw spoke answered NW_LIST_DEVICES")
    # Save the merged fleet as the cached snapshot.
    env = {"status": "SUCCESS", "data": merged, "message": f"{len(merged)} device(s)"}
    try:
        await hub.nw_cache_set_fleet(env)
    except Exception:  # noqa: BLE001
        logger.debug("nw bg fleet cache set failed", exc_info=True)


async def _nw_bg_refresh_device(hub, device_id, endpoint, spoke_id, spoke_cmd,
                                relay_payload, timeout) -> None:
    """Per-device endpoint revalidate: re-run the live spoke fetch and refresh
    the cache so the next cache-first serve is fresh. Best-effort; the on-demand
    poll button + spoke poll telemetry are the primary refreshers."""
    # A few refreshes at once: a stale fleet spawns one per device, and all of
    # them together filled the nw spoke's command queue.
    if not isinstance(getattr(hub, "_nw_bg_refresh_sem", None), asyncio.Semaphore):
        hub._nw_bg_refresh_sem = asyncio.Semaphore(_NW_BG_REFRESH_AT_ONCE)
    # Fetch live from the spoke and cache the unwrapped result.
    async with hub._nw_bg_refresh_sem:
        result = await hub.request_response(spoke_id, spoke_cmd, relay_payload,
                                            timeout=timeout)
    data = access.unwrap_spoke(result)
    # An error envelope is not cached, so it must count as a failed refresh too.
    if getattr(hub, "_nw_failed_envelope", lambda d: False)(data):
        raise RuntimeError(f"{spoke_cmd} for {device_id} returned an error envelope")
    await hub.nw_cache_set_device(device_id, endpoint, data)


async def _nw_sync_lldp_netbox(hub, netbox_spoke, links, tenant_slug="") -> None:
    """Push the map's LLDP-confirmed links into NetBox in ONE
    ``NETBOX_SYNC_LLDP`` request. The spoke resolves each end SERIAL/MAC-first
    (name last, case-insensitive, domain stripped), creates an LLDP-only
    neighbour as a discovered device, and never overwrites a human's cable.
    Detached from the request/response cycle; failures are logged, never
    raised (a NetBox hiccup must not be visible in the topology UI)."""
    # Send all the links in one request and log the outcome.
    try:
        result = await hub.request_response(
            netbox_spoke, "NETBOX_SYNC_LLDP",
            {"links": links, "tenant_slug": tenant_slug}, timeout=180.0)
        data = access.unwrap_spoke(result) or {}
        logger.info("nw_topology: NetBox LLDP sync (%d links): %s", len(links),
                    data.get("message") or data.get("status"))
    except Exception as e:
        logger.info("nw_topology: NetBox LLDP sync (%d links) failed: %s",
                    len(links), e)


def validate_nw_address(addr):
    """Validate a network device's management address: it must be PRESENT and a
    properly-formatted IPv4 address. Anything else — empty, a hostname, a
    partial address, or a typo'd octet like ``1721.6.1.90`` — is rejected with a
    clear 400 instead of failing opaquely on the spoke (an unresolvable value
    surfaces there as ``Name or service not known``). ``ipaddress.IPv4Address``
    enforces exactly four 0-255 octets and rejects leading-zero octets. Shared
    by the ``/setup/nw-devices`` (admin) and ``/tenant/devices/nw-devices``
    (tenant-admin) CRUD paths so both enforce the same rule."""
    # The address is required.
    a = str(addr or "").strip()
    if not a:
        raise HTTPException(status_code=400,
                            detail="Management IP address is required")
    # It must parse as an IPv4 address.
    try:
        ipaddress.IPv4Address(a)
    except ipaddress.AddressValueError:
        raise HTTPException(
            status_code=400,
            detail=f"'{a}' is not a valid IPv4 address")


def _shared_scan_agents(hub, tenant_id):
    """Connected shared-tenant agents ``tenant_id`` may scan with right now."""
    shared = access.shared_tenant_id()
    return {c["spoke_id"] for c in nw_scan_spoke_choices(hub, tenant_id, shared)
            if shared and c["connected"] and access.same_tenant(c["tenant_id"], shared)}


def nw_scan_spoke_choices(hub, tenant_id, shared_tenant_id):
    """The nw spokes a tenant may run a scan with: the ones BOUND to the tenant
    ("own"), or, only when it has none, the ones bound to the shared tenant
    ("shared").

    This is the whole allowlist — a spoke bound to some OTHER tenant is never
    offered and never resolved. Scanning through another tenant's agent probes
    that tenant's network from that tenant's vantage point and attributes the
    results here, which is the cross-tenant leak this list closes.

    Returns UI-ready dicts (``scope`` is ``own``/``shared``) ordered own first,
    then shared; connected entries ahead of disconnected ones within each scope
    so the default pick is a usable agent. ``shared_tenant_id`` is passed in
    (rather than read from ``access``) so this stays pure + unit-testable."""
    # Spoke tenant bindings and display names.
    md = hub.state.system_state.get("module_metadata", {}) or {}
    names = hub.state.system_state.get("module_names", {}) or {}
    out = []
    # Ids reach here with differing spelling ("Default" from the picker vs the
    # "default" a spoke is bound to), so compare them as access.same_tenant
    # does: case and spaces aside, except that legacy tenants spelt only by
    # case ("acme" beside "ACME") never match each other's spokes.
    want = str(tenant_id or "").strip()
    shared = str(shared_tenant_id or "").strip()
    # Check every approved nw spoke and classify it as the tenant's own, shared, or neither.
    for sid in (hub.get_all_spokes_by_type("nw") or []):
        if not hub.approved_modules.get(hub._primary_key(sid), False):
            continue
        owner = (md.get(sid, {}) or {}).get("tenant_id") or ""
        if want and access.same_tenant(owner, tenant_id):
            scope = "own"
        elif shared and access.same_tenant(owner, shared_tenant_id):
            scope = "shared"
        else:
            continue
        # A UI-ready entry for the spoke.
        out.append({
            "spoke_id": sid,
            "name": names.get(sid, sid),
            "tenant_id": owner,
            "scope": scope,
            "connected": hub._primary_key(sid) in hub.active_connections,
        })
    # A tenant with its own nw spoke is out of the shared nw environment.
    if access.tenant_left_shared(hub, tenant_id, "nw") or (
            any(c["scope"] == "own" for c in out) and access.tenant_shared_access(hub, tenant_id) == "auto"):
        out = [c for c in out if c["scope"] == "own"]
    # Own first, then connected, then by name.
    out.sort(key=lambda s: (s["scope"] != "own", not s["connected"], s["name"]))
    return out


def resolve_nw_scan_spoke(hub, tenant_id, requested_spoke_id, shared_tenant_id):
    """The connected nw spoke a scan should run on, constrained to the tenant's
    own + shared spokes (see ``nw_scan_spoke_choices``).

    An explicit ``requested_spoke_id`` is honored only if it is in that
    allowlist AND connected. A request naming a spoke outside the allowlist
    (e.g. a stale global ``nw_scan.spoke_id`` inherited from the admin card that
    points at another tenant's agent) is IGNORED and we fall through to the
    tenant's own/shared preference — never used as-is. With no usable request,
    prefer the tenant's OWN connected spoke, else (a tenant with no own spoke)
    a connected shared one.

    There is deliberately no "any connected nw spoke" fallback: it silently ran
    an Admin-tenant scan on whichever single nw agent happened to be online
    (another tenant's), so the targets and results came from that tenant."""
    # Connected spokes the tenant may use.
    live = [c for c in nw_scan_spoke_choices(hub, tenant_id, shared_tenant_id)
            if c["connected"]]
    # Honor the requested spoke only if it is in that list.
    if requested_spoke_id:
        for c in live:
            if c["spoke_id"] == requested_spoke_id:
                return requested_spoke_id
    # Otherwise prefer the tenant's own spoke, then a shared one.
    for scope in ("own", "shared"):
        for c in live:
            if c["scope"] == scope:
                return c["spoke_id"]
    # No usable spoke.
    return ""


# Absolute ceiling on one scan's total target list, and how many batches run
# at once. Anything over the per-request batch size (``max_targets``) is split.
# Leaf-prefix hosts dropped at the ceiling are not swept either (the sweep skips
# leaves), so it must cover a large tenant's leaves: dxp has ~33k.
_NW_SCAN_MAX_TOTAL = 65536
_NW_SCAN_PARALLEL_BATCHES = 3
# Recurring-scan cadence a tenant gets automatically once it has its own nw spoke.
_NW_SCAN_DEFAULT_INTERVAL = 21600
# TCP ports the sweep probes on hosts that answered its ping: SSH, Telnet,
# HTTP, HTTPS, NETCONF, Aruba controller UI, alternate HTTP/HTTPS. SNMP (UDP
# 161) is tried separately with the tenant's vault communities.
_NW_SWEEP_PORTS = (22, 23, 80, 443, 830, 4343, 8080, 8443)
# Hosts pinged per sweep tick (a tick runs every few minutes per tenant), sent
# in _NW_PING_CHUNK pieces; only the ones that answer are port-probed. 8192 is
# ~2 min of pinging (64 at a time, 1 s timeout): ~26 hosts/s, so dxp's 17.8M
# addresses take ~8 days instead of months.
_NW_SWEEP_BATCH = 8192
# /24 blocks checked per gateway-sweep tick (two pings each: .1 and .254), and
# how long a finished gateway pass waits before it runs again.
_NW_GW_SWEEP_BLOCKS = 1024
_NW_GW_RESWEEP_SECONDS = 7 * 86400
# Sweep health: a batch within 15 min is "running"; none for an hour is "stalled".
_NW_SWEEP_RUNNING_S = 900
_NW_SWEEP_STALLED_S = 3600
# Responders are pushed to NetBox under their own source tag (never
# replace-deleted by the ARP push), at most this many pings per request, and at
# most this many ping-only hosts get the SNMP/port follow-up per scan.
_NW_SEEN_SOURCE = "Network Sweep"
_NW_PING_CHUNK = 2048
_NW_PINGED_PROBE_MAX = 1024


# A prefix wider than this (more than 1024 hosts) is never expanded by the
# targeted scan even if it has no children; the background sweep covers it.
_NW_MAX_LEAF_PREFIXLEN = 22


def split_leaf_and_supernets(prefixes):
    """Split IPv4 CIDR strings into ``(leaves, supernets)`` ``IPv4Network`` lists.
    A supernet is a prefix that CONTAINS another prefix in the set, or is wider
    than /22 (too big for a targeted scan); invalid and
    IPv6 entries are ignored and duplicates collapsed."""
    # Parse each entry into a unique IPv4 network, skipping invalid and IPv6 ones.
    nets = []
    for p in (prefixes or []):
        try:
            n = ipaddress.ip_network(str(p).strip(), strict=False)
        except ValueError:
            continue
        if isinstance(n, ipaddress.IPv4Network) and n not in nets:
            nets.append(n)
    # Supernets: wider than /22, or containing another prefix in the set.
    supers = [n for n in nets
              if n.prefixlen < _NW_MAX_LEAF_PREFIXLEN
              or any(o.prefixlen > n.prefixlen and o.subnet_of(n) for o in nets)]
    # Everything else is a leaf.
    return [n for n in nets if n not in supers], supers


def sweep_ranges(supernets, leaves):
    """Inclusive ``(first, last)`` integer host ranges covering every supernet
    minus the leaf prefixes carved out of it (those belong to the targeted
    scan, not the sweep). Sorted and non-overlapping; stable across calls so a
    persisted cursor stays valid while the prefix set is unchanged."""
    # Process supernets in address order so the output is stable.
    out = []
    for sn in sorted(supernets, key=lambda n: (int(n.network_address), n.prefixlen)):
        # Carve every leaf inside this supernet out of it.
        pieces = [sn]
        for leaf in leaves:
            if leaf.subnet_of(sn):
                nxt = []
                for piece in pieces:
                    if leaf.subnet_of(piece):
                        nxt.extend(piece.address_exclude(leaf))
                    elif not piece.subnet_of(leaf):
                        nxt.append(piece)
                pieces = nxt
        # Turn each remaining piece into an integer host range.
        for piece in pieces:
            lo, hi = int(piece.network_address), int(piece.broadcast_address)
            # Leave out the network and broadcast addresses of real subnets (not /31 or /32).
            if sn.prefixlen < 31:
                if lo == int(sn.network_address):
                    lo += 1
                if hi == int(sn.broadcast_address):
                    hi -= 1
            if hi >= lo:
                out.append((lo, hi))
    # Sort the ranges and merge any that overlap or touch.
    out.sort()
    merged = []
    for lo, hi in out:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def sweep_take(ranges, cursor, n, skip=frozenset()):
    """Next ``n`` host IPs (strings, minus ``skip``) from ``ranges`` starting at
    absolute index ``cursor`` of the concatenated space. Returns
    ``(ips, new_cursor, total)``; ``new_cursor`` is ``0`` after wrapping past
    the end (a full cycle completed)."""
    # Total number of hosts across all ranges; none means nothing to take.
    total = sum(hi - lo + 1 for lo, hi in ranges)
    if total <= 0:
        return [], 0, 0
    # Restart from 0 when the cursor is past the end.
    cursor = max(0, int(cursor)) % total if cursor < total else 0
    ips, idx, consumed = [], 0, cursor
    # Walk the ranges, skipping whole ranges that lie before the cursor.
    for lo, hi in ranges:
        size = hi - lo + 1
        if cursor >= idx + size:
            idx += size
            continue
        # Take hosts from this range until n have been consumed.
        start = lo + max(0, cursor - idx)
        for v in range(start, hi + 1):
            consumed += 1
            ip = str(ipaddress.IPv4Address(v))
            if ip not in skip:
                ips.append(ip)
            if consumed - cursor >= n:
                break
        idx += size
        if consumed - cursor >= n:
            break
    # A cursor that reached the end wraps back to 0.
    return ips, (consumed if consumed < total else 0), total


def sweep_ip_at(ranges, index):
    """The host IP at absolute ``index`` of the concatenated ``ranges``, or "" past the end."""
    for lo, hi in ranges:
        size = hi - lo + 1
        if index < size:
            return str(ipaddress.IPv4Address(lo + index))
        index -= size
    return ""


def sweep_resume_cursor(ranges, last_ip):
    """Cursor of the first host AFTER ``last_ip`` in ``ranges``, so a sweep resumes
    at the same address even when the prefix set (and so every index) changed.
    Returns 0 when ``last_ip`` is past the end (the cycle is finished)."""
    after = int(ipaddress.IPv4Address(last_ip)) + 1
    index = 0
    for lo, hi in ranges:
        if after <= hi:
            return index + max(0, after - lo)
        index += hi - lo + 1
    return 0


def sweep_health(st, enabled, now):
    """The sweep's health for a progress dict: "stopped", "error", "waiting",
    "stalled", "idle" (nothing to sweep), "no-agent" (no nw agent for the
    tenant), "gateway" (host sweep paused while the gateway pass runs) or "running"."""
    if not enabled:
        return "stopped"
    status = st.get("last_status")
    if not st.get("last_run_at"):
        # Just enabled: waiting for the loop, unless it has been waiting too long.
        since = st.get("waiting_since")
        if since and now - float(since) >= _NW_SWEEP_STALLED_S:
            return "stalled"
        return "waiting"
    # Every tick stamps last_run_at, so an old stamp means the loop is not reaching it.
    age = now - float(st["last_run_at"])
    if age >= _NW_SWEEP_STALLED_S:
        return "stalled"
    if status == "error":
        return "error"
    # A tick that had nothing to do says why.
    if status == "no-supernets":
        return "idle"
    if status in ("no-agent", "gateway"):
        return status
    return "running" if age < _NW_SWEEP_RUNNING_S else "waiting"


def gateway_take(supernets, cursor, n, skip=frozenset()):
    """Next ``n`` /24 blocks (``IPv4Network``) of the top-level ``supernets``,
    starting at block index ``cursor``. Blocks whose ``/24 number``
    (``int(address) >> 8``) is in ``skip`` are passed over but still advance
    the cursor. Returns ``(blocks, new_cursor, total_blocks)``; ``new_cursor``
    is ``0`` once the end is reached."""
    # Top-level supernets of /24 or wider (not inside another), in address order.
    tops = sorted((s for s in supernets if s.prefixlen <= 24
                   and not any(o != s and s.subnet_of(o) for o in supernets)),
                  key=lambda s: int(s.network_address))
    # Total number of /24 blocks they hold; none means nothing to take.
    total = sum(2 ** (24 - s.prefixlen) for s in tops)
    if not total:
        return [], 0, 0
    cursor = cursor if 0 <= cursor < total else 0
    blocks, idx, pos = [], 0, cursor
    # Walk each supernet's /24 blocks from the cursor until n have been passed.
    for s in tops:
        size = 2 ** (24 - s.prefixlen)
        first = int(s.network_address) >> 8
        while idx <= pos < idx + size and pos - cursor < n:
            num = first + pos - idx
            if num not in skip:
                blocks.append(ipaddress.IPv4Network((num << 8, 24)))
            pos += 1
        idx += size
    # A cursor that reached the end wraps back to 0.
    return blocks, (pos if pos < total else 0), total


def covered_blocks(leaves, supernets):
    """/24 numbers that already have a NetBox prefix: every /24 inside a leaf,
    and every /24 holding a prefix of /24 or longer."""
    out = set()
    # Prefixes of /24 or longer cover their own /24; leaves cover every /24 inside them.
    for n in list(leaves) + list(supernets):
        first = int(n.network_address) >> 8
        if n.prefixlen >= 24:
            out.add(first)
        elif n in leaves:
            out.update(range(first, first + 2 ** (24 - n.prefixlen)))
    return out


def build_scan_target_pool(targets, subnets, cap):
    """Pure IPv4 host-IP pool builder for the network scanner: explicit
    ``targets`` + expanded CIDRs (``subnets``), deduped, IPv4-only, bounded to
    ``cap`` total hosts. Returns ``(ordered_ips, per_source_counts)``. Large
    prefixes are expanded host-by-host until the cap is hit (a /8 won't blow up
    the scan). Shared by ``_aggregate_scan_targets`` so the risky bounded
    expansion is unit-testable without a spoke.

    An entry in ``targets`` may be a bare host IP, a CIDR (``10.0.0.0/24``), or
    an inclusive range (``10.0.0.10-20`` / ``10.0.0.10-10.0.0.20``) — all three
    are expanded to host IPs. Previously a CIDR typed into the targets box had
    its mask silently stripped and scanned as the single network address, so
    "scan this range" quietly scanned one host."""
    # The ordered pool, a set for fast duplicate checks, and counts per source.
    seen = []
    seen_set = set()
    per_source = {}

    def _add(ip):
        """Add one IPv4 host (mask stripped) to the pool; returns False for blanks, duplicates and
        non-IPv4.
        """
        ip = str(ip or "").split("/")[0].strip()
        if not ip or ip in seen_set:
            return False
        try:
            if not isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address):
                return False
        except ValueError:
            return False
        seen_set.add(ip)
        seen.append(ip)
        return True

    def _expand_cidr(text):
        """Expand an IPv4 CIDR to host IPs (bounded by ``cap``). 0 if not one."""
        # Must parse as an IPv4 network.
        try:
            net = ipaddress.ip_network(str(text).strip(), strict=False)
        except ValueError:
            return 0
        if not isinstance(net, ipaddress.IPv4Network):
            return 0
        # Usable hosts, or the one address of a /31 or /32.
        hosts = net.hosts() if net.prefixlen < 31 else iter([net.network_address])
        n = 0
        for host in hosts:
            if len(seen) >= cap:
                break
            if _add(str(host)):
                n += 1
        return n

    def _expand_range(text):
        """Expand ``a.b.c.d-e`` / ``a.b.c.d-a.b.c.e`` inclusively. 0 if not one."""
        # Split on the dash; no second half means this is not a range.
        lo_s, _, hi_s = str(text).strip().partition("-")
        lo_s, hi_s = lo_s.strip(), hi_s.strip()
        if not hi_s:
            return 0
        if "." not in hi_s:  # shorthand last octet: 10.0.0.10-20
            hi_s = lo_s.rsplit(".", 1)[0] + "." + hi_s
        # Both ends must be IPv4 and in order.
        try:
            lo = ipaddress.ip_address(lo_s)
            hi = ipaddress.ip_address(hi_s)
        except ValueError:
            return 0
        if not (isinstance(lo, ipaddress.IPv4Address)
                and isinstance(hi, ipaddress.IPv4Address)) or int(hi) < int(lo):
            return 0
        # Add every address in between, stopping at the cap.
        n = 0
        for v in range(int(lo), int(hi) + 1):
            if len(seen) >= cap:
                break
            if _add(str(ipaddress.IPv4Address(v))):
                n += 1
        return n

    # Expand the explicit targets (range, CIDR, or single IP), stopping at the cap.
    c = 0
    for t in (targets or []):
        if len(seen) >= cap:
            break
        text = str(t or "").strip()
        if not text:
            continue
        if "-" in text:
            c += _expand_range(text)
        elif "/" in text:
            c += _expand_cidr(text)
        elif _add(text):
            c += 1
    if c:
        per_source["explicit"] = c

    # Then expand the subnets, stopping at the cap.
    c = 0
    for s in (subnets or []):
        if len(seen) >= cap:
            break
        c += _expand_cidr(s)
    if c:
        per_source["subnets"] = c
    return seen, per_source


def _nw_norm_mac(mac):
    """Lowercase hex-only MAC for comparison (drops ``:``/``-``/``.``). Empty
    string for anything without 12 hex digits so a blank never false-matches."""
    # Keep only hex digits; anything but 12 of them is not a MAC.
    h = "".join(ch for ch in str(mac or "").lower() if ch in "0123456789abcdef")
    return h if len(h) == 12 else ""


def correlate_nw_records(devices, device_cache, ip=None, mac=None):
    """Pure cross-module stitch for the NW module: given the configured
    ``nw_devices`` list + the hub's per-device cache
    (``{device_id: {arp|macs|interfaces|endpoints: {"data": [...]}}}``), return
    every NW device that KNOWS about ``ip``/``mac`` — either because it IS that
    device (its mgmt address == ip → ``is_self``) or because a cached
    ARP/MAC/endpoint/interface row references the ip/mac (i.e. the host lives on
    that switch, on a specific port/VLAN).

    Used to add an ``nw`` leg to ``/api/device-detail`` so a searched IP is
    stitched to where it physically sits on the switched network. Pure (no hub,
    no I/O) so it is unit-testable without a spoke. Rows are returned verbatim
    (they already carry ``ip``/``mac``/``interface``/``vlan``)."""
    # Normalized search values.
    ip = (str(ip).strip() if ip else "") or None
    norm = _nw_norm_mac(mac) if mac else ""

    def _rows(entry, ep):
        """The cached data rows for one endpoint of a device (empty when none)."""
        env = entry.get(ep)
        data = env.get("data") if isinstance(env, dict) else None
        return data if isinstance(data, list) else []

    def _match(r):
        """True when a row has the searched IP or MAC."""
        if ip and str(r.get("ip", "")).strip() == ip:
            return True
        if norm and _nw_norm_mac(r.get("mac", "")) == norm:
            return True
        return False

    # Check each configured device against its cached rows.
    hits = []
    for dev in (devices or []):
        if not isinstance(dev, dict):
            continue
        did = dev.get("id")
        entry = (device_cache or {}).get(did) or {}
        # The device itself has this IP as its management address.
        is_self = bool(ip and str(dev.get("address", "")).strip() == ip)
        # Rows on this device that mention the IP or MAC.
        matched = {
            "arp":        [r for r in _rows(entry, "arp") if _match(r)],
            "mac":        [r for r in _rows(entry, "macs") if _match(r)],
            "endpoints":  [r for r in _rows(entry, "endpoints") if _match(r)],
            "interfaces": [r for r in _rows(entry, "interfaces") if _match(r)],
        }
        # Keep devices that match in any way.
        if is_self or any(matched.values()):
            hits.append({
                "device_id":   did,
                "name":        dev.get("name"),
                "address":     dev.get("address"),
                "object_type": dev.get("object_type"),
                "tenant_id":   dev.get("tenant_id"),
                "is_self":     is_self,
                **matched,
            })
    return hits


def dns_members_from_instances(instances, spoke_id):
    """Project Setup DNS records for one management spoke into worker members."""
    # Build a member for each DNS server on this spoke.
    members = []
    seen = set()
    for inst in instances or []:
        if not isinstance(inst, dict) or inst.get("spoke_id") != spoke_id:
            continue
        # The worker id and host are required.
        member_id = str(inst.get("member_id") or inst.get("name") or "").strip()
        host = str(inst.get("host") or "").strip()
        if not member_id or not host:
            raise HTTPException(
                status_code=400,
                detail="Each DNS server requires a Worker ID and host/IP.")
        # Worker ids must be unique.
        if member_id in seen:
            raise HTTPException(
                status_code=400,
                detail=f"Duplicate DNS Worker ID: {member_id}")
        seen.add(member_id)
        members.append({"id": member_id, "host": host})
    return members


# When each (tenant, source) scan-source failure was last logged. A source that
# keeps failing (e.g. a ClearPass API client without endpoint read rights) is
# logged once an hour instead of on every scan pass.
_SCAN_SOURCE_WARNED = {}
_SCAN_SOURCE_WARN_EVERY = 3600


def _scan_source_error(data):
    """Return the spoke's error message when a scan-source reply is a failure
    (status ERROR or FAILED), else None."""
    if isinstance(data, dict) and str(data.get("status", "")).upper() in ("ERROR", "FAILED"):
        return str(data.get("message") or data.get("error") or "spoke returned an error")[:300]
    return None


def _should_warn_scan_source(tenant_id, source, now=None):
    """True at most once every _SCAN_SOURCE_WARN_EVERY seconds for each (tenant, source)."""
    now = time.time() if now is None else now
    key = (tenant_id, source)
    last = _SCAN_SOURCE_WARNED.get(key)
    if last is not None and now - last < _SCAN_SOURCE_WARN_EVERY:
        return False
    _SCAN_SOURCE_WARNED[key] = now
    return True


def _snmp_silent_hosts(results):
    """Sorted "address (name)" labels of scanned hosts where every SNMP
    community was tried and none answered (``snmp_ok`` False). ``None`` means
    SNMP was never tried or was cut off, so those hosts are left out. False
    cannot tell a silent device from a probe error on the spoke, which the
    scanner swallows; the caller words the log accordingly. A host the spoke
    lists twice (identified and reachable) is named once."""
    return sorted({f"{d.get('address')} ({d.get('hostname') or d.get('object_type') or 'unnamed'})"
                   for d in results if isinstance(d, dict) and d.get("snmp_ok") is False})


def _public_scan_credential(record, include_vault_reference=False):
    """Expose selectable credential metadata, never resolved or inline secrets."""
    public = {key: record[key] for key in
              ("id", "name", "username", "tenant_id", "tenant_key")
              if key in record}
    # Setup edits the record, so it also needs its agent and vault reference.
    if include_vault_reference:
        if "spoke_id" in record:
            public["spoke_id"] = record["spoke_id"]
        ref = instance_vault._normalize_ref(record)
        if ref:
            public["vault_credential"] = ref
    for field in instance_vault.secret_field_names("nw_scan_credentials"):
        public[field + "_set"] = bool(record.get(field) or record.get("vault_credential"))
    return public


def _scan_credential_binding_allowed(record):
    """Whether a set may use the vault bucket it refers to. Tagging a set never
    grants another tenant's private bucket. Allowed buckets:
    - the set's own tenant's (an unassigned set belongs to Admin);
    - a tenant group's that tenant is a member of, never the reverse;
    - the shared tenant's;
    - the Global Admin slot: only a Global Admin can save a reference to it
      (instance_vault.validate_ref), so the tag is that admin's grant."""
    ref = instance_vault._normalize_ref(record)
    if not ref:
        return True
    bucket = ref["bucket"]
    owner = access.raw_tenant_id(record.get("tenant_id")) or access.ADMIN_TENANT_ID
    shared = access.shared_tenant_id()
    return bool(bucket == cred_vault.ADMIN_BUCKET
                or access.tenant_in(owner, bucket)
                or (shared and access.same_tenant(bucket, shared)))


def _scan_credential_scope_allowed(record, tenant_id):
    """Credentials belong to the exact scanned tenant, never its group members."""
    owner = record.get("tenant_id")
    tenant = str(tenant_id or "").strip() or access.ADMIN_TENANT_ID
    shared = access.shared_tenant_id()
    return (access.same_tenant(owner, tenant)
            or (shared and access.same_tenant(owner, shared))
            or (access.same_tenant(tenant, access.ADMIN_TENANT_ID)
                and not access.raw_tenant_id(owner)))


async def sync_dns_instance_topology(hub, instances, spoke_id,
                                     worker_secret=""):
    """Push Setup's DNS server list to its connected DNS Management spoke."""
    # Nothing to push when the spoke is not connected.
    if not spoke_id or hub._primary_key(spoke_id) not in hub.active_connections:
        return False
    # The member list, plus the worker secret when given.
    payload = {"members": dns_members_from_instances(instances, spoke_id)}
    if worker_secret:
        payload["worker_secret"] = worker_secret
    # Send it to the spoke; anything but SUCCESS/PARTIAL is a 502.
    result = await hub.request_response(
        spoke_id, "DNS_CLUSTER_CONFIG", payload, timeout=30.0)
    data = _unwrap_spoke(result)
    if data.get("status") not in ("SUCCESS", "PARTIAL"):
        raise HTTPException(
            status_code=502,
            detail=data.get("message", "DNS worker configuration failed"))
    return True


def register(app, hub, ctx):
    """Register nw routes on the Hub app."""
    # Pull the shared session and filter helpers out of ctx once for the route closures below.
    _session_user = ctx._session_user
    _is_admin = ctx._is_admin
    _is_tenant_admin = ctx._is_tenant_admin
    _filter_nw = ctx._filter_nw

    def _shared_nw_hidden(request, tenant=None):
        """The viewer's tenant has its own nw spoke, so shared nw devices and
        the shared nw spoke are hidden from it."""
        # Use the tenant from the query string when none is given.
        if tenant is None:
            tenant = request.query_params.get("tenant")
        return access.tenant_left_shared(
            hub, access.request_effective_tenant(_session_user(request), request, tenant), "nw")

    def _validate_nw_address(addr):
        """Validate a management IP address (see validate_nw_address)."""
        return validate_nw_address(addr)

    def _enforce_tenant_bind(request, cfg, kind):
        """Shared add/edit gate for tenant-scoped device/instance creation. A
        tenant-admin may bind ``cfg`` ONLY to a spoke in their own tenant (via
        ``cfg['spoke_id']``) and the record is bound to that tenant; Global Admin
        is unrestricted (record tenant defaults to the spoke's tenant). Plain
        users are rejected. Mutates ``cfg['tenant_id']`` in place. Raises 403 on
        violation."""
        # The caller and the spoke being bound to.
        sess = _session_user(request)
        spoke_id = cfg.get("spoke_id")
        # Non-admins must be tenant admins binding to their own tenant's spoke; the record takes
        # that tenant.
        if not _is_admin(sess):
            if not _is_tenant_admin(sess):
                raise HTTPException(status_code=403, detail=f"Tenant-admin access required to add a {kind}")
            if not spoke_id or not access.can_bind_spoke(hub, sess, spoke_id):
                raise HTTPException(status_code=403,
                                    detail=f"You can only bind a {kind} to a spoke assigned to your tenant")
            cfg["tenant_id"] = hub.state.get_spoke_tenant(spoke_id) or ""
        # Admins: default the record's tenant to the spoke's tenant.
        elif spoke_id and not cfg.get("tenant_id"):
            cfg["tenant_id"] = hub.state.get_spoke_tenant(spoke_id) or ""

    def _nw_devices_for_spoke(hub, spoke_id: str):
        """The device slice a spoke should receive (bound-to-it, else unbound)."""
        # Devices bound to this spoke, else all unbound devices.
        devices = (hub.state.system_state.get("global_config", {})
                   .get("nw_devices", []) or [])
        mine = [d for d in devices if isinstance(d, dict) and d.get("spoke_id")
                and hub._primary_key(d["spoke_id"]) == hub._primary_key(spoke_id)]
        if not mine:
            mine = [d for d in devices if isinstance(d, dict) and not d.get("spoke_id")]
        return mine

    def _project_nw_devices_for_push(devices):
        """Copy device dicts for the spoke payload (creds retained — runtime
        only). Mirrors main.py ``_project_nw_devices``."""
        import copy
        return [copy.deepcopy(d) for d in devices if isinstance(d, dict)]

    async def _nw_push_fleet(hub, spoke_id: str):
        """Re-push the bound device slice to a connected nw spoke."""
        # Nothing to push when the spoke is not connected.
        spoke_id = hub._primary_key(spoke_id) if spoke_id else None
        if not spoke_id or hub._primary_key(spoke_id) not in hub.active_connections:
            return False
        # Overlay any per-device Credential Vault secret (password / enable
        # secret / API token / SNMP community) just before the push, so the
        # plaintext lives only in the vault, not in global_config.
        tenant = access.nw_spoke_tenant(hub, spoke_id)
        devices = [device for device in _nw_devices_for_spoke(hub, spoke_id)
                   if instance_vault.allow_current_on_spoke(device, tenant)]
        slice_ = await instance_vault.overlay_many(hub, devices, "nw_devices")
        # Per-tenant poll knobs overlaid on the global defaults for the spoke's
        # owning tenant (see access.nw_poll_cfg_for_tenant).
        poll_cfg = access.nw_poll_cfg_for_tenant(hub, access.nw_spoke_tenant(hub, spoke_id))
        # The UPDATE_CONFIG payload: devices, the shared tenant id, and the poll settings.
        payload = {"devices": _project_nw_devices_for_push(slice_),
                   "shared_tenant_id": access.shared_tenant_id() or "",
                   **poll_cfg}
        # Send it to the spoke.
        msg = _hub_msg(spoke_id, "UPDATE_CONFIG", payload)
        await hub.send_to_spoke(msg)
        return True

    def _authz_nw_device(request, device_id, write=False):
        """Authorize + classify a per-device nw op by the device's OWNING
        tenant. Returns ``(dev, scope, spoke_id)``. Raises 404 (unknown id) /
        403 (no access). Mirrors ``_authz_firewall`` (firewall.py:17-46).

        ``scope`` folds the caller's tier with the device's tenancy
        (access.read_scope / write_scope): ``"full"`` (admin, or a device
        DEDICATED to the caller's own tenant → whole device), ``"filtered"``
        (a SHARED device → only the caller's tenant subnet slice via
        ``_filter_nw``), ``"deny"`` → 403. ``spoke_id`` resolves from the
        RECORD's ``spoke_id`` (per-tenant spokes), falling back to
        ``get_nw_spoke_for_tenant`` / ``get_nw_spoke_for_shared`` — never an
        unassigned fallback (no cross-tenant leak). Empty ``spoke_id`` → the
        caller raises 503 (device's spoke not connected)."""
        # Find the device; unknown ids are a 404.
        hub = app.state.hub
        devices = (hub.state.system_state.get("global_config", {}) or {}).get("nw_devices", []) or []
        dev = next((d for d in devices if isinstance(d, dict) and d.get("id") == device_id), None)
        if not dev:
            raise HTTPException(status_code=404, detail="Network device not found")
        # The caller's access level for the device's tenant; denied (or hidden shared) is a 403.
        sess = _session_user(request)
        tid = dev.get("tenant_id", "")
        scope = access.write_scope(sess, tid) if write else access.read_scope(sess, tid)
        if scope == "deny" or (scope == "filtered" and _shared_nw_hidden(request)):
            raise HTTPException(status_code=403,
                                detail="You do not have access to this network device")
        # Resolve the spoke from the record's spoke_id (per-tenant); if it's
        # unset/disconnected, fall back to the tenant/shared resolver (which
        # returns only a connected, approved, tenant-bound spoke — or None).
        spoke_id = dev.get("spoke_id") or ""
        if (not spoke_id
                or hub._primary_key(spoke_id) not in hub.active_connections):
            spoke_id = (hub.get_nw_spoke_for_shared()
                        if access.tenant_is_shared(tid)
                        else hub.get_nw_spoke_for_tenant(tid)) or ""
        if spoke_id and hub._primary_key(spoke_id) not in hub.active_connections:
            spoke_id = ""
        return dev, scope, spoke_id

    async def _filter_nw_optional(scope, request, data, endpoint, tenant,
                                  dedicated=False, spoke_id=None):
        """Apply the nw subnet filter ONLY when the reader is scoped or
        acting-as. A ``"full"``-scope reader (admin, or a device DEDICATED to
        the caller's own tenant) with no explicit ``?tenant=`` gets the whole
        device — preserves admin/own-tenant behavior. ``"filtered"`` (shared
        device) or an explicit ``?tenant=`` (admin acting-as) applies
        ``_filter_nw`` (shared → the viewer's session-tenant slice; acting-as
        → the named tenant's slice).

        ``dedicated`` — the device is bound to ONE tenant (not the shared
        tenant). A dedicated device's ENTIRE dataset belongs to that tenant, so
        it is never subnet-filtered: the subnet filter only makes sense on a
        SHARED device where many tenants' clients coexist and each sees only its
        own subnet slice. Without this, a dedicated gateway whose owning tenant
        has no (or non-covering) NetBox prefixes fails closed to an EMPTY view
        even though every record is legitimately theirs (mirrors the own-CPPM
        NAC bypass). ``spoke_id`` is the device's nw agent: an agent dedicated
        to a tenant makes the data that tenant's too (see access.filter_nw)."""
        # Dedicated devices and full-scope readers with no acting tenant get everything.
        if dedicated:
            return data
        if scope == "full" and not tenant:
            return data
        # Otherwise apply the tenant subnet filter.
        return await _filter_nw(request, data, endpoint, tenant, spoke_id=spoke_id)

    @app.get("/api/nw/devices")
    async def nw_list_devices(request: Request, tenant: str = None):
        """List the nw fleet, tenant-scoped. Admin → the whole fleet (all
        connected nw spokes). Non-admin → own-tenant + shared devices only
        (the shared-tenant-flag invariant); other-tenant / unassigned devices
        are admin-only. The hub config (``nw_devices``, tenant-stamped) is the
        AUTHORITATIVE visibility gate: live spoke rows are intersected with the
        reader's visible config set so a stale/leaky spoke can't surface a
        device the reader can't see (the cross-tenant leak this closes).

        Cache-first: serves the last-known whole-fleet snapshot tenant-filtered
        (``nw_cache_get_fleet_filtered``) WITHOUT blocking on live SSH — the
        cache is warmed continuously by spoke poll telemetry. When the snapshot
        is aging and a spoke is connected, a single background revalidate
        refreshes it for the next load; ``?refresh=1`` forces a live fetch. A
        cold miss with a connected spoke falls through to a blocking live fetch
        (which also seeds the cache, admin-only). No spoke + no cache → 503.
        ``?tenant=`` is accepted for signature compat (the fleet list is
        inventory, no IP to subnet-filter on)."""
        # The caller and whether they are a Global Admin.
        hub = app.state.hub
        sess = _session_user(request)
        is_admin = _is_admin(sess)
        # ADMIN (default) tenant EXPLICITLY selected in the picker (the WebUI
        # always sends ?tenant=<currentTenant>, and 'default' is the built-in
        # ADMIN scope): do NOT accumulate every tenant's devices into one
        # fleet-wide firehose. A Global Admin selects a SPECIFIC tenant to see
        # that tenant's devices; the default/ADMIN scope shows nothing on its
        # own. Clean + flagged so the UI prompts "select a tenant". Device
        # MANAGEMENT (add/edit/assign) lives on Setup → Network Devices
        # (/setup/nw-devices), which stays fleet-wide, so this only affects the
        # inventory/stats view. A truly unscoped admin call (tenant is None —
        # not the picker) still returns the whole fleet for programmatic
        # callers / the fleet cache warm path.
        # Tenant selector scoping: when the caller explicitly selects a SPECIFIC
        # tenant (the WebUI tenant picker sends ``?tenant=``; ``default`` is the
        # built-in global/"All tenants" scope, NOT a real tenant), scope the
        # fleet to that tenant — even for a Global Admin. Without this an admin
        # sees the whole fleet regardless of the selector (the cross-tenant leak
        # this closes). Only honored when the caller may access that tenant
        # (always true for a Global Admin; a tenant-admin/user is bounded to
        # their own tenants). ``default``/blank → no acting scope (global view).
        acting_tenant = None
        if tenant and tenant != "default" and access.check_tenant_access(sess, tenant):
            acting_tenant = tenant
        elif is_admin and tenant == "default":
            # The ADMIN scope is the ``default`` tenant itself (its own scanner,
            # subnets and scan-added devices): scope to that tenant's devices
            # (plus unassigned and shared), never the cross-tenant firehose.
            acting_tenant = "default"

        # Whether shared devices are hidden from this tenant.
        hide_shared = _shared_nw_hidden(request, acting_tenant or "")

        def _row_visible(tid):
            """Whether an nw_devices row (by ``tenant_id``) is visible to this
            request. Acting-as a specific tenant → only that tenant's dedicated
            devices + shared devices. Otherwise the existing rule: admin → all,
            non-admin → own-tenant + shared (``spoke_visible_to_session``)."""
            # Shared devices hidden from this tenant are never visible.
            if hide_shared and access.tenant_is_shared(tid):
                return False
            # Acting as a tenant: that tenant's devices, shared devices, and (for default)
            # unassigned ones. tenant_among is strict, so an acting tenant of only
            # spaces (an admin's ?tenant=%20) matches no unassigned device.
            if acting_tenant is not None:
                if acting_tenant == "default" and not str(tid or "").strip():
                    return True
                return access.tenant_among(tid, [acting_tenant]) or access.tenant_is_shared(tid)
            # Otherwise admins see everything, others their own tenants plus shared.
            return is_admin or access.spoke_visible_to_session(sess, tid)

        # Authoritative visibility: the hub config is the source of truth for
        # the device list (addresses/creds/tenant_id); the spoke adds live
        # reachability. A row is visible iff its tenant_id is admin / shared /
        # the reader's own (spoke_visible_to_session) — or, when acting-as a
        # selected tenant, only that tenant's + shared devices.
        all_devs = (hub.state.system_state.get("global_config", {}) or {}).get("nw_devices", []) or []
        visible = [d for d in all_devs if isinstance(d, dict)
                   and _row_visible(d.get("tenant_id", ""))]
        visible_ids = {d.get("id") for d in visible if d.get("id")}

        # The hub config ``name`` is authoritative for the DISPLAY name (it's
        # reconciled to the box's real hostname on each poll —
        # reconcile_nw_device_name). Overlay it onto the served rows so a name
        # reset shows immediately, regardless of what the spoke row / cache
        # still carries. Builds fresh row dicts (never mutates the cache).
        name_by_id = {d.get("id"): str(d.get("name")).strip()
                      for d in visible
                      if d.get("id") and str(d.get("name") or "").strip()}

        # Surface the box's identity datums (serial / base MAC / model / firmware
        # / hostname) captured on each poll, so an operator can positively ID the
        # physical device from the fleet list / detail without opening a session.
        # Pulled from the warm per-device cache (poll → device_info, mirrored to
        # the ``info`` envelope); absent until the device is first polled.
        def _device_identity(did):
            """The identity details (serial, MAC, model, firmware, hostname) cached from the
            device's last poll.
            """
            # The cached device info; none means no identity yet.
            env = hub.nw_cache_get_device(did, "info")
            info = (env or {}).get("data") if isinstance(env, dict) else None
            if not isinstance(info, dict):
                return {}
            # Keep only the fields that have a value.
            out = {}
            for k in ("serial", "mac", "model", "firmware", "hostname"):
                v = info.get(k)
                if v not in (None, ""):
                    out[k] = v
            return out

        # Identity details for every visible device.
        info_by_id = {did: _device_identity(did) for did in visible_ids}
        # NetBox site (from the site-scoped prefix of the address), recorded on each poll.
        for d in visible:
            if d.get("id") and isinstance(d.get("site"), dict):
                info_by_id.setdefault(d["id"], {})["site"] = d["site"]
            # Host OS record stitched to a management controller by hardware serial.
            hl = d.get("host_link")
            if d.get("id") and isinstance(hl, dict) and hl.get("name"):
                info_by_id.setdefault(d["id"], {})["linked_host"] = {
                    k: hl.get(k) for k in ("kind", "id", "name") if hl.get(k)}

        def _overlay_names(env):
            """Return a copy of the envelope with each row's name and identity details taken from
            the hub config.
            """
            # Leave anything that is not an envelope alone.
            if not isinstance(env, dict):
                return env
            rows = env.get("data")
            if isinstance(rows, list):
                def _merge(r):
                    """Return a copy of one row with the hub's name and identity details applied."""
                    if not isinstance(r, dict):
                        return r
                    rid = r.get("id")
                    extra = {}
                    if name_by_id.get(rid):
                        extra["name"] = name_by_id[rid]
                    extra.update(info_by_id.get(rid) or {})
                    return {**r, **extra} if extra else r
                # Replace the rows with the merged copies.
                env = {**env, "data": [_merge(r) for r in rows]}
            return env

        # Resolve the connected, approved nw spoke(s) to query for live data.
        # Admin → every connected nw spoke (whole fleet per spoke, no tenant
        # filter). Non-admin → the spoke(s) bound to the reader's own tenant(s)
        # + the shared-tenant spoke (shared devices live there); the spoke-side
        # tenant filter returns own+shared from each. No shared tenant → no
        # shared spoke (never the global fallback, which would leak the fleet).
        if is_admin:
            spokes = [s for s in (hub.get_all_spokes_by_type("nw") or [])
                      if s in hub.active_connections
                      and hub.approved_modules.get(s, False)]
            # Admins query with no tenant filter.
            spoke_to_tid = {s: "" for s in spokes}
        else:
            # Non-admins: the spoke for each of their tenants, plus the shared spoke unless hidden.
            spoke_to_tid = {}
            for t in ((sess or {}).get("user", {}).get("tenants") or []):
                s = hub.get_nw_spoke_for_tenant(t)
                if s:
                    spoke_to_tid[s] = t
            shared_tid = access.shared_tenant_id()
            if shared_tid and not hide_shared:
                s = hub.get_nw_spoke_for_shared()
                if s:
                    spoke_to_tid[s] = shared_tid
            # Keep only connected, approved spokes.
            spoke_to_tid = {s: t for s, t in spoke_to_tid.items()
                            if s in hub.active_connections
                            and hub.approved_modules.get(s, False)}
            spokes = list(spoke_to_tid)

        # Cache-first: serve the last-known fleet snapshot (tenant-filtered)
        # WITHOUT blocking on live SSH, then revalidate in the background when
        # it's aging and a spoke is up. ``?refresh=1`` forces a live fetch.
        force = _nw_truthy(request.query_params.get("refresh"))
        # Authoritative gate, the same for cached and live rows: only devices in
        # the reader's visible hub config. A device removed from the config
        # (or re-tenanted) vanishes at once, even from an older snapshot. When
        # acting-as a tenant we gate even with no visible devices, so an empty
        # scope yields an empty list rather than the unfiltered fleet.
        gate_by_config = bool(visible_ids) or acting_tenant is not None

        def _row_served(r):
            """Whether a row may be served: in the visible config when gating by config, else by
            tenant.
            """
            if gate_by_config:
                return r.get("id") in visible_ids
            return _row_visible(r.get("tenant_id", ""))

        # The cached fleet filtered to this reader (skipped when refresh is forced).
        cached = None if force else hub.nw_cache_get_fleet_filtered(_row_served)
        if cached is not None:
            # Serve the cache, with hub names applied and marked as cached.
            out = dict(_overlay_names(dict(cached.get("devices") or {})))
            out["cached"] = True
            out["fetched_at"] = cached.get("fetched_at")
            if not spokes:
                # Offline: no live spoke for the reader's slice. The cached rows
                # still carry their LAST up/down, which is now unknowable (the
                # spoke that probes them is gone) — showing it stale would badge
                # a since-crashed box as 'up'. Flip every served row to UNKNOWN
                # (reachable=None → the UI's yellow 'unknown' badge) so the
                # operator sees "can't tell" rather than a stale green. Fresh
                # dicts — never mutate the shared cache.
                rows = out.get("data")
                if isinstance(rows, list):
                    out["data"] = [
                        {**r, "reachable": None, "latency_ms": None}
                        if isinstance(r, dict) else r
                        for r in rows
                    ]
                out["stale"] = True
                out["message"] = (
                    "Network Devices spoke offline — reachability unknown "
                    "(showing last-known inventory)")
            else:
                # Spoke online: refresh in the background if the snapshot is getting old.
                age = time.time() - float(cached.get("fetched_at") or 0.0)
                if age > _NW_SERVE_MAX_AGE_S:
                    _nw_spawn_refresh("__fleet__", lambda: _nw_bg_refresh_fleet(hub),
                                      min_gap_s=_NW_SERVE_MAX_AGE_S)
            return out

        if not spokes:
            # Cold miss AND no live spoke → nothing to serve.
            raise HTTPException(status_code=503,
                                detail="Network Devices spoke not connected")

        # Merged rows, ids already seen, and how many spokes answered.
        # Fan out NW_LIST_DEVICES (admin: {} = whole fleet per spoke; non-admin:
        # {"tenant": tid} = own+shared from that spoke) + merge rows by id.
        merged, seen, answered = [], set(), 0
        # Ask each spoke for its devices (filtered to the reader's tenant) and merge them by id.
        # All spokes at once; merged in spoke order, so duplicates resolve as before.
        def _payload(sid):
            tid = spoke_to_tid.get(sid, "")
            return {"tenant": tid} if tid else {}
        results = await asyncio.gather(
            *(hub.request_response(sid, "NW_LIST_DEVICES", _payload(sid), timeout=20.0)
              for sid in spokes),
            return_exceptions=True)
        for sid, result in zip(spokes, results):
            try:
                if isinstance(result, BaseException):
                    raise result
                env = access.unwrap_spoke(result)
                rows = env.get("data") if isinstance(env, dict) else None
                if isinstance(rows, list):
                    answered += 1
                    for r in rows:
                        if isinstance(r, dict) and r.get("id") and r["id"] not in seen:
                            seen.add(r["id"])
                            merged.append(r)
            except Exception as e:
                logger.warning("nw_list_devices: spoke %s fetch failed: %s", sid, e)

        # Drop rows the reader may not see.
        if gate_by_config:
            merged = [r for r in merged if _row_served(r)]

        # The merged result.
        env = {"status": "SUCCESS", "data": merged,
               "message": f"{len(merged)} device(s)"}
        # The global cache holds the WHOLE fleet (last admin fetch) so the
        # offline path serves a complete, filterable snapshot — only update it
        # from a whole-fleet (admin) fetch, never a non-admin subset NOR an
        # admin acting-as a single tenant (``env`` is a scoped subset there).
        if is_admin and acting_tenant is None and answered:
            try:
                await hub.nw_cache_set_fleet(env)
            except Exception:
                logger.debug("nw_list_devices: cache set failed", exc_info=True)
        # Return it with hub names applied.
        return _overlay_names(env)

    # ── topology ─────────────────────────────────────────────────────────────
    # Registered BEFORE /api/nw/{device_id}/{endpoint}: FastAPI matches in
    # registration order, so "/api/nw/topology/manual" would otherwise be
    # swallowed by the two-segment device catch-all as device_id="topology".

    if hasattr(hub, "cache_register_feed"):
        hub.cache_register_feed(_NW_TOPO_NS, nw_topology_feed)

    async def _nw_topology_prebuilt(hub, tid, infer, fleet):
        """Tenant ``tid``'s pre-built map, or None when it can't be used.

        It is used only when its authorization digest matches the one for
        this request's own device list right now (see _nw_topology_authz),
        which makes it exactly what the live build would return. On a
        mismatch a rebuild starts and this request builds live.

        The same happens to a map built from a NetBox list that was missing,
        invalidated or past its hourly refresh (no NetBox spoke yet after a
        restart, a failed list call) once the hub holds a newer one, so the
        map does not go without its NetBox gear, or keep the pre-restart
        list, for another hour. A map built from current lists is not
        checked, so the lists' own hourly refresh rebuilds nothing. This is
        not in the digest: a page read takes the digest before a cold build
        fetches the lists, so it would never match."""
        job = _nw_topology_job(hub, tid, infer)
        ns, key = job.ns, job.key
        try:
            authz = await _nw_topology_authz(hub, tid, fleet, infer, known_only=True)
            graph = await hub.cache_read(ns, key, job.fetch, tenants=job.tenants,
                                         lane=job.lane, refresh_s=job.refresh_s)
        except Exception as e:  # noqa: BLE001 - the live build still answers
            logger.info("nw_topology: pre-built map for %s unavailable (%s)", tid, e)
            return None
        if not isinstance(graph, dict) or graph.get("_authz") != authz:
            # Rebuild only when the map is out of date for the tenant itself.
            # A reader whose rights narrow the tenant's device list just builds
            # live; rebuilding for them would restart the build on every load.
            own = _nw_topology_fleet(hub, tid)
            try:
                if own == fleet:
                    want = authz
                else:
                    want = await _nw_topology_authz(hub, tid, own, infer, known_only=True)
            except Exception:  # noqa: BLE001 - unknown: rebuild to be safe
                want = None
            if not isinstance(graph, dict) or graph.get("_authz") != want:
                hub.cache_refresh(ns, (key,), exact=True)
            return None
        behind = graph.get("_nb_behind")
        if isinstance(behind, dict) and _nw_netbox_newer(hub, behind):
            hub.cache_refresh(ns, (key,), exact=True)
            return None
        out = {k: v for k, v in graph.items() if k not in ("_authz", "_nb_behind")}
        if "_source_at" in graph:
            out["source_at"] = graph["_source_at"]
        return hub.cache_annotate(out, ns, key)

    @app.get("/api/nw/topology")
    async def nw_topology(request: Request, tenant: str = None):
        """The network map: nodes and links assembled from LLDP adjacencies,
        NetBox inventory, switch MAC tables and operator-declared gear.

        Tenant-scoped exactly like ``/api/nw/devices``: a Global Admin sitting in
        the ADMIN (``default``) scope maps the default tenant's OWN devices
        (never every tenant's topology fused into one mesh — a map is only
        coherent within one tenant's slice). An explicit
        ``?tenant=`` scopes even an admin to that tenant; a non-admin sees their
        own + shared devices.

        Pre-built: with a tenant selected (the WebUI always sends one) the
        map comes from the hub cache, where the refresher rebuilds each
        tenant's map from the warm LLDP/MAC/NetBox caches at most hourly
        (see nw_topology_feed). Otherwise it is built
        here from the same caches WITHOUT blocking on live SSH. Either way
        aging per-device entries get a background revalidate. ``?refresh=1``
        gathers live from every visible device first (bounded concurrency) —
        expensive, so it is the explicit "Refresh topology" button, not the
        page load — then rebuilds the cached map.

        ``?infer=0`` drops MAC-table inference and shows only links something
        actually asserted (LLDP or a human)."""
        # The caller and whether they are a Global Admin.
        hub = app.state.hub
        sess = _session_user(request)
        is_admin = _is_admin(sess)
        # ADMIN (default) tenant explicitly selected in the picker: the WebUI
        # always sends ?tenant=<currentTenant> and 'default' is the built-in
        # ADMIN scope. Same rule as the device inventory — see nw_list_devices.
        # check_tenant_access is an exact match, so for a non-admin the
        # selection is also their effective tenant: the map depends only on it.
        acting_tenant = None
        if tenant and tenant != "default" and access.check_tenant_access(sess, tenant):
            acting_tenant = tenant
        elif is_admin and tenant == "default":
            # The ADMIN scope is the ``default`` tenant itself (its own scanner,
            # subnets and scan-added devices): scope to that tenant's devices
            # (plus unassigned and shared), never the cross-tenant firehose.
            acting_tenant = "default"

        # Whether shared devices are hidden from this tenant.
        hide_shared = _shared_nw_hidden(request, acting_tenant or "")

        def _row_visible(tid):
            """Whether a device of tenant tid is visible to this request (same rule as the device
            list).
            """
            if acting_tenant is not None:
                return _nw_topo_visible(tid, acting_tenant, hide_shared)
            if hide_shared and access.tenant_is_shared(tid):
                return False
            return is_admin or access.spoke_visible_to_session(sess, tid)

        # Visible devices from the hub config.
        all_devs = (hub.state.system_state.get("global_config", {}) or {}).get("nw_devices", []) or []
        fleet = [d for d in all_devs if isinstance(d, dict)
                 and _row_visible(d.get("tenant_id", ""))]

        # Per-device authorization is re-run through _authz_nw_device (rather
        # than trusted from _row_visible alone) so the topology can never widen
        # what a caller may read from a device — and it hands back the spoke.
        authed, spoke_by_id, scope_by_id = [], {}, {}
        for dev in fleet:
            did = dev.get("id")
            if not did:
                continue
            try:
                _d, scope, spoke_id = _authz_nw_device(request, did)
            except HTTPException:
                continue
            authed.append(dev)
            spoke_by_id[did] = spoke_id
            scope_by_id[did] = scope
        fleet = authed

        # Whether to fetch live first, and whether to infer links from MAC tables.
        force = _nw_truthy(request.query_params.get("refresh"))
        infer = not (request.query_params.get("infer") in ("0", "false", "no"))

        def _revalidate():
            """Stale-while-revalidate: refresh aging per-device entries in the
            background for the NEXT build (never after a forced live fetch).
            On the pre-built path that next build is the hourly one: the
            refreshed LLDP and MAC rows do not rebuild the map. The owner set
            the map to refresh at most hourly ("there is not that much change
            in the environment"); Refresh from devices rebuilds at once. The
            rows also serve the per-device LLDP and MAC views."""
            if force:
                return
            for dev in fleet:
                did = dev["id"]
                # Only devices with a spoke whose cache is older than the window.
                if not spoke_by_id.get(did):
                    continue
                if time.time() - hub.nw_cache_device_fetched_at(did) <= _NW_TOPO_REFRESH_S:
                    continue
                # Refresh each stale endpoint, sending the device's tenant along.
                payload = {"device_id": did}
                if dev.get("tenant_id"):
                    payload["tenant"] = dev["tenant_id"]
                for endpoint, cmd in (("lldp", "NW_GET_LLDP_NEIGHBORS"),
                                      ("macs", "NW_GET_MAC_TABLE")):
                    if endpoint == "macs" and not infer:
                        continue
                    _nw_spawn_refresh(
                        f"{did}:{endpoint}",
                        (lambda d=did, e=endpoint, c=cmd, s=spoke_by_id[did], p=payload:
                         _nw_bg_refresh_device(hub, d, e, s, c, p, 30.0)),
                        min_gap_s=_NW_SERVE_MAX_AGE_S)

        # The pre-built map, when it is exactly what this request may see.
        if acting_tenant and not force:
            graph = await _nw_topology_prebuilt(hub, acting_tenant, infer, fleet)
            if graph is not None:
                _revalidate()
                return graph

        async def _gather(device_id, endpoint, spoke_cmd, timeout):
            """Live-fetch one device endpoint and seed the cache. Never raises:
            one unreachable switch must not blank the whole map."""
            # No connected spoke for this device: nothing to fetch.
            spoke_id = spoke_by_id.get(device_id) or ""
            if not spoke_id:
                return
            # Send the device's tenant along with the request.
            dev = next((d for d in fleet if d.get("id") == device_id), {})
            payload = {"device_id": device_id}
            if dev.get("tenant_id"):
                payload["tenant"] = dev["tenant_id"]
            # Fetch from the spoke and cache the unwrapped result.
            try:
                result = await hub.request_response(spoke_id, spoke_cmd, payload,
                                                    timeout=timeout)
                await hub.nw_cache_set_device(device_id, endpoint,
                                              access.unwrap_spoke(result))
            except Exception as e:
                logger.warning("nw_topology: live %s for %s failed: %s",
                               endpoint, device_id, e)

        if force:
            # Bounded fan-out: a big fleet would otherwise open one SSH session
            # per device per datum all at once and starve the spoke.
            sem = asyncio.Semaphore(4)

            async def _one(device_id, endpoint, cmd, timeout):
                """Fetch one device endpoint, at most 4 at a time."""
                async with sem:
                    await _gather(device_id, endpoint, cmd, timeout)

            # LLDP neighbours for every device, plus MAC tables when inferring links.
            jobs = []
            for dev in fleet:
                did = dev["id"]
                jobs.append(_one(did, "lldp", "NW_GET_LLDP_NEIGHBORS", 30.0))
                if infer:
                    jobs.append(_one(did, "macs", "NW_GET_MAC_TABLE", 30.0))
            if jobs:
                await asyncio.gather(*jobs, return_exceptions=True)

        async def _scoped(dev, endpoint, rows):
            """Apply the same per-device subnet filter the per-device views use.

            LLDP rows carry the REMOTE device's management IP, so on a SHARED
            switch an unfiltered map would hand a scoped tenant another
            tenant's gear. A DEDICATED device's whole dataset belongs to its
            tenant and is never filtered (the subnet filter only makes sense
            where many tenants' clients coexist).
            """
            # Dedicated: bound to one tenant that is not the shared tenant.
            tid = dev.get("tenant_id", "")
            dedicated = bool(tid) and not access.tenant_is_shared(tid)
            out = await _filter_nw_optional(scope_by_id.get(dev["id"], "full"),
                                            request, {"data": rows}, endpoint,
                                            acting_tenant, dedicated, dev.get("spoke_id"))
            # Only dict rows survive.
            got = out.get("data") if isinstance(out, dict) else None
            return [r for r in (got or []) if isinstance(r, dict)]

        async def _filter_netbox(rows):
            """NetBox devices inside the reader's prefixes."""
            filtered = await _filter_nw(request, {"data": rows}, "netbox_devices",
                                        acting_tenant)
            got = filtered.get("data") if isinstance(filtered, dict) else None
            return [r for r in (got or []) if isinstance(r, dict)]

        # Build the map live; the declared gear is the acting (or caller's) tenant's.
        cfg_tid = acting_tenant or _nw_caller_tenant(sess, None)
        graph = await _nw_topology_assemble(hub, fleet, infer, cfg_tid, _scoped,
                                            _filter_netbox)
        _revalidate()

        if force:
            # The cached maps now lag the data just gathered: rebuild them.
            nw_topology_rebuild_showing(hub, fleet, also=(acting_tenant or cfg_tid,))
            # Write LLDP's live truth back into NetBox as real cables, so it
            # persists past nw's in-memory cache — but only on an explicit scan
            # (``?refresh=1``), never on a routine page load, and only for
            # "lldp"-sourced edges (a real, confirmed adjacency — never a "mac"
            # guess). Fire-and-forget: a slow/broken NetBox must never make the
            # topology view itself slow or fail.
            netbox = hub.get_spoke_by_type("ipam")
            links = netbox_lldp_links(graph) if netbox else []
            if links:
                slug = str((hub.state.get_tenant(cfg_tid) or {}).get(
                    "netbox_tenant_slug") or "").strip() if cfg_tid else ""
                asyncio.create_task(_nw_sync_lldp_netbox(hub, netbox, links, slug))

        # Return the map.
        return graph

    @app.get("/api/nw/topology/manual")
    async def nw_topology_manual_get(request: Request, tenant: str = None):
        """The operator-declared devices and links for a tenant (the editable
        half of the map)."""
        # The caller's tenant (an explicit "default" counts as none).
        hub = app.state.hub
        sess = _session_user(request)
        tid = _nw_caller_tenant(sess, tenant if tenant != "default" else None)
        return {"status": "ok", "tenant_id": tid, **_nw_topology_cfg(hub, tid)}

    @app.post("/api/nw/topology/manual")
    async def nw_topology_manual_set(request: Request):
        """Replace a tenant's declared topology. Body:
        ``{"tenant": "...", "devices": [...], "links": [...]}`` — either list may
        be omitted to leave that half untouched.

        A declared device is ``{name, mac?, ip?, kind?, note?}``; ``mac``/``ip``
        are what let MAC-table inference recognise the far end of a port and
        name it, which is how a device that speaks no LLDP gets onto the map.
        A declared link is ``{a, a_port?, b, b_port?, note?}`` where ``a``/``b``
        are a device id, name, IP or MAC."""
        hub = app.state.hub
        sess = _session_user(request)
        # Admins or tenant admins only.
        if not (_is_admin(sess) or _is_tenant_admin(sess)):
            raise HTTPException(status_code=403, detail="admin or tenant-admin required")
        # Read the JSON body; a bad body counts as empty, and it must be an object.
        try:
            data = await request.json()
        except Exception:
            data = {}
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="body must be an object")
        # The tenant whose topology is being replaced.
        tid = _nw_caller_tenant(sess, data.get("tenant"))

        def _clean(items, keys, required):
            """Return the dict items with the given keys as trimmed strings, dropping ones missing a
            required key and giving each an id.
            """
            if not isinstance(items, list):
                raise HTTPException(status_code=400,
                                    detail="devices/links must be lists")
            out = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                row = {k: str(item.get(k) or "").strip() for k in keys}
                if any(not row.get(k) for k in required):
                    continue
                row["id"] = str(item.get("id") or "").strip() or uuid.uuid4().hex[:12]
                out.append(row)
            return out

        # Copy the tenant's stored config so it is replaced as a whole.
        gc = hub.state.system_state.get("global_config", {})
        tmap = dict(gc.get("nw_tenant_cfg") or {})
        cur = dict(tmap.get(tid) or {})
        topo = dict(cur.get("topology") or {})
        # Replace whichever lists were sent.
        if "devices" in data:
            topo["devices"] = _clean(
                data["devices"], ("name", "mac", "ip", "kind", "note"), ("name",))
        if "links" in data:
            topo["links"] = _clean(
                data["links"], ("a", "a_port", "b", "b_port", "note"), ("a", "b"))
        # Save it back.
        cur["topology"] = topo
        tmap[tid] = cur
        gc["nw_tenant_cfg"] = tmap
        hub.state.system_state["global_config"] = gc
        hub.state._mark_dirty()
        # Rebuild the tenant's cached maps with the new gear.
        nw_topology_rebuild(hub, tid)
        return {"status": "ok", "tenant_id": tid, **_nw_topology_cfg(hub, tid)}

    @app.get("/api/nw/{device_id}/{endpoint}")
    async def nw_get_device_data(request: Request, device_id: str, endpoint: str,
                                 tenant: str = None):
        """Per-device nw data (info|macs|arp|interfaces|endpoints|vlans),
        tenant-gated. ``_authz_nw_device`` resolves the device record, classifies
        the read scope, and resolves the spoke from the record's ``spoke_id``
        (per-tenant) — 404 unknown, 403 other-tenant/unassigned, 503 spoke down.

        ``endpoint`` selects the device sub-resource → the NW_GET_<X> command.
        Results are subnet-filtered via ``_filter_nw`` ONLY when the reader is
        scoped (shared device → ``"filtered"``) or acting-as (``?tenant=``); a
        ``"full"``-scope reader (admin, or a device dedicated to the caller's
        own tenant) with no explicit tenant gets the whole device (preserves
        admin/own-tenant behavior). MAC/ARP/interfaces carry IPs; info does not.

        Cache-first: serves the last-known raw per-device endpoint envelope
        (scope-filtered) WITHOUT blocking on live SSH — the cache is warmed by
        spoke poll telemetry. When the entry is aging and the spoke is up, a
        single background revalidate refreshes it for the next load;
        ``?refresh=1`` (or the per-device poll button) forces a live fetch. A
        cold miss with a connected spoke falls through to a blocking live fetch
        (which also seeds the cache). The cache is gated by the same
        ``_authz_nw_device`` check, so a non-admin can't fetch another tenant's
        device cache."""
        # The spoke command for each supported endpoint.
        hub = app.state.hub
        command_map = {
            "info":       "NW_GET_DEVICE_INFO",
            "macs":       "NW_GET_MAC_TABLE",
            "arp":        "NW_GET_ARP",
            "interfaces": "NW_GET_INTERFACES",
            "endpoints":  "NW_GET_ENDPOINTS",  # fused ARP+MAC unique IP/MAC list
            "vlans":      "NW_GET_VLANS",       # per-VLAN rollup
            "lldp":       "NW_GET_LLDP_NEIGHBORS",  # adjacencies for the map
        }
        # Unsupported endpoints are a 400.
        spoke_cmd = command_map.get(endpoint)
        if not spoke_cmd:
            raise HTTPException(status_code=400, detail=f"Endpoint {endpoint} not supported by nw module")
        logger.debug("relay GET /api/nw/%s/%s tenant=%s", device_id, endpoint, tenant)
        # Authorize the read; this also finds the device's spoke.
        dev, scope, spoke_id = _authz_nw_device(request, device_id)
        tid = dev.get("tenant_id", "")
        # A device bound to ONE (non-shared) tenant is DEDICATED: its whole
        # dataset belongs to that tenant, so it is never subnet-filtered (the
        # subnet filter only makes sense on a SHARED device). Without this, a
        # dedicated gateway whose owning tenant has no (or non-covering) NetBox
        # prefixes fails closed to an empty view even under an explicit
        # ``?tenant=`` — mirrors the own-CPPM NAC bypass.
        dedicated = bool(tid) and not access.tenant_is_shared(tid)
        # Defense-in-depth: re-check on the spoke via the tenant filter (the
        # spoke rejects a device whose tenant_id is neither the passed tenant
        # nor the shared tenant — Stage 1).
        relay_payload = {"device_id": device_id}
        if tid:
            relay_payload["tenant"] = tid
        # Live timeout for this endpoint.
        # endpoints/vlans run three sequential SSH gathers (arp+mac+interfaces)
        # on the spoke, so the 5s default relay timeout is far too short — give
        # them room; lldp walks every port's neighbour detail and is slow on a
        # big chassis; the single-datum views get a comfortable margin too.
        timeout = 45.0 if endpoint in ("endpoints", "vlans") else (
            30.0 if endpoint == "lldp" else 20.0)

        # Cache-first: serve the last-known endpoint value WITHOUT blocking on
        # live SSH, then revalidate in the background when it's aging and the
        # spoke is up. ``?refresh=1`` forces a live fetch (cold path below).
        force = _nw_truthy(request.query_params.get("refresh"))
        # The cached value (skipped when refresh is forced).
        cached = None if force else hub.nw_cache_get_device(device_id, endpoint)
        if cached is not None:
            # Serve it tenant-filtered and marked as cached (stale when the spoke is down).
            filtered = await _filter_nw_optional(scope, request, cached, endpoint, tenant, dedicated,
                                                   dev.get("spoke_id"))
            fetched_at = hub.nw_cache_device_fetched_at(device_id)
            if isinstance(filtered, dict):
                filtered = dict(filtered)
                filtered["cached"] = True
                filtered["fetched_at"] = fetched_at
                if not spoke_id:
                    filtered["stale"] = True
            # Refresh it in the background when it is getting old.
            if spoke_id and (time.time() - fetched_at) > _NW_SERVE_MAX_AGE_S:
                _nw_spawn_refresh(
                    f"{device_id}:{endpoint}",
                    lambda: _nw_bg_refresh_device(hub, device_id, endpoint,
                                                  spoke_id, spoke_cmd, relay_payload, timeout),
                    min_gap_s=_NW_SERVE_MAX_AGE_S)
            return filtered

        if not spoke_id:
            # Cold miss AND no live spoke → nothing to serve.
            raise HTTPException(status_code=503,
                                detail="Network Devices spoke not connected")
        # A device that just failed a live fetch is not asked again on every page
        # request (nothing is cached to serve); ?refresh=1 still forces one.
        fail_key = f"{device_id}:{endpoint}"
        if not force and time.time() - _NW_BG_LAST_FAIL.get(fail_key, 0.0) < _NW_BG_FAIL_FLOOR_S:
            raise HTTPException(status_code=503,
                                detail="Device did not answer recently; retrying later")
        # Fetch live, cache the result, and return it tenant-filtered.
        try:
            result = await hub.request_response(spoke_id, spoke_cmd, relay_payload,
                                                timeout=timeout)
            data = access.unwrap_spoke(result)
            if getattr(hub, "_nw_failed_envelope", lambda d: False)(data):
                _NW_BG_LAST_FAIL[fail_key] = time.time()
            else:
                _NW_BG_LAST_FAIL.pop(fail_key, None)
            await hub.nw_cache_set_device(device_id, endpoint, data)
            return await _filter_nw_optional(scope, request, data, endpoint, tenant, dedicated,
                                              dev.get("spoke_id"))
        # Pass HTTP errors through.
        except HTTPException:
            raise
        except Exception as e:
            _NW_BG_LAST_FAIL[fail_key] = time.time()
            # A slow/timed-out live fetch shouldn't blank the tab — serve the
            # last-known cached value (marked stale, scope-filtered) if we have
            # one, so a heavy gateway that occasionally overruns still shows data.
            cached = hub.nw_cache_get_device(device_id, endpoint)
            if cached is not None:
                logger.warning("nw_get_device_data live fetch failed (%s/%s: %s)"
                               " — serving cached", device_id, endpoint, e)
                filtered = await _filter_nw_optional(scope, request, cached, endpoint, tenant, dedicated,
                                                   dev.get("spoke_id"))
                if isinstance(filtered, dict):
                    filtered = dict(filtered)
                    filtered["stale"] = True
                return filtered
            # No cached copy either: report a 500.
            logger.exception("nw_get_device_data failed (%s/%s)", device_id, endpoint)
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/nw/{device_id}/config")
    async def nw_run_config(device_id: str, request: Request):
        """Apply a CLI/REST config snippet to a device. Body:
        ``{"commands": ["...", ...]}``. Returns the spoke's applied/errors lists.

        Tenant-scoped via ``_authz_nw_device(write=True)``: a Global Admin may
        configure any device; a tenant admin may configure devices DEDICATED to
        its own tenant (and, as a shared-infra writer, the shared device) — any
        other/unassigned device is denied. Resolves the spoke from the device
        record's ``spoke_id`` (per-tenant) so a config push lands on the spoke
        that owns the device."""
        hub = app.state.hub
        # Read the JSON body; a bad body counts as empty.
        try:
            data = await request.json()
        except Exception:
            data = {}
        # The command list must be a list.
        commands = (data or {}).get("commands", []) if isinstance(data, dict) else []
        if not isinstance(commands, list):
            raise HTTPException(status_code=400, detail="commands must be a list")
        # Authorize the write; this also finds the device's spoke.
        dev, _scope, spoke_id = _authz_nw_device(request, device_id, write=True)
        if not spoke_id:
            raise HTTPException(status_code=503,
                                detail="Network Devices spoke not connected")
        # Send the commands to the spoke and return its reply.
        try:
            result = await hub.request_response(spoke_id, "NW_RUN_CONFIG",
                                                {"device_id": device_id,
                                                 "commands": commands,
                                                 "tenant": dev.get("tenant_id", "")})
            return access.unwrap_spoke(result)
        # Pass HTTP errors through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("nw_run_config failed (%s)", device_id)
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/nw/{device_id}/poll")
    async def nw_poll_device(device_id: str, request: Request):
        """POLL NOW for one network device: run a full probe+info+interfaces+
        arp+mac poll on the spoke, then upsert the device + its interfaces into
        NetBox via ``NETBOX_SYNC_NW_DEVICE``. Returns the poll results + a NetBox
        push summary. Driven by the WebUI "Poll Now" button on the Devices table.

        Tenant-scoped via ``_authz_nw_device``: a Global Admin may poll any
        device; a tenant admin may poll devices it can see (own-tenant + shared);
        other/unassigned devices are denied."""
        hub = app.state.hub
        _authz_nw_device(request, device_id, write=False)  # 404/403 by tenant ownership
        # Run the poll (and NetBox push) through the hub.
        try:
            result = await hub.poll_nw_device(device_id)
            # Fold the poll's rich result into the per-device cache so a later
            # page load (spoke offline) still reflects the last probe.
            if isinstance(result, dict):
                await hub.nw_cache_set_poll(device_id, result)
            return result
        # Pass HTTP errors through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("nw_poll_device failed (%s)", device_id)
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/setup/nw-devices")
    async def get_nw_devices(request: Request):
        """Return the configured network devices visible to the caller."""
        hub = app.state.hub
        devices = hub.state.system_state.get("global_config", {}).get("nw_devices", [])
        # Tenant-scope the device list (shared + own visible; other/unassigned
        # admin-only). Object-level IP filtering + the write gate are unchanged.
        sess = _session_user(request)
        if not _is_admin(sess):
            devices = [d for d in devices
                       if access.spoke_visible_to_session(sess, (d or {}).get("tenant_id", ""))]
        # Each row also carries ``tenant_key`` (Managed Devices groups by it).
        return {"nw_devices": access.with_tenant_keys(devices)}

    @app.get("/setup/nw-poll-config")
    async def get_nw_poll_config(request: Request):
        """Module-level nw poll cadence + anti-stampede knobs. ``default_poll_interval``
        (seconds) is the fallback each nw spoke applies to any device that doesn't
        set its own (device-level always wins); null/absent → the spoke's built-in
        6h. ``poll_jitter_frac`` (0..0.9), ``max_poll_per_tick`` (1..100) and
        ``max_poll_concurrency`` (1..50) tune the spoke's stampede protection;
        null → the spoke's built-in defaults."""
        hub = app.state.hub
        # Read the stored settings (None means the spoke default).
        gc = hub.state.system_state.get("global_config", {}) or {}
        return {"default_poll_interval": gc.get("nw_poll_default_interval"),
                "poll_jitter_frac": gc.get("nw_poll_jitter_frac"),
                "max_poll_per_tick": gc.get("nw_poll_max_per_tick"),
                "max_poll_concurrency": gc.get("nw_poll_max_concurrency"),
                "ping_interval": gc.get("nw_ping_interval")}

    @app.post("/setup/nw-poll-config")
    async def set_nw_poll_config(request: Request):
        """Save the module-level nw poll settings and re-push every nw spoke (admin only)."""
        # Admins only.
        hub = app.state.hub
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin required")
        # Read and validate the default poll interval (an integer, or null for the spoke default).
        data = await request.json()
        raw = data.get("default_poll_interval")
        try:
            val = None if raw in (None, "", "null") else int(raw)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="default_poll_interval must be an integer or null")

        def _opt_num(key, cast, lo, hi):
            """Parse an optional numeric knob: null/absent → None (spoke default),
            else cast + clamp to [lo, hi]."""
            # Null or blank means use the spoke default.
            v = data.get(key)
            if v in (None, "", "null"):
                return None
            try:
                return max(lo, min(cast(v), hi))
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail=f"{key} must be numeric or null")

        # Read and clamp the optional anti-stampede settings.
        jitter = _opt_num("poll_jitter_frac", float, 0.0, 0.9)
        per_tick = _opt_num("max_poll_per_tick", int, 1, 100)
        concurrency = _opt_num("max_poll_concurrency", int, 1, 50)
        # Reachability sweep cadence: 0 disables the ICMP ping sweep, else
        # clamp to a sane [30s, 24h] band; null → the spoke's 5-min default.
        ping_raw = data.get("ping_interval")
        if ping_raw in (None, "", "null"):
            ping_interval = None
        else:
            try:
                ping_interval = int(ping_raw)
            except (TypeError, ValueError):
                raise HTTPException(status_code=400,
                                    detail="ping_interval must be an integer or null")
            if ping_interval != 0:
                ping_interval = max(30, min(ping_interval, 86400))

        # Save everything to the global config.
        gc = hub.state.system_state.get("global_config", {})
        gc["nw_poll_default_interval"] = val
        gc["nw_poll_jitter_frac"] = jitter
        gc["nw_poll_max_per_tick"] = per_tick
        gc["nw_poll_max_concurrency"] = concurrency
        gc["nw_ping_interval"] = ping_interval
        hub.state.system_state["global_config"] = gc
        hub.state._mark_dirty()
        # Re-push every connected nw spoke so the new module config takes effect.
        pushed = 0
        for sid in (hub.get_all_spokes_by_type("nw") or []):
            if await _nw_push_fleet(hub, sid):
                pushed += 1
        # Report the saved values and how many spokes were updated.
        return {"status": "ok", "default_poll_interval": val,
                "poll_jitter_frac": jitter, "max_poll_per_tick": per_tick,
                "max_poll_concurrency": concurrency,
                "ping_interval": ping_interval, "pushed": pushed}

    @app.get("/setup/nw-netbox-import")
    async def get_nw_netbox_import(request: Request):
        """NetBox→NW import config (NetBox = fleet source of truth): which NetBox
        device roles get imported into the nw fleet, object_type mapping, cadence."""
        # Read the stored import config.
        hub = app.state.hub
        gc = hub.state.system_state.get("global_config", {}) or {}
        return {"nw_netbox_import": gc.get("nw_netbox_import", {}) or {}}

    @app.post("/setup/nw-netbox-import")
    async def set_nw_netbox_import(request: Request):
        """Save the NetBox-to-NW import config (admin only)."""
        # Admins only.
        hub = app.state.hub
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin required")
        # Read the config (wrapped in "config" or bare); roles may be a comma-separated string.
        data = await request.json()
        cfg = data.get("config", data) or {}
        roles = cfg.get("roles")
        if isinstance(roles, str):
            roles = [r.strip() for r in roles.split(",") if r.strip()]
        # Normalize every field, with defaults.
        clean = {
            "enabled": bool(cfg.get("enabled", False)),
            "roles": [str(r).strip() for r in (roles or []) if str(r).strip()],
            "object_type_map": dict(cfg.get("object_type_map") or {}),
            "default_object_type": str(cfg.get("default_object_type") or "gateway"),
            "interval": int(cfg.get("interval") or 900),
            "spoke_id": str(cfg.get("spoke_id") or "").strip(),
        }
        # Save it.
        gc = hub.state.system_state.get("global_config", {})
        gc["nw_netbox_import"] = clean
        hub.state.system_state["global_config"] = gc
        hub.state._mark_dirty()
        return {"status": "ok", "nw_netbox_import": clean}

    @app.post("/setup/nw-netbox-import/run")
    async def run_nw_netbox_import(request: Request):
        """On-demand 'Import now' — run one NetBox→NW import cycle."""
        # Admins only.
        hub = app.state.hub
        sess = _session_user(request)
        if not _is_admin(sess):
            raise HTTPException(status_code=403, detail="admin required")
        # Run one import cycle; failures are logged and returned as a 500.
        try:
            return await hub.run_nw_netbox_import_all()
        except Exception as e:
            logger.exception("run_nw_netbox_import failed")
            raise HTTPException(status_code=500, detail=str(e))

    # ── Network scan (fingerprint discovery) ────────────────────────────────
    _SCAN_OBJECT_TYPES = ("aos_switch", "cx_switch", "ex_switch", "gateway", "ipmi")

    async def _nw_netbox_prefix_split(hub, tenant_id):
        """The tenant's NetBox IPv4 prefixes split into ``(leaf, supernets)``.
        A supernet is any prefix that CONTAINS another of the tenant's prefixes
        (e.g. a /16 carved into /24s); everything else is a leaf. Leaves are
        what a targeted scan expands; supernets are left to the background sweep."""
        # The tenant's prefixes (empty when they cannot be fetched).
        try:
            prefixes = await access.fetch_tenant_prefixes(hub, tenant_id)
        except Exception:
            prefixes = []
        return split_leaf_and_supernets(prefixes)

    def _seen_registry(tid):
        """``{ip: entry}`` of hosts seen answering for the tenant (nw_seen_hosts)."""
        # Created on first use.
        gc = hub.state.system_state.setdefault("global_config", {})
        return gc.setdefault("nw_seen_hosts", {}).setdefault(tid, {})

    async def _nw_netbox_known_ips(tid):
        """Every IP NetBox records for the tenant (or tenant group). [] when
        the tenant has no NetBox mapping or NetBox is unreachable."""
        # The tenant's NetBox scope as a request (tenant group, else tenant).
        scope = access.netbox_tenant_scope(hub, tid)
        req = ({"tenant_group": scope["tenant_group"]} if scope.get("tenant_group")
               else {"tenant": scope["tenant"]} if scope.get("tenant") else None)
        nb = access.get_netbox_spoke(hub)
        # No NetBox mapping or no NetBox spoke: nothing known.
        if not req or not nb:
            return []
        # Fetch the IPs; any failure means nothing known.
        try:
            res = access.unwrap_spoke(await hub.request_response(
                nb, "NETBOX_GET_IPS", req, timeout=60.0)) or {}
        except Exception as e:  # noqa: BLE001
            logger.warning("scan aggregate tenant=%s known NetBox IPs skipped: %s", tid, e)
            return []
        # Just the address part of each IP.
        return [str(r.get("address") or "").split("/")[0]
                for r in (res.get("ip_addresses") or []) if isinstance(r, dict)]

    async def _aggregate_scan_targets(hub, tenant_id, sources, extra_subnets,
                                      extra_targets, cap):
        """Build the candidate host-IP list for a tenant scan, in priority order
        (each tier fully included before the next; deduped, IPv4-only):

          0. known hosts (with ``netbox``): every IP NetBox records for the
          tenant plus every host the scan/sweep has seen answer
          (``nw_seen_hosts``), so each known device is re-checked every cycle,
          1. DNS records (``dns``), 2. DHCP leases (``dhcp``), 3. NAC endpoints
          (``nac``), 4. NetBox LEAF prefixes (``netbox`` — prefixes that contain
          other prefixes are supernets, left to the background sweep), 5. the
          user's explicit ``extra_targets`` / ``extra_subnets``.

        ``cap`` is the TOTAL ceiling for the list (the caller splits it into
        batches). Returns ``(targets, per_source)``; ``per_source`` counts each
        tier's contribution and ``"truncated"`` is the number of IPs dropped
        because the total ceiling was hit."""
        # The enabled sources, the ordered pool, a set for duplicate checks, per-source counts, and
        # how many were dropped at the cap.
        sources = set(sources or [])
        seen, seen_set, per_source = [], set(), {}
        dropped = 0

        def _add(ip):
            """Add one IPv4 host to the pool (counting it as dropped once the cap is reached);
            returns True if added.
            """
            nonlocal dropped
            ip = str(ip or "").split("/")[0].strip()
            if not ip or ip in seen_set:
                return False
            try:
                if not isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address):
                    return False
            except ValueError:
                return False
            if len(seen) >= cap:
                dropped += 1
                return False
            seen_set.add(ip)
            seen.append(ip)
            return True

        async def _pull(source, spoke_getter, command, payload=None):
            """Add every IP from one source's spoke (DNS, DHCP or NAC) to the pool, if that source
            is enabled.
            """
            # Skip sources that are not enabled.
            if source not in sources:
                return
            # Ask the tenant's spoke for this source; a missing or failed spoke just skips it.
            try:
                sid = spoke_getter(tenant_id) if tenant_id else None
                if not sid or hub._primary_key(sid) not in hub.active_connections:
                    return
                result = await hub.request_response(sid, command, payload or {}, timeout=30.0)
                data = access.unwrap_spoke(result)
            except Exception as e:
                logger.warning("scan aggregate tenant=%s %s skipped: %s", tenant_id, source, e)
                return
            # A spoke error (e.g. 403 from the vendor API) is not "zero rows": warn once an hour.
            err = _scan_source_error(data)
            if err:
                if _should_warn_scan_source(tenant_id, source):
                    logger.warning("scan aggregate tenant=%s %s spoke=%s failed (repeats hidden for 1h): %s",
                                   tenant_id, source, sid, err)
                return
            # Find the row list under whichever key this spoke uses.
            rows = []
            if isinstance(data, dict):
                for key in ("endpoints", "leases", "records", "data", "results"):
                    if isinstance(data.get(key), list):
                        rows = data[key]
                        break
            elif isinstance(data, list):
                rows = data
            # Add each row's IP (whichever field it is in).
            c = 0
            for r in rows:
                if not isinstance(r, dict):
                    continue
                ip = (r.get("ip") or r.get("ip_address") or r.get("ip-address")
                      or r.get("address") or r.get("value"))
                if _add(ip):
                    c += 1
            if c:
                per_source[source] = c
            logger.info("scan aggregate tenant=%s %s spoke=%s: %d rows, %d new targets%s",
                        tenant_id, source, sid, len(rows), c,
                        "" if rows else " (resp=%s)" % str(data)[:200])

        # Tier 0: known hosts from NetBox and from earlier scans.
        if "netbox" in sources and tenant_id:
            c = 0
            for ip in (await _nw_netbox_known_ips(tenant_id)) + list(_seen_registry(tenant_id)):
                c += _add(ip)
            if c:
                per_source["known"] = c
        # Tiers 1-3: DNS records, DHCP leases and NAC endpoints.
        await _pull("dns", hub.get_dns_spoke_for_tenant, "DNS_LIST")
        await _pull("dhcp", hub.get_dhcp_spoke_for_tenant, "DHCP_LIST_LEASES")
        await _pull("nac", hub.get_cppm_spoke_for_tenant, "LIST_ENDPOINTS")

        # Tier 4: every host in the tenant's NetBox leaf prefixes.
        if "netbox" in sources and tenant_id:
            leaves, _supers = await _nw_netbox_prefix_split(hub, tenant_id)
            logger.info("scan aggregate tenant=%s netbox: %d leaf prefix(es), %d supernet(s)",
                        tenant_id, len(leaves), len(_supers))
            hosts = [str(h) for net in leaves
                     for h in (net.hosts() if net.prefixlen < 31 else [net.network_address])]
            # When the cap cuts this tier short, the next scan starts where this one
            # stopped, so every leaf host is reached over a few scans instead of the
            # same tail being dropped every time.
            offsets = hub.state.system_state.setdefault("global_config", {}).setdefault(
                "nw_scan_leaf_offset", {})
            start = offsets.get(tenant_id, 0) % len(hosts) if hosts else 0
            c, cut = 0, None
            for i in range(len(hosts)):
                if cut is None and len(seen) >= cap:
                    cut = i
                if _add(hosts[(start + i) % len(hosts)]):
                    c += 1
            new_offset = (start + cut) % len(hosts) if cut is not None else 0
            if offsets.get(tenant_id, 0) != new_offset:
                offsets[tenant_id] = new_offset
                hub.state._mark_dirty()
            if c:
                per_source["netbox"] = c

        # User extras last. Pool is built with a generous bound and merged
        # through _add so the shared total ceiling and dedup apply.
        extras, extra_counts = build_scan_target_pool(extra_targets, extra_subnets, cap)
        for ip in extras:
            _add(ip)
        for k, v in extra_counts.items():
            per_source[k] = v
        # Record how many were dropped at the cap.
        if dropped:
            per_source["truncated"] = dropped
        return seen, per_source

    def _nw_scan_config(hub, tenant_id=None):
        """Effective scan config. Base = global admin ``nw_scan`` (Setup card).
        When ``tenant_id`` is given and that tenant has a per-tenant override
        (``nw_tenant_cfg[tenant]['scan']``), its keys win — so a tenant manages
        its own scan settings without clobbering the shared/global config."""
        # Start from the global config.
        gc = hub.state.system_state.get("global_config", {}) or {}
        cfg = dict(gc.get("nw_scan", {}) or {})
        # Overlay the tenant's own settings (non-null values only).
        if tenant_id:
            ov = (((gc.get("nw_tenant_cfg") or {}).get(tenant_id) or {}).get("scan") or {})
            for k, v in ov.items():
                if v is not None:
                    cfg[k] = v
        # Defaults for anything still unset.
        cfg.setdefault("enabled", False)
        cfg.setdefault("crawl", False)
        cfg.setdefault("auto_add", True)
        cfg.setdefault("credential_ids", [])
        cfg.setdefault("ip_sources", ["netbox"])
        cfg.setdefault("tcp_ports", [22, 443, 80, 23])
        cfg.setdefault("try_snmp", True)
        cfg.setdefault("use_nmap", False)
        cfg.setdefault("max_targets", 1024)
        cfg.setdefault("concurrency", 32)
        cfg.setdefault("spoke_id", "")
        cfg["exclusions"] = nw_exclusions.rules(hub, tenant_id) if tenant_id is not None else []
        cfg["crawl_restricted"] = bool(cfg["exclusions"]) or len(access._scope_tenant_ids(hub)) > 1
        cfg.setdefault("distributed", False)
        return cfg

    @app.get("/setup/nw-scan-config")
    async def get_nw_scan_config(request: Request):
        """Network-scan configuration: whether the nw spoke may scan/crawl, the
        selected scan-credential set ids, IP sources, ports + bounds. Read by the
        WebUI scan card."""
        return {"nw_scan": _nw_scan_config(app.state.hub)}

    @app.post("/setup/nw-scan-config")
    async def set_nw_scan_config(request: Request):
        """Save the global network-scan config (admin or tenant admin)."""
        # Admins or tenant admins only.
        hub = app.state.hub
        sess = _session_user(request)
        if not (_is_admin(sess) or _is_tenant_admin(sess)):
            raise HTTPException(status_code=403, detail="admin or tenant-admin required")
        # Read the config (wrapped in "config" or bare).
        data = await request.json()
        cfg = data.get("config", data) or {}
        # TCP ports may be a list or a comma-separated string; all must be integers.
        ports = cfg.get("tcp_ports")
        if isinstance(ports, str):
            ports = [p.strip() for p in ports.split(",") if p.strip()]
        try:
            ports = [int(p) for p in (ports or [22, 443, 80, 23])]
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="tcp_ports must be integers")
        # Normalize every field, clamping the limits.
        clean = {
            "enabled": bool(cfg.get("enabled", False)),
            "crawl": bool(cfg.get("crawl", False)),
            "auto_add": bool(cfg.get("auto_add", True)),
            "try_snmp": bool(cfg.get("try_snmp", True)),
            "use_nmap": bool(cfg.get("use_nmap", False)),
            "credential_ids": [str(x) for x in (cfg.get("credential_ids") or []) if str(x).strip()],
            "ip_sources": [str(x) for x in (cfg.get("ip_sources") or ["netbox"]) if str(x).strip()],
            "tcp_ports": ports,
            "max_targets": max(1, min(int(cfg.get("max_targets") or 1024), 4096)),
            "concurrency": max(1, min(int(cfg.get("concurrency") or 32), 128)),
            "spoke_id": str(cfg.get("spoke_id") or "").strip(),
        }
        # Save it.
        gc = hub.state.system_state.get("global_config", {})
        gc["nw_scan"] = clean
        hub.state.system_state["global_config"] = gc
        hub.state._mark_dirty()
        return {"status": "ok", "nw_scan": clean}

    def _nw_scan_tenants(sess):
        """The tenants a non-admin session owns on the NW pages: its tenants
        list, else its primary tenant_id (access._session_tenants), as stored.

        It is the one tenant set the NW scan paths read: the tenant a caller
        may configure or scan (_nw_caller_tenant), the scan credential sets
        they see and use (_scan_set_visible), the vault gate of the
        credential list and the schedule list. The scan used to filter its
        sets with spoke_visible_to_session, which reads only the tenants
        list, so a session with only a primary tenant was offered its vault
        logins and lost them when it scanned."""
        return access._session_tenants(sess)

    def _scan_set_visible(sess, set_tenant):
        """Whether a scan credential set tagged ``set_tenant`` is visible to
        ``sess``, for the credential list and the scan alike: an admin sees
        every set; anyone else a shared one or one of their own tenants'
        (_nw_scan_tenants), compared in any case (fleet rule 6.1). An
        untagged set is admin-only, as in spoke_visible_to_session."""
        # Admins see every set; an untagged set is admin-only.
        if _is_admin(sess):
            return True
        if not access.raw_tenant_id(set_tenant):
            return False
        # A shared set, or one of the caller's own tenants'.
        return ((access.shared_tenant_id()
                 and access.same_tenant(set_tenant, access.shared_tenant_id()))
                or access.tenant_among(set_tenant, _nw_scan_tenants(sess)))

    def _nw_caller_tenant(sess, req_tenant, action="configure"):
        """Resolve and authorize the tenant a caller may ``action`` (the verb
        of the error messages). Admin: the named tenant, else the shared
        tenant. Anyone else: one of their own tenants (_nw_scan_tenants),
        named in any case (fleet rule 6.1) and returned as the session spells
        it, since the per-tenant config is keyed by it; none named, the first
        one they own. Raises 403 for another tenant, 400 when they have none."""
        # Admins: the named tenant, else the shared tenant.
        req_tenant = str(req_tenant or "").strip()
        if _is_admin(sess):
            return req_tenant or access.shared_tenant_id() or ""
        # Others: their own tenants only, in any case.
        own = _nw_scan_tenants(sess)
        if req_tenant:
            if not access.tenant_among(req_tenant, own):
                raise HTTPException(status_code=403,
                                    detail=f"You may only {action} your own tenant")
            return next(t for t in own if access.same_tenant(t, req_tenant))
        # None named: the first tenant they own.
        if not own:
            raise HTTPException(status_code=400, detail=f"No tenant to {action}")
        return own[0]

    def _tenant_owned_scan_sets(hub, tenant_id):
        """Scan credential sets the tenant owns: stored sets in its scope plus its vault-held sets.
        Raises ValueError when several vault buckets name the tenant (see _vault_scan_sets).
        """
        gc = hub.state.system_state.get("global_config", {}) or {}
        sets = [c for c in (gc.get("nw_scan_credentials") or []) if isinstance(c, dict)]
        return ([c for c in sets if _scan_credential_scope_allowed(c, tenant_id)
                 and _scan_credential_binding_allowed(c)]
                + [c for c in _available_vault_scan_sets(hub, tenant_id)
                   if not c["id"].startswith("current_password:")])

    def _scan_uses_vault_sets(cred_ids):
        """Whether a scan with ``cred_ids`` picked uses the tenant's vault login
        sets: with none picked every owned set is tried, else only picked
        vault ids or the stable ``current_password:<tenant>`` id are."""
        return not cred_ids or any(str(c).startswith(("vault:", "current_password:"))
                                   for c in cred_ids)

    def _tenant_has_own_nw_spoke(hub, tenant_id):
        """True when the tenant has an nw spoke of its own."""
        return any(c.get("scope") == "own"
                   for c in nw_scan_spoke_choices(hub, tenant_id, None))

    def _nw_scan_schedule(hub, tenant_id):
        """Per-tenant recurring-scan schedule from ``nw_tenant_cfg`` with defaults.

        LM discovers and integrates automatically: a tenant with its own nw
        spoke is scheduled (every ``_NW_SCAN_DEFAULT_INTERVAL``) and adds what it
        finds unless the tenant explicitly saved otherwise. ``interval_seconds``
        0 = off; ``dry_run`` true = preview only (opt-in)."""
        # The tenant's saved schedule.
        gc = hub.state.system_state.get("global_config", {}) or {}
        sc = (((gc.get("nw_tenant_cfg") or {}).get(tenant_id) or {}).get("scan_schedule") or {})
        # Nothing saved means automatic: enabled when the tenant has its own nw spoke.
        auto = "enabled" not in sc
        enabled = _tenant_has_own_nw_spoke(hub, tenant_id) if auto else bool(sc["enabled"])
        # A saved interval wins; otherwise the default when enabled, else off.
        iv = sc.get("interval_seconds")
        interval = int(iv or 0) if iv is not None else (_NW_SCAN_DEFAULT_INTERVAL if enabled else 0)
        return {
            "enabled": enabled,
            "interval_seconds": interval,
            "dry_run": bool(sc.get("dry_run", False)),
            "auto": auto,
        }

    def _migrate_nw_scan_autodiscover(hub):
        """One-time: scans used to default to preview-only, so the stored
        ``dry_run: true`` / ``auto_add: false`` values are old defaults, not
        choices. Drop them so every tenant inherits the auto-add default."""
        # Run only once.
        gc = hub.state.system_state.get("global_config")
        if not isinstance(gc, dict) or gc.get("nw_scan_autodiscover_v1"):
            return
        # Remove the old auto_add=false default from the global config.
        changed = []
        if (gc.get("nw_scan") or {}).get("auto_add") is False:
            gc["nw_scan"].pop("auto_add", None)
            changed.append("global")
        # Remove old dry_run=true and auto_add=false defaults from each tenant's config.
        for tid, cur in (gc.get("nw_tenant_cfg") or {}).items():
            if not isinstance(cur, dict):
                continue
            if (cur.get("scan_schedule") or {}).get("dry_run") is True:
                cur["scan_schedule"].pop("dry_run", None)
                changed.append(f"{tid}:dry_run")
            if (cur.get("scan") or {}).get("auto_add") is False:
                cur["scan"].pop("auto_add", None)
                changed.append(f"{tid}:auto_add")
        # Mark the migration as done.
        gc["nw_scan_autodiscover_v1"] = True
        hub.state._mark_dirty()
        logger.info("nw scan auto-discover migration: cleared preview/auto-add-off defaults %s",
                    changed or "(none)")

    # Run the migration at startup; a failure must not stop the routes registering.
    try:
        _migrate_nw_scan_autodiscover(hub)
    except Exception as e:  # noqa: BLE001 - never block route registration
        logger.warning("nw scan auto-discover migration failed: %s", e)

    @app.get("/api/nw/tenant-config")
    async def get_nw_tenant_config(request: Request):
        """Tenant-facing NW config surface (Network → Scan tab): effective scan
        settings, poll jitter/caps/cadence, and the recurring-scan schedule for
        the caller's tenant, plus a flag per poll knob showing whether the tenant
        overrides the global admin default."""
        hub = app.state.hub
        sess = _session_user(request)
        # Admins or tenant admins only.
        if not (_is_admin(sess) or _is_tenant_admin(sess)):
            raise HTTPException(status_code=403, detail="admin or tenant-admin required")
        tid = _nw_caller_tenant(sess, request.query_params.get("tenant"))
        # The tenant's own poll overrides, and the effective poll settings.
        gc = hub.state.system_state.get("global_config", {}) or {}
        poll_ov = (((gc.get("nw_tenant_cfg") or {}).get(tid) or {}).get("poll") or {})
        eff = access.nw_poll_cfg_for_tenant(hub, tid)
        # The tenant's effective scan, poll and schedule settings.
        return {
            "tenant_id": tid,
            "scan": _nw_scan_config(hub, tid),
            # The nw agents this tenant may scan with (own + shared) — drives the
            # Scan tab's agent picker.
            "spokes": nw_scan_spoke_choices(hub, tid, access.shared_tenant_id()),
            "poll": {
                "default_interval": eff["default_poll_interval"],
                "jitter_frac": eff["poll_jitter_frac"],
                "max_per_tick": eff["max_poll_per_tick"],
                "max_concurrency": eff["max_poll_concurrency"],
                # True where the tenant overrides the global admin default.
                "overridden": {k: (poll_ov.get(k) is not None)
                               for k in ("default_interval", "jitter_frac",
                                         "max_per_tick", "max_concurrency")},
            },
            "scan_schedule": _nw_scan_schedule(hub, tid),
        }

    @app.get("/api/nw/scan-schedules")
    async def list_nw_scan_schedules(request: Request):
        """Every recurring network scan that is already set up, across the
        tenants the caller may see (a Global Admin sees all tenants; a
        tenant-admin only their own), narrowed to ``?tenant=`` when a tenant is
        selected. Answers "what scans are scheduled?"
        without having to switch tenant context and read one card at a time.

        Each row carries the schedule (enabled / interval / dry-run), a summary
        of the scan it will run (agent, credential sets, IP sources, auto-add),
        and the loop's runtime view (last run, next due, last outcome).

        The runtime fields are IN-MEMORY on the hub: a restart clears them and
        every schedule re-defers one full interval (anti-stampede), so a null
        ``last_run_at`` means "not since this hub started", not "never"."""
        hub = app.state.hub
        sess = _session_user(request)
        # Admins or tenant admins only.
        if not (_is_admin(sess) or _is_tenant_admin(sess)):
            raise HTTPException(status_code=403, detail="admin or tenant-admin required")
        # Admins see every tenant; tenant admins only their own, the tenants
        # _nw_caller_tenant lets them configure (a primary tenant included).
        all_t = (getattr(hub.state, "tenant_state", {}) or {}).get("tenants", {}) or {}
        if _is_admin(sess):
            ids = list(all_t.keys())
        else:
            ids = list(_nw_scan_tenants(sess))
        # Narrow to the selected tenant, if any.
        selected = str(request.query_params.get("tenant") or "").strip()
        if selected:
            ids = [t for t in ids if access.same_tenant(t, selected)]
        # Runtime status kept by the hub, and credential sets by id (for names).
        runtime = getattr(hub, "nw_scan_runtime", {}) or {}
        gc = hub.state.system_state.get("global_config", {}) or {}
        all_sets = gc.get("nw_scan_credentials", []) or []
        by_id = {c.get("id"): c for c in all_sets if isinstance(c, dict)}
        rows = []
        # One row per tenant: its schedule, scan summary and runtime status.
        for tid in ids:
            sched = _nw_scan_schedule(hub, tid)
            cfg = _nw_scan_config(hub, tid)
            cred_ids = [str(x) for x in (cfg.get("credential_ids") or [])]
            spoke_id = str(cfg.get("spoke_id") or "").strip()
            rt = runtime.get(tid) or {}
            # Several vault buckets naming the tenant is a configuration error
            # of a schedule whose scan needs the tenant's vault logins: a run
            # that reaches them is refused (see _execute_nw_scan), so it is not
            # a discovery-only pass either. It is reported whether or not the
            # schedule can run now (it is disabled, or no agent is connected),
            # as a warning to fix before it runs; what a run did stays in
            # last_status ("skipped" with no agent). discovery_only below reads
            # the vault sets only when this read did not fail, so it can't raise.
            vault_error = ""
            tenant_sets = dict(by_id)
            if _scan_uses_vault_sets(cred_ids):
                try:
                    tenant_sets.update({c["id"]: c for c in _available_vault_scan_sets(hub, tid, cred_ids)})
                except ValueError as e:
                    vault_error = str(e)
            rows.append({
                "tenant_id": tid,
                "tenant_name": (all_t.get(tid, {}) or {}).get("name") or tid,
                "enabled": bool(sched.get("enabled")),
                "interval_seconds": int(sched.get("interval_seconds") or 0),
                "dry_run": bool(sched.get("dry_run", False)),
                "auto_add": bool(cfg.get("auto_add", True)),
                "ip_sources": list(cfg.get("ip_sources") or []),
                "max_targets": int(cfg.get("max_targets") or 0),
                "spoke_id": spoke_id,
                "spoke_connected": bool(
                    spoke_id and hub._primary_key(spoke_id) in hub.active_connections),
                "credential_names": [
                    (tenant_sets.get(cid, {}) or {}).get("name") or cid for cid in cred_ids],
                # No set selected and none owned → the scheduled run is a
                # discovery-only pass (reachability + open ports, no auto-add).
                "discovery_only": (not vault_error and not cred_ids
                                   and not _tenant_owned_scan_sets(hub, tid)),
                "vault_error": vault_error,
                "last_run_at": rt.get("last_run_at"),
                "next_due_at": rt.get("next_due_at"),
                "last_status": rt.get("last_status"),
                "last_added": int(rt.get("last_added") or 0),
                "last_identified": int(rt.get("last_identified") or 0),
                "last_error": rt.get("last_error") or "",
            })
        # Enabled schedules first, then by tenant name.
        rows.sort(key=lambda r: (not r["enabled"], r["tenant_name"].lower()))
        return {"schedules": rows,
                "runtime_since_restart": bool(runtime),
                "configured": sum(1 for r in rows if r["enabled"])}

    @app.post("/api/nw/tenant-config")
    async def set_nw_tenant_config(request: Request):
        """Persist a tenant's NW overrides. Body: ``tenant`` (admin only),
        ``scan`` (partial scan config), ``poll`` (jitter/caps/cadence; null a key
        to clear the override → inherit global), ``scan_schedule``. Re-pushes the
        tenant's connected nw spoke(s) so poll changes take effect immediately."""
        hub = app.state.hub
        sess = _session_user(request)
        # Admins or tenant admins only.
        if not (_is_admin(sess) or _is_tenant_admin(sess)):
            raise HTTPException(status_code=403, detail="admin or tenant-admin required")
        # Read the body and resolve the tenant being configured.
        data = await request.json()
        tid = _nw_caller_tenant(sess, data.get("tenant"))

        # Copy the tenant's stored config so it is replaced as a whole.
        gc = hub.state.system_state.get("global_config", {})
        tmap = dict(gc.get("nw_tenant_cfg") or {})
        cur = dict(tmap.get(tid) or {})

        # ── scan (partial merge over the existing tenant scan override) ──
        if isinstance(data.get("scan"), dict):
            # Copy the tenant's scan override and apply each field that was sent.
            s = data["scan"]
            scan_ov = dict(cur.get("scan") or {})
            if "exclusions" in s:
                try:
                    scan_ov["exclusions"] = nw_exclusions.normalize(s["exclusions"])
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc
                # Reject stale saves rather than dropping another admin's denials.
                current = nw_exclusions.rules(hub, tid)
                if s.get("previous_exclusions", current) != current:
                    raise HTTPException(status_code=409, detail="Exclusions changed. Reload before saving.")
                for key in access.tenant_keys_in(tmap, tid):
                    other = dict(tmap[key])
                    other["scan"] = dict(other.get("scan") or {})
                    other["scan"].pop("exclusions", None)
                    tmap[key] = other
            for k in ("enabled", "crawl", "auto_add", "try_snmp", "distributed"):
                if k in s:
                    scan_ov[k] = bool(s[k])
            # Lists are stored as trimmed strings.
            if "ip_sources" in s:
                scan_ov["ip_sources"] = [str(x) for x in (s["ip_sources"] or []) if str(x).strip()]
            if "credential_ids" in s:
                scan_ov["credential_ids"] = [str(x) for x in (s["credential_ids"] or []) if str(x).strip()]
            if "subnets" in s:
                # Subnets may be a list or a string; each must be a valid network.
                subs = s["subnets"]
                if isinstance(subs, str):
                    subs = subs.replace(",", " ").split()
                clean_subs = []
                for sub in (subs or []):
                    try:
                        clean_subs.append(str(ipaddress.ip_network(str(sub).strip(), strict=False)))
                    except ValueError:
                        raise HTTPException(status_code=400, detail=f"invalid subnet: {sub}")
                scan_ov["subnets"] = clean_subs
            if "tcp_ports" in s:
                # TCP ports may be a list or a comma-separated string; all must be integers.
                ports = s["tcp_ports"]
                if isinstance(ports, str):
                    ports = [p.strip() for p in ports.split(",") if p.strip()]
                try:
                    scan_ov["tcp_ports"] = [int(p) for p in (ports or [])]
                except (TypeError, ValueError):
                    raise HTTPException(status_code=400, detail="tcp_ports must be integers")
            # Limits are clamped.
            if "max_targets" in s:
                scan_ov["max_targets"] = max(1, min(int(s["max_targets"] or 1024), 4096))
            if "concurrency" in s:
                scan_ov["concurrency"] = max(1, min(int(s["concurrency"] or 32), 128))
            if "spoke_id" in s:
                scan_ov["spoke_id"] = str(s["spoke_id"] or "").strip()
            cur["scan"] = scan_ov

        # ── poll (null a key → clear override so it inherits the global) ──
        if isinstance(data.get("poll"), dict):
            # Copy the tenant's poll override.
            p = data["poll"]
            poll_ov = dict(cur.get("poll") or {})

            def _num_or_clear(key, cast, lo, hi):
                """Set (clamped) or clear one numeric poll override from the request."""
                # Not in the request: leave it alone.
                if key not in p:
                    return
                # Null or blank clears the override.
                v = p[key]
                if v in (None, "", "null"):
                    poll_ov.pop(key, None)
                    return
                try:
                    poll_ov[key] = max(lo, min(cast(v), hi))
                except (TypeError, ValueError):
                    raise HTTPException(status_code=400, detail=f"{key} must be numeric or null")

            # Apply each poll setting.
            _num_or_clear("default_interval", int, 0, 604800)
            _num_or_clear("jitter_frac", float, 0.0, 0.9)
            _num_or_clear("max_per_tick", int, 1, 100)
            _num_or_clear("max_concurrency", int, 1, 50)
            cur["poll"] = poll_ov

        # ── scan_schedule ──
        if isinstance(data.get("scan_schedule"), dict):
            # Copy the tenant's schedule and apply each field that was sent.
            ss = data["scan_schedule"]
            sched = dict(cur.get("scan_schedule") or {})
            if "enabled" in ss:
                sched["enabled"] = bool(ss["enabled"])
            if "interval_seconds" in ss:
                try:
                    iv = int(ss["interval_seconds"] or 0)
                except (TypeError, ValueError):
                    raise HTTPException(status_code=400, detail="interval_seconds must be an integer")
                # 0 = off; otherwise floor at 1h so a tenant can't hammer scans.
                sched["interval_seconds"] = 0 if iv <= 0 else max(3600, iv)
            if "dry_run" in ss:
                sched["dry_run"] = bool(ss["dry_run"])
            cur["scan_schedule"] = sched

        # Save the tenant's config.
        tmap[tid] = cur
        gc["nw_tenant_cfg"] = tmap
        hub.state.system_state["global_config"] = gc
        hub.state._mark_dirty()

        # Re-push this tenant's connected nw spoke(s) so poll knobs apply now.
        pushed = 0
        md = hub.state.system_state.get("module_metadata", {}) or {}
        for sid in (hub.get_all_spokes_by_type("nw") or []):
            if (md.get(sid, {}) or {}).get("tenant_id") == tid:
                if await _nw_push_fleet(hub, sid):
                    pushed += 1
        # Report the effective settings and how many spokes were updated.
        return {"status": "ok", "tenant_id": tid, "pushed": pushed,
                "scan": _nw_scan_config(hub, tid),
                "scan_schedule": _nw_scan_schedule(hub, tid)}

    async def _execute_nw_scan(tenant_id, saved, *, sess, data):
        """Shared scan executor for BOTH the interactive route and the recurring
        scheduler. ``sess`` is the caller session for an interactive scan, or
        ``None`` for a system-initiated (scheduled) scan. Resolves the spoke,
        assembles + vault-overlays the credential sets, aggregates the tenant's
        candidate IPs, runs NW_SCAN on the spoke, then (unless dry-run) auto-adds
        the newly-identified manageable devices to the tenant fleet and re-pushes.

        Credential scoping: the chosen sets are always narrowed to ones owned by
        the scanned tenant (or the shared tenant), for every caller including a
        full admin — a scan runs with THAT tenant's vault credentials, never
        another tenant's. A non-admin is additionally limited to the sets the
        credential list shows them (_scan_set_visible)."""
        # A scheduled (system) scan has no session.
        system = sess is None
        # The spoke to scan with: requested, else saved, limited to the tenant's own or shared
        # spokes.
        spoke_id = resolve_nw_scan_spoke(
            hub, tenant_id,
            str(data.get("spoke_id") or saved.get("spoke_id") or "").strip(),
            access.shared_tenant_id())
        # None available: a scheduled scan is skipped, an interactive one gets a 503.
        if not spoke_id:
            if system:
                return {"status": "skipped", "reason": "no nw spoke connected",
                        "tenant": tenant_id, "added": [], "identified": []}
            raise HTTPException(
                status_code=503,
                detail="No connected Network Devices agent for this tenant. "
                       "Deploy the nw module in this tenant, or pick the shared "
                       "agent, then retry.")

        # Assemble the candidate credential sets (from the request or saved
        # config), overlaying each set's vault secret just before the push.
        cred_ids = [str(x) for x in (data.get("credential_ids") or saved.get("credential_ids") or [])]
        all_sets = list((hub.state.system_state.get("global_config", {}) or {}).get("nw_scan_credentials", []) or [])
        # The tenant's vault logins are needed only when no set is picked or a
        # vault one is. Several buckets naming the tenant refuse that scan:
        # running it without them would silently drop to discovery-only.
        if _scan_uses_vault_sets(cred_ids):
            try:
                all_sets += _available_vault_scan_sets(hub, tenant_id, cred_ids)
            except ValueError as e:
                logger.warning("nw scan refused (tenant=%s): %s", tenant_id, e)
                if system:
                    return {"status": "error", "reason": str(e), "tenant": tenant_id,
                            "added": [], "identified": []}
                raise HTTPException(status_code=409, detail=str(e))
        # No sets picked → try every set the tenant owns (scoped below), so a
        # new tenant's scans identify + add devices without manual setup.
        use_all = not cred_ids
        # Current is opt-in; legacy try-all still uses every named vault entry.
        chosen = [c for c in all_sets if isinstance(c, dict)
                  and ((use_all and not str(c.get("id", "")).startswith("current_password:"))
                       or c.get("id") in set(cred_ids))]
        # Exact tenant plus the currently configured shared tenant, including
        # scheduled scans. Group membership never grants private credentials.
        # Blank scopes retain only Admin/default credentials and shared sets.
        chosen = [c for c in chosen if _scan_credential_scope_allowed(c, tenant_id)
                  and _scan_credential_binding_allowed(c)]
        if not system and not _is_admin(sess):
            chosen = [c for c in chosen if _scan_set_visible(sess, c.get("tenant_id", ""))]
        # The vault's SNMP communities ride along with every scan, so devices that
        # take no SSH login (e.g. a TOR switch) are still identified over SNMP and
        # the winning community is recorded.
        if saved.get("try_snmp", True):
            from routes.monitoring import vault_snmp_scan_sets
            have = {c.get("id") for c in chosen}
            chosen = chosen + [c for c in vault_snmp_scan_sets(hub, tenant_id)
                               if c["id"] not in have]
        if not chosen:
            # Credentials are OPTIONAL. With none selected the scan still runs
            # as a DISCOVERY-ONLY pass: every candidate IP is TCP-probed for
            # reachability + open management ports, so "what is on this subnet?"
            # is answerable without first creating a device account. Identify
            # (SSH/SNMP) is skipped, and because auto-add only ever fires for a
            # target classified into a manageable object_type, a credential-free
            # scan cannot mutate the fleet — it is preview-only by construction.
            logger.info("nw scan tenant=%s: no scan credentials — discovery-only pass",
                        tenant_id)
        # Fill in each set's secrets from the vault and shape them for the spoke.
        import copy
        import credential_rotation
        if any(not instance_vault.allow_current_on_spoke(
                record, access.nw_spoke_tenant(hub, spoke_id)) for record in chosen):
            reason = "Current Password scan credentials require an own-tenant NW spoke"
            if system:
                return {"status": "error", "reason": reason, "tenant": tenant_id,
                        "added": [], "identified": []}
            raise HTTPException(503, reason)
        chosen = copy.deepcopy(chosen)
        overlaid = await instance_vault.overlay_many(hub, chosen, "nw_scan_credentials")
        rotation_context = credential_rotation.scan_context(hub, tenant_id)
        push_creds = [{
            "id": c.get("id"), "name": c.get("name") or c.get("id"),
            "username": c.get("username") or c.get("user") or "",
            "password": c.get("password") or "",
            "password_evidence": bool(rotation_context["current"]),
            "enable_secret": c.get("enable_secret") or "",
            "snmp_community": c.get("snmp_community") or "",
        } for c in overlaid]

        # Which IP sources to collect targets from.
        ip_sources = data.get("ip_sources") or saved.get("ip_sources") or ["netbox"]
        # ``max_targets`` is the per-request BATCH size: a longer target list is
        # split into batches (run a few in parallel) rather than truncated. Only
        # the absolute ceiling below truncates.
        cap = max(1, min(int(data.get("max_targets") or saved.get("max_targets") or 1024), 4096))
        # Collect the candidate targets from every source.
        targets, per_source = await _aggregate_scan_targets(
            hub, tenant_id, ip_sources,
            data.get("subnets") or saved.get("subnets") or [],
            data.get("targets") or [], _NW_SCAN_MAX_TOTAL)
        # Shared DNS/DHCP/NAC spokes list every tenant's addresses; never probe
        # (or adopt) an address NetBox assigns to another tenant. The tenant's
        # own agent only reaches its own VRFs, so there only another tenant's
        # prefix in one of those VRFs counts (the same IP can exist in several
        # tenants' VRFs; tenants of different groups can share one VRF).
        scan_owner = access.spoke_owner_tenant(hub, spoke_id)
        own_agent = bool(scan_owner) and access.tenant_in(scan_owner, tenant_id)
        # A shared agent serves every tenant, so what it finds is filed under
        # the tenant whose IPAM subnet holds the address, whoever started the
        # scan. ``placement`` is None for a tenant's own agent, which keeps
        # everything in that tenant.
        placement, held, start_rules = None, set(), {}

        def _refuse_placement(exc):
            """Refuse the scan: without verified ownership a host could land in the wrong tenant."""
            logger.warning("nw scan refused (tenant=%s): %s", tenant_id, exc)
            reason = "Current IPAM ownership is unavailable; the shared scan did not finish. Retry later."
            if system:
                return {"status": "error", "reason": reason, "tenant": tenant_id,
                        "added": [], "identified": []}
            raise HTTPException(status_code=503, detail=reason)

        def _exclusions_changed():
            """True when the initiator's, or a scanned owner's, exclusions changed since the start."""
            return (nw_exclusions.rules(hub, tenant_id) != saved.get("exclusions", [])
                    or start_rules != nw_ownership.rules_of(hub, start_rules))

        def _serves(owner):
            """True when this shared agent may scan ``owner``'s hosts."""
            return (access.tenant_in(owner, tenant_id)
                    or access.same_tenant(owner, access.shared_tenant_id())
                    or spoke_id in _shared_scan_agents(hub, owner))

        if spoke_id not in _shared_scan_agents(hub, tenant_id):
            # Relocation is not authorization to contact a foreign address.
            foreign = await nw_exclusions.excluded(hub, tenant_id, targets, spoke_id)
        else:
            try:
                placement = await nw_ownership.snapshot(hub)
            except access.PrefixSnapshotUnavailable as e:
                return _refuse_placement(e)
            if placement.unmapped:
                logger.warning("nw shared scan: tenants without a NetBox tenant, so unassigned "
                               "addresses are held: %s", ", ".join(placement.unmapped))
            denied, held = nw_ownership.denials(hub, placement, tenant_id, targets, _serves)
            foreign = denied | held
            start_rules = nw_ownership.rules_of(
                hub, {o for o in map(placement.owner, targets) if o})
        if foreign:
            targets = [t for t in targets if t not in foreign]
            per_source["excluded"] = len(foreign)
        # Log the targets and sources for troubleshooting.
        logger.info("nw scan tenant=%s targets=%d sources=%s creds=%d cred_ids=%s",
                    tenant_id, len(targets), per_source, len(chosen),
                    [c.get("id") for c in chosen])
        logger.info("nw scan tenant=%s candidate targets (%d): %s", tenant_id, len(targets),
                    " ".join(sorted(str(t) for t in targets)))
        # No candidates: report that and stop.
        if not targets:
            return {"status": "ok", "message": f"All {len(foreign)} candidates excluded." + (
                        f" {len(held)} have no single verified owner in IPAM." if held else "")
                    if foreign else
                    "No candidate IPs found for this tenant "
                    "(no DNS/DHCP/NAC rows and no NetBox prefixes tagged to it). Add "
                    "subnets or targets under Network Scan.",
                    "tenant": tenant_id, "targets": 0, "sources": per_source,
                    "identified": [], "added": []}

        # Credential-free (discovery-only) scans: nmap service detection is the
        # only classifier left once SSH/SNMP identify is off the table, so
        # default it ON for that case. A per-request ``use_nmap`` always wins,
        # and the spoke's nmap augment silently no-ops when nmap isn't
        # installed, so this can never fail a scan.
        req_nmap = data.get("use_nmap")
        if req_nmap is not None:
            use_nmap = bool(req_nmap)
        elif not push_creds:
            use_nmap = True
        else:
            use_nmap = bool(saved.get("use_nmap", False))

        # Scan options sent to the spoke.
        options = {
            "tcp_ports": saved.get("tcp_ports") or [22, 443, 80, 23],
            "try_snmp": bool(saved.get("try_snmp", True)),
            "use_nmap": use_nmap,
            "concurrency": int(saved.get("concurrency") or 32),
            # Spoke-side neighbor expansion cannot enforce hub ownership rules.
            "crawl": placement is None and not saved.get("crawl_restricted", True) and not foreign
                     and bool(data.get("crawl", saved.get("crawl", False))),
            "max_targets": cap,
            "max_depth": int(data.get("max_depth") or 2),
        }
        # A caller naming a spoke explicitly keeps the single-agent behavior.
        distributed = bool(data.get("distributed", saved.get("distributed", False))) \
            and not data.get("spoke_id")
        choices = nw_scan_spoke_choices(hub, tenant_id, access.shared_tenant_id()) if distributed else []
        primary_scope = next((c["scope"] for c in choices if c["spoke_id"] == spoke_id), "")
        if distributed and not any(c["spoke_id"] == spoke_id and c["connected"] for c in choices):
            if system:
                return {"status": "error", "reason": "scan agent no longer belongs to this tenant",
                        "tenant": tenant_id, "added": [], "identified": []}
            raise HTTPException(status_code=503, detail="Scan agent no longer belongs to this tenant.")
        agents = [c["spoke_id"] for c in choices
                  if c["connected"] and c["scope"] == primary_scope] if distributed else [spoke_id]
        if not agents:
            agents = [spoke_id]
        distributed = distributed and len(agents) > 1
        # Keep a batch small enough to use all selected agents, even for one subnet.
        batch_size = min(cap, max(1, (len(targets) + len(agents) - 1) // len(agents))) \
            if distributed else cap
        alive = set() if distributed else await _nw_ping_all(tenant_id, spoke_id, targets)
        # Split the targets into batches, a few running at once.
        batches = [targets[i:i + batch_size] for i in range(0, len(targets), batch_size)]
        sem = asyncio.Semaphore(_NW_SCAN_PARALLEL_BATCHES)
        agent_locks = {sid: asyncio.Lock() for sid in agents}

        async def _run_batch(index, batch):
            """Send one batch to the spoke (limited by the semaphore) and return its unwrapped
            result.
            """
            async with sem:
                candidates = [agents[index % len(agents)]]
                if distributed:
                    candidates += [sid for sid in agents if sid != candidates[0]]
                error = None
                for sid in candidates:
                    dispatched = False
                    try:
                        async with (agent_locks[sid] if distributed else asyncio.Lock()):
                            if _exclusions_changed():
                                raise RuntimeError("Exclusions changed; restart discovery")
                            # Recheck the allowlist before each relay, including retries.
                            def allowed(sid=sid):
                                """Check that this agent is still connected and tenant-eligible."""
                                return any(c["spoke_id"] == sid and c["connected"]
                                           and c["scope"] == primary_scope
                                           for c in nw_scan_spoke_choices(
                                               hub, tenant_id, access.shared_tenant_id()))

                            if distributed and not allowed():
                                raise RuntimeError("scan agent no longer available for this tenant")
                            batch_alive = set()
                            if distributed:
                                for pos in range(0, len(batch), _NW_PING_CHUNK):
                                    if not allowed():
                                        raise RuntimeError("scan agent no longer available for this tenant")
                                    got = await _nw_ping(tenant_id, sid, batch[pos:pos + _NW_PING_CHUNK])
                                    if got is None:
                                        raise RuntimeError("scan agent could not complete ping sweep")
                                    batch_alive.update(got)
                                if not allowed():
                                    raise RuntimeError("scan agent no longer available for this tenant")
                            if _exclusions_changed():
                                raise RuntimeError("Exclusions changed; restart discovery")
                            dispatched = True
                            result = access.unwrap_spoke(await hub.request_response(
                                sid, "NW_SCAN",
                                {"targets": batch, "credentials": push_creds, "options": options,
                                 "tenant": tenant_id},
                                timeout=max(60.0, min(len(batch) * 2.0, 900.0))))
                            if distributed and not allowed():
                                raise RuntimeError("scan agent no longer available for this tenant")
                            if distributed and (not isinstance(result, dict) or
                                    str(result.get("status", "")).upper() != "SUCCESS"):
                                raise RuntimeError("scan agent returned an incomplete or failed result")
                            return sid, batch, batch_alive, result
                    except Exception as exc:
                        error = exc
                        if not distributed:
                            raise
                        logger.warning("nw scan tenant=%s agent=%s batch failed: %s", tenant_id, sid, exc)
                        if dispatched:
                            raise
                raise error or RuntimeError("no scan agent available")

        # Run every batch; failed batches come back as exceptions.
        outcomes = await asyncio.gather(*(_run_batch(i, b) for i, b in enumerate(batches)),
                                        return_exceptions=True)
        failed = [o for o in outcomes if isinstance(o, BaseException)]
        # Every batch failed: a scheduled scan reports an error, an interactive one gets a 500.
        if len(failed) == len(outcomes):
            e = failed[0]
            logger.error("nw scan failed (tenant=%s): %s", tenant_id, e)
            warning = None
            failed_owners = {spoke_id}
            failed_owners.update(str(d["spoke_id"]) for d in
                                 (hub.state.system_state.get("global_config", {}).get("nw_devices") or [])
                                 if isinstance(d, dict) and d.get("spoke_id")
                                 and access.same_tenant(d.get("tenant_id"), tenant_id)
                                 and d.get("address") in targets)
            for owner in sorted(failed_owners):
                try:
                    warning = await _observe_scan_password(
                        hub, tenant_id, owner, [], overlaid, rotation_context, scanned_addresses=targets) or warning
                except Exception:
                    logger.error("Failed NW scan evidence could not be persisted; retaining original scan failure")
                    warning = "Current-password evidence could not be persisted; the scan failed."
            if system:
                return {"status": "error", "reason": str(e), "tenant": tenant_id,
                        "added": [], "identified": [], "warnings": [warning] if warning else []}
            raise HTTPException(status_code=500, detail=f"scan failed: {e}")
        # Some batches failed: log it and keep the rest.
        if failed:
            logger.warning("nw scan tenant=%s: %d of %d batch(es) failed: %s",
                           tenant_id, len(failed), len(outcomes), failed[0])
            per_source["failed_batches"] = len(failed)
        # Successful batch results.
        completed = [o for o in outcomes if isinstance(o, tuple)]
        scans = [o[3] for o in completed if isinstance(o[3], dict)]
        scan_agent_by_ip = {}
        scan_agent_by_object = {}
        scanned_targets = set()
        for sid, batch, batch_alive, result in completed:
            alive.update(batch_alive)
            scanned_targets.update(batch)
            for ip in batch:
                scan_agent_by_ip[ip] = sid
            if isinstance(result, dict):
                for host in (result.get("identified") or []) + (result.get("reachable") or []):
                    if isinstance(host, dict):
                        scan_agent_by_object[id(host)] = sid
        # Addresses that answered a probe, plus every address already in the fleet.
        answered = {str(d.get("address") or "").strip() for o in scans
                    for d in (o.get("reachable") or []) + (o.get("identified") or [])}
        answered |= {str(a or "").strip()
                     for d in (hub.state.system_state.get("global_config", {}) or {}).get("nw_devices") or []
                     if isinstance(d, dict) for a in [d.get("address")] + list(d.get("alt_addresses") or [])}
        # Hosts that answered ping but nothing else.
        alive -= nw_exclusions.denied(hub, tenant_id, alive)
        quiet = [ip for ip in targets if ip in alive and ip not in answered]
        # Results of probing those ping-only hosts.
        pinged = {}
        if quiet:
            # Answered ping but no management port: try SNMP + the profile
            # probe, least-known hosts first.
            reg = _seen_registry(tenant_id)
            quiet.sort(key=lambda ip: bool((reg.get(ip) or {}).get("hostname")
                                           or (reg.get(ip) or {}).get("profile")))
            try:
                # Recorded as sightings only: never auto-added or monitored as SNMP.
                for sid in agents:
                    ips = [ip for ip in quiet[:_NW_PINGED_PROBE_MAX]
                           if scan_agent_by_ip.get(ip, spoke_id) == sid]
                    if not ips:
                        continue

                    def validate_probe():
                        """Recheck authorization after loading probe credentials."""
                        if _exclusions_changed():
                            raise RuntimeError("Exclusions changed; restart discovery")
                        if distributed and not any(
                                c["spoke_id"] == sid and c["connected"] and c["scope"] == primary_scope
                                for c in nw_scan_spoke_choices(hub, tenant_id, access.shared_tenant_id())):
                            raise RuntimeError("scan agent no longer available for this tenant")

                    part = await _nw_probe_pinged(tenant_id, sid, ips, bool(saved.get("try_snmp", True)),
                                                  validate_probe)
                    for key in ("identified", "reachable"):
                        pinged.setdefault(key, []).extend(part.get(key) or [])
            except Exception as e:  # noqa: BLE001
                logger.warning("nw scan tenant=%s ping-only probe failed: %s", tenant_id, e)
        # Every identified device across all batches.
        identified = [d for o in scans for d in (o.get("identified") or [])]
        # Hosts that answered a TCP probe but were not classified into a device
        # family. Always reported now — on a discovery-only (credential-free)
        # scan this IS the result, and even on a credentialed scan it is the
        # actionable "something is here that I can't manage yet" list.
        # The spoke's ``reachable`` list includes identified hosts too; keep only
        # the unclassified ones so they aren't logged/handled as UNIDENTIFIED.
        reachable = [d for o in scans for d in (o.get("reachable") or [])
                     if not d.get("object_type")]
        # Total hosts scanned.
        scan = {"scanned": sum(int(o.get("scanned") or 0) for o in scans)}

        # Reject unsolicited results before relocation or compliance processing.
        candidates = set(targets)
        if options["crawl"]:
            candidates.update(d.get("address") for d in identified + reachable if d.get("address"))
        if placement is None:
            allowed = candidates - await nw_exclusions.excluded(hub, tenant_id, candidates, spoke_id)
        else:
            allowed = candidates.difference(*nw_ownership.denials(hub, placement, tenant_id, candidates, _serves))
        identified = [d for d in identified if d.get("address") in allowed]
        reachable = [d for d in reachable if d.get("address") in allowed]
        # The current fleet.
        gc = hub.state.system_state.get("global_config", {})
        devices = gc.get("nw_devices", []) or []
        # A device recorded under another tenant whose agent has since moved
        # (or been deleted) is relocated to this tenant when this scan verifies
        # it: same IP + hostname, or the same agent at the same IP. Explicit
        # preview scans only report it; a credential-free pass still moves it
        # (the record already carries working credentials).
        preview_only = bool(data.get("dry_run", False)) or not bool(
            data.get("auto_add", saved.get("auto_add", True)))
        # Moved devices, previews of moves, and the spokes they moved from.
        moved, move_preview, from_spokes = [], [], set()
        move_candidates = []
        changed_spokes = set()
        _scan_creds = {c.get("id"): c for c in chosen}
        _finder = getattr(hub, "nw_find_relocation", None)
        # Check each identified device for a record under another tenant that should move here.
        for dev in (identified if callable(_finder) else []):
            # A shared scan only relocates into the initiator's own subnets.
            if placement and not access.tenant_in(placement.owner(dev.get("address")), tenant_id):
                continue
            found_sid = scan_agent_by_object.get(id(dev), spoke_id)
            hit = _finder(devices, tenant_id, found_sid, dev.get("address"),
                                         dev.get("hostname"), str(dev.get("object_type") or ""))
            if not hit:
                continue
            # Preview scans only report the move.
            d, evidence = hit
            if preview_only:
                move_preview.append({"id": d.get("id"), "name": d.get("name"),
                                     "address": d.get("address"), "from_tenant": d.get("tenant_id"),
                                     "to_tenant": tenant_id, "evidence": evidence})
                continue
            # Defer mutation until the asynchronous tenant checks finish.
            if not any(candidate[0] is d for candidate in move_candidates):
                move_candidates.append((d, found_sid, evidence, _scan_creds.get(dev.get("credential_id")),
                                        str(dev.get("address") or "").strip()))
        # Recheck ownership after a long running scan.
        pinged_hosts = (pinged.get("identified") or []) + (pinged.get("reachable") or [])
        pinged_hosts = [d for d in pinged_hosts if d.get("address") in allowed]
        found_ips = {str(d.get("address") or "").strip() for d in identified + reachable + pinged_hosts}
        owner_of, blocked = {}, set()
        if placement is None:
            foreign = await access.foreign_tenant_ips(hub, tenant_id, found_ips, own_vrf_only=own_agent)
        else:
            # Subnets may have been reassigned while the scan ran, so read them
            # again. Nothing awaits between this and the fleet update.
            try:
                placement = await nw_ownership.snapshot(hub, refresh=True)
            except access.PrefixSnapshotUnavailable as e:
                return _refuse_placement(e)
            found_ips |= alive & allowed
            owner_of = {ip: placement.owner(ip) for ip in found_ips}
            denied, late_held = nw_ownership.denials(hub, placement, tenant_id, found_ips, _serves)
            held |= late_held
            blocked = denied | late_held
            # Another tenant's host is placed below, never handled as the initiator's.
            foreign = blocked | {ip for ip, owner in owner_of.items()
                                 if not access.tenant_in(owner, tenant_id)
                                 and not access.same_tenant(owner, access.shared_tenant_id())}
            move_preview = [m for m in move_preview
                            if access.tenant_in(owner_of.get(m["address"]), tenant_id)]
        if _exclusions_changed():
            if system:
                return {"status": "error", "reason": "exclusions changed; restart discovery",
                        "tenant": tenant_id, "added": [], "identified": []}
            raise HTTPException(status_code=503, detail="Exclusions changed; restart discovery.")
        if distributed or placement:
            current = _shared_scan_agents(hub, tenant_id) if placement else {
                c["spoke_id"] for c in nw_scan_spoke_choices(hub, tenant_id, access.shared_tenant_id())
                if c["connected"] and c["scope"] == primary_scope}
            if any(sid not in current for sid, _, _, _ in completed):
                if system:
                    return {"status": "error", "reason": "scan agent changed tenant or went offline",
                            "tenant": tenant_id, "added": [], "identified": []}
                raise HTTPException(status_code=503, detail="Scan agent changed tenant or went offline.")
        for d, found_sid, evidence, cred, address in move_candidates:
            if address in foreign or (placement and not access.tenant_in(owner_of.get(address), tenant_id)):
                continue
            from_spokes.add(str(d.get("spoke_id") or ""))
            moved.append(hub.nw_relocate_device(d, tenant_id, found_sid, evidence, cred))
            changed_spokes.add(found_sid)
        if moved or move_preview:
            logger.info("nw scan tenant=%s relocated from other tenants: %s%s", tenant_id,
                        [(m["name"], m["address"], m["from_tenant"], "+".join(m["evidence"])) for m in moved],
                        f" (preview: {len(move_preview)})" if move_preview else "")
        # Hosts in another tenant's subnets, kept apart so the initiator's
        # evidence, logs and results never include them.
        placed_identified, placed_reachable = (
            [d for d in rows if placement and str(d.get("address") or "").strip() in foreign - blocked]
            for rows in (identified, reachable))
        identified = [d for d in identified if str(d.get("address") or "").strip() not in foreign]
        reachable = [d for d in reachable if str(d.get("address") or "").strip() not in foreign]
        # Name the hosts that got no SNMP answer from any community, so "found
        # but not monitored" can be told apart from "SNMP never tried". The
        # scanner also stores False when its probe itself errored (it swallows
        # every exception), so this is not proof that the device is at fault:
        # other hosts verifying in the same scan show the probe works. The
        # ping-only probe tries every community too, so its hosts are named as
        # well. Logged after the foreign-tenant filter so another tenant's host
        # is never named.
        silent = _snmp_silent_hosts(identified + reachable + [
            d for d in pinged_hosts if str(d.get("address") or "").strip() not in foreign])
        if silent:
            logger.info("nw scan tenant=%s SNMP: %d hosts got no answer from any community (%d shown): %s",
                        tenant_id, len(silent), min(len(silent), 25), silent[:25])

        # Existing addresses for this tenant (dedup) — an identified device that
        # is already in the fleet (own or shared) is reported but not re-added.
        # A named tenant also matches in any case (fleet rule 6.1): a device
        # tagged "ACME" (its spoke's spelling) is acme's, not added again.
        owners = (tenant_id, access.shared_tenant_id())
        mine = [d for d in devices if isinstance(d, dict)
                and (d.get("tenant_id", "") in owners
                     or access.tenant_among(d.get("tenant_id"), owners))]
        known = {str(a or "").strip() for d in mine
                 for a in [d.get("address")] + list(d.get("alt_addresses") or [])}
        # A switch answers on every SVI: an identified host whose hostname and
        # type match a tenant device is that box at another address, not a new
        # device (same name rule as nw_hardware_primaries).
        by_name = {(str(d.get("object_type") or ""), nw_short_name(d.get("name"))): d
                   for d in mine if nw_short_name(d.get("name"))}
        if placement:
            # Match addresses against the whole fleet: a record under another
            # tenant may be a manual choice, so it is neither moved nor doubled.
            known = {str(a or "").strip() for d in devices if isinstance(d, dict)
                     for a in [d.get("address")] + list(d.get("alt_addresses") or [])}

        def _same_box(dev, owner):
            """The existing record of this host at another address, or None.
            Names are compared only within the owner's and the shared fleet."""
            key = (str(dev.get("object_type") or ""), nw_short_name(dev.get("hostname")))
            if placement is None:
                return by_name.get(key)
            if not key[1]:
                return None
            matches = [d for d in devices if isinstance(d, dict)
                       and (str(d.get("object_type") or ""), nw_short_name(d.get("name"))) == key]
            for tid in (owner, access.shared_tenant_id()):
                for d in matches:
                    if access.same_tenant(d.get("tenant_id"), tid):
                        return d
            return None

        def _credential_for(owner, credential_id):
            """The scan login a device of ``owner`` may keep a reference to. The
            initiator's private login must not follow a host into another tenant."""
            cred = by_cred.get(credential_id)
            if placement is None or access.same_tenant(owner, tenant_id):
                return cred or (chosen[0] if chosen else {})
            return cred if cred and _scan_credential_scope_allowed(cred, owner) else {}

        # Whether any alternate address was recorded, and credential sets by id.
        alt_added = False
        # Retain original vault references; overlays provide only the resolved scan username.
        by_cred = {c.get("id"): c for c in chosen}
        scan_users = {c.get("id"): c.get("username") or c.get("user") for c in overlaid}

        dry_run = bool(data.get("dry_run", False)) or not bool(
            data.get("auto_add", saved.get("auto_add", True)))
        # A credential-free pass is preview-only, as documented. Scan credentials
        # are optional now, and the spoke turns nmap service detection on when
        # none are supplied — nmap CAN classify a host into a manageable
        # object_type, so without this gate an auto-add scan would write fleet
        # entries with an empty username and no vault_credential behind them:
        # devices the fleet can never actually manage.
        discovery_only = not push_creds
        dry_run = dry_run or discovery_only
        # Devices added, and devices that would be added in a preview.
        added, preview = [], []
        logger.info("nw scan tenant=%s result: scanned=%s identified=%d reachable-unidentified=%d dry_run=%s",
                    tenant_id, scan["scanned"], len(identified), len(reachable), dry_run)
        # Log each reachable host that could not be identified.
        for dev in reachable:
            logger.debug("nw scan tenant=%s UNIDENTIFIED %s ports=%s detail=%s", tenant_id,
                        dev.get("address"), dev.get("open_ports") or dev.get("ports"),
                        {k: dev.get(k) for k in ("reason", "error", "banner", "ssh_error") if dev.get(k)})
        # Decide what to do with each identified device.
        for dev in identified + placed_identified:
            # Skip addresses already in the fleet.
            addr = str(dev.get("address", "")).strip()
            owner = owner_of.get(addr) if placement else tenant_id
            if not addr or addr in known:
                logger.info("nw scan tenant=%s SKIP %s (%s): already in fleet", owner, addr,
                            dev.get("hostname"))
                continue
            # Same hostname and type as an existing device: record it as another address of that
            # device.
            same = _same_box(dev, owner)
            if same is not None:
                logger.info("nw scan tenant=%s SKIP %s (%s): another address of %s",
                            owner, addr, dev.get("hostname"), same.get("id"))
                known.add(addr)
                # A shared scan changes only the initiator's own records, in its own subnets.
                if not dry_run and (placement is None or (
                        access.same_tenant(same.get("tenant_id"), tenant_id)
                        and access.same_tenant(owner, tenant_id))):
                    old_primary = str(same.get("address") or "").strip()
                    alts = set(same.get("alt_addresses") or []) | {addr}
                    # The primary was scanned and is silent while this address
                    # answers (DHCP moved the management IP): make it the primary.
                    if old_primary in scanned_targets and old_primary not in alive and addr in alive:
                        same["address"] = addr
                        alts = (alts | {old_primary}) - {addr}
                        logger.info("nw scan tenant=%s %s: address %s is silent, now %s",
                                    tenant_id, same.get("id"), old_primary, addr)
                    same["alt_addresses"] = sorted(alts)
                    alt_added = True
                    changed_spokes.add(str(same.get("spoke_id") or spoke_id))
                continue
            # The credential set that worked (else the first chosen one), and a summary of the
            # device.
            cred_set = _credential_for(owner, dev.get("credential_id"))
            entry = {
                "name": dev.get("hostname") or addr,
                "object_type": dev.get("object_type"),
                "address": addr,
                "os": dev.get("os", ""),
                "method": dev.get("method"),
                "credential_id": dev.get("credential_id"),
            }
            # Only manageable device types are added.
            if dev.get("object_type") not in _SCAN_OBJECT_TYPES:
                logger.info("nw scan tenant=%s SKIP %s (%s): object_type %r not auto-addable",
                            owner, addr, dev.get("hostname"), dev.get("object_type"))
                continue
            # Preview: report it without adding.
            if dry_run:
                preview.append(entry)
                continue
            # Auto-add: build a fleet device that reuses the winning credential
            # set's vault reference (so future pushes overlay the same secret).
            new_dev = {
                "id": str(uuid.uuid4()),
                "name": entry["name"],
                "object_type": entry["object_type"],
                "address": addr,
                # Keep the transport the scan actually authenticated over; "auto"
                # would resolve a gateway to REST and every poll would time out.
                "transport": (dev.get("method") if dev.get("method") in ("ssh", "snmp") else "auto"),
                "username": scan_users.get(cred_set.get("id")) or cred_set.get("username") or cred_set.get("user") or "",
                "tenant_id": owner,
                "spoke_id": scan_agent_by_object.get(id(dev), spoke_id),
                "source": "scanned",
            }
            # Link the credential set's vault entry.
            ref = cred_set.get("vault_credential")
            if ref:
                new_dev["vault_credential"] = ref
            # Add it to the fleet.
            devices.append(new_dev)
            known.add(addr)
            added.append(new_dev)
            changed_spokes.add(new_dev["spoke_id"])

        # Save any new devices or addresses and push the fleet to the spoke.
        if added or alt_added:
            gc["nw_devices"] = devices
            hub.state.system_state["global_config"] = gc
            hub.state._mark_dirty()
            await _nw_push_fleet(hub, spoke_id)
        # Moved devices: save, push to this spoke, and push to each spoke they left so it drops
        # them.
        if moved:
            hub.state._mark_dirty()
            if not (added or alt_added):
                await _nw_push_fleet(hub, spoke_id)
            changed_spokes.update(from_spokes)
        for changed_sid in changed_spokes - {spoke_id, ""}:
            try:
                await _nw_push_fleet(hub, changed_sid)
            except Exception as e:  # noqa: BLE001
                logger.warning("nw scan: re-push to agent %s failed: %s", changed_sid, e)

        # Hosts that answered SNMP but aren't an auto-addable platform (e.g. TOR
        # switches) are still monitorable: hand them to the monitoring sync.
        snmp_only = {}
        for d in reachable + placed_reachable:
            addr = str(d.get("address") or "").strip()
            owner = owner_of.get(addr) if placement else tenant_id
            community = d.get("snmp_credential_id")
            # The row names the community that worked, so its owner must be allowed to use it.
            if d.get("snmp_ok") and community and addr not in known and (
                    placement is None or access.same_tenant(owner, tenant_id)
                    or _credential_for(owner, community)):
                snmp_only.setdefault(owner, []).append(d)
        for owner, hosts in snmp_only.items():
            # This tenant's monitor-only hosts by address (a named tenant's
            # rows in any case, fleet rule 6.1); add or update each SNMP host.
            def _own_row(n, owner=owner):
                """True for a monitor-only row of the owning tenant."""
                return isinstance(n, dict) and (
                    n.get("tenant_id") == owner
                    or access.tenant_among(n.get("tenant_id"), [owner]))
            mine = {str(n.get("address")): n for n in (gc.get("nw_monitor_neighbors") or [])
                    if _own_row(n)}
            for d in hosts:
                addr = str(d["address"]).strip()
                mine[addr] = {"tenant_id": owner, "name": d.get("hostname") or addr,
                              "address": addr, "type": nw_seen_hosts.monitor_type(d, "switch", False),
                              "snmp_ok": True,
                              "snmp_secret": d["snmp_credential_id"]}
            # Replace this tenant's entries with the updated set.
            gc["nw_monitor_neighbors"] = [n for n in (gc.get("nw_monitor_neighbors") or [])
                                          if not _own_row(n)] + list(mine.values())
            hub.state.system_state["global_config"] = gc
            hub.state._mark_dirty()
            logger.info("nw scan tenant=%s monitor-only SNMP hosts: %s", owner,
                        [(d["address"], d.get("hostname")) for d in hosts])

        # Record every host that answered (not for preview scans).
        if not data.get("dry_run"):
            unplaced = blocked if placement else foreign
            responders = {tenant_id: []}
            for d in (identified + placed_identified + reachable + placed_reachable
                      + [d for d in pinged_hosts if d.get("address") not in unplaced]
                      + [{"address": ip} for ip in sorted((alive & allowed) - unplaced)]):
                owner = owner_of.get(str(d.get("address") or "").strip()) if placement else tenant_id
                if placement and not access.same_tenant(owner, tenant_id):
                    # The sighting names the logins that worked; drop the initiator's private ones.
                    d = {k: v for k, v in d.items() if k not in ("credential_id", "snmp_credential_id")
                         or _credential_for(owner, v)}
                responders.setdefault(owner, []).append(d)
            for owner, hosts in responders.items():
                await _nw_note_responders(owner, hosts, known)

        # Also backfill any device on THIS spoke that was auto-added by a scan
        # before the hostname never got read (display name still == its raw
        # address — the "source" discovery devices never named because the
        # discovery-poll hook above didn't exist yet, or a poll never landed
        # before the spoke/hub restarted and reset the in-memory scheduler).
        # Folding these into the same best-effort poll on every scan heals
        # them without waiting on the autonomous per-device cadence (3-9h,
        # reset by any spoke reconnect) or a manual "Poll Now".
        stale_ids = [d["id"] for d in devices
                     if isinstance(d, dict) and (d.get("spoke_id") == spoke_id
                                                 or d.get("spoke_id") in agents)
                     and d.get("address") in allowed and d.get("address") not in foreign
                     and d.get("id") and d.get("id") not in {a["id"] for a in added}
                     and str(d.get("name") or "").strip()
                     == str(d.get("address") or "").strip()]
        # Poll the added, moved and unnamed devices in the background.
        # A device placed without a login can't be polled until its tenant sets one.
        poll_ids = list(dict.fromkeys(
            [d["id"] for d in added if not placement or d.get("vault_credential")]
            + [m["id"] for m in moved] + stale_ids))
        if poll_ids:
            _nw_spawn_refresh(f"discovery-poll:{poll_ids[0]}",
                              lambda: _nw_poll_discovered(hub, poll_ids))

        # Evidence may only be credited to the agent that actually made the observation.
        # A shared scan proves the initiator's password only on the initiator's own hosts.
        evidence_targets = {ip for ip in targets if ip in allowed and ip not in foreign and (
            placement is None or access.same_tenant(owner_of.get(ip), tenant_id))}
        evidence_spokes = {sid for sid, _, _, _ in completed}
        evidence_spokes.update(str(d["spoke_id"]) for d in devices
                               if isinstance(d, dict) and d.get("spoke_id")
                               and access.same_tenant(d.get("tenant_id"), tenant_id)
                               and d.get("address") in evidence_targets)
        warnings = []
        evidence_error = None
        for evidence_sid in sorted(evidence_spokes):
            evidence_results = [d for d in identified + reachable
                                if scan_agent_by_object.get(id(d), spoke_id) == evidence_sid
                                and (placement is None or d.get("address") in evidence_targets)]
            try:
                warning = await _observe_scan_password(
                    hub, tenant_id, evidence_sid, evidence_results, overlaid, rotation_context,
                    added_ids={device["id"] for device in added
                               if access.same_tenant(device["tenant_id"], tenant_id)},
                    scanned_addresses=evidence_targets)
            except Exception as exc:
                evidence_error = evidence_error or exc
                continue
            if warning and warning not in warnings:
                warnings.append(warning)
        if evidence_error:
            raise evidence_error
        warning = "; ".join(warnings)
        notices = [warning] if warning else []
        if held:
            notices.append(f"{len(held)} address(es) were not placed: IPAM has no single verified owner.")
        if placement and not system and _is_admin(sess):
            # Only a Global Admin sees what a shared scan placed in other tenants.
            identified, reachable = identified + placed_identified, reachable + placed_reachable
            if placement.unmapped and held:
                notices.append("Tenants without a NetBox tenant: " + ", ".join(placement.unmapped) + ".")
        elif placement:
            added, preview = ([d for d in rows if str(d.get("address") or "").strip() not in foreign]
                              for rows in (added, preview))
            moved, move_preview = ([{k: v for k, v in m.items() if k != "from_tenant"} for m in rows]
                                   for rows in (moved, move_preview))
        # The full scan result.
        return {
            "status": "partial" if notices or (distributed and failed) else "ok",
            "warnings": notices,
            **({"credential_evidence": "unavailable"} if warning else {}),
            "reason": f"{len(failed)} scan batch(es) failed" if distributed and failed else "",
            "tenant": tenant_id,
            "spoke_id": spoke_id,
            "targets": len(targets),
            "sources": per_source,
            "scanned": scan["scanned"],
            "batches": len(batches),
            "distributed": distributed,
            "scan_agents": [
                {"name": c["name"] if c["name"] != c["spoke_id"] else "Unnamed agent",
                 "batches": sum(1 for o in completed if o[0] == c["spoke_id"])}
                for c in choices if c["spoke_id"] in agents
            ],
            "identified": identified,
            "reachable": reachable,
            "discovery_only": discovery_only,
            "dry_run": dry_run,
            "preview": preview,
            "added": added,
            "moved": moved,
            "move_preview": move_preview,
        }

    async def _run_nw_scheduled_scan(tenant_id, targets=None, dry_run=None):
        """System-initiated recurring scan for one tenant (called by the hub's
        run_nw_scan_schedule_loop). Uses the tenant's saved scan config +
        schedule; ``dry_run`` honors the schedule's preview flag (else the scan
        config's auto_add). Admin ops may pass explicit ``targets`` (scanned
        instead of the tenant's IP sources) and override ``dry_run``."""
        # The tenant's saved scan config and schedule.
        saved = _nw_scan_config(hub, tenant_id)
        sched = _nw_scan_schedule(hub, tenant_id)
        # Preview or add, per the schedule (or the caller's override).
        data = {"dry_run": bool(sched.get("dry_run", False)) if dry_run is None else bool(dry_run),
                "auto_add": bool(saved.get("auto_add", True))}
        # Explicit targets replace the tenant's IP sources.
        if targets:
            data["targets"] = list(targets)
            data["ip_sources"] = ["explicit"]  # no aggregated sources, targets only
        return await _execute_nw_scan(tenant_id, saved, sess=None, data=data)

    # Expose the system scan executor + schedule reader to the hub so the
    # background run_nw_scan_schedule_loop (a mixin method) can drive scans
    # without re-implementing the credential/target/add pipeline.
    # ── Tier 2: background supernet sweep ────────────────────────────────────
    # Opt-in per tenant, two passes per tick:
    #  1. Gateway pass: ping .1/.254 of every /24 in the tenant's supernets that
    #     has no NetBox prefix; each /24 that answers is added to NetBox so the
    #     scheduled scan covers it. Reruns weekly.
    #  2. Host sweep (once the gateway pass is done): walks the rest of the
    #     supernets MINUS anything the targeted scan already covers (DNS, DHCP,
    #     NAC, child prefixes, user extras, fleet devices), pings a batch per
    #     tick and probes only hosts that answer (_NW_SWEEP_PORTS + SNMP).
    #     Slow by design (a /8 takes months); it resumes after the last address
    #     swept (``last_ip``) and tenants run side by side, so it never blocks.
    #     Report-only: it never adds devices and never blocks a scheduled scan.
    def _sweep_enabled(hub, tid):
        """True when the tenant has turned on the background supernet sweep."""
        gc = hub.state.system_state.get("global_config", {}) or {}
        return bool((((gc.get("nw_tenant_cfg") or {}).get(tid) or {}).get("sweep") or {}).get("enabled", False))

    def _sweep_state(hub, tid):
        """The tenant's stored sweep progress, created with defaults on first use."""
        gc = hub.state.system_state.setdefault("global_config", {})
        return gc.setdefault("nw_sweep", {}).setdefault(tid, {
            "cursor": 0, "total": 0, "cycles": 0, "scanned": 0, "discovered": [],
            "last_run_at": None, "last_status": None, "last_error": ""})

    async def _nw_sweep_step(tid, *, force=False):
        """Probe the next batch of the tenant's sweep space. Returns the sweep
        state dict (or ``{"status": ...}`` when skipped)."""
        # Skip when the sweep is off (unless forced).
        if not force and not _sweep_enabled(hub, tid):
            return {"status": "disabled"}
        # The spoke to sweep with; none means skip.
        saved = _nw_scan_config(hub, tid)
        spoke_id = resolve_nw_scan_spoke(
            hub, tid, str(saved.get("spoke_id") or "").strip(), access.shared_tenant_id())
        st = _sweep_state(hub, tid)
        if not spoke_id:
            st.update(last_status="no-agent", last_error="no nw agent for this tenant",
                      last_run_at=time.time())
            hub.state._mark_dirty()
            return {"status": "skipped", "reason": "no nw spoke connected"}
        # Run the gateway pass first; it does one batch per tick until finished.
        try:
            gw = await _nw_gateway_sweep_step(tid, spoke_id)
        except Exception as e:
            gw = {"status": "error", "reason": str(e)}
        if gw.get("status") == "ok":
            # One batch per tick: the host sweep waits until the gateway pass is done.
            st.update(last_status="gateway", last_error="", last_run_at=time.time())
            hub.state._mark_dirty()
            return gw
        if gw.get("status") == "error":
            # The gateway ping failed; the next tick retries it before any host batch.
            st.update(last_status="error", last_error=gw.get("reason", ""), last_run_at=time.time())
            hub.state._mark_dirty()
            return gw
        try:
            return await _nw_host_sweep_batch(tid, spoke_id, saved, st)
        # A failed batch is recorded and reported; the next tick retries it.
        except Exception as e:
            st.update(last_status="error", last_error=str(e), last_run_at=time.time())
            hub.state._mark_dirty()
            logger.warning("nw sweep tenant=%s batch failed: %s", tid, e)
            return {"status": "error", "reason": str(e)}

    async def _nw_host_sweep_batch(tid, spoke_id, saved, st):
        """Ping the next batch of the tenant's supernet space and probe the
        hosts that answer. Saves progress in ``st``; raises on a failed batch."""
        # The tenant's prefixes split into leaves and supernets.
        leaves, supers = await _nw_netbox_prefix_split(hub, tid)
        if not leaves and not supers:
            # A tenant with no NetBox mapping has nothing to sweep. A mapped
            # tenant with no prefixes can't be told apart from NetBox being
            # unreachable, so it stays an error.
            scope = access.netbox_tenant_scope(hub, tid)
            if not scope.get("tenant") and not scope.get("tenant_group"):
                st.update(total=0, cursor=0, last_status="no-supernets",
                          last_error="no NetBox tenant mapping", last_run_at=time.time())
                hub.state._mark_dirty()
                return {"status": "no-supernets"}
            raise RuntimeError("no NetBox prefixes for this tenant (NetBox unreachable, or none defined)")
        # The directed (6h) scan already covers its leaf prefixes (including every
        # /24 the gateway pass found) and the tenant's saved scan subnets: never
        # sweep those again.
        for sub in saved.get("subnets") or []:
            try:
                leaves.append(ipaddress.ip_network(str(sub).strip(), strict=False))
            except ValueError:
                pass
        # Integer host ranges to sweep: the supernets minus the leaves.
        ranges = sweep_ranges(supers, [n for n in leaves if n.version == 4])
        if not ranges:
            st.update(total=0, cursor=0, last_status="no-supernets", last_error="",
                      last_run_at=time.time())
            hub.state._mark_dirty()
            return {"status": "no-supernets"}
        # Addresses the targeted scan already covers, plus seen hosts and fleet devices, are
        # skipped.
        covered, _ps = await _aggregate_scan_targets(
            hub, tid, ["dns", "dhcp", "nac"], saved.get("subnets") or [], [], _NW_SCAN_MAX_TOTAL)
        gc = hub.state.system_state.get("global_config", {}) or {}
        covered = set(covered) | set(_seen_registry(tid)) | {
            str((d or {}).get("address", "")).strip()
            for d in (gc.get("nw_devices") or []) if isinstance(d, dict)}
        # The next batch to probe, and the new cursor. Resume after the last
        # address swept, so a changed prefix set doesn't shift the position.
        start = st.get("cursor") or 0
        if st.get("last_ip"):
            start = sweep_resume_cursor(ranges, st["last_ip"])
        batch, cursor, total = sweep_take(ranges, start, _NW_SWEEP_BATCH, skip=frozenset(covered))
        wrapped = cursor == 0 and bool(batch)
        blocked = await nw_exclusions.excluded(hub, tid, batch, spoke_id)
        batch = [ip for ip in batch if ip not in blocked]
        started = time.time()
        # Probe options for the sweep.
        options = {"tcp_ports": list(_NW_SWEEP_PORTS), "try_snmp": True, "use_nmap": False,
                   "concurrency": 32, "crawl": False, "max_targets": _NW_PINGED_PROBE_MAX,
                   "max_depth": 1, "pinged": True}
        # Ping first, a chunk at a time; only hosts that answer get the port +
        # SNMP probe. A failed ping fails the batch (it is retried next tick)
        # rather than port-probing thousands of hosts.
        alive = []
        for i in range(0, len(batch), _NW_PING_CHUNK):
            got = await _nw_ping(tid, spoke_id, batch[i:i + _NW_PING_CHUNK])
            if got is None:
                raise RuntimeError("nw spoke ping sweep failed (spoke busy, or too old for NW_PING_SWEEP)")
            alive += got
        # When most of the batch answers (e.g. a proxy-ARP network), probe at most
        # _NW_PINGED_PROBE_MAX hosts and resume after the last one probed.
        denied = nw_exclusions.denied(hub, tid, alive)
        alive = sorted((ip for ip in alive if ip not in denied), key=lambda ip: int(ipaddress.IPv4Address(ip)))
        if len(alive) > _NW_PINGED_PROBE_MAX:
            alive = alive[:_NW_PINGED_PROBE_MAX]
            stop = int(ipaddress.IPv4Address(alive[-1]))
            batch = [ip for ip in batch if int(ipaddress.IPv4Address(ip)) <= stop]
            cursor = sweep_resume_cursor(ranges, alive[-1])
        res = access.unwrap_spoke(await hub.request_response(
            spoke_id, "NW_SCAN",
            {"targets": alive, "credentials": await _nw_snmp_creds(tid),
             "options": options, "tenant": tid},
            timeout=600.0)) if alive else {}
        # A scan that failed (busy, timed out) is retried rather than skipped.
        if alive and str((res or {}).get("status", "")).upper() not in ("SUCCESS", "PARTIAL"):
            raise RuntimeError("nw scan failed: " + str((res or {}).get("message") or res)[:200])
        # Drop another tenant's hosts (an agent can reach another tenant's
        # nested prefix; a tenant's own agent only within its own VRFs), from
        # what answered and from what was found before.
        now = time.time()
        found = {str(d.get("address")): d for d in (st.get("discovered") or []) if isinstance(d, dict)}
        heard = ((res or {}).get("reachable") or []) + ((res or {}).get("identified") or [])
        owner = access.spoke_owner_tenant(hub, spoke_id)
        foreign = await access.foreign_tenant_ips(
            hub, tid, set(found) | {str(h.get("address") or "").strip() for h in heard},
            own_vrf_only=bool(owner) and access.tenant_in(owner, tid))
        foreign |= nw_exclusions.denied(hub, tid, set(found) | set(alive))
        allowed = set(alive) - foreign
        heard = [h for h in heard if h.get("address") in allowed]
        found = {ip: d for ip, d in found.items() if ip not in foreign}
        # Merge what answered into the discovered list, keyed by address.
        for r in heard:
            ip = str((r or {}).get("address") or "").strip()
            if not ip:
                continue
            prev = found.get(ip) or {"address": ip, "first_seen": now}
            prev.update(last_seen=now, open_ports=r.get("open_ports") or prev.get("open_ports") or [],
                        object_type=r.get("object_type") or prev.get("object_type"),
                        hostname=r.get("hostname") or prev.get("hostname") or "",
                        snmp=bool(r.get("snmp_ok")) or bool(prev.get("snmp")))
            found[ip] = prev
        # Every fleet address (not pushed to NetBox as a sighting).
        fleet = {str(a or "").strip() for d in (gc.get("nw_devices") or []) if isinstance(d, dict)
                 for a in [d.get("address")] + list(d.get("alt_addresses") or [])}
        # Record the responders.
        await _nw_note_responders(tid, heard, fleet)
        # Save progress, counting a completed pass when the cursor wraps.
        wrapped = wrapped and cursor == 0
        # Average gap between batches (for the ETA); gaps over 6h are downtime, not pace.
        gap = now - float(st.get("last_ok_at") or 0)
        avg = float(st.get("avg_interval_s") or 0)
        if gap < 6 * 3600:
            avg = gap if not avg else round(0.8 * avg + 0.2 * gap, 1)
        st.update(cursor=cursor, total=total, scanned=int(st.get("scanned") or 0) + len(batch),
                  last_ip=sweep_ip_at(ranges, (cursor or total) - 1) if total else "",
                  last_batch_s=round(now - started, 1), avg_interval_s=avg,
                  discovered=sorted(found.values(), key=lambda d: -d.get("last_seen", 0))[:2000],
                  last_run_at=now, last_ok_at=now, last_status="ok", last_error="",
                  cycles=int(st.get("cycles") or 0) + (1 if wrapped else 0))
        hub.state._mark_dirty()
        return {"status": "ok", "probed": len(batch), "discovered": len(found)}

    async def _nw_snmp_creds(tid):
        """The tenant's vault SNMP communities as scan credentials (no logins:
        the sweep only reads SNMP, it never SSHes into unknown hosts)."""
        from routes.monitoring import vault_snmp_scan_sets
        # Fill in the secrets from the vault and keep only sets with a community.
        sets = await instance_vault.overlay_many(hub, vault_snmp_scan_sets(hub, tid),
                                                 "nw_scan_credentials")
        return [{"id": c.get("id"), "name": c.get("name"),
                 "snmp_community": c.get("snmp_community")}
                for c in sets if c.get("snmp_community")]

    async def _nw_ping(tid, spoke_id, targets):
        """IPs from ``targets`` that answer a ping on the nw spoke, or None when
        the spoke can't ping (older spoke without NW_PING_SWEEP)."""
        # A tenant may have saved exclusions during a previous request.
        denied = nw_exclusions.denied(hub, tid, targets)
        targets = [ip for ip in targets if ip not in denied]
        if not targets:
            return []
        res = access.unwrap_spoke(await hub.request_response(
            spoke_id, "NW_PING_SWEEP", {"targets": targets}, timeout=300.0)) or {}
        if str(res.get("status", "")).upper() != "SUCCESS":
            return None
        sent = set(targets)
        return [ip for ip in res.get("alive") or [] if ip in sent]

    async def _nw_ping_all(tid, spoke_id, targets):
        """Set of ``targets`` answering ping (empty when the spoke can't ping)."""
        # Ping the targets in chunks; stop at the first chunk the spoke cannot ping.
        alive = set()
        for i in range(0, len(targets), _NW_PING_CHUNK):
            try:
                got = await _nw_ping(tid, spoke_id, targets[i:i + _NW_PING_CHUNK])
            except Exception as e:  # noqa: BLE001
                logger.warning("nw ping spoke=%s failed: %s", spoke_id, e)
                got = None
            if got is None:
                break
            alive.update(got)
        return alive

    async def _nw_probe_pinged(tid, spoke_id, ips, snmp=True, validate=None):
        """NW_SCAN of hosts known to answer ping: sweep ports + SNMP + profile."""
        # Probe options: the sweep ports, plus SNMP if asked.
        options = {"tcp_ports": list(_NW_SWEEP_PORTS), "try_snmp": snmp, "use_nmap": False,
                   "concurrency": 32, "crawl": False, "max_targets": len(ips),
                   "max_depth": 1, "pinged": True}
        # Run the scan on the spoke and return its unwrapped result.
        credentials = await _nw_snmp_creds(tid) if snmp else []
        if validate:
            validate()
        return access.unwrap_spoke(await hub.request_response(
            spoke_id, "NW_SCAN", {"targets": ips,
                                  "credentials": credentials,
                                  "options": options, "tenant": tid},
            timeout=600.0)) or {}

    async def _nw_note_responders(tid, hosts, skip):
        """Record the hosts that answered in the tenant's seen-host registry
        and push the ones outside the fleet (``skip`` addresses) to NetBox."""
        # Record the hosts and prune old entries.
        reg = _seen_registry(tid)
        now = time.time()
        ips = set(nw_seen_hosts.record(reg, hosts, now))
        nw_seen_hosts.prune(reg, now)
        hub.state._mark_dirty()
        # Hosts not already in the fleet.
        fresh = ips - set(skip or ())
        if fresh:
            # A push already running picks these up when it finishes.
            _NW_SEEN_PENDING.setdefault(tid, set()).update(fresh)
            _nw_spawn_refresh(f"seen-push:{tid}", lambda: _nw_drain_seen(tid))

    async def _nw_drain_seen(tid):
        """Push pending sightings for the tenant to NetBox until none are left (new ones may arrive
        meanwhile).
        """
        while _NW_SEEN_PENDING.get(tid):
            # Take everything pending and push the matching registry entries.
            ips = _NW_SEEN_PENDING.pop(tid)
            ips -= nw_exclusions.hidden(hub, tid, ips)
            reg = _seen_registry(tid)
            # Skip hosts NetBox already has as they are now and refreshed recently.
            due = nw_seen_hosts.due_for_push(reg, ips, time.time())
            if due and await _nw_push_seen(tid, [reg[ip] for ip in due]):
                nw_seen_hosts.mark_pushed(reg, due, time.time())
                hub.state._mark_dirty()

    async def _nw_push_seen(tid, entries):
        """Push sightings to NetBox (NETBOX_SYNC_DEVICES, own source tag, no
        replace): creates unknown hosts, refreshes ``last_seen`` on known ones.
        Returns True when NetBox accepted the push."""
        # The tenant's NetBox slug and the NetBox spoke; without both nothing is pushed.
        slug = access.netbox_tenant_scope(hub, tid).get("tenant")
        nb = access.get_netbox_spoke(hub)
        if not slug or not nb:
            logger.info("nw seen-hosts tenant=%s: %d host(s) not pushed (%s)", tid, len(entries),
                        "no NetBox tenant" if not slug else "NetBox spoke offline")
            return False
        # Sightings go under their own source tag and never replace other records.
        cfg = hub._nw_discovery_cfg() if callable(getattr(hub, "_nw_discovery_cfg", None)) else {}
        payload = {"tenant_id": tid, "tenant_slug": slug, "source": _NW_SEEN_SOURCE,
                   "replace": False, "devices": nw_seen_hosts.netbox_records(entries),
                   "defaults": (cfg or {}).get("defaults") or {}}
        # Push them; any failure is logged.
        try:
            res = access.unwrap_spoke(await hub.request_response(
                nb, "NETBOX_SYNC_DEVICES", payload, timeout=600.0)) or {}
            logger.info("nw seen-hosts tenant=%s NetBox push: sent=%d pushed=%s skipped=%s errors=%s %s",
                        tid, len(entries), res.get("pushed"), res.get("skipped"),
                        res.get("errors"), res.get("message") or "")
            return not res.get("errors")
        except Exception as e:  # noqa: BLE001
            logger.warning("[sync-error] nw seen-hosts tenant=%s NetBox push failed: %s", tid, e)
            return False

    def _gw_state(hub, tid):
        """The tenant's stored gateway-pass progress, created with defaults on first use."""
        gc = hub.state.system_state.setdefault("global_config", {})
        return gc.setdefault("nw_gw_sweep", {}).setdefault(tid, {
            "cursor": 0, "total": 0, "cycles": 0, "cycle_done_at": None,
            "found": [], "last_run_at": None, "last_status": None, "last_error": ""})

    async def _nw_add_subnet(tid, block, supers):
        """Create ``block`` in NetBox for the tenant (its VRF, under the
        narrowest supernet). Returns "" on success, else the reason."""
        # The tenant's NetBox slug and the NetBox spoke are both required.
        slug = access.netbox_tenant_scope(hub, tid).get("tenant")
        nb = access.get_netbox_spoke(hub)
        if not slug or not nb:
            return "no NetBox tenant" if not slug else "NetBox spoke offline"
        # Create it under the narrowest supernet that contains it.
        parent = max((s for s in supers if block.subnet_of(s)), key=lambda s: s.prefixlen)
        try:
            res = access.unwrap_spoke(await hub.request_response(nb, "NETBOX_ALLOCATE_PREFIX", {
                "parent_prefix": str(parent), "requested_prefix": str(block), "prefix_length": 24,
                "tenant": slug, "status": "active",
                "description": "Found by LM gateway sweep"}, timeout=30.0)) or {}
        except Exception as e:
            return str(e)[:200]
        return "" if str(res.get("status", "")).upper() == "SUCCESS" else str(res.get("message") or res)[:200]

    async def _nw_gateway_sweep_step(tid, spoke_id, *, force=False):
        """Gateway pass: ping .1 and .254 of each /24 in the tenant's supernets
        that has no NetBox prefix yet. Every /24 whose gateway answers is added
        to NetBox, so the scheduled scan sweeps it. A finished pass reruns
        after a week (or now with ``force``)."""
        # The pass progress.
        st = _gw_state(hub, tid)
        now = time.time()
        # A finished pass waits a week before running again (unless forced).
        if (not force and not st.get("cursor") and st.get("cycle_done_at")
                and now - st["cycle_done_at"] < _NW_GW_RESWEEP_SECONDS):
            return {"status": "idle"}
        # The next /24 blocks without a NetBox prefix.
        leaves, supers = await _nw_netbox_prefix_split(hub, tid)
        blocks, cursor, total = gateway_take(supers, st.get("cursor") or 0, _NW_GW_SWEEP_BLOCKS,
                                             skip=covered_blocks(leaves, supers))
        original_count = len(blocks)
        if not total:
            st.update(total=0, cursor=0, last_status="no-supernets", last_run_at=now)
            hub.state._mark_dirty()
            return {"status": "no-supernets"}
        # Map each block's .1 and .254 addresses back to the block.
        gateways = {}
        for b in blocks:
            gateways[str(b[1])] = b
            gateways[str(b[254])] = b
        try:
            networks = await access._tenant_networks(hub, require_complete=True)
        except access.PrefixSnapshotUnavailable:
            err = "tenant prefix ownership unavailable; gateway sweep deferred"
            st.update(last_status="error", last_error=err, last_run_at=now)
            hub.state._mark_dirty()
            return {"status": "error", "reason": err}
        owner = access.spoke_owner_tenant(hub, spoke_id)
        own_agent = bool(owner) and access.tenant_in(owner, tid)
        blocked = await asyncio.to_thread(
            access.foreign_ips_in_networks, hub, tid, list(gateways), networks, own_agent)
        blocked |= nw_exclusions.denied(hub, tid, gateways)
        gateways = {ip: block for ip, block in gateways.items() if ip not in blocked}
        blocks = set(gateways.values())
        # Ping them; failure or a spoke without ping support is recorded as an error.
        try:
            alive = await _nw_ping(tid, spoke_id, list(gateways)) if gateways else []
        except Exception as e:
            alive, err = None, str(e)
        else:
            err = "nw spoke ping sweep failed (spoke busy, or too old for NW_PING_SWEEP)"
        if alive is None:
            st.update(last_status="error", last_error=err, last_run_at=now)
            hub.state._mark_dirty()
            return {"status": "error", "reason": err}
        # Blocks that answered, with the first gateway that did.
        found = {}
        denied = nw_exclusions.denied(hub, tid, alive)
        for ip in alive:
            if ip in gateways and ip not in denied:
                found.setdefault(gateways[ip], ip)
        if original_count >= 32 and found and len(found) == len(blocks):
            # Every gateway answering is a device replying for any address,
            # not real subnets — don't flood NetBox.
            st["last_error"] = f"all {len(blocks)} /24s answered — ignored as not real"
            found = {}
        else:
            st["last_error"] = ""
        # A permitted gateway cannot authorize a /24 containing a denied host.
        # Ownership is constant between prefix boundaries; test both sides.
        if found:
            try:
                networks = await access._tenant_networks(hub, require_complete=True)
            except access.PrefixSnapshotUnavailable:
                err = "tenant prefix ownership unavailable; gateway allocation deferred"
                st.update(last_status="error", last_error=err, last_run_at=now)
                hub.state._mark_dirty()
                return {"status": "error", "reason": err}
            owner = access.spoke_owner_tenant(hub, spoke_id)
            own_agent = bool(owner) and access.tenant_in(owner, tid)
            boundaries = set()
            for block in found:
                boundaries.add(str(block.network_address))
                for nets in networks.values():
                    for net in nets:
                        if net.version != 4 or not block.overlaps(net):
                            continue
                        for point in (net.network_address, int(net.broadcast_address) + 1):
                            if int(block.network_address) <= int(point) <= int(block.broadcast_address):
                                boundaries.add(str(ipaddress.IPv4Address(point)))
            foreign = await asyncio.to_thread(
                access.foreign_ips_in_networks, hub, tid, boundaries, networks, own_agent)
            excluded = [ipaddress.ip_network(row["cidr"]) for row in nw_exclusions.rules(hub, tid)]
            found = {block: ip for block, ip in found.items()
                     if not any(block.overlaps(net) for net in excluded)
                     and not any(ipaddress.ip_address(addr) in block for addr in foreign)}
        # Add each answering block to NetBox and record the outcome (newest first, at most 2000).
        added = 0
        for block, ip in found.items():
            error = await _nw_add_subnet(tid, block, supers)
            added += not error
            st["found"] = ([{"prefix": str(block), "gateway": ip, "found_at": now, "error": error}]
                           + [f for f in st.get("found") or [] if f.get("prefix") != str(block)])[:2000]
        # New prefixes: clear the cached prefix list.
        if added:
            access.clear_prefix_cache(hub)
        # Save progress; a cursor back at 0 means the pass is finished.
        done = cursor == 0
        st.update(cursor=cursor, total=total, last_run_at=now, last_status="ok",
                  cycles=int(st.get("cycles") or 0) + done,
                  cycle_done_at=now if done else st.get("cycle_done_at"))
        hub.state._mark_dirty()
        return {"status": "ok", "checked": len(blocks), "added": added}

    # Expose the sweep step and the enabled check to the hub's background loop.
    hub.run_nw_sweep_step = _nw_sweep_step
    hub.nw_sweep_enabled_for_tenant = lambda tid: _sweep_enabled(hub, tid)

    @app.get("/api/nw/sweep")
    async def get_nw_sweep(request: Request, tenant: str = ""):
        """Return the tenant's sweep progress, gateway-pass state and unidentified hosts."""
        # The tenant being viewed.
        sess = _session_user(request)
        tid = _nw_caller_tenant(sess, tenant or None)
        # A copy of the progress, with the discovered list replaced by a count of hosts not in the
        # fleet.
        live = _sweep_state(hub, tid)
        # An enabled sweep the loop has never reached starts its stall clock here.
        if _sweep_enabled(hub, tid) and not live.get("last_run_at") and not live.get("waiting_since"):
            live["waiting_since"] = time.time()
            hub.state._mark_dirty()
        st = dict(live)
        known = {str((d or {}).get("address", "")).strip()
                 for d in ((hub.state.system_state.get("global_config", {}) or {}).get("nw_devices") or [])
                 if isinstance(d, dict)}
        seen = ((hub.state.system_state.get("global_config", {}) or {}).get("nw_seen_hosts") or {}).get(tid) or {}
        discovered = st.pop("discovered", None) or []
        gateway = dict(_gw_state(hub, tid))
        history = gateway.get("found") or []
        hidden = nw_exclusions.hidden(hub, tid, set(seen) | {d.get("address") for d in discovered}
                                      | {d.get("gateway") for d in history})
        known.update(hidden)
        st["found"] = sum(1 for d in discovered if d.get("address") not in known)
        st["enabled"] = _sweep_enabled(hub, tid)
        # Health, and how long the rest of the cycle should take at the current pace.
        now = time.time()
        st["health"] = sweep_health(st, st["enabled"], now)
        st["running"] = st["health"] == "running"
        st["last_run_ago_s"] = round(now - st["last_run_at"]) if st.get("last_run_at") else None
        st["last_batch_ago_s"] = round(now - st["last_ok_at"]) if st.get("last_ok_at") else None
        left = max(0, int(st.get("total") or 0) - int(st.get("cursor") or 0))
        st["eta_s"] = (round(left / _NW_SWEEP_BATCH * st["avg_interval_s"])
                       if st.get("avg_interval_s") and st.get("total") else None)
        st["tenant"] = tid
        gateway["found"] = [d for d in history if d.get("gateway") not in hidden]
        st["gateway"] = gateway
        st["unidentified"] = nw_seen_hosts.unidentified(
            {ip: row for ip, row in seen.items() if ip not in hidden})
        return st

    @app.post("/api/nw/sweep")
    async def post_nw_sweep(request: Request):
        """Body: ``tenant``, optional ``enabled`` (bool), ``run`` (bool, probe
        one batch now), ``find_subnets`` (bool, run one gateway-pass batch now),
        ``reset`` (bool, restart both cycles + clear findings)."""
        sess = _session_user(request)
        # Admins or tenant admins only.
        if not (_is_admin(sess) or _is_tenant_admin(sess)):
            raise HTTPException(status_code=403, detail="admin or tenant-admin required")
        # Read the body and resolve the tenant.
        data = await request.json()
        tid = _nw_caller_tenant(sess, data.get("tenant"))
        gc = hub.state.system_state.setdefault("global_config", {})
        # Turn the sweep on or off.
        if "enabled" in data:
            # A stopped sweep turned back on waits for its first tick, not "stalled".
            if data["enabled"] and not _sweep_enabled(hub, tid):
                prev = _sweep_state(hub, tid)
                prev.pop("last_run_at", None)
                prev["waiting_since"] = time.time()
            tmap = dict(gc.get("nw_tenant_cfg") or {})
            cur = dict(tmap.get(tid) or {})
            cur["sweep"] = {"enabled": bool(data["enabled"])}
            tmap[tid] = cur
            gc["nw_tenant_cfg"] = tmap
        # Reset clears both passes.
        if data.get("reset"):
            gc.setdefault("nw_sweep", {}).pop(tid, None)
            gc.setdefault("nw_gw_sweep", {}).pop(tid, None)
        hub.state._mark_dirty()
        out = {"status": "ok", "enabled": _sweep_enabled(hub, tid)}
        # Run one gateway-pass batch now.
        if data.get("find_subnets"):
            saved = _nw_scan_config(hub, tid)
            spoke_id = resolve_nw_scan_spoke(
                hub, tid, str(saved.get("spoke_id") or "").strip(), access.shared_tenant_id())
            out["run"] = (await _nw_gateway_sweep_step(tid, spoke_id, force=True) if spoke_id
                          else {"status": "skipped", "reason": "no nw spoke connected"})
        # Run one host-sweep batch now.
        if data.get("run"):
            out["run"] = await _nw_sweep_step(tid, force=True)
        return out

    # Expose the scheduled scan, fleet push and schedule reader to the hub.
    hub.run_nw_scheduled_scan = _run_nw_scheduled_scan
    hub.nw_push_fleet = lambda sid: _nw_push_fleet(hub, sid)

    async def _nw_refresh_current_credentials(tenant):
        """Queue current device passwords only to the owning tenant's NW spokes."""
        devices = [device for device in hub.state.get_global_config().get("nw_devices", []) or []
                   if isinstance(device, dict) and access.same_tenant(device.get("tenant_id"), tenant)
                   and isinstance(device.get("vault_credential"), dict)
                   and device["vault_credential"].get("source") == "current_password"]
        # Scan credential sets already resolve the live source at each scan.
        if not devices:
            return {"status": "queued", "spokes": 0}
        device_ids = {id(device) for device in devices}
        slices = {}
        for sid in hub.get_all_spokes_by_type("nw") or []:
            owner = access.nw_spoke_tenant(hub, sid)
            if not access.same_tenant(owner, tenant):
                continue
            included = {id(device) for device in _nw_devices_for_spoke(hub, sid)
                        if id(device) in device_ids
                        and instance_vault.allow_current_on_spoke(device, owner)}
            if included:
                slices[hub._primary_key(sid)] = included
        queued = set()
        for sid in slices:
            try:
                if await _nw_push_fleet(hub, sid):
                    queued.add(hub._primary_key(sid))
            except Exception as error:  # noqa: BLE001 -- never expose credential-bearing errors
                logger.warning("NW current credential refresh failed for %r (%s)",
                               sid, type(error).__name__)
        covered = set().union(*(slices[sid] for sid in queued))
        complete = covered == device_ids and len(queued) == len(slices)
        result = {"status": "queued" if complete else "pending", "spokes": len(queued)}
        if not complete:
            result["reason_code"] = "delivery_incomplete" if slices else "no_connected_target"
        return result

    hub.nw_refresh_current_credentials = _nw_refresh_current_credentials
    hub.nw_scan_schedule_for_tenant = lambda tid: _nw_scan_schedule(hub, tid)

    @app.post("/api/nw/scan")
    @app.post("/setup/nw-scan/run")
    async def run_nw_scan(request: Request):
        """Run a fingerprint scan on the nw spoke and (optionally) auto-add the
        identified manageable devices to the tenant fleet.

        Body (all optional; falls back to the saved ``nw_scan`` config):
          ``tenant``, ``credential_ids``, ``ip_sources``, ``subnets`` (CIDRs),
          ``targets`` (explicit IPs), ``crawl``, ``dry_run`` (default false —
          identified devices are added; true = preview only), ``spoke_id``.

        Tenant-scoped: a tenant-admin scans only their own tenant (targets are
        aggregated from that tenant's inventory + they may only add devices bound
        to their tenant's spoke). Admin may scan any tenant / the shared tenant.
        Devices are added tagged ``source="scanned"`` with the winning scan
        credential's vault reference so future fleet pushes overlay the secret."""
        hub = app.state.hub
        sess = _session_user(request)
        # Admins or tenant admins only.
        if not (_is_admin(sess) or _is_tenant_admin(sess)):
            raise HTTPException(status_code=403, detail="admin or tenant-admin required")
        # Read the JSON body; a bad body counts as empty.
        try:
            data = await request.json()
        except Exception:
            data = {}

        # Resolve the tenant to scan. A tenant-admin is pinned to their own
        # tenant; an admin may name any tenant (default: the shared tenant).
        tenant_id = _nw_caller_tenant(sess, data.get("tenant"), "scan")

        # Per-tenant scan config (falls back to the global admin config).
        saved = _nw_scan_config(hub, tenant_id)
        return await _execute_nw_scan(tenant_id, saved, sess=sess, data=data)

    @app.post("/setup/nw-devices")
    async def add_nw_device(request: Request):
        """Add a network device to the fleet (admin, or tenant admin for their own tenant's spoke).
        """
        hub = app.state.hub
        # Read the device; name and type are required, and the address must be a valid IPv4 address.
        try:
            data = await request.json()
            new_dev = data.get("device", {})
            if not new_dev.get("name") or not new_dev.get("object_type"):
                raise HTTPException(status_code=400, detail="Missing device name or object_type")
            _validate_nw_address(new_dev.get("address"))
            if new_dev.get("object_type") not in ("aos_switch", "cx_switch",
                                                   "ex_switch", "gateway", "ipmi", "pfsense"):
                raise HTTPException(status_code=400, detail="Invalid object_type")
            # Bind it to the caller's tenant and check its vault reference.
            _enforce_tenant_bind(request, new_dev, "network device")
            await instance_vault.validate_ref(
                hub, new_dev, _session_user(request),
                is_admin=_is_admin(_session_user(request)), storage_key="nw_devices")
            # Never store secrets inline.
            instance_vault.strip_inline_secrets(new_dev, "nw_devices")
            # Give it an id if it has none.
            if "id" not in new_dev:
                new_dev["id"] = str(uuid.uuid4())
            # A manually-added device is nw-owned (not a NetBox import) — tag it so
            # the NetBox→NW import loop never prunes it as a stale netbox record.
            new_dev.setdefault("source", "manual")

            # Save it to the fleet.
            global_config = hub.state.system_state.get("global_config", {})
            devices = global_config.get("nw_devices", [])
            devices.append(new_dev)
            global_config["nw_devices"] = devices
            hub.state.system_state["global_config"] = global_config
            hub.state._mark_dirty()

            # New device → push the bound slice so the spoke knows about it now.
            spoke_id = new_dev.get("spoke_id")
            pushed = await _nw_push_fleet(hub, spoke_id) if spoke_id else False

            # NetBox is the fleet source of truth: write a manually-added device
            # back to NetBox (dcim.device) so it stays complete. Best-effort — a
            # NetBox miss must not fail the add. Skipped for netbox-imported rows.
            netbox_pushed = False
            if new_dev.get("source") != "netbox":
                try:
                    push, _errs, _slug = await hub.push_nw_device_inventory(new_dev, {}, [])
                    netbox_pushed = str((push or {}).get("status", "")).upper() in ("SUCCESS", "PARTIAL")
                except Exception as e:
                    logger.debug("add_nw_device NetBox write-back skipped: %s", e)
            return {"status": "ok", "device": new_dev, "pushed": pushed,
                    "netbox_pushed": netbox_pushed}
        # Pass HTTP errors through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("add_nw_device failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.put("/setup/nw-devices/{device_id}")
    async def update_nw_device(device_id: str, request: Request):
        """Update a network device's config and re-push its spoke."""
        hub = app.state.hub
        try:
            # Read the changes.
            data = await request.json()
            update_data = data.get("config", {})

            # Find the device; unknown ids are a 404.
            global_config = hub.state.system_state.get("global_config", {})
            devices = global_config.get("nw_devices", [])
            idx = next((i for i, d in enumerate(devices)
                        if isinstance(d, dict) and d.get("id") == device_id), None)
            if idx is None:
                raise HTTPException(status_code=404, detail="Network device not found")

            # Validate the effective (post-merge) address BEFORE mutating the
            # stored record, so a rejected edit can't blank a good device.
            effective_addr = (update_data["address"] if "address" in update_data
                              else devices[idx].get("address"))
            _validate_nw_address(effective_addr)

            # Validate an isolated snapshot without overwriting a concurrent edit.
            original = devices[idx]
            snapshot = copy.deepcopy(original)
            updated = {**copy.deepcopy(snapshot), **update_data}
            await instance_vault.validate_ref(
                hub, updated, _session_user(request),
                is_admin=_is_admin(_session_user(request)), storage_key="nw_devices")
            instance_vault.strip_inline_secrets(updated, "nw_devices")
            if (hub.state.system_state.get("global_config") is not global_config
                    or global_config.get("nw_devices") is not devices
                    or idx >= len(devices) or devices[idx] is not original
                    or devices[idx] != snapshot):
                raise HTTPException(status_code=409, detail="Network device changed; retry the edit")
            devices[idx] = updated
            # Save.
            hub.state.system_state["global_config"] = global_config
            hub.state._mark_dirty()

            # Push the fleet to the device's spoke and report whether that worked.
            spoke_id = devices[idx].get("spoke_id")
            pushed = await _nw_push_fleet(hub, spoke_id) if spoke_id else False
            if pushed:
                return {"status": "ok",
                        "message": "Network device updated and pushed to spoke.",
                        "pushed": True}
            return {"status": "partial_success",
                    "message": "Configuration saved, but associated spoke is not connected.",
                    "pushed": False}
        # Pass HTTP errors through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("update_nw_device failed")
            raise HTTPException(status_code=500, detail=str(e))

    @app.delete("/setup/nw-devices/{device_id}")
    async def delete_nw_device(device_id: str):
        """Delete a network device and re-push its spoke."""
        hub = app.state.hub
        # Find the device being removed, then drop it from the list; unknown ids are a 404.
        global_config = hub.state.system_state.get("global_config", {})
        devices = global_config.get("nw_devices", [])
        victim = next((d for d in devices if isinstance(d, dict) and d.get("id") == device_id), None)
        original_len = len(devices)
        devices[:] = [d for d in devices if not (isinstance(d, dict) and d.get("id") == device_id)]
        if len(devices) == original_len:
            raise HTTPException(status_code=404, detail="Network device not found")

        # Save.
        hub.state.system_state["global_config"] = global_config
        hub.state._mark_dirty()
        # Re-push so the spoke drops the deleted device from its fleet.
        spoke_id = victim.get("spoke_id") if isinstance(victim, dict) else None
        pushed = await _nw_push_fleet(hub, spoke_id) if spoke_id else False
        return {"status": "ok", "message": f"Network device {device_id} deleted.",
                "pushed": pushed}

    @app.post("/setup/nw-devices/dedupe")
    async def dedupe_nw_devices(request: Request):
        """Merge rows that are the same physical box (a switch discovered at each
        of its SVI addresses) into the row NetBox and Zabbix already use.
        Body ``{apply: bool}``; ``apply=false`` (default) is a dry run."""
        hub = app.state.hub
        # Admins only.
        if not _is_admin(_session_user(request)):
            raise HTTPException(status_code=403, detail="admin required")
        # Read the JSON body; a bad body counts as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        return await hub.merge_nw_hardware_duplicates(bool((body or {}).get("apply")))

    # ─── Multi-instance product connections (mirror firewalls) ────────────────
    # NAC / IPAM / LDAP / DNS / DHCP each manage a LIST of connection instances
    # (one per bound spoke) instead of a single config object, so the Setup
    # page can show a table with Add / Edit / Delete like Firewalls.

    async def _push_instance_config(hub, instance: dict, payload_fn, storage_key=None):
        """Send UPDATE_CONFIG to the instance's bound spoke, if connected.
        `payload_fn(instance)` returns the spoke-side config dict (or None for
        save-only products like DNS/DHCP). Returns True when a message was sent."""
        # Products without a spoke payload are save-only.
        if not payload_fn:
            return False
        # Nothing to send when the spoke is not connected.
        spoke_id = instance.get("spoke_id")
        if not spoke_id or hub._primary_key(spoke_id) not in hub.active_connections:
            return False
        # Overlay a Credential Vault secret (e.g. ClearPass client secret) onto a
        # copy just before projecting the spoke payload — the plaintext is never
        # persisted in global_config, only resolved on demand at push time.
        if storage_key:
            instance = await instance_vault.overlay(hub, instance, storage_key)
        # Build the spoke payload; an empty one means nothing to send.
        payload = payload_fn(instance)
        if not payload:
            return False
        # Send it.
        msg = _hub_msg(spoke_id, "UPDATE_CONFIG", payload)
        await hub.send_to_spoke(msg)
        return True

    def _vault_scan_sets(hub, tenant_id):
        """Synthetic scan credential sets for the tenant's own Credential Vault
        bucket (login/console secrets, automation-readable), so a vault login is
        selectable on the scan tab without hand-creating a set. Ids are
        ``vault:<bucket>:<name>`` and resolve at scan time via the normal overlay.
        The explicit ``current_password:<tenant>`` choice follows Current Password;
        it is not included in the default try-all scan.

        Raises ValueError when several vault buckets name the tenant (in any
        case or spaces), even with one spelt exactly like it: picking one would
        guess which tenant's logins to scan with. Callers refuse the scan or
        show the error; they never fall back to a discovery-only pass."""
        # The tenant's vault bucket: the one access.same_tenant matches (in
        # any case or spaces, but never a legacy twin's); none (or no tenant)
        # means no sets.
        tid = access.raw_tenant_id(tenant_id)
        buckets = (((hub.state.system_state.get("global_config", {}) or {})
                    .get("cred_vault", {}) or {}).get("secrets", {}) or {})
        try:
            bucket = access.tenant_key_in(buckets, tid)
        except ValueError as e:
            # A stray bucket is an orphan on the Credential Vault page (only an
            # exact tenant id is live), so its secrets can be moved and the
            # bucket deleted there.
            raise ValueError(
                f"Credential Vault: {e}; a Global Admin must move the secrets "
                "into one of these buckets and delete the others (Credential "
                "Vault → Move a secret out…, then Delete this bucket)") from e
        tenants = (hub.state.tenant_state or {}).get("tenants", {})
        tenant = access.tenant_key_in(tenants, tid)
        if bucket is None and tenant is None:
            return []
        # One set per hub-mode login or console secret in the bucket.
        secrets = buckets.get(bucket) or {}
        sets = [{
            "id": f"vault:{bucket}:{name}",
            "name": f"{name} (vault)",
            "username": "",
            "tenant_id": tid, "vault_credential": {"bucket": bucket, "name": name},
        } for name, m in sorted(secrets.items())
            if isinstance(m, dict) and m.get("mode") == "hub"
            and m.get("type") in ("login", "console")]
        if tenant is not None:
            import credential_rotation
            current = credential_rotation._current_password(hub, tenant)
            sets.insert(0, {
                "id": f"current_password:{tenant}",
                "name": f"Current ({current['name']})" if current else "Current (not selected)",
                "username": "",
                "tenant_id": tenant,
                "vault_credential": {"bucket": tenant, "source": "current_password"},
            })
        return sets

    def _shared_vault_scan_sets(hub):
        """The shared tenant's vault logins, selectable for any tenant's scan;
        its Current Password never is. Empty when no shared tenant is set."""
        shared = access.shared_tenant_id()
        if not shared:
            return []
        try:
            return [c for c in _vault_scan_sets(hub, shared)
                    if not c["id"].startswith("current_password:")]
        except ValueError as exc:
            # The cause names the shared tenant's buckets; keep it from tenants.
            raise ValueError("Shared scan credentials are unavailable; contact a Global Admin") from exc

    def _available_vault_scan_sets(hub, tenant_id, credential_ids=None):
        """The vault logins a scan of ``tenant_id`` with ``credential_ids`` picked
        can use. The picked ids alone decide which buckets are read, so an
        ambiguous bucket (ValueError) refuses only a scan that needs it:
        - none picked: the tenant's own bucket. A shared login is opt-in.
        - ``vault:<shared bucket>:<name>``: the shared bucket.
        - any other vault or Current Password id: the tenant's own bucket.
        - a stored set: neither."""
        picked = [str(cid) for cid in credential_ids or []]
        shared = access.shared_tenant_id()
        # Ids in the shared bucket, unless the scanned tenant is the shared one.
        from_shared = {
            cid for cid in picked
            if cid.startswith("vault:") and shared and not access.same_tenant(tenant_id, shared)
            and access.same_tenant(cid.split(":", 2)[1], shared)}
        from_own = [cid for cid in picked if cid not in from_shared
                    and cid.startswith(("vault:", "current_password:"))]
        # Read each needed bucket once.
        own_sets = _vault_scan_sets(hub, tenant_id) if from_own or not picked else []
        return own_sets + (_shared_vault_scan_sets(hub) if from_shared else [])

    def _instance_crud(route_prefix: str, storage_key: str, payload_fn=None,
                       legacy_key: str = None, legacy_to_instance=None,
                       topology_sync=None, validate=None, present=None,
                       reconcile=None):
        """Register GET/POST/PUT/DELETE /setup/<route_prefix>[/id] for one
        multi-instance product, mirroring the firewalls CRUD. Each instance is
        a dict with an `id` and `spoke_id`; on add/update the config is pushed
        to the bound spoke when `payload_fn` is provided and the spoke is up.

        ``reconcile(hub)`` (optional, NAC) replaces that per-record push: after
        every saved add, update and delete it re-sends every spoke of the
        product its config, because moving or deleting a record changes what
        other spokes should hold too. It returns ``{spoke primary key: id of
        the record it confirmed}``. ``pushed`` then says whether a spoke
        confirmed the saved record's config, or on delete whether the
        record's spoke confirmed a new config.

        ``legacy_key``/``legacy_to_instance`` perform a one-shot migration of a
        pre-multi-instance single config (e.g. global_config.cppm / .netbox)
        into the instance list so deployments that configured CPPM/NetBox
        before the refactor still see their server on Setup → NAC /
        IPAM. The migrated entry is deduped by host/url and persisted so it
        becomes a normal editable instance.

        ``validate(record)`` (optional) checks the full record on add and on
        update (after the merge) and raises an HTTPException to refuse it.
        ``present(record)`` (optional) shapes each record the list and add
        replies return (e.g. to hide credential-reference details)."""
        # The hub, and an id-safe form of the route prefix for operation ids.
        hub = app.state.hub
        op = route_prefix.replace("-", "_")
        # A product with nothing to push (DNS/DHCP, scan credentials, AD) is
        # save-only: a save is simply "ok", never "spoke not connected".
        save_only = not payload_fn and not topology_sync and not reconcile

        def _record_sent(record, sent) -> bool:
            """Whether a spoke confirmed ``record``'s own config in
            ``reconcile`` (``sent`` maps spoke primary key to the id of the
            record it confirmed)."""
            rid = str(record.get("id") or "")
            return bool(rid) and rid in sent.values()

        @app.get(f"/setup/{route_prefix}", operation_id=f"list_{op}")
        async def list_instances(request: Request):
            """List instances for this product (NAC/IPAM/Directory); folds in any legacy single-instance config."""
            if request.url.path == "/api/nw/scan-credentials":
                sess = _session_user(request)
                if not sess:
                    raise HTTPException(401, "Authentication required")
                if not (_is_admin(sess) or access.has_nw_access(sess)):
                    raise HTTPException(403, "Network Devices access required")
            # Copy the stored instance list.
            global_config = hub.state.system_state.get("global_config", {})
            instances = list(global_config.get(storage_key, []))
            vault_error = ""
            # Move a legacy single config into the list once (unless it is already there).
            if legacy_key and legacy_to_instance:
                legacy = global_config.get(legacy_key)
                if isinstance(legacy, dict) and legacy:
                    inst = legacy_to_instance(legacy)
                    # Its identifying host or URL, and whether an instance already has it.
                    ident = inst.get("host") or inst.get("url") or inst.get("server_url")
                    already = any(
                        (inst.get("host") and i.get("host") == inst.get("host")) or
                        (inst.get("url") and i.get("url") == inst.get("url"))
                        for i in instances if isinstance(i, dict)
                    )
                    if ident and not already:
                        instances.append(inst)
                        global_config[storage_key] = instances
                        # Clear the legacy single-config so deleting the migrated
                        # instance doesn't re-migrate it on the next page load.
                        global_config[legacy_key] = {}
                        hub.state.system_state["global_config"] = global_config
                        hub.state._mark_dirty()
                        # NAC: the new record now configures the spokes that ran
                        # on the legacy config, which stay stale until they
                        # confirm it, so send it now rather than on the next
                        # reconnect or save. A failed push only costs that wait.
                        if reconcile:
                            try:
                                await reconcile(hub)
                            except Exception as e:  # noqa: BLE001
                                logger.warning("%s: push after the legacy migration failed: %s",
                                               route_prefix, e)
            # Tenant-scope the LIST: a non-admin sees only instances in the shared
            # tenant or their own tenant(s); other-tenant / unassigned instances
            # are admin-only. Object-level filtering + the add/write gates are
            # separate. Admins see all. NW scan credential sets use the scan's
            # own check (_scan_set_visible), so the list shows exactly the sets
            # a scan by this caller uses.
            sess = _session_user(request)
            if not _is_admin(sess):
                visible = (_scan_set_visible if storage_key == "nw_scan_credentials"
                           else access.spoke_visible_to_session)
                instances = [i for i in instances
                             if isinstance(i, dict) and visible(sess, i.get("tenant_id", ""))]
            # Narrow to an explicitly requested tenant (see above).
            # Optional explicit tenant scope (``?tenant=``): narrow to that
            # tenant's own instances plus shared ones. Opt-in and additive — no
            # caller that omits the param changes behavior. This is what lets a
            # tenant-scoped surface (e.g. the NW Scan tab) stop showing an ADMIN
            # every other tenant's entries just because admins bypass the
            # visibility filter above.
            #
            # ``default`` is the built-in Global-Admin scope (the tenant picker
            # sends ``?tenant=default`` for an admin). It is NOT a firehose: a
            # Global Admin on the ADMIN (``default``) tenant sees only their OWN
            # instances — unassigned (no ``tenant_id``) or explicitly
            # ``default``-tagged — plus shared ones, never every tenant's. To see
            # another tenant's entries the admin selects THAT tenant. This is the
            # same "ADMIN(default) must not accumulate across tenants" rule the
            # dashboards follow; it's what stops the NW Scan tab listing, e.g.,
            # another tenant's scan-credential sets under the ADMIN tenant.
            # (A non-admin never legitimately selects ``default`` — currentTenant
            # is their own tenant id — so leave their already visibility-filtered
            # list untouched in that case.)
            req_tenant = str(request.query_params.get("tenant") or "").strip()
            if req_tenant and (req_tenant.casefold() != "default" or _is_admin(sess)):
                scope = access.tenant_scope_ids(req_tenant)
                instances = [i for i in instances
                             if isinstance(i, dict) and (
                                 _scan_credential_scope_allowed(i, req_tenant)
                                 if storage_key == "nw_scan_credentials"
                                 else access.in_tenant_scope(i.get("tenant_id"), scope))]
                # The tenant's vault logins, only for a caller who may scan
                # that tenant, as /api/nw/tenant-config and the scan route
                # allow: an admin any tenant, a tenant admin one of their own
                # (_nw_scan_tenants), in any case. The filters above never
                # see these rows, so without this check another caller
                # naming a tenant would get its secret names and
                # vault_error (rule 6.4). The auth middleware keeps /setup/*
                # Global-Admin-only today; this guards the non-admin path in
                # case the list is ever opened to tenants.
                if storage_key == "nw_scan_credentials" and (
                        _is_admin(sess)
                        or (_is_tenant_admin(sess)
                            and access.tenant_among(req_tenant, _nw_scan_tenants(sess)))):
                    # Several vault buckets naming the tenant: list the stored
                    # sets and say why no vault login is offered.
                    try:
                        instances = instances + _vault_scan_sets(hub, req_tenant)
                    except ValueError as e:
                        vault_error = str(e)
            if storage_key == "nw_scan_credentials":
                # Shared vault logins are selectable by every NW user. They are
                # vault entries, not records, so the Setup table (no ?tenant=),
                # whose rows are edited and deleted by id, leaves them out.
                if req_tenant or request.url.path == "/api/nw/scan-credentials":
                    try:
                        known = {row.get("id") for row in instances if isinstance(row, dict)}
                        instances = instances + [
                            row for row in _shared_vault_scan_sets(hub)
                            if row["id"] not in known]
                    except ValueError as e:
                        vault_error = vault_error or str(e)
                instances = [row for row in instances if isinstance(row, dict)
                             and ((request.url.path != "/api/nw/scan-credentials"
                                   and _is_admin(sess))
                                  or _scan_credential_binding_allowed(row))]
            # Each row also carries ``tenant_key`` (Managed Devices groups by it).
            instances = access.with_tenant_keys(instances)
            if present:
                instances = [
                    present(i, include_vault_reference=request.url.path != "/api/nw/scan-credentials"
                            and _is_admin(sess)) if storage_key == "nw_scan_credentials" else present(i)
                    for i in instances if isinstance(i, dict)]
            if vault_error:
                return {"instances": instances, "vault_error": vault_error}
            return {"instances": instances}

        if storage_key == "nw_scan_credentials":
            app.add_api_route("/api/nw/scan-credentials", list_instances, methods=["GET"])

        @app.post(f"/setup/{route_prefix}", operation_id=f"add_{op}")
        async def add_instance(request: Request):
            """Add an instance and push its config to the bound spoke (partial_success + pushed=False when the spoke is down)."""
            try:
                # Read the new instance; a name is required.
                data = await request.json()
                new_inst = dict(data.get("instance", {}))
                if not new_inst.get("name"):
                    raise HTTPException(status_code=400, detail="Missing instance name")
                # Take out the worker secret (sent to the spoke, never stored).
                worker_secret = str(new_inst.pop("worker_secret", "") or "")
                # Bind it to the caller's tenant.
                _enforce_tenant_bind(request, new_inst, route_prefix.split("-")[0])
                if new_inst.get("spoke_id") and route_prefix in PRODUCT_ROLE:
                    # Auto-load the matching coordinator role if the operator
                    # picked a bare base agent rather than an already-loaded
                    # role sub-spoke — removes the separate manual "Load Role"
                    # step. Resolves to the sub-spoke id actually pushed to.
                    role, module_type = PRODUCT_ROLE[route_prefix]
                    new_inst["spoke_id"] = await ensure_role_loaded(
                        hub, new_inst["spoke_id"], role, module_type)
                # Product-specific checks on the whole record.
                if validate:
                    validate(new_inst)
                # Validate any Credential Vault reference up-front, then strip
                # inline secrets so only the {bucket,name} reference is stored.
                await instance_vault.validate_ref(
                    hub, new_inst, _session_user(request),
                    is_admin=_is_admin(_session_user(request)), storage_key=storage_key)
                instance_vault.strip_inline_secrets(new_inst, storage_key)
                # Give it an id if it has none.
                if "id" not in new_inst:
                    new_inst["id"] = str(uuid.uuid4())
                # The stored list plus the new instance.
                global_config = hub.state.system_state.get("global_config", {})
                instances = list(global_config.get(storage_key, []))
                candidate = [*instances, new_inst]
                # Push the whole server list (DNS) or just this instance's config to its spoke.
                pushed = (await topology_sync(
                    hub, candidate, new_inst.get("spoke_id"), worker_secret)
                    if topology_sync else
                    await _push_instance_config(
                        hub, new_inst, payload_fn, storage_key))
                # Save it.
                instances.append(new_inst)
                global_config[storage_key] = instances
                hub.state.system_state["global_config"] = global_config
                hub.state._mark_dirty()
                # NAC: re-send every spoke its config from the saved list.
                if reconcile:
                    pushed = _record_sent(new_inst, await reconcile(hub))
                # Report whether it was pushed.
                status = "ok" if pushed or save_only else "partial_success"
                msg = ("Instance added." if save_only else
                       "Instance added and pushed to spoke." if pushed else
                       "Instance added; no spoke confirmed it." if reconcile else
                       "Instance added; spoke not connected.")
                return {"status": status, "message": msg, "pushed": pushed,
                        "instance": present(new_inst) if present else new_inst}
            # Pass HTTP errors through; anything else is logged and returned as a 500.
            except HTTPException:
                raise
            except Exception as e:
                logger.exception("add_instance failed")
                raise HTTPException(status_code=500, detail=str(e))

        @app.put(f"/setup/{route_prefix}/{{instance_id}}", operation_id=f"update_{op}")
        async def update_instance(instance_id: str, request: Request):
            """Update an instance and push to its spoke (partial_success + pushed=False when the spoke is down)."""
            try:
                # Read the changes, taking out the worker secret.
                data = await request.json()
                update_data = dict(data.get("config", {}))
                worker_secret = str(update_data.pop("worker_secret", "") or "")
                # Find the instance; unknown ids are a 404.
                global_config = hub.state.system_state.get("global_config", {})
                instances = list(global_config.get(storage_key, []))
                idx = next((i for i, x in enumerate(instances) if x.get("id") == instance_id), None)
                if idx is None:
                    raise HTTPException(status_code=404, detail="Instance not found")
                # Moving to a different spoke: load the product's role on the new one if needed.
                old_spoke = instances[idx].get("spoke_id")
                new_spoke = update_data.get("spoke_id")
                if new_spoke and new_spoke != old_spoke and route_prefix in PRODUCT_ROLE:
                    role, module_type = PRODUCT_ROLE[route_prefix]
                    update_data["spoke_id"] = await ensure_role_loaded(hub, new_spoke, role, module_type)
                # The list hides scan-credential secrets, so an unchanged one
                # comes back blank: keep the stored value (fleet rule 5.1). An
                # explicit null clears it.
                if storage_key == "nw_scan_credentials":
                    update_data = {
                        k: v for k, v in update_data.items()
                        if v != "" or k not in instance_vault.secret_field_names(storage_key)}
                # Merge the changes into a copy of the instance.
                updated = dict(instances[idx])
                updated.update(update_data)
                # Product-specific checks on the merged record.
                if validate:
                    validate(updated)
                # Validate/strip a Credential Vault reference on the merged record.
                await instance_vault.validate_ref(
                    hub, updated, _session_user(request),
                    is_admin=_is_admin(_session_user(request)), storage_key=storage_key)
                instance_vault.strip_inline_secrets(updated, storage_key)
                # Replace it in the list.
                instances[idx] = updated
                # DNS: push the whole server list to the new spoke (and to the old one if it moved).
                if topology_sync:
                    pushed = await topology_sync(
                        hub, instances, updated.get("spoke_id"), worker_secret)
                    if old_spoke and old_spoke != updated.get("spoke_id"):
                        old_pushed = await topology_sync(
                            hub, instances, old_spoke, "")
                        pushed = pushed and old_pushed
                # Others: push just this instance's config.
                else:
                    pushed = await _push_instance_config(
                        hub, updated, payload_fn, storage_key)
                # Save.
                global_config[storage_key] = instances
                hub.state.system_state["global_config"] = global_config
                hub.state._mark_dirty()
                # NAC: re-send every spoke its config, the old one included.
                if reconcile:
                    pushed = _record_sent(updated, await reconcile(hub))
                # Moved off a spoke: unload the role there if nothing else uses it.
                if route_prefix in PRODUCT_ROLE and old_spoke and old_spoke != updated.get("spoke_id"):
                    role, _mt = PRODUCT_ROLE[route_prefix]
                    await maybe_unload_orphaned_role(hub, old_spoke, role, instances)
                # Report whether it was pushed.
                if save_only:
                    return {"status": "ok", "message": "Instance saved.", "pushed": False}
                if pushed:
                    return {"status": "ok", "message": "Instance updated and pushed to spoke.", "pushed": True}
                message = ("Instance saved; no spoke confirmed it." if reconcile
                           else "Instance saved; associated spoke not connected.")
                return {"status": "partial_success", "message": message, "pushed": False}
            # Pass HTTP errors through; anything else is logged and returned as a 500.
            except HTTPException:
                raise
            except Exception as e:
                logger.exception("update_instance failed")
                raise HTTPException(status_code=500, detail=str(e))

        @app.delete(f"/setup/{route_prefix}/{{instance_id}}", operation_id=f"delete_{op}")
        async def delete_instance(instance_id: str):
            """Delete an instance. Its spoke keeps its last config until
            re-pushed, except with ``reconcile`` (NAC), which re-sends every
            spoke its config at once."""
            # Find the instance; unknown ids are a 404.
            global_config = hub.state.system_state.get("global_config", {})
            instances = list(global_config.get(storage_key, []))
            deleted = next((x for x in instances if x.get("id") == instance_id), None)
            if deleted is None:
                raise HTTPException(status_code=404, detail="Instance not found")
            # The list without it; DNS also pushes that list to the spoke.
            candidate = [x for x in instances if x.get("id") != instance_id]
            pushed = (await topology_sync(
                hub, candidate, deleted.get("spoke_id"), "")
                if topology_sync else False)
            # Save.
            instances = candidate
            global_config[storage_key] = instances
            hub.state.system_state["global_config"] = global_config
            hub.state._mark_dirty()
            # NAC: re-send every spoke its config, even for a spoke-less record
            # (a spoke with no record of its own may have held it).
            # pushed: the record's spoke confirmed a new config.
            if reconcile:
                sent = await reconcile(hub)
                spoke = deleted.get("spoke_id")
                pushed = bool(spoke) and hub._primary_key(spoke) in sent
            # Unload the product's role on its spoke if nothing else uses it.
            spoke_id = (deleted or {}).get("spoke_id")
            if route_prefix in PRODUCT_ROLE and spoke_id:
                role, _mt = PRODUCT_ROLE[route_prefix]
                await maybe_unload_orphaned_role(hub, spoke_id, role, instances)
            return {"status": "ok", "message": f"Instance {instance_id} deleted.",
                    "pushed": pushed}

    # ClearPass (NAC) instances, migrated from the old single "cppm" config.
    # Every save re-sends every NAC spoke its config (LabManagerHub.
    # reconcile_nac_spokes), so the hub always knows what each spoke holds.
    _instance_crud(
        "nac-instances", "nac_instances",
        reconcile=lambda h: h.reconcile_nac_spokes(),
        legacy_key="cppm",
        legacy_to_instance=lambda c: {
            "id": str(uuid.uuid4()),
            "name": c.get("host") or "ClearPass",
            "spoke_id": "",
            "host": c.get("host"),
            "client_id": c.get("client_id"),
            "client_secret": c.get("client_secret"),
            "user": c.get("user"),
            "password": c.get("password"),
            "verify_ssl": c.get("verify_ssl", True),
        },
    )
    # NetBox (IPAM) instances, migrated from the old single "netbox" config.
    _instance_crud(
        "ipam-instances", "ipam_instances",
        lambda inst: {"netbox_url": inst.get("url"), "api_token": inst.get("api_token"), "netbox_verify_ssl": inst.get("verify_ssl")},
        legacy_key="netbox",
        legacy_to_instance=lambda c: {
            "id": str(uuid.uuid4()),
            "name": "NetBox",
            "spoke_id": "",
            "url": c.get("url") or c.get("netbox_url"),
            "api_token": c.get("api_token") or c.get("token"),
        },
    )
    # Scan credential sets: per-tenant vault-backed SSH/SNMP credentials the
    # fingerprint scanner tries against discovered IPs. Save-only (no
    # payload_fn) — never pushed to a spoke as config; overlaid on demand at
    # scan time by /setup/nw-scan/run.
    _instance_crud("nw-scan-credentials", "nw_scan_credentials", present=_public_scan_credential)
    # Active Directory connections: one tenant's read-only AD source for the
    # Directory (tenant_id set by the Global Admin; /setup is admin-only).
    # Save-only like the scan sets: never pushed as spoke config; routes/
    # directory_ad.py sends it, with the vault password, inside each AD_*
    # command.
    _instance_crud("ad-connections", "ad_connections", validate=directory_ad.check_connection,
                   present=directory_ad.present)

    @app.post("/setup/ipam/apply-schema", operation_id="ipam_apply_schema")
    async def ipam_apply_schema():
        """Apply the Lab Manager custom-field schema to the connected NetBox.

        Backs the "Apply schema changes" button on the Setup/IPAM NetBox
        instance modal. Sends NETBOX_PROVISION_CUSTOM_FIELDS to the connected
        ipam spoke, which runs the engine's idempotent _ensure_custom_fields
        (force=True) over the shared CUSTOM_FIELDS_SPEC — the same spec
        install.sh provisions on a fresh install, so a manual apply and a
        reinstall produce identical schemas. Re-runnable: never errors when the
        fields are already present (the engine get-or-creates + verifies each
        attachment). Returns the spoke's report
        (status/total/present/created/attached/already_attached/warnings).
        """
        # The connected IPAM spoke, or a 503.
        hub = app.state.hub
        spoke_id = get_spoke_or_503(hub, "ipam", "NetBox")
        try:
            # NETBOX_PROVISION_CUSTOM_FIELDS runs _ensure_custom_fields(force=True)
            # over the full CUSTOM_FIELDS_SPEC — get-or-creating each field then
            # verifying/attaching content_types. That is many NetBox API calls
            # (17+ fields × create+attach) and routinely exceeds the 5s default
            # request_response timeout, surfacing as "Timed out waiting for spoke
            # response". Give it a generous window; the UI fires-and-forgets with
            # a "started" toast and shows "completed" when this resolves.
            result = await hub.request_response(spoke_id,
                                                "NETBOX_PROVISION_CUSTOM_FIELDS", {},
                                                timeout=120.0)
            # Anything but SUCCESS/PARTIAL is a 502.
            data = _unwrap_spoke(result)
            if data.get("status") not in ("SUCCESS", "PARTIAL"):
                raise HTTPException(status_code=502,
                                    detail=data.get("message", "NetBox provisioning error"))
            return data
        # Pass HTTP errors through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("ipam_apply_schema failed")
            raise HTTPException(status_code=500, detail=str(e))
    # LDAP directory instances.
    _instance_crud(
        "ldap-instances", "ldap_instances",
        lambda inst: {
            "LDAP_SERVER_URL": inst.get("server_url"),
            "LDAP_BASE_DN": inst.get("base_dn"),
            "LDAP_ADMIN_DN": inst.get("admin_dn"),
            "LDAP_ADMIN_PW": inst.get("admin_pw"),
        },
    )
    # DNS and DHCP instances (DNS pushes its server list to the spoke; DHCP is save-only).
    _instance_crud(
        "dns-instances", "dns_instances", None,
        topology_sync=sync_dns_instance_topology)
    _instance_crud("dhcp-instances", "dhcp_instances", None)
