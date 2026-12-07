"""Dashboard summary/all-tenants + cross-system search routes."""
# json gives a stable key for de-duplicating identical requests; time gives "now".
import json
import time
# Friendly spoke names for the roster.
from display_names import agent_name_to_guid, node_name  # sibling leaf
from spoke_alert_sync import direct_module_ids

# Shared Hub helpers: errors, request, spoke-reply unwrap, access checks, prefix filter, logger.
from api import (
    HTTPException, Request, _unwrap_spoke, access, filter_items_by_prefixes, get_tenant_scoping, logger,
)
# Helpers for the cross-system search index.
from search_index import search_scope_key, search_result_matches, is_ip_query, cold_live_legs, topup_cold_legs

# GREEN/YELLOW/RED age bands for a relayed agent, matching HeartbeatManager.get_status
# (and routes/pxmx.py:107-127) so one agent can't read "online" on the Spokes &
# Agents page and "offline" on the dashboard tile.
_AGENT_GREEN_S = 120
_AGENT_RED_S = 300


def relayed_agent_last_seen(hub) -> dict:
    """``{agent_primary_key: last_seen_epoch}`` for every relayed node agent.

    A node agent (pxmx / cs) NEVER appears in ``active_connections``: it dials
    its PARENT SPOKE, which relays ``AGENT_RELAY_UP`` to the hub. Two signals
    carry its liveness, and the freshest wins:

    * ``agent_info[pk]["last_seen"]`` — stamped on EVERY relayed frame
      (main.py ``_dispatch_relayed_agent_frame``); evicted when the parent
      spoke disconnects and wiped on hub restart.
    * the composite ``{spoke_pk}:{agent_pk}`` heartbeat key — persisted via
      ``spoke_last_seen`` and re-seeded on boot, so it survives both.

    Includes unambiguous persisted hostname/display-name aliases for legacy
    metadata rows. A real direct spoke never borrows another agent's timestamp.
    A raw-key live agent entry also keeps its own timestamp, even if config is
    absent: reusing a historical name must not make its former holder look live.
    """
    # Take each agent's last relayed frame time.
    out: dict = {}
    for pk, info in (getattr(hub, "agent_info", {}) or {}).items():
        ls = (info or {}).get("last_seen")
        if isinstance(ls, (int, float)):
            out[pk] = max(out.get(pk, 0.0), float(ls))
    # Then any newer time from the persisted "{spoke}:{agent}" heartbeat keys.
    hb = getattr(hub, "heartbeat", None)
    for key, ts in (getattr(hb, "last_seen", {}) or {}).items():
        k = str(key)
        if ":" in k and isinstance(ts, (int, float)):
            apk = k.split(":", 1)[1]
            out[apk] = max(out.get(apk, 0.0), float(ts))
    # Persisted identities bridge old hostname rows to GUID-keyed heartbeats.
    system_state = getattr(getattr(hub, "state", None), "system_state", {}) or {}
    configs = system_state.get("agent_config", {}) or {}
    agent_names = agent_name_to_guid(
        configs, getattr(hub, "agent_info", {}) or {}, getattr(hub, "agent_id_alias", {}) or {})
    direct_ids = direct_module_ids(system_state)
    connected = set(getattr(hub, "active_connections", {}) or {})
    for alias, guid in agent_names.items():
        primary = hub._primary_key(alias)
        if (alias in direct_ids or alias in connected or alias in configs
                or alias in (getattr(hub, "agent_info", {}) or {})
                or primary in direct_ids or primary in connected):
            continue
        if alias in out:
            out[guid] = max(out.get(guid, 0.0), out[alias])
        if guid in out:
            out[alias] = max(out.get(alias, 0.0), out[guid])
    return out


def infra_item_status(hub, sid, tier, connected, agent_last, now=None):
    """``(online, status)`` for one Infrastructure Status row.

    Spokes keep the original test — a live WebSocket in ``active_connections``.
    Only when that says offline do we retry as a relayed AGENT, so a connected
    spoke's verdict is never reinterpreted and a spoke id that happens to
    collide with an agent key cannot be downgraded.

    Without the agent branch a perfectly healthy pxmx agent read as permanently
    "offline" here while Setup → Spokes & Agents showed it Online, seen seconds
    ago — the same spoke-vs-agent confusion ``spoke_alert_sync`` already fixed
    for the out-of-contact alerts.
    """
    # A live spoke connection counts as online.
    now = time.time() if now is None else now
    online = hub._primary_key(sid) in connected
    agent_age = None
    # Otherwise try it as a relayed agent, judged by how long since it was seen.
    if not online:
        last = (agent_last or {}).get(hub._agent_primary_key(sid))
        if isinstance(last, (int, float)) and last > 0:
            agent_age = max(0.0, now - last)
            online = agent_age < _AGENT_RED_S
    # Offline or erroring is red; a warning or an ageing agent is yellow; else green.
    if not online or tier == "error":
        return online, "red"
    if tier == "warning" or (agent_age is not None and agent_age >= _AGENT_GREEN_S):
        return online, "yellow"
    return online, "green"


def _infra_agent_id(agent_id, configs, names):
    """Prefer a canonical config key over an agent's unambiguous legacy aliases."""
    return agent_id if agent_id in configs else names.get(agent_id, agent_id)


def _infra_agent_tenants(hub, agent_names):
    """Resolve agent ownership from explicit config or its latest verified parent."""
    state = hub.state.system_state
    configs = state.get("agent_config", {}) or {}
    metadata = state.get("module_metadata", {}) or {}
    direct_ids = direct_module_ids(state) | set(getattr(hub, "active_connections", {}) or {})
    parents = {}

    def _record(agent_id, parent, timestamp):
        """Retain the newest relay evidence, including conflicting parent claims."""
        if not parent or not isinstance(timestamp, (int, float)) or not timestamp > 0:
            return
        if agent_id not in configs and (
                agent_id in direct_ids or hub._primary_key(agent_id) in direct_ids):
            return
        agent_id = _infra_agent_id(agent_id, configs, agent_names)
        parent = hub._primary_key(parent)
        previous, candidates = parents.get(agent_id, (0, set()))
        if timestamp > previous:
            parents[agent_id] = (timestamp, {parent})
        elif timestamp == previous:
            candidates.add(parent)

    # Live relay records and durable heartbeat keys carry the same parent evidence.
    for agent_id, info in (getattr(hub, "agent_info", {}) or {}).items():
        if isinstance(info, dict):
            _record(agent_id, info.get("spoke_id"), info.get("last_seen"))
    heartbeat = getattr(getattr(hub, "heartbeat", None), "last_seen", {}) or {}
    for key, timestamp in heartbeat.items():
        if isinstance(key, str) and ":" in key:
            parent, agent_id = key.split(":", 1)
            _record(agent_id, parent, timestamp)

    # An offline parent's persisted approval/type/binding remain authoritative.
    owners = {}
    approved = getattr(hub, "approved_modules", {}) or {}
    types = getattr(hub, "spoke_module_types", {}) or {}
    for agent_id, cfg in configs.items():
        if not isinstance(cfg, dict):
            continue
        explicit = access.raw_tenant_id((cfg.get("client_simulation") or {}).get("tenant_id"))
        owners[agent_id] = explicit
        if explicit:
            continue
        _, candidates = parents.get(agent_id, (0, set()))
        if len(candidates) != 1:
            continue
        parent = next(iter(candidates))
        meta = metadata.get(parent) or {}
        if (approved.get(parent) is True
                and (types.get(parent) or meta.get("module_type")) in {"hypervisor", "simulation"}):
            owners[agent_id] = access.raw_tenant_id(meta.get("tenant_id"))
    return owners


def _spoke_rosters(hub) -> dict:
    """Per-tenant spoke up/down/decommissioned roster built straight from
    ``known_modules`` + ``module_metadata`` + heartbeat — NOT from the
    connected-spoke count queries (those route only to live spokes, so an
    OFFLINE spoke contributes nothing and the user "can't see it" in the
    all-tenants overview). This is O(spokes), no fan-out.

    Returns ``{tenant_id: {up, down, decommissioned, down_spokes:[...]}}`` plus
    a ``"__shared__"`` bucket for untagged (shared / unassigned) spokes so they
    are never lost. A spoke is:
      * decommissioned → decommissioned bucket (record kept, alerts suppressed),
      * approved + in-contact → up,
      * approved + not in-contact → down (listed in down_spokes with last_seen),
      * not approved → skipped (pending onboarding, not a "down system").
    down_spokes entries: ``{spoke_id, name, module_type, last_seen_epoch}``.
    Never raises — best-effort so the overview never blanks on a bad state."""
    # Read the module metadata and the live connections.
    try:
        md = hub.state.system_state.get("module_metadata", {}) or {}
        connected = set((hub.active_connections or {}).keys())
        out: dict = {}
        def _bucket(tid):
            """Return (creating if needed) the roster counts for a tenant ("" -> shared)."""
            return out.setdefault(tid or "__shared__",
                                  {"up": 0, "down": 0, "decommissioned": 0,
                                   "down_spokes": []})
        # Sort every known spoke into decommissioned, up or down (pending ones are skipped).
        for sid in (hub.state.system_state.get("known_modules", []) or []):
            pk = hub._primary_key(sid)
            meta = (md.get(sid) or {}) if isinstance(md, dict) else {}
            tid = meta.get("tenant_id") or ""
            if hub.state.is_module_decommissioned(pk):
                _bucket(tid)["decommissioned"] += 1
                continue
            if not hub.approved_modules.get(pk, False):
                continue  # pending — not a down system
            if hub.is_spoke_in_contact(sid) or pk in connected:
                _bucket(tid)["up"] += 1
            else:
                b = _bucket(tid)
                b["down"] += 1
                last = hub.heartbeat.last_seen.get(sid)
                b["down_spokes"].append({
                    "spoke_id": sid,
                    "name": node_name(hub.state.system_state, sid),
                    "module_type": (hub.spoke_module_types.get(pk)
                                     or meta.get("module_type") or ""),
                    "last_seen_epoch": last if isinstance(last, (int, float)) else None,
                })
        return out
    except Exception:  # noqa: BLE001 — the roster must never blank the overview
        logger.exception("spoke roster build failed")
        return {}


def register(app, hub, ctx):
    """Register dashboard routes on the Hub app."""
    # Session, admin and tenant helpers from the shared route context.
    _session_user = ctx._session_user
    _is_admin = ctx._is_admin
    _resolve_tenant = ctx._resolve_tenant
    _resolve_prefixes_for_tenant = ctx._resolve_prefixes_for_tenant
    _filter_enabled = ctx._filter_enabled

    async def _compute_tenant_counts(hub, scoping: dict, failed_spokes: set = None,
                                     shared_calls: dict = None) -> dict:
        """Per-tenant aggregate counts across all connected spokes, scoped by
        the tenant's netbox_tenant_slug / proxmox_tag. Returns
        {devices, vms, sessions, prefixes, ips_used}. Shared by the single-tenant
        dashboard summary and the admin all-tenants overview so both show
        identical numbers for a given tenant.

        ``failed_spokes`` and ``shared_calls`` are passed only by the
        all-tenants fan-out and are shared across every tenant in it:
          - ``failed_spokes``: spokes that timed out; skipped for the rest
            of the fan-out (see ``_req``).
          - ``shared_calls``: (spoke, command, payload) -> in-flight request
            task. Tenants that need the exact same answer (e.g. the
            untagged ``PXMX_LIST_VMS {}`` to a shared hypervisor spoke) await
            ONE request instead of sending one each."""
        # Local import for running the requests in parallel.
        import asyncio as _asyncio
        # Read the tenant's NetBox slug and Proxmox tag (None when unset).
        nb_slug  = scoping["netbox_tenant_slug"] or None
        pxmx_tag = scoping["proxmox_tag"]        or None

        # The NetBox spoke.
        spoke_ipam       = hub.get_spoke_by_type("ipam")
        # Tenant-aware VM counting. Count VMs from EVERY hypervisor spoke VISIBLE
        # to this tenant, not just the single one directly BOUND to it — the
        # singular get_hypervisor_spoke_for_tenant() misses SHARED spokes and
        # per-agent-PINNED hosts, so a tenant whose Proxmox host dials a shared
        # pxmx spoke (pinned to it) showed ~0 VMs here while its VMs were
        # attributed to the shared tenant's row. Mirror the Hypervisors VM page
        # (get_pxmx_vms / get_hypervisor_spokes_for_tenant): fan PXMX_LIST_VMS
        # across the plural visible set + the unbound-global spoke, merge/dedupe,
        # then subnet/tag-filter (below) so shared-spoke VMs land on the right
        # tenant. admin/default is NOT special-cased away from the plural
        # resolver: get_hypervisor_spokes_for_tenant("default") already scopes
        # safely (unassigned + default-pinned + shared spokes only — a spoke
        # dedicated to a DIFFERENT real tenant is excluded by that resolver
        # itself), so it cannot leak another tenant's dedicated spoke. Using
        # only the bare global-spoke fallback for "default" (the prior
        # behavior) missed hosts explicitly PINNED to the admin/default tenant
        # on an otherwise-shared spoke — the reported "servers I added to
        # Admin don't show up" gap.
        _tid = scoping.get("tenant_id")
        if _tid:
            hv_spokes = list(hub.get_hypervisor_spokes_for_tenant(_tid))
            # Include a hypervisor bound to NO tenant (global/unassigned) — the
            # same fallback get_pxmx_vms adds — so an unbound lab hypervisor's
            # VMs still count. A spoke bound to a DIFFERENT tenant is excluded.
            _gs = hub.get_hypervisor_spoke()
            if (_gs and _gs not in hv_spokes and access.spoke_is_unbound(hub, _gs)
                    and not access.tenant_left_shared(
                        hub, _tid, access.spoke_module_type(hub, _gs))):
                hv_spokes.append(_gs)
        else:
            _gs = hub.get_hypervisor_spoke()
            hv_spokes = [_gs] if access.spoke_is_unbound(hub, _gs) else []
        # A tenant sees only its own/shared NAC source; unscoped views use the
        # explicit global resolver rather than the first connected NAC spoke.
        spoke_nac        = hub.get_cppm_spoke_for_scope(_tid)

        # Whole-host PINNED-agent ownership. A Proxmox host can dial a SHARED
        # spoke yet be PINNED to one tenant (per-agent Tenant button →
        # agent_config[agent].client_simulation.tenant_id). ALL of that host's
        # VMs belong to the tenant regardless of subnet/tag — mirror
        # _spoke_effective_tenants' whole-host model. Subnet/tag scoping alone
        # undercounts such a tenant badly: e.g. LRB has 6 Proxmox hosts pinned
        # to it on shared spokes but only the handful of VMs sitting on its 1
        # NetBox prefix were counted (4 instead of its real fleet). For each
        # agent pinned to this tenant on a VISIBLE spoke, fan PXMX_LIST_VMS
        # scoped to that agent (?agent_id=) — every returned VM is owned and is
        # merged in below UNCONDITIONALLY (no subnet/tag filter). Same-spoke
        # pinned agents each need their own scoped call (one shared spoke hosts
        # several distinct pinned hosts). Applies to admin/default too: an
        # agent can be explicitly pinned to "default" via the per-agent Tenant
        # button the same way it can be pinned to any other real tenant, and
        # that pin must win here exactly as it already does in
        # _spoke_effective_tenants (Overview visibility) — excluding "default"
        # left those hosts' off-subnet/untagged VMs undercounted.
        owned_agent_reqs = []  # (agent_pk, spoke)
        if _tid:
            _acfg = hub.state.system_state.get("agent_config", {}) or {}
            _hv_set = set(hv_spokes)
            for _apk, _cfg in _acfg.items():
                # Pinned to this tenant, compared as the access checks compare
                # ids (a blank pin matches nothing; see _merge_pinned_agent_vms).
                _pin = ((_cfg or {}).get("client_simulation") or {}).get("tenant_id")
                if not access.tenant_among(_pin, [_tid]):
                    continue
                _sp = hub.get_spoke_for_agent(_apk, fallback_hypervisor=False)
                if _sp and _sp in _hv_set:
                    owned_agent_reqs.append((_apk, _sp))

        def _mark_failed(spoke):
            """Remember that ``spoke`` failed so the rest of the fan-out skips it."""
            if failed_spokes is not None:
                failed_spokes.add(spoke)

        def _send(spoke, cmd, payload, timeout):
            """Start the request, or join an identical one already in flight
            in this fan-out (``shared_calls``). The shared task is awaited
            through ``asyncio.shield`` because each tenant runs under its own
            12s ``wait_for``: one tenant hitting that ceiling must cancel
            only ITS wait, not the request other tenants are also awaiting.
            Spoke replies are only read here (counted, merged into new
            dicts), never mutated, so sharing one reply object is safe."""
            # Outside a fan-out, just send the request.
            if shared_calls is None:
                return hub.request_response(spoke, cmd, payload, timeout=timeout)
            # Reuse an identical in-flight request, or start one and share it.
            key = (spoke, cmd, json.dumps(payload, sort_keys=True, default=str))
            task = shared_calls.get(key)
            if task is None:
                task = _asyncio.ensure_future(
                    hub.request_response(spoke, cmd, payload, timeout=timeout))
                # If every waiter was cancelled, nobody reads the result;
                # retrieve it here so asyncio does not log "Task exception
                # was never retrieved".
                task.add_done_callback(lambda t: t.cancelled() or t.exception())
                shared_calls[key] = task
            return _asyncio.shield(task)

        async def _req(spoke, cmd, payload=None):
            """Send ``cmd`` to ``spoke``; return the unwrapped reply ({} on any failure)."""
            if not spoke:
                return {}
            # A connected-but-WEDGED spoke (WS open but not answering) makes each
            # call wait out the full timeout. The ipam/hypervisor spoke is the
            # SAME for every tenant, so once it fails for one tenant, skip it for
            # the rest of this fan-out rather than re-waiting the timeout N times
            # (the all-tenants "several minutes, page never completes" hang).
            if failed_spokes is not None and spoke in failed_spokes:
                return {}
            payload = payload or {}
            # Overview counts don't warrant the 30s heavy-op budget — an 8s cap
            # keeps the dashboard responsive; a slow NetBox shows a stale/0 count
            # (memoized 60s) instead of hanging the whole page.
            timeout = 8.0 if isinstance(cmd, str) and cmd.startswith("NETBOX_") else 5.0
            # Send it; a raised error marks the spoke failed.
            try:
                r = await _send(spoke, cmd, payload, timeout)
            except Exception:
                _mark_failed(spoke)
                return {}
            # request_response does NOT raise on a timeout: it returns this
            # ERROR dict. Commit 0e83c65b only marked the spoke failed on an
            # exception, so the skip above never fired for a real timeout and
            # every tenant re-asked (and re-waited on) the same slow spoke.
            # On LM-HUB that was about 20 PXMX_LIST_VMS timeouts per
            # all-tenants refresh.
            #
            # An agent-scoped call (payload has agent_id) does not mark the
            # spoke: its slowness is that one Proxmox host's live query (or
            # an older spoke ignoring prefer_cache), not the spoke being
            # wedged. Skipping the whole spoke would zero out the counts of
            # other tenants it serves.
            if (isinstance(r, dict) and r.get("status") == "ERROR"
                    and r.get("message") == "Timed out waiting for spoke response"):
                if "agent_id" not in payload:
                    _mark_failed(spoke)
                return {}
            return _unwrap_spoke(r) if isinstance(r, dict) else {}

        async def _netbox_counts():
            """(devices, prefixes, IPs) from NetBox's own counts; an older
            NetBox spoke without NETBOX_COUNT gets the full lists instead."""
            # A tenant group counts its member tenants via NetBox's group filter.
            group = access.netbox_tenant_scope(hub, _tid) if _tid else {}
            scope = ({"tenant_group": group["tenant_group"]} if group.get("is_group")
                     else {"tenant": nb_slug})
            c = await _req(spoke_ipam, "NETBOX_COUNT", scope)
            if c.get("status") == "SUCCESS":
                return c.get("devices", 0), c.get("prefixes", 0), c.get("ip_addresses", 0)
            d, p, i = await _asyncio.gather(
                _req(spoke_ipam, "NETBOX_GET_DEVICES", scope),
                _req(spoke_ipam, "NETBOX_GET_PREFIXES", scope),
                _req(spoke_ipam, "NETBOX_GET_IPS",     scope))
            return (len(d.get("devices", [])), len(p.get("prefixes", [])),
                    len(i.get("ip_addresses", [])))

        # Fetch the NetBox counts, sessions and VMs all at once.
        _core = await _asyncio.gather(
            _netbox_counts(),
            _req(spoke_nac, "CPPM_GET_ACCESS_TRACKER", {}),
            # One PXMX_LIST_VMS per visible hypervisor spoke, concurrently. The
            # same spoke shared by several tenants is de-duped across the fan-out
            # by the shared ``failed_spokes`` skip; results are merged below.
            *[_req(s, "PXMX_LIST_VMS", {"tag_filter": pxmx_tag} if pxmx_tag else {})
              for s in hv_spokes],
            # Whole-host owned VMs: one PXMX_LIST_VMS per pinned agent, scoped to
            # that agent's host (see owned_agent_reqs above). Appended AFTER the
            # per-spoke fan-out so slicing stays deterministic.
            # prefer_cache: the spoke answers from that agent's last telemetry
            # (seconds old) instead of a 10-15s live PVE query that cannot fit
            # the 5s budget above. Counts only need vmid/node/status. See
            # pxmx_node_vm_aggregation._cached_agent_vms.
            *[_req(sp, "PXMX_LIST_VMS", {"agent_id": hub._agent_relay_name(apk),
                                         "prefer_cache": True})
              for apk, sp in owned_agent_reqs],
        )
        # Split the results: NetBox counts and sessions, then the per-spoke VMs, then the pinned-agent VMs.
        (devices, prefixes, ips_used), sessions_r = _core[:2]
        _n_hv = len(hv_spokes)
        _vm_envelopes   = _core[2:2 + _n_hv]
        _owned_envelopes = _core[2 + _n_hv:]
        # Merge VMs across all visible spokes, de-duped by unique_id
        # ("<cluster>/<node>/<vmid>") so a cluster-mate spoke self-reporting the
        # full cluster (or the unbound-global spoke overlapping a visible one)
        # can't double-count. Falls back to (node, vmid) when unique_id is absent.
        # A spoke dedicated to a tenant contributes its whole VM list to that
        # tenant (no subnet/tag attribution) and nothing to any other tenant.
        _seen: dict = {}
        _spoke_owned: dict = {}
        for _sp, _env in zip(hv_spokes, _vm_envelopes):
            _owner = access.spoke_owner_tenant(hub, _sp)
            if _owner and not access.tenant_in(_owner, _tid):
                continue
            for _v in (_env.get("vms") or []):
                if isinstance(_v, dict):
                    _key = _v.get("unique_id") or (_v.get("node"), _v.get("vmid"))
                    (_spoke_owned if _owner else _seen)[_key] = _v
        # Keep shared-spoke VMs not already owned by a dedicated spoke; read the sessions list.
        all_vms  = [v for k, v in _seen.items() if k not in _spoke_owned]
        sessions_list = sessions_r.get("sessions", sessions_r.get("data", []))
        # Scope the VM + active-session counts by the tenant so the dashboard
        # matches the (tenant-scoped) hypervisor + Access Tracker views, not the
        # global totals.
        raw_prefixes = await _resolve_prefixes_for_tenant(hub, scoping.get("tenant_id"))
        # Shared hosts and the shared NAC serve the common routing domain: drop own-VRF prefixes.
        sess_prefixes = access.shared_slice_prefixes(hub, scoping.get("tenant_id"), raw_prefixes)
        # Hypervisor VMs attribute by Proxmox TAG and template-pool too, NOT just
        # subnet — a VM tagged for this tenant on a SHARED host (whose IPs are off
        # the tenant's subnets, or which reports no live IP) must still count.
        # Mirror access.filter_tenant's hypervisor branch (filter_hypervisor_vms)
        # here; the previous subnet-only filter_items_by_prefixes dropped
        # tag-attributed VMs and undercounted a tenant hosted on a shared spoke
        # (e.g. LRB showing 4 VMs instead of its real count). No prefixes → count
        # the spoke-side tag-filtered list as-is (same as the hypervisor branch,
        # which returns unfiltered when a tenant has none).
        if _filter_enabled(hub, "hypervisor") and raw_prefixes:
            all_vms = access.filter_hypervisor_vms(
                all_vms, sess_prefixes,
                template_pools=access._template_pools(hub),
                tenant_tags=access._tenant_tag_set(hub, scoping.get("tenant_id")),
                empty_keeps_all=False)
        # Union in the whole-host PINNED-agent VMs UNCONDITIONALLY (they were
        # fetched scoped to an agent pinned to THIS tenant, so every one is owned
        # regardless of subnet/tag). Deduped by unique_id against the filtered
        # set so a VM already attributed by subnet/tag isn't double-counted.
        if _owned_envelopes:
            _owned: dict = {}
            for _env in _owned_envelopes:
                for _v in (_env.get("vms") or []):
                    if isinstance(_v, dict):
                        _k = _v.get("unique_id") or (_v.get("node"), _v.get("vmid"))
                        _owned[_k] = _v
            if _owned:
                _merged = {(v.get("unique_id") or (v.get("node"), v.get("vmid"))): v
                           for v in all_vms}
                _merged.update(_owned)
                all_vms = list(_merged.values())
        # Add the dedicated-spoke VMs too.
        if _spoke_owned:
            _merged = {(v.get("unique_id") or (v.get("node"), v.get("vmid"))): v
                       for v in all_vms}
            _merged.update(_spoke_owned)
            all_vms = list(_merged.values())
        # NAC sessions from a shared or hub ClearPass hold every tenant's
        # sessions, so subnet scoping is the ONLY isolation: a tenant with no
        # bound prefixes must show 0, NOT the global list (else every unbound
        # tenant shows the same cross-tenant total). A spoke serving only the
        # tenant's own ClearPass, by its NAC records or else its binding
        # (access.spoke_data_owner), counts in full.
        _nac_owner = access.spoke_data_owner(hub, spoke_nac)
        if _nac_owner:
            sessions_list = sessions_list if access.tenant_in(_nac_owner, _tid) else []
        else:
            sessions_list = (filter_items_by_prefixes(sessions_list, sess_prefixes, ["ip"])
                             if sess_prefixes else [])
            # Count only the sessions the Access Tracker shows the tenant: none
            # a more specific tenant owns.
            sessions_list = await access._owned_rows(hub, sessions_list, _tid, sess_prefixes,
                                                     "nac", ["ip"], spoke_nac)
        # Count running VMs and sessions.
        vms      = sum(1 for v in all_vms if v.get("status") == "running")
        sessions = len(sessions_list)

        # Return the counts.
        return {
            "devices":   devices,
            "vms":       vms,
            "sessions":  sessions,
            "prefixes":  prefixes,
            "ips_used":  ips_used,
        }

    # Counts for the active tenant.
    @app.get("/api/dashboard/summary")
    async def dashboard_summary(request: Request, tenant: str = None):
        """
        Aggregate counts for the active tenant across all connected spokes.
        Returns: devices (NetBox), vms (Proxmox running), sessions (CPPM), prefixes, ips_used.
        All counts are scoped by the tenant's netbox_tenant_slug / proxmox_tag.
        """
        # Resolve the tenant's scope and compute its counts.
        hub = app.state.hub
        scoping = get_tenant_scoping(hub, _resolve_tenant(request, tenant))
        counts = await _compute_tenant_counts(hub, scoping)
        return {"tenant": scoping["tenant_id"], **counts}

    # Up/down status of the hub and each spoke/agent.
    @app.get("/api/dashboard/infra-status")
    async def infra_status(request: Request, tenant: str = None):
        """Hub + spoke/agent up-down summary (green/yellow/red) for the Overview.
        Tenant-scoped: a Global Admin sees ALL (or a chosen tenant); a tenant user
        sees only spokes/agents bound to its tenant plus untagged shared infra.
        Legacy agent rows use current agent ownership, not stale spoke metadata.
        green = connected + healthy; yellow = out-of-contact
        WARNING tier; red = offline or ERROR tier. Hub is always green (it served
        this request)."""
        hub = app.state.hub
        # Admins with no tenant chosen see everything; others see their tenant plus shared infra.
        sess = _session_user(request)
        is_admin = _is_admin(sess)
        tid = _resolve_tenant(request, tenant)
        want_all = is_admin and (tenant in (None, "", "all"))
        # Spoke metadata, live connections and the current alert tier per spoke.
        md = hub.state.system_state.get("module_metadata", {}) or {}
        connected = set((hub.active_connections or {}).keys())
        try:
            alerts = {a["spoke_id"]: a.get("tier") for a in hub.get_active_spoke_alerts()}
        except Exception:  # noqa: BLE001
            alerts = {}
        # Relayed node agents never appear in active_connections (they dial their
        # parent spoke); infra_item_status falls back to their heartbeat so a
        # live agent stops reading "offline" here. See relayed_agent_last_seen.
        agent_last = relayed_agent_last_seen(hub)
        agent_config = hub.state.system_state.get("agent_config", {}) or {}
        agent_names = agent_name_to_guid(
            agent_config, hub.agent_info, getattr(hub, "agent_id_alias", {}) or {})
        agent_tenants = _infra_agent_tenants(hub, agent_names)
        direct_ids = direct_module_ids(hub.state.system_state) | connected
        now = time.time()
        # Preserve legacy alerts across row deduplication, but canonical state always wins.
        agent_alerts = {}
        severity = {"none": 0, "warning": 1, "error": 2}
        for alert_id, tier in alerts.items():
            if (alert_id in direct_ids or hub._primary_key(alert_id) in direct_ids
                    or (md.get(alert_id) or {}).get("module_type")):
                continue
            agent_id = _infra_agent_id(alert_id, agent_config, agent_names)
            if agent_id in agent_config and severity.get(tier, 0) >= severity.get(
                    agent_alerts.get(agent_id), 0):
                agent_alerts[agent_id] = tier

        # Prefer canonical metadata, then a deterministic legacy alias; never erase state.
        items = []
        seen_agents = set()
        for sid, meta in sorted(md.items(), key=lambda row: (row[0] not in agent_config, row[0])):
            meta = meta or {}
            stid = meta.get("tenant_id")
            agent_id = _infra_agent_id(sid, agent_config, agent_names)
            cfg = agent_config.get(agent_id)
            is_agent = (
                sid not in direct_ids and hub._primary_key(sid) not in direct_ids
                and not meta.get("module_type")
                and isinstance(cfg, dict))
            if is_agent:
                if agent_id in seen_agents:
                    continue
                seen_agents.add(agent_id)
                stid = agent_tenants.get(agent_id)
                # Unknown ownership is admin-only, never inferred from leaked metadata.
                if not want_all and (not stid or not access.in_tenant_scope(
                        stid, access.tenant_scope_ids(tid or " "))):
                    continue
            elif not want_all and tid and stid and not access.tenant_in(stid, tid):
                continue  # bound to another tenant (untagged = shared infra → shown)
            tier = alerts.get(sid, "none")
            if is_agent:
                tier = alerts.get(f"agent:{agent_id}", agent_alerts.get(agent_id, "none"))
            online, status = infra_item_status(hub, agent_id if is_agent else sid, tier, connected,
                                               agent_last, now)
            items.append({
                "id": sid,
                "name": node_name(hub.state.system_state, sid, hub.agent_info),
                "type": hub.spoke_module_types.get(hub._primary_key(sid)) or meta.get("module_type") or "",
                "role": meta.get("role") or "",
                "tenant": stid or "",
                "online": online, "tier": tier, "status": status,
            })
        # Red first, then yellow, then green (by name); count each colour.
        items.sort(key=lambda i: ({"red": 0, "yellow": 1, "green": 2}.get(i["status"], 3), i["name"]))
        counts = {c: sum(1 for i in items if i["status"] == c) for c in ("green", "yellow", "red")}
        return {"hub": {"status": "green", "name": "Hub"}, "items": items,
                "counts": counts, "tenant": tid, "all_tenants": bool(want_all)}

    # Admin all-tenants overview: memoized 60s so repeated renders don't re-fan-out.
    _all_tenants_summary_cache: dict = {"ts": 0.0, "data": None}

    # Per-tenant counts for admins.
    @app.get("/api/dashboard/all-tenants")
    async def dashboard_all_tenants(request: Request, refresh: int = 0):
        """Admin-only: one row per tenant with the same counts as the
        single-tenant summary, fanned out in parallel (bounded) and memoized
        for 60s. ``?refresh=1`` bypasses the memo. ``default`` is excluded
        (unscoped — its counts would be global/all and misleading)."""
        # Local imports for the parallel fan-out and the memo clock.
        import asyncio as _asyncio, time as _time
        hub = app.state.hub
        # Admins only.
        sess = _session_user(request)
        if not sess or not _is_admin(sess):
            raise HTTPException(status_code=403, detail="Admin only")
        # Serve the memo if it's under 60s old (unless a refresh was asked for).
        if not refresh and _all_tenants_summary_cache["data"] is not None \
                and (_time.time() - _all_tenants_summary_cache["ts"]) < 60:
            return _all_tenants_summary_cache["data"]

        # Every tenant except "default".
        tenants = hub.state.tenant_state.get("tenants", {})
        tids = [tid for tid in tenants.keys() if tid != "default"]

        # Per-tenant spoke up/down/decommissioned roster (cheap, no fan-out) so
        # the overview surfaces OFFLINE spokes the connected-spoke count queries
        # hide. Built once, merged per row.
        rosters = _spoke_rosters(hub)

        # At most five tenants at a time.
        sem = _asyncio.Semaphore(5)
        # Shared across the fan-out: a spoke that times out for one tenant is
        # skipped for the rest (it's the same ipam/hypervisor spoke for all), so a
        # wedged spoke costs ~one timeout total instead of one per tenant.
        failed_spokes: set = set()
        # Identical requests across tenants share one in-flight call.
        shared_calls: dict = {}

        async def _one(tid):
            """Build one tenant's overview row (counts plus spoke roster)."""
            cfg = tenants.get(tid) or {}
            scoping = get_tenant_scoping(hub, tid)
            async with sem:
                # Hard per-tenant ceiling so nothing can hang the endpoint even if
                # a spoke call ignores its own timeout — degrades to the zeros row.
                counts = await _asyncio.wait_for(
                    _compute_tenant_counts(hub, scoping, failed_spokes, shared_calls),
                    timeout=12)
            return {
                "id":          tid,
                "name":        cfg.get("name") or tid,
                "slug":        cfg.get("netbox_tenant_slug") or tid,
                "description": cfg.get("description", ""),
                "spokes":      rosters.get(tid,
                                          {"up": 0, "down": 0, "decommissioned": 0,
                                           "down_spokes": []}),
                **counts,
            }

        # Run every tenant; a failed one gets a row of zeros.
        rows = await _asyncio.gather(*[_one(tid) for tid in tids], return_exceptions=True)
        out = []
        for tid, row in zip(tids, rows):
            if isinstance(row, Exception):
                logger.warning(f"all-tenants counts for '{tid}' failed: {row}")
                cfg = tenants.get(tid) or {}
                out.append({
                    "id": tid, "name": cfg.get("name") or tid,
                    "slug": cfg.get("netbox_tenant_slug") or tid,
                    "description": cfg.get("description", ""),
                    "spokes": rosters.get(tid,
                                          {"up": 0, "down": 0, "decommissioned": 0,
                                           "down_spokes": []}),
                    "devices": 0, "vms": 0, "sessions": 0, "prefixes": 0, "ips_used": 0,
                })
            else:
                out.append(row)
        # Sort the rows by name.
        out.sort(key=lambda r: r["name"].lower())
        # Untagged (shared / unassigned) spokes are not bound to a tenant row;
        # surface them separately so an offline shared spoke is never lost from
        # the overview (an admin still needs to see it to clean it up).
        shared = rosters.get("__shared__",
                             {"up": 0, "down": 0, "decommissioned": 0,
                              "down_spokes": []})
        # Memo the result and return it.
        data = {"tenants": out, "shared_spokes": shared}
        _all_tenants_summary_cache["ts"] = _time.time()
        _all_tenants_summary_cache["data"] = data
        return data

    # Search every module at once.
    @app.get("/api/search")
    # ── Dashboard + global search (/api/search, /api/dashboard) ──────────────
    # cross_system_search fans `q` to every spoke type (NETBOX/VMs/SESSIONS/
    # USERS/DHCP); matching is spoke-side. See docs/architecture.md search table
    # and memory `global-device-search-fanout`.
    async def cross_system_search(request: Request, q: str, tenant: str = None):
        """
        Fan-out search across all connected spoke types.
        Each spoke's results are tagged with source= so the UI can group them.

        Query type detection:
          - IP / prefix: contains '.' or ':' (IPv4/IPv6/CIDR)
          - MAC: matches hex pairs separated by : or -
          - Name / hostname / username: everything else

        Tenant scoping: the payload carries the active tenant's scope keys —
        ``tenant`` (NetBox slug; used by netbox + cppm and as the LDAP OU slug),
        ``proxmox_tag`` (pxmx/kvm tag_filter), ``prefixes`` (CIDRs for DHCP
        filtering), and ``is_admin``. Each spoke enforces scoping: if its scope
        key is present it filters to that tenant (shared/global objects are
        included); if the key is absent the spoke returns unscoped results ONLY
        for admins, and empty for non-admins — never leak another tenant's data.
        The hypervisor leg is routed to the tenant-bound spoke so a non-admin
        never reaches another tenant's hypervisor at all.
        """
        # Local imports for MAC matching and the parallel fan-out; an empty query is a 400.
        import re, asyncio as _asyncio
        hub = app.state.hub
        if not q or not q.strip():
            raise HTTPException(status_code=400, detail="q must not be empty")

        raw_q = q.strip()
        # Hub-side MAC normalization: a MAC typed in any separator form (colon /
        # dash / dot / bare 12-hex) is normalized to the canonical lower-colon
        # form before fan-out, so a spoke that substring-matches on a single form
        # (the netbox spoke's REST q-search against the colon-form mac_address
        # custom field) finds it regardless of how it was typed. The CPPM /
        # OPNsense spokes already match separator-insensitively; this also fixes
        # the query_type (a bare/dash/dot MAC used to be filed as a "name"
        # query). See memory `global-device-search-fanout`.
        _MAC_RE = re.compile(
            r'^([0-9a-fA-F]{2}[:\-\.]){5}[0-9a-fA-F]{2}$|^[0-9a-fA-F]{12}$')
        is_mac = bool(_MAC_RE.match(raw_q))
        q_search = access.norm_mac(raw_q) if is_mac else raw_q

        # Work out the tenant scope and whether the caller is an admin.
        resolved = _resolve_tenant(request, tenant)
        scoping = get_tenant_scoping(hub, resolved)
        sess = _session_user(request)
        is_admin = bool(sess and _is_admin(sess))
        # NetBox tenant slug drives netbox scoping (cppm gates on it) and is the LDAP OU
        # slug. For a non-default tenant with no bound NetBox slug, fall back to
        # the tenant id so LDAP OU derivation (ou=<slug>,<base>) still works.
        nb_slug = scoping.get("netbox_tenant_slug") or (resolved if resolved and resolved != "default" else "")
        # Admins are trusted to search the whole directory / NetBox. When the
        # UI sends no explicit tenant (admin on "default"/global), stay
        # unscoped — otherwise _resolve_tenant's session-tenant fallback would
        # OU-scope the admin to their home tenant and hide users outside that
        # OU (the "search returns nothing" regression). An admin who explicitly
        # picks a tenant still gets that tenant's scope.
        if is_admin and not tenant:
            nb_slug = ""
        # The tenant's Proxmox tag ("" when unset).
        proxmox_tag = scoping.get("proxmox_tag") or ""
        # Scope key for the in-memory search index. Derived from the scope-
        # identifying inputs ONLY (tenant slug + proxmox tag + admin flag) — a
        # caller reads solely its own scope bucket, so a warmed index can never
        # leak another tenant's rows. Prefixes are deliberately excluded: they
        # are a deterministic function of the slug, so this key needs no prefix
        # fetch (that cost moves to the background populate). See SearchIndexMixin.
        scope_key = search_scope_key(nb_slug, proxmox_tag, is_admin)
        # Is the search index on, and the lower-cased text to match.
        idx_on = hub.search_index_enabled()
        needle = q_search.lower()
        # ── Spoke resolution (needed by the live fan-out and by reporting). ──
        spoke_ipam       = hub.get_spoke_by_type("ipam")
        # Tenant-bound hypervisor: a non-admin only reaches a hypervisor bound
        # to its tenant (None → no VM results, no leak). The admin's
        # unscoped/default view falls back to the global hypervisor ONLY when
        # that spoke is itself UNBOUND (or shared/ADMIN-bound) — otherwise the
        # ADMIN/Default search silently returned another tenant's VMs.
        if resolved and resolved != "default":
            spoke_hypervisor = hub.get_hypervisor_spoke_for_tenant(resolved)
        else:
            _gs = hub.get_hypervisor_spoke()
            spoke_hypervisor = _gs if access.spoke_is_unbound(hub, _gs) else None
        # The tenant's own/shared ClearPass source, or the safe global source.
        _scoped_t = resolved if resolved and resolved != "default" else None
        spoke_nac        = hub.get_cppm_spoke_for_scope(_scoped_t)
        # Tenant-bound directory: a non-admin only reaches the LDAP spoke bound
        # to its tenant (None → no user results). The spoke additionally scopes
        # by the tenant's OU base DN (see ldap_spoke SEARCH_USERS), so even a
        # shared directory spoke returns only the tenant's own OU.
        if resolved and resolved != "default":
            spoke_directory = (hub.get_directory_spoke_for_tenant(resolved)
                               or (None if access.tenant_shared_fallback_blocked(hub, resolved, "directory")
                                   else hub.get_spoke_by_type("directory")))
        else:
            spoke_directory = hub.get_spoke_by_type("directory")
        # The tenant's firewall spoke, then the list of (spoke, search command) legs.
        spoke_firewall   = access.scoped_spoke_of_type(hub, _scoped_t, "firewall")
        _legs = [
            (spoke_ipam,       "NETBOX_SEARCH"),
            (spoke_hypervisor, "SEARCH_VMS"),
            (spoke_nac,        "SEARCH_SESSIONS"),
            (spoke_directory,  "SEARCH_USERS"),
            (spoke_firewall,   "SEARCH_DHCP"),
        ]

        # Is the query an IP or prefix?
        is_ip = is_ip_query(raw_q)

        def _envelope(results, cached, warming=False):
            """Build the search response: the results plus which modules were searched."""
            env = {
                "query":       q,
                "query_type":  "ip" if is_ip else ("mac" if is_mac else "name"),
                "total":       len(results),
                "results":     results,
                "cached":      cached,
                "spokes_queried": {
                    "ipam":       spoke_ipam is not None,
                    "hypervisor": spoke_hypervisor is not None,
                    "nac":        spoke_nac is not None,
                    "directory":  spoke_directory is not None,
                    "firewall":   spoke_firewall is not None,
                    "console":    bool(getattr(app.state, "console_list_visible_ports", None)),
                    "credvault":  bool(sess and (is_admin or access.is_tenant_admin(sess))),
                },
            }
            if warming:
                env["warming"] = True
            return env

        # ── Console leg (local, in-memory): cheap, so evaluate it up front — a
        #    console hit counts as "found in memory". Reuses the Console page's
        #    tenant-scoped listing (same visibility/masking), so a non-admin
        #    only ever sees consoles for its own tenant. Best-effort: a
        #    slow/absent console fleet must not fail the rest of the search.
        console_hits = []
        try:
            from routes.console import console_port_matches, console_port_result
            lister = getattr(app.state, "console_list_visible_ports", None)
            if lister:
                cdata = await lister(request)
                cneedle = raw_q.lower()
                for p in (cdata.get("ports") or []):
                    if console_port_matches(p, cneedle):
                        console_hits.append(console_port_result(p))
        except Exception as e:
            logger.warning(f"search: console leg failed: {e}")
            console_hits.append({"source": "console", "type": "error", "name": str(e)})

        # ── Credential Vault leg (local, in-memory): match secret METADATA only
        #    (name / type / description — NEVER the secret value) in the buckets
        #    the caller can reach. Restricted to the vault's own audience — a
        #    Global Admin (every bucket + the admin slot) or a tenant-admin
        #    (their own tenant buckets only); any other user gets nothing, so a
        #    plain user's banner search never surfaces credential names. Cheap
        #    (reads hub state), so evaluate it up front like the console leg.
        credvault_hits = []
        try:
            if sess and (is_admin or access.is_tenant_admin(sess)):
                import cred_vault as _cv
                if is_admin:
                    reach = set(b["bucket"] for b in _cv.list_buckets(hub)) | {_cv.ADMIN_BUCKET}
                else:
                    reach = set((sess.get("user", {}) or {}).get("tenants") or [])
                cvneedle = raw_q.lower()
                for bucket in sorted(reach):
                    label = "Global Admin slot" if bucket == _cv.ADMIN_BUCKET else bucket
                    for s in _cv.list_secrets(hub, bucket):
                        hay = " ".join([str(s.get("name", "")), str(s.get("type", "")),
                                        str(s.get("description", ""))]).lower()
                        if cvneedle in hay:
                            credvault_hits.append({
                                "source": "credvault", "type": s.get("type") or "generic",
                                "name": s.get("name"), "bucket": bucket, "bucket_label": label,
                                "mode": s.get("mode"), "description": s.get("description") or "",
                            })
        except Exception as e:
            logger.warning(f"search: cred-vault leg failed: {e}")

        # Shared by the memory-first cold-leg top-up and the live fan-out; the
        # live path fills "prefixes" after its (slow) NetBox prefix fetch.
        payload = {
            "q": q_search,
            "tenant": nb_slug,           # netbox + ldap OU slug
            "tenant_id": resolved if nb_slug else "",  # cppm (NetBox_Tenant_ID)
            "proxmox_tag": proxmox_tag,  # pxmx/kvm tag_filter
            "prefixes": [],              # opnsense DHCP filter (live path only)
            "is_admin": is_admin,
        }

        async def _call(spoke, cmd):
            """Run one search leg; spoke errors come back as an error row ([] if no spoke)."""
            if not spoke:
                return []
            try:
                r = await hub.request_response(spoke, cmd, payload)
                d = _unwrap_spoke(r)
                # Surface spoke ERROR envelopes (bind failure, missing OU, bad
                # slug) as an error row instead of collapsing them to [] —
                # otherwise a broken leg is indistinguishable from "no matches".
                if isinstance(d, dict) and d.get("status") == "ERROR":
                    return [{"source": cmd, "type": "error",
                             "name": d.get("message") or d.get("error") or "spoke error"}]
                return d.get("results", []) if isinstance(d, dict) else []
            except Exception as e:
                return [{"source": cmd, "type": "error", "name": str(e)}]

        # ── Memory-first ────────────────────────────────────────────────────
        # Match the query against every warm, spoke-scoped index leg (+ the
        # local console list) with NO network. If ANYTHING matches, return it
        # immediately and warm the remaining/stale legs in the background — the
        # operator never waits on a live NetBox / LDAP / hypervisor / DHCP
        # round-trip unless memory yields nothing at all. (Requested UX: show
        # what is in memory now; only pay the live fan-out when there is no
        # in-memory hit.)
        if idx_on:
            hub.search_register_scope(
                scope_key, resolved=resolved, is_admin=is_admin,
                nb_slug=nb_slug, proxmox_tag=proxmox_tag)
            mem = []
            warm = {}
            any_cold = False
            for _spoke, cmd in _legs:
                items = hub.search_index_leg_items(cmd, scope_key)
                warm[cmd] = items
                if items is None:
                    any_cold = True
                else:
                    mem.extend(r for r in items if search_result_matches(r, needle))
            if mem or console_hits or credvault_hits:
                # Found in memory → serve now; collect the rest in the
                # background so the next query for this scope is instant too.
                hub.search_kick_warm(scope_key)
                # NetBox is never warm (empty-query populate returns nothing), so
                # a memory hit on another leg must not hide it: query the cold
                # legs live (same scoped _call/payload), bounded so memory stays
                # fast. Error rows are kept on purpose: a failing leg must not look
                # like a leg with zero matches.
                cold = cold_live_legs(_legs, warm)
                degraded = []
                if cold:
                    live_rows, degraded = await topup_cold_legs(cold, _call, timeout=8.0)
                    mem.extend(live_rows)
                env = _envelope(mem + console_hits + credvault_hits, True, warming=any_cold)
                if cold:
                    env["live_legs"] = [c for _, c in cold]  # legs answered live on top of the memory hit
                if degraded:
                    env["degraded"] = degraded  # legs that timed out / failed: results may be partial
                return env
            # Nothing in memory → warm for next time, then fall through to the
            # blocking live fan-out below.
            hub.search_kick_warm(scope_key)

        # ── Live fan-out (blocking): index disabled or no in-memory hit. Pay
        #    the (uncached, ~30s) NetBox prefix fetch + the 5-spoke fan-out
        #    here; the background warm above makes the next such query instant.
        prefixes = []
        if nb_slug:
            try:
                prefixes = await _resolve_prefixes_for_tenant(hub, resolved) or []
                prefixes = access.firewall_dhcp_prefixes(hub, resolved, prefixes)
            except Exception as e:
                logger.warning(f"search: prefix fetch for '{resolved}' failed: {e}")
        payload["prefixes"] = prefixes  # opnsense DHCP filter

        # Run every leg at once, then add the console and vault hits.
        all_results = await _asyncio.gather(*[_call(s, c) for s, c in _legs])
        merged = [item for sublist in all_results for item in sublist]
        merged.extend(console_hits)
        merged.extend(credvault_hits)
        return _envelope(merged, False)

    # Expose the tenant-scoped global search so other routes can reuse it. The
    # help assistant's search_devices tool calls this (with the caller's own
    # request) so a non-admin gets a properly tenant-scoped answer instead of
    # the hub-wide fan-out — this is what makes Ask AI safe for any user.
    app.state.cross_system_search = cross_system_search
