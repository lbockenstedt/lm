"""Shared Proxmox node-stats / VM-list aggregation for ANY agent-hosting
control plane (pxmx's dedicated hypervisor spoke, a cs/simulation spoke
hosting its own Proxmox agent listener, or any future agent-hosting spoke
type).

Ported out of pxmx's ``ProxmoxSpoke`` (``_get_node_stats``/``_list_vms`` +
their helpers) — that copy operated on ``self.control_plane``; this one takes
the control plane (``cp``) as an explicit argument so ``BaseControlPlane.
handle_system_command`` can answer ``GET_NODE_STATS``/``PXMX_LIST_VMS``
directly for EVERY agent-hosting spoke, the same way it already answers
``GET_AGENTS`` — no per-product wiring needed. Before this, only a dedicated
pxmx spoke could answer these two commands; a cs spoke hosting a Proxmox
agent (the split-topology case) had no handler for them at all, so the hub's
fan-out (``get_all_hypervisor_spokes``) silently dropped its nodes/VMs from
the Hypervisors page even though the spoke itself was connected, approved,
and its agent was live.

``cp`` only needs the ``AgentHostingControlPlane`` contract: ``connected_agents``
(dict), ``send_to_agent()`` (coroutine), and optionally ``disk_cache`` (pxmx-only
last-known-data fallback; degrades to empty when absent, e.g. on a cs spoke).
"""
# Standard-library imports plus the PVE command builder (with a fallback import path).
import asyncio
import logging
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    from .. import pve_cmd_builder
except ImportError:  # imported off a stale path (messaging.* top-level, no repo root on sys.path)
    import pve_cmd_builder  # type: ignore

logger = logging.getLogger(__name__)


def _agent_response_error(response: Any) -> Optional[str]:
    """Return the error message from a failed agent command envelope.

    Detects status failure envelopes (``status: ERROR/FAILED/FAILURE``) and,
    when the envelope recognizably carries runner fields (``ok``/``rc``), a
    failed ``RUN_COMMAND`` process result — which must not be misclassified
    as a healthy empty inventory."""
    # Check both the response and its common nested data envelopes.
    envelopes = [response]
    if isinstance(response, dict):
        payload = response.get("payload")
        if isinstance(payload, dict):
            # Check the payload wrapper itself too: a payload-level ERROR must
            # not be hidden just because a sibling ``data`` dict is present.
            envelopes.append(payload)
            payload_data = payload.get("data")
            if isinstance(payload_data, dict):
                envelopes.append(payload_data)
        data = response.get("data")
        if isinstance(data, dict):
            envelopes.append(data)
    # Agent transport failures are not successful empty command results.
    for envelope in envelopes:
        if not isinstance(envelope, dict):
            continue
        status = str(envelope.get("status") or "").upper()
        if status in {"ERROR", "FAILED", "FAILURE"}:
            return str(envelope.get("message") or envelope.get("error") or status.lower())
        # A normal RUN_COMMAND process-result shape (``{ok, rc, stdout, stderr}``)
        # can be returned directly or under ``payload.data``. A failed run is
        # NOT a healthy empty inventory, so treat it as an error. Only when the
        # envelope recognizably carries runner fields (``ok`` or ``rc``) — an
        # arbitrary status/data response dict without them is not a runner result.
        if "ok" in envelope or "rc" in envelope:
            if not pve_cmd_builder.runner_ok(envelope):
                return pve_cmd_builder.runner_err(envelope)
    return None


def _freshest_by_key(rows: Iterable[Tuple[Any, float, Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Collapse ``(key, ts, entry)`` rows to one entry per key, keeping the
    entry with the HIGHEST ``ts``. A tie (including two zero/missing
    timestamps) keeps whichever entry was seen first — stable, and matches
    the plain first-wins behavior when no agent has genuinely fresher data
    than another.

    Cluster-mate agents each self-report their PVE cluster's FULL node/VM
    membership, so naive concatenation across ``connected_agents`` produces
    N-agents x N-nodes duplicates. A prior fix deduped by identity alone
    (first-seen-in-dict-iteration-order wins), which is what THIS codebase's
    dual-home fix (``simulations/service.py::_host_rank``) already proved
    wrong for the sibling "same physical host reported twice" bug — the
    tiebreak has nothing to do with which copy is actually current. Ranking
    by each agent's own telemetry timestamp instead means a lagging/stale
    cluster-mate can no longer silently win over a fresher one.
    """
    # Keep the freshest entry for each key.
    best: Dict[Any, Tuple[float, Dict[str, Any]]] = {}
    for key, ts, entry in rows:
        cur = best.get(key)
        if cur is None or ts > cur[0]:
            best[key] = (ts, entry)
    return [v[1] for v in best.values()]


# ── Node stats ────────────────────────────────────────────────────────────

async def _node_stats_from_agent(cp, agent_id: str) -> Dict[str, Any]:
    """GET_NODE_STATS via multi-round-trip RUN_COMMAND.

    Reproduces the Agent's ``get_node_stats`` orchestration on the control
    plane so the Agent stays a dumb executor: primary ``pvesh get
    /cluster/resources`` (type==node) → one first-node ``/status`` for the
    cluster-wide pveversion; fallback ``pvesh get /nodes`` → per-node
    ``/status``. The ``cluster`` field is stamped from ``connected_agents``
    (the Agent used ``self.cluster_name``). Failed commands return
    ``{status: ERROR, message}``; valid empty results return an empty node list.
    Per-node status failures in the fallback retain their node rows and mark
    the inventory partial.
    """
    # Cluster name for this agent (defaults to the agent id).
    info = (cp.connected_agents or {}).get(agent_id, {}) if cp else {}
    cluster = info.get("cluster_name", agent_id)

    async def _send(cmd: str, timeout: float = 12.0):
        """Run one shell command on this agent via RUN_COMMAND."""
        return await cp.send_to_agent(
            "RUN_COMMAND",
            {"command": cmd, "allow_shell": True, "timeout": timeout},
            agent_id=agent_id, timeout=15.0)

    try:
        # Primary: /cluster/resources filtered to type==node.
        res = await _send(pve_cmd_builder.cluster_resources_cmd())
        error = _agent_response_error(res)
        if error:
            raise RuntimeError(error)
        nodes = pve_cmd_builder.parse_cluster_resource_nodes(res, cluster)
        if nodes:
            # Best-effort cluster-wide pveversion from the first node.
            try:
                stat = await _send(pve_cmd_builder.node_status_cmd(nodes[0]["node"]))
                error = _agent_response_error(stat)
                if error:
                    raise RuntimeError(error)
                pve_ver = pve_cmd_builder.parse_pveversion(stat)
                if pve_ver:
                    for n in nodes:
                        n["proxmox_version"] = pve_ver
            except Exception as e:  # node-status trip failure is non-fatal
                logger.debug("GET_NODE_STATS pveversion for %s: %s", agent_id, e)
            return {"nodes": nodes, "cluster": cluster}

        # Fallback: /nodes listing → per-node /status.
        res = await _send(pve_cmd_builder.nodes_list_cmd())
        error = _agent_response_error(res)
        if error:
            raise RuntimeError(error)
        entries = pve_cmd_builder.parse_nodes_list_entries(res)
        nodes = []
        incomplete = False
        for nrec in entries:
            stat = {}
            try:
                stat = await _send(pve_cmd_builder.node_status_cmd(nrec["node"]))
                error = _agent_response_error(stat)
                if error:
                    raise RuntimeError(error)
            except Exception as e:  # one node's /status failing is non-fatal
                logger.debug("GET_NODE_STATS node %s: %s", nrec.get("node"), e)
                incomplete = True
            nodes.append(pve_cmd_builder.node_from_status(stat, nrec, cluster))
        result = {"nodes": nodes, "cluster": cluster}
        if incomplete:
            result["partial"] = True
        return result
    except Exception as e:
        # A failed command is different from a healthy agent with no nodes.
        logger.warning("GET_NODE_STATS agent %s failed: %s", agent_id, e)
        return {"status": "ERROR", "message": str(e)}


async def get_node_stats(cp, data: Dict[str, Any]) -> Dict[str, Any]:
    """Answer GET_NODE_STATS: one agent's nodes, or all agents' nodes from telemetry, live query or disk cache.
    """
    if not cp:
        return {"status": "ERROR", "error": "Control plane not initialised"}

    agent_id = data.get("agent_id")
    if agent_id:
        # Multi-round-trip: build pvesh commands + send RUN_COMMAND to the
        # dumb Agent, orchestrating the parse/merge the Agent's
        # get_node_stats used to do. Preserve successful Agent-shaped replies
        # and surface command failures as an ERROR envelope.
        return await _node_stats_from_agent(cp, agent_id)

    # Aggregate from all agents via telemetry cache (avoid hammering PVE API).
    # Dedup by the node's own hostname — the one identity that's reliable
    # regardless of which agent reported it or what stale per-agent cluster
    # name got attached — keeping whichever cluster-mate's telemetry is
    # freshest (see _freshest_by_key).
    # telemetry_ts travels in the OUTPUT node dict too (not just used to pick
    # the winner here) — a cs/hypervisor spoke with a single cluster-mate agent
    # dedups to a no-op at THIS layer, so the same freshness signal is needed
    # one level up in routes/pxmx.py's cross-SPOKE fan-out (_aggregate_pxmx_nodes),
    # which otherwise has no idea which of several spokes' identical node
    # reports is newest.
    def _node_rows():
        """Yield (hostname, telemetry time, node entry) for every node in the telemetry cache."""
        for aid, info in cp.connected_agents.items():
            cluster = info.get("cluster_name", aid)
            ts = info.get("telemetry_ts", 0) or 0
            for node in info.get("nodes", []):
                key = node.get("node") or f"{aid}:{node.get('node', '')}"
                yield key, ts, {**node, "agent_id": aid, "cluster": cluster, "telemetry_ts": ts}

    all_nodes: List[Dict] = _freshest_by_key(_node_rows())
    failed_agents = []
    live_ok = 0  # agents whose live reply was healthy, even when their inventory is empty
    partial = False

    if not all_nodes:
        # Telemetry not yet received — orchestrate per-agent RUN_COMMAND
        # round-trips (same helper as the pinned path) instead of the typed
        # GET_NODE_STATS the Agent used to answer. Best-effort per agent; an
        # agent that fails (unreachable/pvesh error) contributes no nodes.
        # All agents queried in PARALLEL (gather) — same bounded-fan-out
        # treatment as list_vms' live query.
        aids = list(cp.connected_agents or {})
        results = await asyncio.gather(
            *[_node_stats_from_agent(cp, a) for a in aids],
            return_exceptions=True)
        # Merge healthy results; remember failures so an empty partial reply is
        # never mistaken for a complete, fresh inventory.
        seen_nodes = set()
        for aid, res in zip(aids, results):
            if isinstance(res, Exception) or not isinstance(res, dict):
                failed_agents.append(aid)
                continue
            if (str(res.get("status") or "").upper() in {"ERROR", "FAILED", "FAILURE"}
                    or res.get("error")):
                failed_agents.append(aid)
                continue
            live_ok += 1
            partial = partial or res.get("partial") is True
            for node in res.get("nodes", []):
                key = node.get("node") or f"{aid}:{node.get('node', '')}"
                if key in seen_nodes:
                    continue
                seen_nodes.add(key)
                all_nodes.append({**node, "agent_id": aid})

    if not all_nodes:
        # Use disk data only when no live agent can establish a complete empty
        # result; a successful live empty inventory must stay empty.
        disk_cache = getattr(cp, "disk_cache", {})

        def _disk_node_rows():
            """Yield (hostname, telemetry time, node entry) for every node in the disk cache."""
            for aid, info in disk_cache.items():
                # A live empty reply is authoritative for that agent; only
                # substitute saved rows for agents whose live query failed.
                if cp.connected_agents and aid not in failed_agents:
                    continue
                cluster = info.get("cluster_name", aid)
                ts = info.get("telemetry_ts", 0) or 0
                for node in info.get("nodes", []):
                    key = node.get("node") or f"{aid}:{node.get('node', '')}"
                    yield key, ts, {**node, "agent_id": aid, "cluster": cluster, "telemetry_ts": ts}

        if not cp.connected_agents or failed_agents:
            all_nodes = _freshest_by_key(_disk_node_rows())
        if all_nodes or (disk_cache and not cp.connected_agents):
            result = {"status": "SUCCESS", "nodes": all_nodes, "stale": True}
            # A failed agent's cached rows beside a healthy-empty reply are
            # stale and incomplete, not a complete live inventory.
            if (failed_agents and live_ok) or partial:
                result["partial"] = True
            if not all_nodes and data.get("include_empty_cache_owners"):
                result["_pxmx_empty_cache_agents"] = [
                    {"agent_id": aid, "node": info.get("hostname") or ""}
                    for aid, info in disk_cache.items()
                ]
            return result

    # Error only when no live agent answered: a healthy empty reply beside a
    # failed one is a partial live answer, not a total query failure.
    if failed_agents and not all_nodes and not live_ok:
        return {"status": "ERROR", "message": "GET_NODE_STATS inventory is incomplete"}

    result = {"status": "SUCCESS", "nodes": all_nodes}
    if failed_agents or partial:
        result["partial"] = True
    return result


# ── VM list (aggregated) ──────────────────────────────────────────────────

async def _pool_map_from_agent(cp, agent_id: str, _send, probe) -> Dict[Any, str]:
    """Best-effort ``{vmid: poolid}`` from ``/pools`` (+ per-pool detail).
    ``probe`` is the already-fetched ``/pools`` response (the reachability
    check round-trip is reused rather than re-sent). ``{}`` on any failure."""
    # Find pools, fetch detail for pools whose members weren't listed, and build the map.
    try:
        listing = pve_cmd_builder.parse_pools_listing_for_members(probe)
        details: Dict[str, List[Dict[str, Any]]] = {}
        for p in listing:
            if p.get("members") is None:
                details[p["poolid"]] = pve_cmd_builder.pool_detail_members(
                    await _send(pve_cmd_builder.pool_detail_cmd(p["poolid"])))
        return pve_cmd_builder.build_pool_map(listing, details)
    except Exception as e:  # pool map is best-effort — never sink the VM list
        logger.debug("pool map for %s unavailable: %s", agent_id, e)
        return {}


async def _vm_interfaces(_send, v: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Best-effort ``[{name, mac, ips}]`` for one VM/CT. Running → guest
    interfaces (QGA / lxc netns); stopped or empty → ``qm/pct config`` netN
    MACs. Mirrors the Agent's ``_vm_interfaces`` (4s per-call timeout)."""
    # Pick the VM's node, id, kind and status.
    node, vmid = v.get("node", ""), v.get("vmid")
    kind = "qemu" if v.get("type") == "qemu" else "lxc"
    status = v.get("status")
    ifaces: List[Dict[str, Any]] = []
    # Running: ask the guest for its live interfaces.
    if status == "running":
        try:
            r = await _send(pve_cmd_builder.vm_guest_ifaces_cmd(node, vmid, kind),
                            timeout=4.0)
            ifaces = pve_cmd_builder.parse_guest_ifaces(r)
        except Exception:
            ifaces = []
    if not ifaces:  # QGA absent / stopped / empty → configured MACs
        try:
            r = await _send(pve_cmd_builder.vm_config_cmd(node, vmid, kind),
                            timeout=4.0)
            ifaces = pve_cmd_builder.parse_config_nets(r)
        except Exception:
            ifaces = []
    return ifaces


async def _annotate_vm_interfaces(vms: List[Dict[str, Any]], _send) -> None:
    """Per-VM interface annotation in parallel — bounded by a 16-concurrent
    semaphore and a 12s deadline so a hung guest agent can't stall the list.
    Mirrors the Agent's ``_annotate_vm_interfaces`` (which the telemetry loop
    still uses internally). Best-effort: VMs not annotated before the deadline
    keep ``interfaces=[]``/``ips=[]`` (filled next telemetry tick)."""
    # Only VMs with a node and an id can be annotated.
    targets = [v for v in vms if v.get("node") and v.get("vmid") not in (None, "")]
    if not targets:
        return
    sem = asyncio.Semaphore(16)

    async def _one(v):
        """Annotate one VM with its interfaces and IPs, within the semaphore."""
        async with sem:
            # Run all annotations, giving up at the deadline.
            try:
                ifaces = await _vm_interfaces(_send, v)
            except Exception:  # one VM's annotation failure is non-fatal
                ifaces = []
            v["interfaces"] = ifaces
            v["ips"] = [ip for i in ifaces for ip in (i.get("ips") or [])]

    try:
        await asyncio.wait_for(
            asyncio.gather(*[_one(v) for v in targets], return_exceptions=True),
            timeout=12)
    except asyncio.TimeoutError:
        pass  # partial — un-annotated VMs keep interfaces=[]/ips=[]


async def _vms_from_agent(cp, agent_id: str) -> Dict[str, Any]:
    """PXMX_LIST_VMS via multi-round-trip RUN_COMMAND.

    Reproduces the Agent's ``get_vm_list`` on the control plane so the Agent
    is a dumb executor: (1) best-effort vmid→poolid map from ``/pools`` (+
    per-pool ``/pools/{pid}`` detail when members aren't inline); (2) base VM
    list — primary ``/cluster/resources`` filtered to qemu/lxc, fallback
    ``/nodes`` → per-node ``/qemu`` + ``/lxc``; (3) per-VM interface
    annotation issued CONCURRENTLY (send_to_agent multiplexes in-flight
    requests per agent) with a 16-concurrent semaphore + 12s deadline,
    mirroring the Agent's ``_annotate_vm_interfaces``. ``cluster`` is stamped
    from ``connected_agents`` (the Agent used ``self.cluster_name``). An
    unreachable agent or total required-query failure returns
    ``{status: ERROR, message, vms: [], cluster}``. A failed per-node
    ``/qemu`` or ``/lxc`` query keeps VMs from successful sibling queries and
    sets ``partial: True``; only when every per-node query fails is the result
    an ERROR, so a total failure is never an empty success."""
    # Cluster name for this agent (defaults to the agent id).
    info = (cp.connected_agents or {}).get(agent_id, {}) if cp else {}
    cluster = info.get("cluster_name", agent_id)

    async def _send(cmd: str, timeout: float = 12.0):
        """Run one shell command on this agent via RUN_COMMAND."""
        return await cp.send_to_agent(
            "RUN_COMMAND",
            {"command": cmd, "allow_shell": True, "timeout": timeout},
            agent_id=agent_id, timeout=15.0)

    # Reachability check: a RUN_COMMAND to an unreachable agent returns the
    # agent-level ERROR dict (not a runner dict). Surface it honestly so the
    # pinned sync records an 'error' status instead of an empty 'success'.
    probe = await _send(pve_cmd_builder.list_pools_cmd())
    error = _agent_response_error(probe)
    if error:
        return {"status": "ERROR",
                "message": error or f"agent {agent_id} unreachable"}

    try:
        pool_map = await _pool_map_from_agent(cp, agent_id, _send, probe)

        # Primary: /cluster/resources filtered to qemu/lxc.
        r = await _send(pve_cmd_builder.cluster_resources_cmd())
        error = _agent_response_error(r)
        if error:
            raise RuntimeError(error)
        vms = pve_cmd_builder.parse_cluster_resource_vms(r, cluster, pool_map)
        partial = False
        if not vms:
            # Fallback: /nodes → per-node /qemu + /lxc.
            rn = await _send(pve_cmd_builder.nodes_list_cmd())
            error = _agent_response_error(rn)
            if error:
                raise RuntimeError(error)
            # Each per-node call is caught on its own: one failing command must
            # not discard the VMs already parsed from its successful siblings.
            node_ok = 0
            node_errors: List[str] = []
            for node in pve_cmd_builder.node_names(rn):
                for rtype, cmd in (("qemu", pve_cmd_builder.node_qemu_cmd(node)),
                                   ("lxc", pve_cmd_builder.node_lxc_cmd(node))):
                    try:
                        rq = await _send(cmd)
                        error = _agent_response_error(rq)
                        if error:
                            raise RuntimeError(error)
                        vms += pve_cmd_builder.parse_node_vm_list(rq, node, rtype, cluster, pool_map)
                        node_ok += 1
                    except Exception as e:
                        logger.warning("PXMX_LIST_VMS agent %s node %s %s failed: %s",
                                       agent_id, node, rtype, e)
                        node_errors.append(str(e))
            # Every per-node query failed: no inventory was read, so report
            # ERROR instead of a complete empty list.
            if node_errors and not node_ok:
                raise RuntimeError(f"all per-node VM queries failed: {node_errors[-1]}")
            partial = bool(node_errors)

        # Add interface details, then return the list (partial when a query failed).
        await _annotate_vm_interfaces(vms, _send)
        result = {"vms": vms, "cluster": cluster}
        if partial:
            result["partial"] = True
        return result
    except Exception as e:
        logger.warning("PXMX_LIST_VMS agent %s failed: %s", agent_id, e)
        return {"status": "ERROR", "message": str(e), "vms": [], "cluster": cluster}


# How old an agent's AGENT_TELEMETRY snapshot may be and still answer a
# ``prefer_cache`` pinned request. Agents report about every 60s, so 300s
# tolerates a few slow or missed cycles without serving a host that has gone
# quiet. Older than this falls back to the live query.
PREFER_CACHE_MAX_AGE_S = 300.0


def _cached_agent_vms(cp, agent_id: str) -> Optional[Dict[str, Any]]:
    """One agent's VM list from its last AGENT_TELEMETRY, in the same
    ``{vms, cluster}`` shape ``_vms_from_agent`` returns, or ``None`` when
    there is no fresh snapshot (unknown agent, no telemetry yet, or older
    than ``PREFER_CACHE_MAX_AGE_S``).

    Why this exists: a pinned ``agent_id`` request otherwise ALWAYS runs the
    live multi-round-trip PVE query (pools, cluster resources, per-VM
    interface annotation), about 10-15s on the live fleet. The Dashboard's
    Overview counts give each call a 5s budget and only need
    vmid/node/status, so every pinned count timed out (about 200
    "Request Timeout: [PXMX_LIST_VMS]" errors a day on LM-HUB, 2026-10-25)
    while the spoke kept doing the slow work for a reply nobody read.

    Telemetry VMs carry no per-VM interface annotation (``interfaces``/
    ``ips`` may be missing or coarser), which is why this is opt-in: callers
    that need live truth (delete verification, VM sync, VMID allocation)
    never send ``prefer_cache`` and keep the live path. A fresh snapshot
    with an EMPTY vms list is a real "0 VMs" and is returned as such."""
    # Need a known agent with recent telemetry.
    info = (getattr(cp, "connected_agents", None) or {}).get(agent_id)
    if not isinstance(info, dict):
        return None
    ts = info.get("telemetry_ts") or 0
    if not ts or (time.time() - ts) > PREFER_CACHE_MAX_AGE_S:
        return None
    # Return a copy of its cached VMs.
    return {"vms": list(info.get("vms") or []),
            "cluster": info.get("cluster_name", agent_id)}


async def list_vms(cp, data: Dict[str, Any]) -> Dict[str, Any]:
    """Answer PXMX_LIST_VMS / GET_VM_LIST.

    Payload keys:
      ``agent_id``     scope to one Proxmox agent (a pinned host).
      ``tag_filter``   keep only VMs carrying this Proxmox tag.
      ``prefer_cache`` with ``agent_id``: serve that agent's fresh telemetry
                       snapshot when there is one (see ``_cached_agent_vms``)
                       and fall back to the live query otherwise. Ignored
                       without ``agent_id``, because the aggregate path
                       already serves from telemetry first. An older spoke
                       ignores the key and answers live, as before.
    """
    if not cp:
        return {"status": "ERROR", "error": "Control plane not initialised"}

    # Read the target agent and lower-cased tag filter.
    agent_id = data.get("agent_id")
    tag_filter = data.get("tag_filter", "").lower() or None

    # Single agent request (sync scoped to one pinned Proxmox server).
    # The tenant tag_filter still applies — pinning a server must NOT bypass
    # tenant scoping (otherwise every tenant's VMs on that server would sync).
    # If the pinned agent is unreachable, send_to_agent returns an ERROR dict;
    # surface it honestly so the hub records an 'error' sync status instead
    # of silently reading an empty vms list as "0 records synced, success".
    if agent_id:
        # Use fresh telemetry if asked and available, otherwise query the agent live.
        result = _cached_agent_vms(cp, agent_id) if data.get("prefer_cache") else None
        source = "telemetry_cache" if result is not None else "pinned_agent"
        if result is None:
            result = await _vms_from_agent(cp, agent_id)
        # Pass errors straight back.
        if (not isinstance(result, dict)
                or str(result.get("status") or "").upper() in {"ERROR", "FAILED", "FAILURE"}
                or result.get("error")):
            logger.warning("PXMX_LIST_VMS pinned agent %r unreachable: %s",
                           agent_id, result if isinstance(result, dict) else "non-dict")
            if isinstance(result, dict) and str(result.get("status") or "").upper() in {
                    "ERROR", "FAILED", "FAILURE"}:
                return result
            return {"status": "ERROR",
                    "message": (result.get("error") if isinstance(result, dict)
                                else "agent returned no data")}
        # Tag each VM with its agent, cluster and unique id.
        cluster = result.get("cluster", agent_id)
        vms = []
        for vm in result.get("vms", []):
            vm = dict(vm) if isinstance(vm, dict) else {}
            vm["agent_id"] = agent_id
            vm.setdefault("cluster", cluster)
            vm.setdefault("unique_id", f"{cluster}/{vm.get('node','?')}/{vm.get('vmid','?')}")
            vms.append(vm)
        # Keep only VMs carrying the tag.
        if tag_filter:
            vms = [v for v in vms
                   if tag_filter in [t.lower() for t in (v.get("tags") or [])]]
        logger.info("PXMX_LIST_VMS pinned agent=%s tag_filter=%r -> %d VMs (%s)",
                    agent_id, tag_filter, len(vms), source)
        # Return the pinned agent's list, keeping its partial marker.
        pinned = {"status": "SUCCESS", "vms": vms, "source": source,
                  "agent_count": 1}
        if result.get("partial") is True:
            pinned["partial"] = True
        return pinned

    # Aggregate from telemetry cache first (fast, no PVE API call).
    # Dedup by (node, vmid) — vmid alone isn't safe across genuinely distinct
    # standalone hypervisors that can reuse vmids, but node+vmid is unique
    # within any one real cluster and node names differ across separate
    # clusters — keeping whichever cluster-mate's telemetry is freshest.
    def _vm_rows():
        """Yield ((node, vmid), telemetry time, VM entry) for every VM in the telemetry cache."""
        for aid, info in cp.connected_agents.items():
            cluster = info.get("cluster_name", aid)
            ts = info.get("telemetry_ts", 0) or 0
            for vm in info.get("vms", []):
                vmid = vm.get("vmid", "?")
                node = vm.get("node", "?")
                yield (node, vmid), ts, {
                    **vm,
                    "agent_id":  aid,
                    "cluster":   vm.get("cluster", cluster),
                    "unique_id": vm.get("unique_id", f"{cluster}/{node}/{vmid}"),
                    "telemetry_ts": ts,
                }

    # Keep the freshest copy of each VM.
    cached_vms: List[Dict] = _freshest_by_key(_vm_rows())

    # Keep only VMs carrying the tag.
    if tag_filter:
        cached_vms = [v for v in cached_vms
                      if tag_filter in [t.lower() for t in (v.get("tags") or [])]]

    # Return the cached list if it has anything.
    if cached_vms:
        logger.info("PXMX_LIST_VMS aggregate tag_filter=%r -> %d VMs (telemetry_cache, %d agents)",
                    tag_filter, len(cached_vms), len(cp.connected_agents))
        return {"status": "SUCCESS", "vms": cached_vms,
                "source": "telemetry_cache",
                "agent_count": len(cp.connected_agents)}

    # No telemetry yet — live query all agents via the same RUN_COMMAND
    # orchestration as the pinned path (concurrent across agents; each
    # agent's annotation round-trips are concurrent within). An unreachable
    # agent returns {status:ERROR} and contributes nothing (honest skip).
    aids = list(cp.connected_agents or {})
    results = await asyncio.gather(
        *[_vms_from_agent(cp, a) for a in aids], return_exceptions=True)
    # Merge healthy results; failed agents make the live answer incomplete.
    all_vms: List[Dict] = []
    seen_vms = set()
    failed_agents = []
    live_ok = 0  # agents whose live reply was healthy, even when their VM list is empty
    partial_live = False  # a healthy agent reply that is itself partial (a node query failed)
    for aid, res in zip(aids, results):
        if isinstance(res, Exception) or not isinstance(res, dict):
            failed_agents.append(aid)
            continue
        if (str(res.get("status") or "").upper() in {"ERROR", "FAILED", "FAILURE"}
                or res.get("error")):
            failed_agents.append(aid)
            continue
        live_ok += 1
        if res.get("partial") is True:
            partial_live = True
        cluster = res.get("cluster", aid)
        for vm in res.get("vms", []):
            vmid = vm.get("vmid", "?")
            node = vm.get("node", "?")
            key = (node, vmid)
            if key in seen_vms:
                continue
            seen_vms.add(key)
            all_vms.append({
                **vm,
                "agent_id":  aid,
                "cluster":   vm.get("cluster", cluster),
                "unique_id": vm.get("unique_id", f"{cluster}/{node}/{vmid}"),
            })

    # Keep only VMs carrying the tag.
    if tag_filter:
        all_vms = [v for v in all_vms
                   if tag_filter in [t.lower() for t in (v.get("tags") or [])]]

    # Return healthy contributions and identify that the aggregate is partial.
    if all_vms:
        logger.info("PXMX_LIST_VMS aggregate tag_filter=%r -> %d VMs (live_query, %d agents)",
                    tag_filter, len(all_vms), len(cp.connected_agents))
        result = {"status": "SUCCESS", "vms": all_vms, "source": "live_query",
                  "agent_count": len(cp.connected_agents)}
        if failed_agents or partial_live:
            result["partial"] = True
        return result

    # Use disk data only when no live agent can establish a complete empty
    # result; a successful live empty inventory must stay empty.
    disk_cache = getattr(cp, "disk_cache", {})
    if disk_cache and (not cp.connected_agents or failed_agents):
        def _disk_vm_rows():
            """Yield ((node, vmid), telemetry time, VM entry) for every VM in the disk cache."""
            for aid, info in disk_cache.items():
                # A live empty reply is authoritative for that agent; only
                # substitute saved rows for agents whose live query failed.
                if cp.connected_agents and aid not in failed_agents:
                    continue
                cluster = info.get("cluster_name", aid)
                ts = info.get("telemetry_ts", 0) or 0
                for vm in info.get("vms", []):
                    vmid = vm.get("vmid", "?")
                    node = vm.get("node", "?")
                    yield (node, vmid), ts, {
                        **vm,
                        "agent_id":  aid,
                        "cluster":   vm.get("cluster", cluster),
                        "unique_id": vm.get("unique_id", f"{cluster}/{node}/{vmid}"),
                        "telemetry_ts": ts,
                    }

        # Dedup, filter by tag and return the stale list if non-empty.
        stale_vms: List[Dict] = _freshest_by_key(_disk_vm_rows())
        if tag_filter:
            stale_vms = [v for v in stale_vms
                         if tag_filter in [t.lower() for t in (v.get("tags") or [])]]
        if stale_vms or not cp.connected_agents:
            result = {"status": "SUCCESS", "vms": stale_vms, "source": "disk_cache",
                      "stale": True, "agent_count": 0}
            # A failed agent's cached rows beside a healthy-empty reply are
            # stale and incomplete, not a complete live inventory.
            if failed_agents and live_ok:
                result["partial"] = True
            if not stale_vms and data.get("include_empty_cache_owners"):
                result["_pxmx_empty_cache_agents"] = [
                    {"agent_id": aid, "node": info.get("hostname") or ""}
                    for aid, info in disk_cache.items()
                ]
            return result

    # Error only when no live agent answered; otherwise the empty list is a
    # partial live answer (a failed agent may own VMs we could not fetch).
    if failed_agents and not live_ok:
        return {"status": "ERROR", "message": "PXMX_LIST_VMS inventory is incomplete"}

    # Nothing anywhere: return the empty list, marked partial if any agent failed.
    result = {"status": "SUCCESS", "vms": all_vms, "source": "live_query",
              "agent_count": len(cp.connected_agents)}
    if failed_agents or partial_live:
        result["partial"] = True
    return result
