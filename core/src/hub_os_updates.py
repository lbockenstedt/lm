"""Fleet OS-update module (hub side).

The hub is the module: it COLLECTS pending-update state from every spoke and
agent, decides what is eligible, and — on explicit operator approval — SENDS the
apply commands. Nodes only execute; they never decide to update themselves.

Operator-chosen behaviour (see the WebUI panel):
  * ``apt-get dist-upgrade`` — everything: security, regular, and dependency
    transitions. (A Debian MAJOR release jump is a different operation that
    rewrites sources.list and is deliberately NOT behind this button.)
  * A manual apply NEVER reboots. ``reboot_required`` is surfaced as a badge;
    rebooting is a separate explicit action (or Auto-reboot, below).
  * Approve once, then ROLLING apply — one node at a time, each finishing before
    the next starts, so a bad update cannot take the fleet down simultaneously.
  * The HUB APPLIES LAST. Updating the hub restarts the very process serving the
    approval UI and the control plane every other node is reporting through, so
    it goes after every spoke and agent has reported.
  * Ineligible nodes (TrueNAS, OPNsense, `nw` devices) are listed as UNMANAGED
    with a reason rather than hidden — a partial fleet view that looks complete
    is how "up to date" gets confused with "not covered".

Selective patching: an apply can target chosen nodes, chosen packages on a
node, or only the security updates. Package-level apply and reboot use their
own command types (``OS_UPDATE_APPLY_PACKAGES`` / ``OS_REBOOT``) and are only
offered for nodes whose check reported the matching ``features`` — an older
node never sees a request it would misread as "upgrade everything".

Auto-patch (PER NODE; new spokes/agents are enrolled with auto-reboot on
first sight, the hub never is) only runs inside the
maintenance window (``window``: start/end "HH:MM" in a timezone, default
01:00-05:00; start == end means any time). Once per window, as soon as it
opens, the fleet is re-checked and the nodes an operator approved for
auto-patching that have pending updates are deployed automatically through the
same rolling, hub-last apply, audit-logged as actor "auto-patch". The run
starts no new node after the window closes. Security-only by default. Packages
matching the operator's exclude list (names or globs, e.g. ``linux-image-*``)
are never auto-installed. The scheduled auto-check (every 6h by default) only
detects updates; manual checks never patch, and a node whose update keeps
failing is retried once per window, not in a loop.

Auto-reboot (per node, only with auto-patch): ticked by default when a node is
approved for auto-patch, and can be unticked per node. After an auto-patch run
finishes, every auto-reboot node that installed something is rebooted through
the same command as the Reboot button (``shutdown -r +1``), audit-logged as
actor "auto-reboot". Spokes and agents are rebooted once they have all been
patched and BEFORE the hub is patched (patching the hub can restart LM, which
would lose any reboot still queued); the hub reboots last.

A Proxmox host agent that reports cluster membership (``pve_cluster`` +
the ``maintenance`` feature) is different: right after it is patched, and
only if it needs a reboot, it is put into HA maintenance mode (its HA guests
migrate to the other nodes; non-HA guests stay and are not critical), rebooted,
and the run waits until it is back and no longer needs a reboot before
clearing maintenance mode and moving on — so only one cluster node is ever
down. If it doesn't come back in time it is left in maintenance mode and the
rest of the run is stopped. The same happens on a MANUAL deploy to a cluster
node (a manual deploy otherwise never reboots) and for its Reboot button.

A Proxmox host that is NOT in a cluster (no ``pve_cluster``) is never rebooted or
shut down by LM on its own, whether by Auto-reboot or a manual deploy: its guests
would all go down. An auto-patch run item reads "not rebooted: standalone Proxmox
host — reboot needed" and stays flagged under Needs attention; after a manual
deploy the node's pending-reboot badge flags it. Someone reboots it with its
Reboot button.

A Client-Sim (CS) node, or an agent hosted on one, is treated the same way even
inside a cluster: its workload can't move, so it is never rebooted automatically
(run item "not rebooted: Client-Sim host"), only flagged.

Pre-patch VM snapshots: each node is linked to the Proxmox VM it runs in
(matched by hostname, IP only to break a tie — see ``vm_snapshots.find_vm``);
Proxmox hosts themselves are bare metal and never linked. With snapshots on
(the default), a linked node's VM is snapshotted as ``lm-prepatch-<UTC time>``
right before it is patched — manual deploy and auto-patch alike — and only the
last ``keep`` (default 2) pre-patch snapshots are kept. If the snapshot fails
the node is not patched. Settings: ``global_config["os_updates_snapshot"]``.

Each failed run item carries a ``cause`` worded so that nodes failing for the
same reason share it ("spoke X is offline", "pre-patch VM snapshot failed: no
LM agent connected for Proxmox node 'Y'"); the panel groups failed nodes by it.

Fixing access: a non-root node without the lm-os-update helper is "blocked".
``osu_fix_access`` relays a root/sudo login typed once in the WebUI to that
node, which uses it to install the helper (``os_update.fix_access``). The
password lives only in that one request — never stored or logged.

The last check results and the current/last run are persisted to
``<cache_dir>/os_updates.json`` so a hub restart (including the one the hub's
own update causes) doesn't blank the panel. A run that was in flight when the
hub stopped is marked ``interrupted`` on load. A run can be cancelled: the node
currently applying finishes (apt can't be safely aborted), the rest are skipped.

This module is DISTINCT from ``update_pipeline.py``, which ships LM's own code.
"""
# Postpone evaluation of type hints.
from __future__ import annotations

# asyncio for waits, timeouts and parallel checks.
import asyncio
# fnmatch matches package names against exclude globs.
import fnmatch
# Standard-library logging.
import logging
import math
# os builds the cache file path.
import os
# re for parsing text.
import re
# socket gives the hub's own hostname.
import socket
# time.time() for timestamps.
import time
import uuid
# datetime/timedelta for maintenance-window maths.
from datetime import datetime, timedelta
# Type hints.
from typing import Any, Callable, Dict, List, Optional, Tuple
# ZoneInfo turns a window's IANA zone name into a timezone.
from zoneinfo import ZoneInfo

# Debounced JSON file used to persist state.
from cache_core import JsonCacheFile  # sibling leaf
# Friendly node names.
from display_names import node_name  # sibling leaf
# CVE matching against installed packages.
from os_cve import CVE_RE, FeedCache, match_node  # sibling leaf
from pxmx_safety_evidence import (  # sibling leaf
    assess_pxmx_evac_observations, assess_pxmx_safety, pxmx_sample_out_of_date,
    validate_pxmx_evac_observation,
)
# Shared periodic-loop runner.
from sync_loop import run_sync_loop  # sibling leaf
# Proxmox VM snapshot helpers.
import vm_snapshots  # sibling leaf

# Hub logger.
logger = logging.getLogger("Hub")

# Module types that are not Debian hosts at all. `nw` nodes are switches/APs
# reached over SNMP/CLI/REST — there is no host and no agent, so they are never
# even probed; probing would just time out and look like a failure.
_NEVER_PROBE_TYPES = {"nw", "firewall", "storage"}
# How long a node that misses checks (disconnected) keeps its last result.
_OSU_KEEP_OFFLINE_S = 7 * 86400
# Agent catch-up (see _osu_catchup_agents): a failed probe waits this long before a retry, each
# pass probes at most _CATCHUP_PER_PASS agents, _CATCHUP_CONCURRENCY at a time. The catch-up loop
# starts 90s after boot (the full scan starts at 45s) and then runs every 60s.
_CATCHUP_RETRY_S = 300.0
_CATCHUP_PER_PASS = 8
_CATCHUP_CONCURRENCY = 4
_CATCHUP_STAGGER_S = 90.0
_CATCHUP_DELAY_S = 60.0
# Cluster readiness: an idle cluster is re-read every 240s, one that is not ready every 60s so a
# finished operation shows soon, and one whose evidence was dropped on the next 30s tick.
_PVE_SAFETY_TICK_S = 30.0
_PVE_SAFETY_INTERVAL_S = 240.0
_PVE_SAFETY_ACTIVE_S = 60.0
_PVE_SAFETY_TTL_S = 300.0
_PVE_SAFETY_TIMEOUT_S = 15.0
# Why each never-probed type is unmanaged (shown in the panel).
_NEVER_PROBE_REASON = {
    "nw": "network device (switch/AP) — no host OS we manage; firmware is out of scope",
    "firewall": "OPNsense is FreeBSD and appliance-managed — update from its own UI",
    "storage": "TrueNAS is appliance-managed — apt here corrupts its own updater",
}

# Timeouts for check, apply, reboot and fix-access commands, and the state file name.
_CHECK_TIMEOUT_S = 240.0
_APPLY_TIMEOUT_S = 3700.0
_REBOOT_TIMEOUT_S = 60.0
# Auto-reboot of a clustered Proxmox node (see _osu_cluster_reboot).
_MAINT_POLL_S = 15.0
_MAINT_MIGRATE_TIMEOUT_S = 60 * 60.0
_MAINT_PREFLIGHT_TIMEOUT_S = 2 * 60 * 60.0
_MAINT_PREFLIGHT_FEATURE = "maintenance-preflight-v1"
# A PXMX agent that advertises this feature reports ``maintenance_status`` in its update check and
# proves a disable with a live HA reply. Every peer must have it before any clustered node is drained.
_MAINT_SAFETY_FEATURE = "maintenance-safety-v2"
_REBOOT_GRACE_S = 90.0          # shutdown -r +1, plus time to go down
_REBOOT_RETURN_TIMEOUT_S = 20 * 60.0
# How a run item's automatic reboot ended (``reboot_state``; ``auto_reboot`` is the text). They
# need different follow-up, so the page shows each its own badge:
#   ok           it rebooted (or the reboot was scheduled) and nothing is left to clean up
#   not_started  the node was never rebooted: maintenance mode refused, its guests would not
#                move off, the agent cannot reboot it safely, the command could not be sent (the
#                spoke is not connected, or is updating and the hub skipped the request), or an
#                unexpected error struck before the reboot command was sent
#   failed       the spoke answered that the reboot did not happen (or an unexpected error
#                struck once the reboot command had been sent); the node was handed back
#   unconfirmed  the reboot command went out, or may have (the socket broke mid-send), but no
#                answer came back (a timeout): the node may be rebooting right now or may never
#                have got it, so check it before rebooting it again. A Proxmox cluster node is
#                not handed back in that case (its guests could return and the next node start
#                while it goes down): it stays in maintenance mode, so it reads as drained
#                with the run stopped.
#   drained      the node is left in HA maintenance mode, rebooted or not
_REBOOT_OK, _REBOOT_NOT_STARTED, _REBOOT_FAILED, _REBOOT_UNCONFIRMED, _REBOOT_DRAINED = (
    "ok", "not_started", "failed", "unconfirmed", "drained")
# maintenance_cleared: maintenance is verified off and no reboot is currently required. This is
# NOT reboot proof: this records recovery without evidence of a completed or scheduled reboot.
_REBOOT_MAINT_CLEARED = "maintenance_cleared"
# What an updating spoke's skipped request says: request_response answers it at once with the text
# of a real timeout plus ``draining``, so the text alone would read as a lost command.
_NOT_SENT_UPDATING = "the spoke is updating, so nothing was sent"
_FIX_ACCESS_TIMEOUT_S = 180.0
# A PXMX agent that advertises this feature returns ``boot_id`` from its update check, so a cluster
# reboot is confirmed by a new kernel boot ID, not only by a clean check afterwards.
_BOOT_ID_FEATURE = "reboot-boot-id"
# A canonical kernel boot ID: a lowercase UUID, as in /proc/sys/kernel/random/boot_id.
_BOOT_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _valid_boot_id(value: Any) -> bool:
    """True when ``value`` is a canonical kernel boot ID. An empty, malformed or non-string value
    (an agent that could not read its boot ID) is not valid."""
    return isinstance(value, str) and _BOOT_ID_RE.fullmatch(value) is not None


def _osu_repair_fields(d: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only well-typed Fix access fields from a managed node's failed check."""
    managed = d.get("eligible") is True
    blocker, features = d.get("apply_blocker"), d.get("features")
    return {"apply_blocker": blocker if managed and isinstance(blocker, str) else "",
            "features": features if managed and isinstance(features, list) else []}


def _osu_scan_token(scan: Any) -> Optional[tuple]:
    """Validate a boot-bound startup scan signal and return its stable identity."""
    def finite(value: Any) -> bool:
        """Bound untrusted numeric fields before testing finiteness."""
        return type(value) in (int, float) and -1e15 < value < 1e15 and math.isfinite(value)

    if not isinstance(scan, dict) or scan.get("schema") != "pxmx-os-update-scan-v1":
        return None
    # Validate the boot-bound identity and refresh provenance independently.
    state, boot, scan_id = scan.get("state"), scan.get("boot_id"), scan.get("scan_id")
    start, finish, age = scan.get("started_at"), scan.get("finished_at"), scan.get("age_seconds")
    refresh_state, refresh_age = scan.get("refresh_state"), scan.get("refresh_age_seconds")
    if (state not in ("scanning", "completed", "error") or not _valid_boot_id(scan_id)
            or not isinstance(boot, str) or (boot and not _valid_boot_id(boot))
            or type(scan.get("refresh")) is not bool
            or refresh_state not in ("succeeded", "failed", "unknown")
            or (refresh_state == "succeeded" and (not finite(refresh_age) or refresh_age < 0))
            or (refresh_state != "succeeded" and refresh_age is not None)
            or not finite(start) or start <= 0):
        return None
    if state == "completed":
        if (not _valid_boot_id(boot) or not finite(finish)
                or finish < start or not finite(age)
                or age < 0):
            return None
    elif age is not None or (state == "scanning" and finish is not None) \
            or (finish is not None and (not finite(finish) or finish < start)):
        return None
    return (scan_id, state, boot, start, finish, scan["refresh"], refresh_state)


def _osu_same_owner(left: str, right: str) -> bool:
    """Compare scan owners without treating an unassigned node as another tenant."""
    from access import same_tenant
    return not left and not right if not left or not right else same_tenant(left, right)


_STATE_FILE = "os_updates.json"


def _maybe_delivered(message: Any) -> bool:
    """True when a failed request may still have reached the spoke: no answer came back (the
    hub's "Timed out waiting for spoke response", a relay's "Agent response timeout"), or the
    socket broke while sending (main.py send_to_spoke: "connection closed/blocked mid-send").
    A "not connected" error is not this: nothing went out."""
    text = str(message or "").lower()
    return "timed out" in text or "timeout" in text or "mid-send" in text


def _refused_before_send(exc: BaseException, target: Any) -> bool:
    """Match the reboot path's historical disconnected-spoke check, including subclasses.

    Callers that need the exact transport exception type must check it separately."""
    return isinstance(exc, ConnectionError) and str(exc) == f"Spoke {target} is not connected"


def _maint_state_ok(r: Dict[str, Any], *, require_safety_v2: bool = False) -> bool:
    """True when a maintenance reply can be trusted for drain decisions: a SUCCESS that carries
    ``ha_guests`` and ``local_guests`` as lists and ``draining`` as a bool. A missing or malformed
    field is not "zero guests": the node may still be holding guests, so it must not be rebooted.
    ``require_safety_v2`` (keyword only, set for a clustered node) also needs ``maintenance`` and
    ``busy`` as bools, the safety-v2 marker True, and ``maintenance_intent_pending`` strictly True:
    the SDK saves its intent before every enable and keeps it True until a verified disable, so
    anything else means this reply does not prove the node is held by us. A valid False
    ``maintenance`` or True ``busy`` is only a pending state: the caller keeps waiting."""
    trusted = (r.get("status") == "SUCCESS" and isinstance(r.get("ha_guests"), list)
               and isinstance(r.get("local_guests"), list) and isinstance(r.get("draining"), bool)
               and all(isinstance(guest, str) and guest
                       for guest in r["ha_guests"] + r["local_guests"]))
    if not require_safety_v2:
        return trusted
    return (trusted and type(r.get("maintenance")) is bool and type(r.get("busy")) is bool
            and r.get("maintenance_safety_v2") is True
            and r.get("maintenance_intent_pending") is True)


def _maint_cleared(r: Dict[str, Any], *, allow_missing_busy: bool = False,
                   require_safety_v2: bool = False) -> bool:
    """True only when a maintenance reply proves the node is out of maintenance mode: a trusted
    reply (``_maint_state_ok``), ``maintenance`` strictly False, ``draining`` strictly False, and
    ``busy`` strictly False (a mutation still underway is not clear). A bare SUCCESS is not proof,
    so a malformed, true, null or unknown state never counts as cleared. ``allow_missing_busy``
    (keyword only; the caller sets it only for a legacy standalone Proxmox target) also accepts a
    reply with no ``busy`` field at all. A present ``busy`` is always checked strictly, never coerced."""
    busy_ok = r.get("busy") is False or (allow_missing_busy and "busy" not in r)
    return (_maint_state_ok(r) and r.get("maintenance") is False and r.get("draining") is False
            and busy_ok and (not require_safety_v2 or (
                r.get("maintenance_safety_v2") is True
                and r.get("maintenance_intent_pending") is False)))


def _maint_disable_outcome(r: Dict[str, Any], *, allow_missing_busy: bool = False,
                           require_safety_v2: bool = False) -> "tuple[bool, str]":
    """``(cleared, text)`` for a maintenance disable reply. Only ``_maint_cleared`` (with the same
    ``allow_missing_busy`` choice) is cleared; a SUCCESS that does not prove it is named as
    unverified, never reported as cleared."""
    if _maint_cleared(r, allow_missing_busy=allow_missing_busy, require_safety_v2=require_safety_v2):
        return True, "maintenance mode cleared"
    if r.get("status") == "SUCCESS":
        msg = "the reply did not prove maintenance mode is off"
    else:
        # Only the hub's own skip (updating AND draining) means nothing was sent; a draining
        # agent's real error keeps its own message.
        msg = _NOT_SENT_UPDATING if r.get("updating") and r.get("draining") else r.get("message", "")
    return False, f"maintenance mode NOT cleared: {msg}"


def _maint_status_of(d: Dict[str, Any]) -> Dict[str, Any]:
    """The live ``maintenance_status`` of an OS_UPDATE_CHECK reply, kept only from a dict and only
    with its status, maintenance, draining, busy and message fields as the agent sent them (raw,
    never coerced). A reply without the dict yields nothing, so an old agent is not "clear".
    ``maintenance_observed_at`` lets the page prefer newer safety evidence over an old status."""
    ms = d.get("maintenance_status")
    if not isinstance(ms, dict):
        return {}
    return {"maintenance_status": {k: ms[k] for k in
                                   ("status", "maintenance", "draining", "busy", "message",
                                    "maintenance_safety_v2", "maintenance_intent_pending") if k in ms},
            "maintenance_observed_at": time.time()}


def _maint_verified_clear(ms: Any) -> bool:
    """True when a live ``maintenance_status`` proves maintenance mode is off: SUCCESS, with
    maintenance and draining strictly False and busy present and strictly False. A missing or
    non-bool field is not proof."""
    return (isinstance(ms, dict) and ms.get("status") == "SUCCESS" and ms.get("maintenance") is False
            and ms.get("draining") is False and ms.get("busy") is False
            and ms.get("maintenance_safety_v2") is True
            and ms.get("maintenance_intent_pending") is False)


def _legacy_reboot_state(text: str) -> str:
    """The ``reboot_state`` of a run item saved before that field existed, read back from its
    ``auto_reboot`` text ("" when the text reports no problem). These are the texts the earlier
    code wrote, so a saved run keeps flagging a node whose reboot did not end cleanly."""
    if "NOT cleared" in text or "left in maintenance mode" in text:
        return _REBOOT_DRAINED
    if text.startswith("failed: maintenance mode:"):
        # The earlier code gave up on an enable that got no answer without turning maintenance
        # mode off again, so the node may be drained; only a plain refusal left it untouched.
        return _REBOOT_DRAINED if _maybe_delivered(text) else _REBOOT_NOT_STARTED
    if "not rebooted" in text or "can't be rebooted from LM" in text:
        return _REBOOT_NOT_STARTED
    if not text.startswith("failed"):
        return ""
    return _REBOOT_UNCONFIRMED if _maybe_delivered(text) else _REBOOT_FAILED

# Auto-check config lives in global_config["os_updates_check"]: {enabled,
# interval_hours}. Enabled by default (seeded once — see
# seed_os_updates_check_defaults) so the panel's status stays fresh without an
# operator remembering to click "Check for updates"; every 6h by default.
_OSU_AUTOCHECK_CFG_KEY = "os_updates_check"
_OSU_AUTOCHECK_DEFAULT_HOURS = 6.0

# Auto-patch config lives in global_config["os_updates_autopatch"]:
# {security_only, nodes: ["kind:id", ...], exclude: ["pkg-or-glob", ...],
#  reboot_nodes: ["kind:id", ...], window: {start, end, tz}}.
# Only listed nodes are auto-patched; excluded packages are never auto-installed.
# reboot_nodes (always a subset of nodes) are rebooted after an auto-patch run.
# known: every node key ever seen. A node not in it yet is new and is enrolled
# in auto-patch + auto-reboot on first sight (the hub never is); after that the
# operator's choice sticks.
_OSU_AUTOPATCH_CFG_KEY = "os_updates_autopatch"
_AUTOPATCH_ACTOR = "auto-patch"
_AUTOREBOOT_ACTOR = "auto-reboot"
_CVE_MAX_RESULTS = 200
_DEFAULT_WINDOW = {"start": "01:00", "end": "05:00", "tz": "UTC"}
_AUTOPATCH_TICK_S = 300.0

# Pre-patch VM snapshots: global_config["os_updates_snapshot"] = {enabled, keep}.
# On by default; keep the last 2 pre-patch snapshots per VM.
_OSU_SNAPSHOT_CFG_KEY = "os_updates_snapshot"
_PREPATCH_PREFIX = "lm-prepatch-"
# Spokes of these types run their agents on Proxmox hosts themselves.
_PVE_HOST_SPOKE_TYPES = {"hypervisor", "simulation"}


def _parse_window(window: Any) -> Dict[str, str]:
    """Validate ``{start, end, tz}`` ("HH:MM", "HH:MM", IANA zone name).
    Raises ValueError on a bad value."""
    # Fill missing fields from the default.
    w = {**_DEFAULT_WINDOW, **(window or {})}
    # Both times must parse as HH:MM.
    for k in ("start", "end"):
        datetime.strptime(str(w[k]), "%H:%M")
    # The zone must be known.
    try:
        ZoneInfo(str(w["tz"]))
    except Exception as exc:  # noqa: BLE001 — ZoneInfoNotFoundError, ValueError, ...
        raise ValueError(f"unknown timezone {w['tz']!r}") from exc
    # Return clean string values.
    return {"start": str(w["start"]), "end": str(w["end"]), "tz": str(w["tz"])}


def _read_window(window: Any) -> Dict[str, str]:
    """Stored window, or the default if it is missing or no longer valid."""
    # Validate; fall back to the default on error.
    try:
        return _parse_window(window)
    except ValueError:
        return dict(_DEFAULT_WINDOW)


def window_bounds(window: Dict[str, str], now: float) -> Optional[Tuple[float, float]]:
    """``(opened_at, closes_at)`` of the maintenance window ``now`` falls in,
    or None when outside it. Handles windows across midnight; start == end is
    a 24h window (any time)."""
    # Current local time in the window's zone.
    tz = ZoneInfo(window["tz"])
    local = datetime.fromtimestamp(now, tz)
    # Window start/end hours and minutes.
    sh, sm = map(int, window["start"].split(":"))
    eh, em = map(int, window["end"].split(":"))
    # Window length; start == end means 24 hours.
    length = timedelta(minutes=((eh * 60 + em) - (sh * 60 + sm)) % (24 * 60) or 24 * 60)
    # Most recent opening at or before now.
    opened = local.replace(hour=sh, minute=sm, second=0, microsecond=0)
    if opened > local:
        opened -= timedelta(days=1)
    # Outside the window if it has already closed.
    closes = opened + length
    if local >= closes:
        return None
    return opened.timestamp(), closes.timestamp()


def _osu_route(t: Dict[str, Any]) -> "tuple[str, str, str, str]":
    """Route identity of a node: (kind, id, owning spoke, agent id). It is read from a target or
    result row only, never from a name, so an agent moved to another spoke is a new route."""
    return (str(t.get("kind") or ""), str(t.get("id") or ""),
            str(t.get("spoke_id") or ""), str(t.get("agent_id") or ""))


def _osu_cluster_group(n: Dict[str, Any]) -> "Optional[tuple[str, str]]":
    """``(spoke id, cluster name)`` of a clustered Proxmox node, else None."""
    info = n.get("pve_cluster")
    name = info.get("name") if isinstance(info, dict) else None
    if n.get("kind") != "agent" or not n.get("spoke_id") or not isinstance(name, str) or not name:
        return None
    return str(n["spoke_id"]), name


class HubOsUpdatesMixin:
    """Collect + orchestrate OS package updates across the fleet."""

    # ── state ────────────────────────────────────────────────────────────────
    def _osu_state(self) -> Dict[str, Any]:
        """In-memory OS-update state (nodes, last check, run), created on first use."""
        # Create lazily.
        st = getattr(self, "_os_update_state", None)
        if st is None:
            st = {"nodes": {}, "checked_at": 0.0, "run": None}
            self._os_update_state = st
        return st

    def _osu_file(self) -> Optional[JsonCacheFile]:
        """Persistence for check results + runs; None on a hub without a cache dir."""
        # No cache dir: no persistence.
        if not getattr(self, "cache_dir", None):
            return None
        # Create the cache file once.
        f = getattr(self, "_osu_cache_file", None)
        if f is None:
            f = JsonCacheFile("os-updates", lambda: os.path.join(self.cache_dir, _STATE_FILE),
                              self._osu_state)
            self._osu_cache_file = f
        return f

    def _osu_save(self) -> None:
        """Schedule a debounced save of the state."""
        f = self._osu_file()
        if f is not None:
            f.schedule_save()

    def osu_load_state(self) -> None:
        """Restore the last check + run at startup. A run that was still
        "running" died with the previous process — most often the hub's own
        update restarting it — so it is marked interrupted, not resumed."""
        # Load the saved file; nothing to do if missing or bad.
        f = self._osu_file()
        data = f.load() if f is not None else None
        if not isinstance(data, dict):
            return
        # Copy saved fields into the live state.
        st = self._osu_state()
        if isinstance(data.get("nodes"), dict):
            st["nodes"] = data["nodes"]
        if isinstance(data.get("inventory"), dict):
            st["inventory"] = data["inventory"]
        st["checked_at"] = float(data.get("checked_at") or 0.0)
        st["autopatch_at"] = float(data.get("autopatch_at") or 0.0)
        run = data.get("run")
        # A run that was still running died with the old process: mark it interrupted.
        if isinstance(run, dict):
            for item in run.get("items") or []:
                # A run saved before reboot_state existed: derive it from the auto_reboot text.
                if item.get("auto_reboot") and not item.get("reboot_state"):
                    legacy = _legacy_reboot_state(str(item["auto_reboot"]))
                    if legacy:
                        item["reboot_state"] = legacy
            if run.get("status") == "running":
                run["status"] = "interrupted"
                run["current"] = ""
                for item in run.get("items") or []:
                    if item.get("status") in ("applying", "rebooting"):
                        what = "rebooting (it may still be in maintenance mode)" \
                            if item["status"] == "rebooting" else "updating"
                        item["status"] = "interrupted"
                        item["message"] = f"hub restarted while this node was {what} — check it, then re-check"
                    elif item.get("status") in ("queued", "snapshotting"):
                        item["status"] = "skipped"
            # Keep the restored run and log the result.
            st["run"] = run
        logger.info("os-updates: restored %d node result(s) from %s",
                    len(st["nodes"]), _STATE_FILE)

    # ── inventory ────────────────────────────────────────────────────────────
    def _osu_targets(self) -> List[Dict[str, str]]:
        """Every node we could update: connected spokes, their agents, + the hub.

        Returns ``[{kind, id, spoke_id, label, module_type}]``. Ineligible-by-type
        nodes are included so the panel can show them as unmanaged. Synthetic
        (Test Data Feed / load-test) spokes are left out: they carry production
        names but have no OS of their own, and refuse the OS_* commands.
        """
        # Result list, connected real (non-synthetic) spokes, and their metadata.
        out: List[Dict[str, str]] = []
        synthetic = getattr(self, "synthetic_spokes", ())
        conns = [sid for sid in (getattr(self, "active_connections", {}) or {})
                 if sid not in synthetic]
        meta = {}
        try:
            meta = (self.state.system_state.get("module_metadata", {}) or {})
        except Exception:  # noqa: BLE001
            meta = {}
        # A hosted role shares its parent agent's OS and APT locks. Never
        # infer co-location from a name or transfer a role's patch approval.
        from access import same_tenant
        parents = getattr(self, "spoke_parent_map", {}) or {}
        pk = getattr(self, "_primary_key", lambda key: key)
        connected = set(conns)
        for sid in conns:
            md = meta.get(sid, {}) or {}
            mtype = str(md.get("module_type") or md.get("type") or "").strip()
            if mtype.lower() in _NEVER_PROBE_TYPES:
                continue  # appliance-managed: no OS we can patch, so not listed
            if parents.get(sid):
                parent = pk(parents[sid])
                parent_md = meta.get(parent) or {}
                if (parent != sid and parent in connected
                        and (parent_md.get("module_type") or parent_md.get("type")) == "agent"
                        and self.state.get_spoke_tenant(sid)
                        and same_tenant(self.state.get_spoke_tenant(sid), self.state.get_spoke_tenant(parent))):
                    continue
            label = node_name(self.state.system_state, sid)
            out.append({"kind": "spoke", "id": sid, "spoke_id": sid,
                        "label": str(label), "module_type": mtype,
                        "spoke_module_type": mtype})
        def _host(name):
            """Short lower-case hostname (first DNS label)."""
            return str(name or "").split(".")[0].strip().lower()
        # Hostnames of connected real spokes, to skip agents on the same machine
        # (a synthetic spoke's production hostname must not hide a real agent).
        spoke_hosts = set()
        for sid in conns:
            md = meta.get(sid, {}) or {}
            spoke_hosts |= {_host(md.get(f)) for f in ("display_name", "name", "hostname")}
        spoke_hosts.discard("")
        # Agents, routed via their owning spoke. An agent on a machine that is
        # already listed as a spoke is the same OS — patching it twice would
        # just duplicate the row, so it is skipped.
        # agent_info is guid-keyed once an agent is migrated (B2); the owning
        # spoke only knows the agent by the raw ``agent_id`` it reported, so the
        # relay must address it by that name (same as Remote Console).
        for aid, info in (getattr(self, "agent_info", {}) or {}).items():
            sid = (info or {}).get("spoke_id") or ""
            if not sid or _host((info or {}).get("hostname")) in spoke_hosts:
                continue
            out.append({"kind": "agent", "id": aid, "spoke_id": sid,
                        "agent_id": str((info or {}).get("agent_id") or aid),
                        "label": str((info or {}).get("hostname") or aid),
                        "module_type": "agent",
                        "spoke_module_type": str((meta.get(sid, {}) or {}).get("module_type")
                                                  or (meta.get(sid, {}) or {}).get("type") or "")})
        # The hub itself is always listed.
        out.append({"kind": "hub", "id": "hub", "spoke_id": "",
                    "label": "hub (this server)", "module_type": "hub"})
        return out

    def osu_tenant_node_keys(self, tenants: "set[str]") -> "set[str]":
        """Node keys a tenant admin of ``tenants`` may see and patch: spokes
        bound to one of those tenants, and agents assigned to them. An agent's
        own pinned tenant (agent_config → client_simulation.tenant_id, the
        per-agent Tenant setting) wins over its owning spoke's tenant, so an
        agent on a shared spoke still shows for its tenant. Never the hub."""
        # Tenant ids reach us in different cases from different sources, so
        # compare with same_tenant, never ==; a node with no tenant matches none.
        from access import same_tenant
        keys = set()
        for t in self._osu_targets():
            owner = self._osu_node_tenant_id(t)
            if owner and any(same_tenant(owner, x) for x in tenants):
                keys.add(f"{t['kind']}:{t['id']}")
        return keys

    def _osu_node_tenant_id(self, t: Dict[str, str]) -> str:
        """Tenant id that owns the node ``t`` (a ``_osu_targets`` row), or "".

        An agent's own pinned tenant wins over its owning spoke's. The hub
        belongs to no tenant."""
        if t["kind"] == "hub":
            return ""
        # Primary-key helpers (identity if missing) and agent config.
        pk = getattr(self, "_primary_key", lambda k: k)
        apk = getattr(self, "_agent_primary_key", lambda k: k)
        if t["kind"] == "agent":
            agent_cfg = (self.state.system_state.get("agent_config", {}) or {})
            ac = agent_cfg.get(apk(t["id"])) or agent_cfg.get(t["id"]) or {}
            from access import raw_tenant_id
            owner = raw_tenant_id((ac.get("client_simulation") or {}).get("tenant_id"))
            if owner:
                return owner
        sid = t["spoke_id"]
        return str(self.state.get_spoke_tenant(pk(sid)) or self.state.get_spoke_tenant(sid) or "")

    def _osu_tenant_name(self, tenant_id: str) -> str:
        """Display name of a tenant, never its id: the global-admin tenant
        "default" reads ADMIN (as on the Tenants page) and a tenant that no
        longer exists reads "Unknown tenant". "" means no tenant."""
        if not tenant_id:
            return ""
        from access import same_tenant
        if same_tenant(tenant_id, "default"):
            return "ADMIN"
        get_tenant = getattr(self.state, "get_tenant", None)
        rec = get_tenant(tenant_id) if get_tenant else None
        # get_tenant matches the id's case exactly, but ids differ in case between sources.
        if not rec:
            tenants = (getattr(self.state, "tenant_state", None) or {}).get("tenants", {})
            rec = next((v for k, v in tenants.items() if same_tenant(k, tenant_id)), None)
        return str((rec or {}).get("name") or "Unknown tenant")

    # ── check ────────────────────────────────────────────────────────────────
    async def _osu_check_one(self, t: Dict[str, str], refresh: bool) -> Dict[str, Any]:
        """Ask one node for its pending updates and return a normalised result row."""
        # Common fields for every row.
        base = {"kind": t["kind"], "id": t["id"], "label": t["label"],
                "module_type": t["module_type"], "spoke_id": t.get("spoke_id", ""),
                "agent_id": t.get("agent_id", ""),
                "spoke_module_type": t.get("spoke_module_type", "")}
        # Appliance types are reported unmanaged without probing.
        mtype = (t.get("module_type") or "").lower()
        if mtype in _NEVER_PROBE_TYPES:
            return {**base, "eligible": False, "unmanaged": True,
                    "reason": _NEVER_PROBE_REASON[mtype], "count": 0}
        request_started_at = time.time()
        request_started_mono = self._osu_monotonic()
        scan_entry_at_start = getattr(self, "_osu_scan_events", {}).get(_osu_route(t))
        owner_before = self._osu_node_tenant_id(t) if t["kind"] == "agent" else ""
        try:
            # Hub: run the check locally in a thread.
            if t["kind"] == "hub":
                try:
                    from .os_update import check_updates
                except ImportError:
                    from os_update import check_updates  # type: ignore
                d = await asyncio.to_thread(check_updates, refresh)
            # Agent: relay via its owning spoke.
            elif t["kind"] == "agent":
                resp = await self.request_response(
                    t["spoke_id"], "AGENT_OS_UPDATE_CHECK",
                    {"agent_id": t.get("agent_id") or t["id"], "refresh": refresh},
                    timeout=_CHECK_TIMEOUT_S)
                d = _unwrap(resp)
            # Spoke: ask it directly.
            else:
                resp = await self.request_response(
                    t["id"], "OS_UPDATE_CHECK", {"refresh": refresh},
                    timeout=_CHECK_TIMEOUT_S)
                d = _unwrap(resp)
        except Exception as exc:  # noqa: BLE001 — one unreachable node must not blank the fleet view
            return {**base, "eligible": None, "unreachable": True,
                    "reason": f"no answer: {exc}", "count": 0}
        # A non-dict reply is unusable.
        if not isinstance(d, dict):
            return {**base, "eligible": None, "unreachable": True,
                    "reason": "malformed response", "count": 0}
        scan_token = None
        checked_at = time.time()
        reboot_evidence = None
        if "os_update_scan" in d:
            scan = d["os_update_scan"]
            scan_token = _osu_scan_token(scan)
            if scan_token and scan_token[1] == "scanning":
                return {**base, "eligible": None, "scan_status": "scanning",
                        "reason": "Startup package scan in progress", "count": 0,
                        "_strict_ok": False, "_reboot_evidence": None}
            sample_ok = (scan_token and scan_token[1] == "completed"
                         and d.get("status") == "SUCCESS"
                         and d.get("scan_state") == "completed" and d.get("boot_id") == scan_token[2]
                         and d.get("scan_checked_at") == scan_token[4]
                         and scan["age_seconds"] + max(0, checked_at - request_started_at) <= 300
                         and (t["kind"] != "agent" or _osu_same_owner(
                             owner_before, self._osu_node_tenant_id(t))))
            live = d.get("live_status")
            if sample_ok and isinstance(live, dict) and live.get("schema") == "pxmx-os-live-status-v1" \
                    and live.get("scan_id") == scan_token[0] \
                    and (t["kind"] != "agent" or self._osu_scan_target(_osu_route(t), owner_before)):
                boot = live.get("boot_id")
                reboot = live.get("reboot_required")
                if (isinstance(boot, dict) and boot.get("state") == "verified"
                        and boot.get("value") == scan_token[2]
                        and isinstance(reboot, dict) and reboot.get("state") == "verified"
                        and type(reboot.get("value")) is bool and d.get("eligible") is True
                        and isinstance(d.get("features"), list)):
                    reboot_evidence = {"eligible": True, "features": d["features"],
                                       "reboot_required": reboot["value"],
                                       "_boot_id": boot["value"], "_strict_ok": True}
            if not sample_ok or scan_token[6] != "succeeded":
                # An agent whose tenant changed mid-check must not carry its old details over.
                repair = d if t["kind"] != "agent" or _osu_same_owner(
                    owner_before, self._osu_node_tenant_id(t)) else {}
                return {**base, "eligible": None, "check_failed": True,
                        "reason": "Package scan failed or could not be verified",
                        **_osu_repair_fields(repair),
                        "reboot_required": repair.get("reboot_required") is True,
                        "count": 0, "_strict_ok": False, "_reboot_evidence": reboot_evidence}
            checked_at = request_started_at - scan["age_seconds"]
        if str(d.get("status") or "").upper() == "ERROR" and "eligible" not in d:
            # A timed-out/draining spoke answers with an error envelope, not an
            # exception: that node is unreachable, not unmanaged.
            return {**base, "eligible": None, "unreachable": True,
                    "reason": f"no answer: {d.get('message') or 'error'}", "count": 0}
        if str(d.get("status") or "").upper() == "ERROR":
            return {**base, "eligible": None, "check_failed": True,
                    "reason": str(d.get("message") or "OS update check failed"),
                    **_osu_repair_fields(d),
                    "reboot_required": d.get("reboot_required") is True,
                    "count": 0, "_strict_ok": False}
        # Normalised result. A strict reading is an eligible SUCCESS with a bool reboot flag.
        strict = (d.get("status") == "SUCCESS" and d.get("eligible") is True
                  and isinstance(d.get("reboot_required"), bool))
        return {
            **base,
            "eligible": bool(d.get("eligible")),
            "unmanaged": not d.get("eligible", False),
            "reason": d.get("reason", "") or d.get("message", ""),
            "flavor": d.get("flavor", ""),
            "count": int(d.get("count") or 0),
            "security_count": int(d.get("security_count") or 0),
            "other_count": int(d.get("other_count") or 0),
            "reboot_required": bool(d.get("reboot_required")),
            "packages": d.get("packages") or [],
            "warnings": d.get("warnings") or [],
            "features": d.get("features") or [],
            "apply_blocker": d.get("apply_blocker") or "",
            "pve_cluster": d.get("pve_cluster") or {},
            **_maint_status_of(d),
            "checked_at": checked_at,
            # Popped by osu_check_fleet and the other stores; never in the snapshot or the state.
            "_boot_id": str(d.get("boot_id") or ""),
            # Internal, never stored: a strict reading of the raw reply for the reboot gate.
            "_strict_ok": strict,
            "_scan_token": scan_token,
            **({"_reboot_evidence": reboot_evidence} if scan_token else {}),
            **({"_scan_entry_at_start": scan_entry_at_start,
                "_scan_checked_mono": request_started_mono - scan["age_seconds"]}
               if scan_token and t["kind"] == "agent" else {}),
            **({"_scan_owner": owner_before} if scan_token and t["kind"] == "agent" else {}),
            # Internal, never stored: a valid SUCCESS reply is complete (strict, or ineligible),
            # so the catch-up need not retry it. An ERROR reply is not complete.
            "_covered": d.get("status") == "SUCCESS" and (strict or d.get("eligible") is False),
            # Popped by osu_check_fleet into st["inventory"]; never in the snapshot.
            "_inventory": {"os": d.get("os") or {}, "installed": d.get("installed")},
        }

    def _osu_check_lock(self) -> asyncio.Lock:
        """The one lock that serialises OS checks on this hub (full, manual and agent catch-up).
        Created on first use, so a hub built without the constructor still works."""
        # Create the lock once; asyncio binds it to the running loop on first use.
        lock = getattr(self, "_osu_lock", None)
        if lock is None:
            lock = asyncio.Lock()
            self._osu_lock = lock
        return lock

    def _osu_monotonic(self) -> float:
        """Monotonic clock for the agent retry floors. A method so tests can drive a fake clock."""
        return time.monotonic()

    def _osu_attempts(self) -> Dict[tuple, tuple]:
        """In-memory agent probe bookkeeping: route -> (monotonic attempt time, covered). It is
        never persisted, so a cached row from an earlier process never counts as a current attempt."""
        m = getattr(self, "_osu_attempt_map", None)
        if m is None:
            m = {}
            self._osu_attempt_map = m
        return m

    async def _osu_probe_target(self, t: Dict[str, str], refresh: bool,
                                sem: Optional[asyncio.Semaphore] = None) -> Optional[Dict[str, Any]]:
        """One ``_osu_check_one`` probe, optionally behind a concurrency semaphore. A raised error
        is logged and yields None, so the caller never stores a made-up result."""
        try:
            if sem is None:
                return await self._osu_check_one(t, refresh)
            async with sem:
                return await self._osu_check_one(t, refresh)
        except Exception as exc:  # noqa: BLE001 - one bad probe must not blank the others
            logger.warning("OS-UPDATE: check of %s %s raised: %s", t.get("kind"), t.get("id"), exc)
            return None

    async def osu_check_fleet(self, refresh: bool = True) -> Dict[str, Any]:
        """Probe every node concurrently. Read-only - installs nothing. Runs under the OS-check
        lock, so it never overlaps the agent catch-up. Targets are resolved inside the lock."""
        async with self._osu_check_lock():
            # Resolve the targets now, and mark each agent attempt before its probe is sent.
            targets = self._osu_targets()
            mono = self._osu_monotonic()
            attempts = self._osu_attempts()
            for t in targets:
                if t["kind"] == "agent":
                    attempts[_osu_route(t)] = (mono, False)
            # Probe all nodes in parallel.
            results = await asyncio.gather(
                *[self._osu_probe_target(t, refresh) for t in targets],
                return_exceptions=True)
            # Store the results, enrol new nodes and save.
            self._osu_merge_results(results, full_scan=True)
            # Warm the CVE feeds now so a lookup doesn't wait on a download.
            inventory = self._osu_state().setdefault("inventory", {})
            await asyncio.to_thread(self._osu_feeds_for, inventory)
            asyncio.ensure_future(self.osu_warm_cache())
        return self.osu_snapshot()

    def _osu_merge_results(self, results: List[Any], full_scan: bool, *,
                           reconcile: bool = True) -> Dict[str, Dict[str, Any]]:
        """Store probe results. Shared by the full scan and the agent catch-up.

        A reply is accepted only when its route is still a current target, so an old owner's reply
        is never filed under a reassigned or removed route. A full scan replaces the node map
        (keeping recently-seen offline nodes) and advances ``checked_at``. A catch-up merges into
        the map and leaves ``checked_at`` alone, since that is the time of the last FULL scan.
        """
        # Current routes, resolved now (after the I/O). An agent route is current only while its
        # owning spoke is connected and not synthetic, since the target list keeps offline owners.
        current = {_osu_route(t) for t in self._osu_targets()
                   if t["kind"] != "agent" or self._osu_agent_live(t)}
        attempts = self._osu_attempts()
        mono = self._osu_monotonic()
        # Keep only the replies whose route is still current; a probe error was logged already.
        nodes = []
        for r in results:
            if not isinstance(r, dict):
                continue
            if _osu_route(r) not in current:
                logger.info("OS-UPDATE: discarded the %s:%s reply, its route is no longer current",
                            r.get("kind"), r.get("id"))
                continue
            nodes.append(r)
        # Move each node's package inventory into the state's inventory map.
        st = self._osu_state()
        inventory = st.setdefault("inventory", {})
        strict_ok: Dict[str, bool] = {}
        for n in nodes:
            key = f"{n['kind']}:{n['id']}"
            n.pop("_boot_id", None)  # internal to the reboot check; never stored
            scan_token = n.pop("_scan_token", None)
            n.pop("_reboot_evidence", None)
            scan_entry_at_start = n.pop("_scan_entry_at_start", None)
            scan_checked_mono = n.pop("_scan_checked_mono", None)
            # Captured before the pop: the drained-run reconciliation needs the strict reading.
            strict_ok[key] = n.pop("_strict_ok", None) is True
            # The attempt outcome: a complete reply is covered and never retried, anything else
            # keeps its retry floor.
            covered = n.pop("_covered", False) is True
            if n["kind"] == "agent":
                attempts[_osu_route(n)] = (mono, covered)
                entries = getattr(self, "_osu_scan_events", None)
                if entries is None and scan_token and covered:
                    entries = self._osu_scan_events = {}
                route = _osu_route(n)
                current = entries.get(route) if entries is not None else None
                current_id = current.get("scan_identity") if current else None
                same_boot = not current or (current_id and scan_token
                                            and current_id[2] == scan_token[2])
                observed_upper = current.get("observed_upper") if current else None
                newer_check = (current and current.get("display") != "verified"
                               and isinstance(observed_upper, (int, float))
                               and isinstance(scan_checked_mono, (int, float))
                               and scan_checked_mono > observed_upper)
                if (scan_token and covered and isinstance(scan_checked_mono, (int, float))
                        and entries is not None and same_boot
                        and (current is scan_entry_at_start or newer_check)
                        and self._osu_scan_target(route, n.get("_scan_owner", ""))):
                    settled_token = current_id if current else scan_token
                    entries[route] = {"scan_identity": settled_token, "owner": n.get("_scan_owner", ""),
                                      "display": "verified", "verified_boot": scan_token[2],
                                      "verified_mono": scan_checked_mono}
            inv = n.pop("_inventory", None)
            if inv is None:
                continue  # unreachable/unmanaged: keep the last inventory we had
            if isinstance(inv.get("installed"), list):
                binding = ({"_scan_owner": n["_scan_owner"], "_scan_route": list(_osu_route(n))}
                           if "_scan_owner" in n else {})
                inventory[key] = {**inv, "at": time.time(), **binding}
            else:
                inventory.pop(key, None)  # node too old to report one
        # Fresh results by node key.
        fresh = {f"{n['kind']}:{n['id']}": n for n in nodes}
        now = time.time()
        # A verified-clear fresh check settles a last run's "left in maintenance" warning.
        if reconcile:
            self._osu_reconcile_drained(st.get("run") or {}, fresh, strict_ok, now)
        if full_scan:
            # A node not connected right now (a check just after a hub restart, before the fleet
            # reconnects) keeps its last result; the snapshot reappears with data on reconnect.
            kept = {k: v for k, v in (st.get("nodes") or {}).items()
                    if k not in fresh and now - float(v.get("checked_at") or 0) < _OSU_KEEP_OFFLINE_S}
            st["nodes"] = {**kept, **fresh}
            st["checked_at"] = now
        else:
            # A partial catch-up: merge, keep every other node, and leave checked_at alone.
            st["nodes"] = {**(st.get("nodes") or {}), **fresh}
        self._osu_enroll_new_nodes(list(fresh))
        self._osu_save()
        return fresh

    def _osu_catchup_allowed(self) -> bool:
        """True when the agent catch-up may probe: auto-check is on and no OS apply or reboot run
        is going. The same switch the full scan uses, so there is no new setting."""
        return (bool(self.osu_autocheck_config()["enabled"])
                and (self._osu_state().get("run") or {}).get("status") != "running")

    def _osu_agent_live(self, t: Dict[str, Any]) -> bool:
        """True when an agent row's owning spoke is connected right now and is not synthetic. The
        target list keeps agents whose owner is offline, so this is the live check that both the
        catch-up's selection and the merge's route acceptance use."""
        conns = getattr(self, "active_connections", {}) or {}
        synthetic = getattr(self, "synthetic_spokes", ()) or ()
        sid = t.get("spoke_id") or ""
        return sid in conns and sid not in synthetic

    def _osu_scan_target(self, route: tuple, owner: str) -> Optional[Dict[str, str]]:
        """Resolve the same unique live agent route and tenant after asynchronous work."""
        candidates = [t for t in self._osu_targets()
                      if t.get("kind") == "agent" and t.get("spoke_id") == route[2]
                      and t.get("agent_id") == route[3] and self._osu_agent_live(t)]
        if len(candidates) != 1 or _osu_route(candidates[0]) != route:
            return None
        current_owner = self._osu_node_tenant_id(candidates[0])
        if not _osu_same_owner(owner, current_owner):
            return None
        return candidates[0]

    def _osu_note_startup_scan(self, spoke_id: str, agent_id: str, wire_id: str, scan: Any) -> None:
        """Observe a relayed startup scan and schedule one bounded verification of completion."""
        # Accept signals only from the current unique, live route.
        routes = [t for t in self._osu_targets()
                  if t.get("kind") == "agent" and t.get("id") == agent_id
                  and t.get("spoke_id") == spoke_id and t.get("agent_id") == wire_id
                  and self._osu_agent_live(t)]
        if len(routes) != 1:
            return
        target = routes[0]
        route, owner = _osu_route(target), self._osu_node_tenant_id(target)
        if not self._osu_scan_target(route, owner):
            return
        entries = getattr(self, "_osu_scan_events", None)
        if entries is None:
            entries = self._osu_scan_events = {}
        live = {_osu_route(t) for t in self._osu_targets()
                if t.get("kind") == "agent" and self._osu_agent_live(t)}
        for stale in set(entries) - live:
            entries.pop(stale, None)
        token = _osu_scan_token(scan)
        old = entries.get(route)
        # Do not let an older same-boot signal hide a newer verified check.
        if old is None or old["scan_identity"] != token or old["owner"] != owner:
            state = token[1] if token else "error"
            older_than_verified = (old and old.get("display") == "verified" and token
                                   and token[1] == "completed" and old.get("owner") == owner
                                   and old.get("verified_boot") == token[2]
                                   and isinstance(old.get("verified_mono"), (int, float))
                                   and old["verified_mono"] > self._osu_monotonic() - scan["age_seconds"])
            if older_than_verified:
                old["scan_identity"] = token
            else:
                entries[route] = {"scan_identity": token, "owner": owner,
                                  "display": "checking" if state == "completed" else state}
                if token and token[1] == "completed":
                    entries[route]["observed_upper"] = self._osu_monotonic() - scan["age_seconds"]
        entry = entries[route]
        if not token or token[1] != "completed" or entry["display"] == "verified":
            return
        if token[6] != "succeeded":
            entry["display"] = "error"
            return
        # Bound retries and serialize the read-only verification.
        last_attempt = entry.get("last_attempt")
        if last_attempt is not None and self._osu_monotonic() - last_attempt < _CATCHUP_RETRY_S:
            return
        tasks = getattr(self, "_osu_scan_tasks", None)
        if tasks is None:
            tasks = self._osu_scan_tasks = {}
        for stale in set(tasks) - live:
            if tasks[stale].done():
                tasks.pop(stale, None)
        if route not in tasks or tasks[route].done():
            older_than = self._osu_monotonic() - scan["age_seconds"] if scan["age_seconds"] > 300 else None
            tasks[route] = asyncio.create_task(
                self._osu_refresh_startup_scan(route, owner, token, older_than))

    async def _osu_refresh_startup_scan(self, route: tuple, owner: str, token: tuple,
                                        older_than: Optional[float] = None) -> None:
        """Fetch the matching scan through the existing serialized, read-only OS check."""
        try:
            async with self._osu_check_lock():
                entry = getattr(self, "_osu_scan_events", {}).get(route)
                target = self._osu_scan_target(route, owner)
                if not target or not entry or entry["scan_identity"] != token or entry["owner"] != owner:
                    return
                run = self._osu_state().get("run")
                item = next((i for i in (run or {}).get("items", [])
                             if i.get("key") == f"{route[0]}:{route[1]}"), None)
                phase = (item or {}).get("status")
                if (run or {}).get("status") == "running" and phase in ("applying", "snapshotting"):
                    return
                entry["last_attempt"] = self._osu_monotonic()
                entry["display"] = "checking"
                row = await self._osu_check_one(target, False)
                entry = getattr(self, "_osu_scan_events", {}).get(route)
                current = self._osu_state().get("run")
                current_item = next((i for i in (current or {}).get("items", [])
                                     if i.get("key") == f"{route[0]}:{route[1]}"), None)
                if (not self._osu_scan_target(route, owner) or not entry
                        or entry["scan_identity"] != token or entry["owner"] != owner
                        or current is not run or (current_item or {}).get("status") != phase):
                    return
                result_token = row.get("_scan_token")
                newer_scan = (older_than is not None
                              and isinstance(row.get("_scan_checked_mono"), (int, float))
                              and row["_scan_checked_mono"] > older_than)
                if (not result_token or result_token[2] != token[2]
                        or (result_token != token and not newer_scan)
                        or row.get("_strict_ok") is not True):
                    entry["display"] = "error"
                    return
                self._osu_merge_results([row], full_scan=False, reconcile=False)
                entry["display"] = "verified"
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - a diagnostic must not break heartbeat processing
            logger.warning("OS-UPDATE: startup scan verification failed (%s)", type(exc).__name__)
            entry = getattr(self, "_osu_scan_events", {}).get(route)
            if entry and token == entry["scan_identity"] and owner == entry["owner"]:
                entry["display"] = "error"

    def _osu_catchup_due(self) -> List[Dict[str, str]]:
        """Up to ``_CATCHUP_PER_PASS`` agent targets to probe now. Eligible agents are owned by a
        connected, non-synthetic spoke. A route is due when it was never attempted, or it failed
        and has waited the retry floor; a covered route is never due. Routes that are no longer
        eligible are pruned here, so the bookkeeping stays bounded."""
        # Eligible agents: owned by a connected, non-synthetic spoke.
        agents = [t for t in self._osu_targets() if t["kind"] == "agent" and self._osu_agent_live(t)]
        # Prune bookkeeping for routes that are no longer eligible.
        attempts = self._osu_attempts()
        live = {_osu_route(t) for t in agents}
        for route in [r for r in attempts if r not in live]:
            del attempts[route]
        # Due: never attempted, or a failed attempt past its retry floor.
        mono = self._osu_monotonic()
        due = []
        for t in agents:
            rec = attempts.get(_osu_route(t))
            if rec is None or (not rec[1] and mono - rec[0] >= _CATCHUP_RETRY_S):
                due.append(t)
        return due[:_CATCHUP_PER_PASS]

    async def _osu_catchup_agents(self) -> None:
        """One bounded catch-up pass: probe agents that the full scans did not cover, such as an
        agent that connected after the last full scan. Read-only: ``refresh=False`` and no apply,
        reboot, maintenance or apt refresh. Runs under the OS-check lock, and the targets are
        chosen only after the lock is held, so a pass never works from a stale list."""
        async with self._osu_check_lock():
            # Skip while auto-check is off or an apply/reboot run is going.
            if not self._osu_catchup_allowed():
                return
            due = self._osu_catchup_due()
            if not due:
                return
            # Mark each attempt before its probe is sent, so a failure keeps its retry floor.
            # The run object is remembered too: a run that starts and finishes during the probes
            # replaces it, and a stale clear reading must never settle the new run.
            run_before = self._osu_state().get("run")
            mono = self._osu_monotonic()
            attempts = self._osu_attempts()
            for t in due:
                attempts[_osu_route(t)] = (mono, False)
            sem = asyncio.Semaphore(_CATCHUP_CONCURRENCY)
            results = await asyncio.gather(
                *[self._osu_probe_target(t, False, sem) for t in due], return_exceptions=True)
            # Recheck right before the merge: if auto-check was turned off, or a run started or was
            # replaced during the probes, the replies are discarded and the run is left untouched.
            if not self._osu_catchup_allowed() or self._osu_state().get("run") is not run_before:
                logger.info("OS-UPDATE: agent catch-up replies discarded: auto-check is off or a run started or changed")
                return
            fresh = self._osu_merge_results(results, full_scan=False)
            logger.info("OS-UPDATE: agent catch-up probed %d agent(s), merged %d", len(due), len(fresh))

    def _osu_reconcile_drained(self, run: Dict[str, Any], fresh: Dict[str, Dict[str, Any]],
                               strict_ok: Dict[str, bool], now: float) -> None:
        """Settle a last run's "left in maintenance" warning from a fresh check. Only a strict clean
        OS check plus a live maintenance_status that proves maintenance is off clears it. This is
        read-only: it never disables, reboots, or changes the failed patch status and message. The
        reboot itself is still open, so it is never reported as a success."""
        for item in run.get("items") or []:
            if item.get("reboot_state") != _REBOOT_DRAINED:
                continue
            key = item.get("key")
            node = fresh.get(key)
            if node is None or not strict_ok.get(key) or type(node.get("reboot_required")) is not bool \
                    or _MAINT_SAFETY_FEATURE not in (node.get("features") or []) \
                    or not _maint_verified_clear(node.get("maintenance_status")):
                continue
            # Keep the old failure text; the new text says what is verified and what is still open.
            item["previous_auto_reboot"] = item.get("auto_reboot", "")
            if node["reboot_required"]:
                item["auto_reboot"] = "maintenance verified clear; reboot still required"
                item["reboot_state"] = _REBOOT_NOT_STARTED
            else:
                item["auto_reboot"] = "maintenance verified clear; no reboot currently required"
                item["reboot_state"] = _REBOOT_MAINT_CLEARED
            item["maintenance_verified_at"] = now
            logger.info("OS-UPDATE: %s maintenance verified clear by a fresh check", key)

    # ── auto-check schedule (WebUI-configurable) ────────────────────────────
    def _osu_autocheck_cfg(self) -> Dict[str, Any]:
        """Read the auto-check config fresh (enabled/interval_hours)."""
        try:
            return (self.state.system_state.get("global_config", {})
                    .get(_OSU_AUTOCHECK_CFG_KEY, {})) or {}
        except Exception:  # noqa: BLE001 — hub without state (tests)
            return {}

    def seed_os_updates_check_defaults(self) -> None:
        """Seed ``global_config["os_updates_check"]`` defaults ONCE at startup
        if the key is absent: ``enabled=True``, every 6 hours — so a
        never-configured hub keeps the fleet's update status fresh without an
        operator remembering to click "Check for updates". A hub that already
        has the key set — including an explicit ``enabled=False`` — is NEVER
        overwritten. Best-effort: a state/save failure is logged DEBUG and
        swallowed (this must never block startup)."""
        try:
            # Ensure global_config exists.
            sys_state = self.state.system_state
            if sys_state is None:  # defensive — always a dict in practice
                sys_state = self.state.system_state = {}
            gc = sys_state.setdefault("global_config", {})
            # Add defaults only if the key is missing.
            if _OSU_AUTOCHECK_CFG_KEY not in gc:
                gc[_OSU_AUTOCHECK_CFG_KEY] = {"enabled": True,
                                              "interval_hours": _OSU_AUTOCHECK_DEFAULT_HOURS}
                self.state._mark_dirty()
                logger.info("os-updates: seeded auto-check defaults (enabled=True, "
                           "every %gh)", _OSU_AUTOCHECK_DEFAULT_HOURS)
        except Exception as e:
            logger.debug("os-updates: seed auto-check defaults skipped: %s", e)

    def osu_autocheck_config(self) -> Dict[str, Any]:
        """Current auto-check config for the WebUI: ``{enabled, interval_hours}``.
        ``interval_hours`` is clamped >= 1 so a bad/blank stored value can't
        hot-loop probing the whole fleet."""
        # Parse hours; bad values use the default.
        cfg = self._osu_autocheck_cfg()
        try:
            hours = float(cfg.get("interval_hours", _OSU_AUTOCHECK_DEFAULT_HOURS))
        except (TypeError, ValueError):
            hours = _OSU_AUTOCHECK_DEFAULT_HOURS
        # Clamp to at least 1 hour.
        return {"enabled": bool(cfg.get("enabled", True)), "interval_hours": max(1.0, hours)}

    def osu_set_autocheck_config(self, enabled: bool, interval_hours: Any) -> Dict[str, Any]:
        """Persist the auto-check config (``interval_hours`` clamped >= 1).
        Read fresh on the NEXT loop cycle — a WebUI change takes effect
        without a hub restart."""
        # Parse and clamp the interval.
        try:
            hours = float(interval_hours)
        except (TypeError, ValueError):
            hours = _OSU_AUTOCHECK_DEFAULT_HOURS
        hours = max(1.0, hours)
        # Store, mark for saving, and return the clamped config.
        gc = self.state.system_state.setdefault("global_config", {})
        gc[_OSU_AUTOCHECK_CFG_KEY] = {"enabled": bool(enabled), "interval_hours": hours}
        self.state._mark_dirty()
        return self.osu_autocheck_config()

    async def osu_warm_cache(self) -> None:
        """Rebuild the derived, in-memory views (CVE feeds parsed from their disk
        copy + the fleet CVE list) from the persisted check results, so the page
        is instant after a hub restart instead of waiting for the next check.
        Best-effort: never raises."""
        try:
            # Wait out the post-restart reconnect storm; computing fleet CVEs warms the caches.
            await asyncio.sleep(120)
            n = len(await self.osu_fleet_cves(None))
            logger.info("os-updates: cache warmed from %s (%d affecting CVE(s))", _STATE_FILE, n)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            logger.warning("os-updates: cache warm skipped: %s", e)

    async def run_os_updates_check_loop(self):
        """Periodically re-probe the whole fleet (the scheduled twin of the
        "Check for updates" button), per the configured interval (default
        every 6h). Reads the config fresh each cycle so a WebUI change takes
        effect without a restart. Disabled -> short re-check sleep; enabled ->
        a full ``osu_check_fleet(refresh=True)`` each cycle, same as a manual
        click. Never raises — one bad cycle (a hung spoke, etc.) must not kill
        the loop; see ``run_sync_loop``."""
        def _guard() -> bool:
            """Run a cycle only when auto-check is enabled."""
            return bool(self.osu_autocheck_config()["enabled"])

        def _delay() -> float:
            """Seconds until the next cycle: the interval, or 5 minutes while disabled."""
            cfg = self.osu_autocheck_config()
            return (cfg["interval_hours"] * 3600.0) if cfg["enabled"] else 300.0

        async def _check():
            """One cycle: re-check the whole fleet."""
            await self.osu_check_fleet(refresh=True)

        # Warm caches, then run the loop. The agent catch-up runs beside it as a child task, and
        # the finally block cancels and awaits that child so no task outlives this loop.
        asyncio.ensure_future(self.osu_warm_cache())
        catchup = asyncio.ensure_future(run_sync_loop(
            stagger=_CATCHUP_STAGGER_S, guard=_guard, body=self._osu_catchup_agents,
            delay=lambda: _CATCHUP_DELAY_S, error_label="os-updates agent catch-up failed"))
        safety = asyncio.ensure_future(run_sync_loop(
            stagger=90, guard=lambda: True, body=self._osu_cluster_safety_tick,
            delay=lambda: _PVE_SAFETY_TICK_S, error_label="Proxmox safety check failed"))
        try:
            await run_sync_loop(stagger=45, guard=_guard, body=_check, delay=_delay,
                                error_label="os-updates auto-check loop cycle failed")
        finally:
            catchup.cancel()
            safety.cancel()
            await asyncio.gather(catchup, safety, return_exceptions=True)

    async def run_os_updates_autopatch_loop(self):
        """Every few minutes: when the maintenance window has opened and
        auto-patch hasn't run in it yet, re-check the fleet (so it patches
        what is pending now, not hours ago) and auto-patch."""
        async def _tick():
            """When the window allows it, re-check the fleet and auto-patch."""
            if not self._osu_autopatch_skip_reason(time.time()):
                await self.osu_check_fleet(refresh=True)
                await self.osu_autopatch()

        await run_sync_loop(stagger=90, body=_tick, delay=lambda: _AUTOPATCH_TICK_S,
                            error_label="os-updates auto-patch loop cycle failed")

    # ── auto-patch (WebUI-configurable, per node) ────────────────────────────
    def osu_autopatch_config(self) -> Dict[str, Any]:
        """``{security_only, nodes, exclude, reboot_nodes}`` — the node keys
        approved for auto-patch, the package names/globs it must never install,
        and the auto-patch nodes that are rebooted after a run."""
        # Read the stored config; tests may have no state.
        try:
            cfg = (self.state.system_state.get("global_config", {})
                   .get(_OSU_AUTOPATCH_CFG_KEY, {})) or {}
        except Exception:  # noqa: BLE001 — hub without state (tests)
            cfg = {}
        # Normalise; reboot nodes must be a subset of auto-patch nodes.
        nodes = sorted(str(k) for k in (cfg.get("nodes") or []))
        return {"security_only": bool(cfg.get("security_only", True)),
                "nodes": nodes,
                "exclude": sorted(str(p) for p in (cfg.get("exclude") or [])),
                "reboot_nodes": sorted(set(str(k) for k in (cfg.get("reboot_nodes") or []))
                                       & set(nodes)),
                "window": _read_window(cfg.get("window"))}

    def _osu_save_autopatch(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and store the auto-patch config, keeping the "known" list, and return it."""
        # Existing config, for the "known" list.
        gc = self.state.system_state.setdefault("global_config", {})
        old = gc.get(_OSU_AUTOPATCH_CFG_KEY) or {}
        nodes = set(cfg["nodes"])
        gc[_OSU_AUTOPATCH_CFG_KEY] = {"security_only": bool(cfg["security_only"]),
                                      "nodes": sorted(nodes),
                                      "exclude": sorted(set(cfg["exclude"])),
                                      "reboot_nodes": sorted(set(cfg["reboot_nodes"]) & nodes),
                                      "window": _parse_window(cfg["window"]),
                                      "known": sorted(set(cfg.get("known", old.get("known") or [])))}
        self.state._mark_dirty()
        return self.osu_autopatch_config()

    def _osu_enroll_new_nodes(self, keys: List[str]) -> None:
        """Turn auto-patch and auto-reboot on for nodes seen for the first
        time. The first run on a hub that predates this only records the
        current fleet, so nobody's existing choices change."""
        try:
            # Raw stored config; tests may have no state.
            raw = self.state.system_state.get("global_config", {}).get(_OSU_AUTOPATCH_CFG_KEY) or {}
        except Exception:  # noqa: BLE001 — hub without state (tests)
            return
        # New nodes are keys not seen before (never the hub).
        cfg = self.osu_autopatch_config()
        known = set(raw.get("known") or [])
        new = [k for k in keys if k not in known and not k.startswith("hub:")]
        # Nothing new: done.
        if "known" in raw and not new:
            return
        # Enrol new nodes only once a "known" list exists (the first run just records the fleet).
        if "known" in raw:
            logger.info("[os-updates] auto-patch + auto-reboot enabled for new node(s): %s",
                     ", ".join(new))
            cfg["nodes"] = cfg["nodes"] + new
            cfg["reboot_nodes"] = cfg["reboot_nodes"] + new
        # Record every seen key and save.
        cfg["known"] = list(known | set(keys))
        self._osu_save_autopatch(cfg)

    def osu_set_autopatch_security_only(self, security_only: bool) -> Dict[str, Any]:
        """Turn the security-only auto-patch setting on or off."""
        return self._osu_save_autopatch({**self.osu_autopatch_config(),
                                         "security_only": security_only})

    def osu_set_autopatch_window(self, window: Dict[str, Any]) -> Dict[str, Any]:
        """Set the maintenance window (ValueError on a bad time or timezone)."""
        return self._osu_save_autopatch({**self.osu_autopatch_config(),
                                         "window": _parse_window(window)})

    def osu_set_autopatch_exclude(self, patterns: List[str]) -> Dict[str, Any]:
        """Replace the never-auto-install list (package names or globs)."""
        # Drop blank entries.
        exclude = [p.strip() for p in patterns if p and p.strip()]
        return self._osu_save_autopatch({**self.osu_autopatch_config(), "exclude": exclude})

    def osu_set_autopatch_node(self, node_key: str, enabled: bool) -> Dict[str, Any]:
        """Approve (or withdraw) one node for auto-patching. Approving also
        turns auto-reboot on for it (the default); withdrawing clears both."""
        # Current node and reboot sets.
        cfg = self.osu_autopatch_config()
        nodes, reboot = set(cfg["nodes"]), set(cfg["reboot_nodes"])
        # Approving adds auto-reboot by default for a newly approved node.
        if enabled:
            if node_key not in nodes:
                reboot.add(node_key)
            nodes.add(node_key)
        # Withdrawing clears both.
        else:
            nodes.discard(node_key)
            reboot.discard(node_key)
        return self._osu_save_autopatch({**cfg, "nodes": list(nodes), "reboot_nodes": list(reboot)})

    def osu_set_autoreboot_node(self, node_key: str, enabled: bool) -> Dict[str, Any]:
        """Turn auto-reboot on or off for one auto-patch node. A node that is
        not approved for auto-patch can't auto-reboot (ValueError)."""
        # Must be an auto-patch node.
        cfg = self.osu_autopatch_config()
        if node_key not in cfg["nodes"]:
            raise ValueError(f"{node_key}: approve it for auto-patch first")
        # Update the reboot set and save.
        reboot = set(cfg["reboot_nodes"])
        if enabled:
            reboot.add(node_key)
        else:
            reboot.discard(node_key)
        return self._osu_save_autopatch({**cfg, "reboot_nodes": list(reboot)})

    # ── pre-patch VM snapshots ───────────────────────────────────────────────
    def osu_snapshot_config(self) -> Dict[str, Any]:
        """``{enabled, keep}`` — snapshot each node's VM before patching it."""
        # Read the stored config; tests may have no state.
        try:
            cfg = (self.state.system_state.get("global_config", {})
                   .get(_OSU_SNAPSHOT_CFG_KEY, {})) or {}
        except Exception:  # noqa: BLE001 — hub without state (tests)
            cfg = {}
        return {"enabled": bool(cfg.get("enabled", True)), "keep": int(cfg.get("keep", 2))}

    def osu_set_snapshot_config(self, enabled: bool, keep: Any) -> Dict[str, Any]:
        """ValueError unless 1 <= keep <= 20."""
        # Validate keep.
        try:
            keep = int(keep)
        except (TypeError, ValueError):
            raise ValueError("keep must be a number") from None
        if not 1 <= keep <= 20:
            raise ValueError("keep must be between 1 and 20")
        # Store and return.
        gc = self.state.system_state.setdefault("global_config", {})
        gc[_OSU_SNAPSHOT_CFG_KEY] = {"enabled": bool(enabled), "keep": keep}
        self.state._mark_dirty()
        return self.osu_snapshot_config()

    def _osu_vm_links(self, nodes: Dict[str, Dict[str, Any]]) -> None:
        """Set ``vm`` (the Proxmox VM the node runs in) or ``vm_note`` (why
        there is none) on each node, matched by hostname via vm_snapshots."""
        # All known VMs, spoke metadata and telemetry.
        vms = vm_snapshots.all_vms(self)
        meta = (getattr(self, "state", None) and
                self.state.system_state.get("module_metadata", {})) or {}
        tele = getattr(self, "spoke_telemetry", {}) or {}
        # Link each node.
        for n in nodes.values():
            n["vm"], n["vm_note"] = None, ""
            spoke_type = str((meta.get(n.get("spoke_id"), {}) or {}).get("module_type") or "")
            # Proxmox hosts are bare metal.
            if n.get("pve_cluster") or (n["kind"] == "agent" and spoke_type in _PVE_HOST_SPOKE_TYPES):
                n["vm_note"] = "Proxmox host (bare metal)"
                continue
            if not vms:
                n["vm_note"] = "VM list not loaded"
                continue
            # Candidate names and IPs for matching.
            names, ips = [n.get("label")], []
            if n["kind"] == "spoke":
                md = meta.get(n["id"], {}) or {}
                names += [md.get("display_name"), md.get("name"), md.get("hostname")]
                ips.append((tele.get(n["id"]) or {}).get("remote_ip"))
            elif n["kind"] == "hub":
                names.append(socket.gethostname())
            # Find the VM and record it or the reason.
            vm, why = vm_snapshots.find_vm(self, names, ips, vms)
            n["vm"], n["vm_note"] = (vm_snapshots.vm_ref(vm) if vm else None), why

    async def _osu_prepatch_snapshot(self, n: Dict[str, Any], run: Dict[str, Any],
                                     item: Optional[Dict[str, Any]]) -> bool:
        """Snapshot the node's VM before it is patched (when enabled and the
        node is a known VM). False = the snapshot failed: don't patch it."""
        # Snapshot settings and the node's VM.
        cfg = self.osu_snapshot_config()
        vm = n.get("vm")
        # Disabled or not a VM: allow patching.
        if not cfg["enabled"] or not vm:
            return True
        # Show progress.
        run["current"] = f"{n['label']} — snapshotting VM {vm.get('name')}"
        if item:
            item["status"] = "snapshotting"
        self._osu_save()
        # Take the snapshot, keeping only the last few.
        res = await vm_snapshots.take_snapshot(self, vm, _PREPATCH_PREFIX, cfg["keep"],
                                               run.get("actor") or "os-updates")
        # A snapshot that is impossible (not merely failed): nothing to roll
        # back to, so patch with a warning. Either the storage cannot snapshot,
        # or the spoke that owns the VM's host does not know the VM-action
        # command (an older peer or a spoke type that never had it, e.g. the
        # Client-Sim spokes that host a cluster's agents): rule 3.3, handle a
        # peer that answers "Unknown command".
        flat = (res.get("message") or "").lower().replace(" ", "").replace("_", "")
        unsupported = ""
        if res.get("status") != "SUCCESS":
            if "snapshotfeatureisnotavailable" in flat:
                unsupported = "VM storage does not support snapshots"
            elif "unknowncommand" in flat:
                unsupported = "the spoke managing this VM's host cannot snapshot VMs"
        if unsupported:
            logger.warning("OS-UPDATE: %s → %s (%s); patching without a snapshot",
                           n["label"], unsupported, res.get("message", ""))
            if item:
                item["snapshot"] = ""
                item["warning"] = unsupported + " — patched without one"
            return True
        # Failure: mark the item and block patching.
        if res.get("status") != "SUCCESS":
            if item:
                item.update(status="failed", message="pre-patch snapshot failed — not patched: "
                                                     + res.get("message", ""),
                            cause="pre-patch VM snapshot failed: " + res.get("message", ""))
            return False
        # Success: record the snapshot name.
        if item:
            item["snapshot"] = res["snapshot"]
        return True

    def _osu_autopatch_skip_reason(self, now: float) -> str:
        """Why auto-patch must not start now ("" = go)."""
        # Need approved nodes.
        cfg = self.osu_autopatch_config()
        if not cfg["nodes"]:
            return "no nodes approved for auto-patch"
        # Must be inside the window.
        bounds = window_bounds(cfg["window"], now)
        if bounds is None:
            w = cfg["window"]
            return f"outside the maintenance window ({w['start']}-{w['end']} {w['tz']})"
        # Only once per window.
        st = self._osu_state()
        if float(st.get("autopatch_at") or 0.0) >= bounds[0]:
            return "already ran in this maintenance window"
        # Never overlap a running run.
        run = st.get("run")
        if run and run.get("status") == "running":
            return "an update run is already in progress"
        return ""

    async def osu_autopatch(self) -> Dict[str, Any]:
        """Deploy what the last check found on the nodes approved for it.

        Same rolling, hub-last apply an operator would approve, followed by a
        reboot of the auto-reboot nodes that installed something; only
        approved nodes that can actually be patched are picked, so one
        blocked node doesn't stop the rest. Only inside the maintenance
        window and at most once per window (persisted), so a hub restart —
        including one caused by patching the hub — doesn't start another run.
        """
        # Check whether auto-patch may start now.
        now = time.time()
        reason = self._osu_autopatch_skip_reason(now)
        if reason:
            return {"status": "SKIPPED", "message": reason}
        # Record the run time first, so a restart in this window doesn't start another run.
        cfg = self.osu_autopatch_config()
        st = self._osu_state()
        st["autopatch_at"] = now
        self._osu_save()
        # Window close time; nodes and package lists to patch.
        _opened, closes = window_bounds(cfg["window"], now)
        keys, packages = self._osu_autopatch_plan(cfg)
        if not keys:
            return {"status": "SKIPPED", "message": "nothing to patch"}
        # Log what will be patched.
        exclude = cfg["exclude"]
        logger.info("OS-UPDATE: auto-patch found updates on %d node(s) (%s%s)",
                       len(keys), "security only" if cfg["security_only"] else "all updates",
                       f", excluding {', '.join(exclude)}" if exclude else "")
        # Rolling apply, with reboots for auto-reboot nodes, stopping new nodes at window close.
        res = await self.osu_apply_fleet(node_keys=keys, actor=_AUTOPATCH_ACTOR,
                                         packages=packages or None,
                                         security_only=cfg["security_only"],
                                         reboot_after=[k for k in keys if k in cfg["reboot_nodes"]],
                                         until=closes)
        if res.get("status") == "ERROR":
            logger.error("OS-UPDATE: auto-patch not started: %s", res.get("message"))
        return res

    def _osu_autopatch_plan(self, cfg: Dict[str, Any]) -> "tuple[List[str], Dict[str, List[str]]]":
        """``(node keys, {key: package list})`` auto-patch would deploy now,
        from the last check. Only approved nodes that can actually be patched
        are picked, so one blocked node doesn't stop the rest."""
        # Result lists, approved nodes and the exclude list.
        keys: List[str] = []
        packages: Dict[str, List[str]] = {}
        approved = set(cfg["nodes"])
        exclude = cfg["exclude"]
        # Walk the last check results.
        for n in self.osu_snapshot()["nodes"]:
            # Only approved nodes.
            key = f"{n['kind']}:{n['id']}"
            if key not in approved:
                continue
            # Must be patchable and have pending updates.
            if not n.get("eligible") or not n.get("count") or n.get("apply_blocker"):
                continue
            # Can the node take an explicit package list?
            can_pick_packages = "packages" in (n.get("features") or [])
            if cfg["security_only"]:
                # Security-only applies a package list, which older nodes can't do.
                if not n.get("security_count") or not can_pick_packages:
                    continue
            if exclude:
                # Excluding packages means sending an explicit package list.
                if not can_pick_packages:
                    continue
                pkgs = [p["package"] for p in n.get("packages") or []
                        if p.get("package")
                        and (p.get("security") or not cfg["security_only"])
                        and not any(fnmatch.fnmatch(p["package"], pat) for pat in exclude)]
                if not pkgs:
                    continue
                packages[key] = pkgs
            # Pick this node.
            keys.append(key)
        return keys, packages

    def osu_pending_reboots(self, only: "Optional[set[str]]" = None) -> Dict[str, Any]:
        """Nodes auto-reboot will restart in the current maintenance window —
        for the "Pending Reboot" alert in the WebUI footer.

        ``{in_window, window, nodes: [{key, label, note}]}``. While an
        auto-patch run is going: its auto-reboot nodes not rebooted yet. Before
        it starts: the auto-reboot nodes it would patch. A clustered Proxmox
        node only reboots if the update needs it, so it is listed as "may"."""
        # Config, window and nodes by key.
        cfg = self.osu_autopatch_config()
        now = time.time()
        bounds = window_bounds(cfg["window"], now)
        by_key = {f"{n['kind']}:{n['id']}": n for n in self.osu_snapshot()["nodes"]}
        # Current run, if any.
        st = self._osu_state()
        run = st.get("run") or {}
        # During a run: auto-reboot nodes not yet rebooted.
        if run.get("status") == "running":
            keys = [i["key"] for i in run.get("items") or []
                    if i["key"] in (run.get("reboot_after") or [])
                    and not i.get("auto_reboot") and i.get("status") in ("queued", "applying", "done")]
        # Window open and not run yet: auto-reboot nodes the plan would patch.
        elif bounds and float(st.get("autopatch_at") or 0.0) < bounds[0]:
            keys = [k for k in self._osu_autopatch_plan(cfg)[0] if k in cfg["reboot_nodes"]]
        else:
            keys = []
        # Restrict to the caller's nodes.
        if only is not None:
            keys = [k for k in keys if k in only]
        # Build rows with a note; cluster nodes only "may" reboot.
        nodes = []
        for key in keys:
            n = by_key.get(key) or {}
            if _is_cs_node(n):
                note = "never rebooted automatically (Client-Sim host): flagged when a reboot is needed"
            elif _is_clustered_pve(n):
                note = "may reboot (Proxmox maintenance mode: guests moved or shut down first)"
            elif _is_pve_host(n) and n.get("pve_cluster"):
                note = "never rebooted automatically (Proxmox agent needs an update): flagged when a reboot is needed"
            elif _is_pve_host(n):
                note = "never rebooted automatically (standalone Proxmox host): flagged when a reboot is needed"
            else:
                note = "reboots after patching"
            nodes.append({"key": key, "label": n.get("label") or key, "note": note})
        return {"in_window": bounds is not None or run.get("status") == "running",
                "window": cfg["window"], "nodes": nodes}

    # ── fix access on a blocked (non-root, no helper) node ──────────────────
    async def osu_fix_access(self, node_key: str, username: str, password: str,
                             actor: str = "") -> Dict[str, Any]:
        """Send a one-time root/sudo login to a blocked node so it can install
        its update helper. The password is passed through, never kept."""
        # Find the node in the panel state.
        n = next((x for x in self.osu_snapshot()["nodes"]
                  if f"{x['kind']}:{x['id']}" == node_key), None)
        if n is None:
            return {"status": "ERROR", "message": f"{node_key}: not connected"}
        # Must be blocked and support fix-access.
        if not n.get("apply_blocker"):
            return {"status": "ERROR", "message": f"{n['label']}: not blocked — nothing to fix"}
        if "fix_access" not in (n.get("features") or []):
            return {"status": "ERROR", "message": f"{n['label']}: needs an LM update "
                                                  "before access can be fixed from here"}
        # Default user is root; log the request (never the password).
        username = (username or "root").strip()
        logger.info("OS-UPDATE: fix-access on %s as %s requested by %s",
                       n["label"], username, actor or "?")
        try:
            # Hub: run locally in a thread.
            if n["kind"] == "hub":
                try:
                    from .os_update import fix_access
                except ImportError:
                    from os_update import fix_access  # type: ignore
                d = await asyncio.to_thread(fix_access, username, password)
            # Agent: relay via its owning spoke.
            elif n["kind"] == "agent":
                d = _unwrap(await self.request_response(
                    n["spoke_id"], "AGENT_OS_FIX_ACCESS",
                    {"agent_id": n.get("agent_id") or n["id"],
                     "username": username, "password": password},
                    timeout=_FIX_ACCESS_TIMEOUT_S))
            # Spoke: ask it directly.
            else:
                d = _unwrap(await self.request_response(
                    n["id"], "OS_FIX_ACCESS",
                    {"username": username, "password": password},
                    timeout=_FIX_ACCESS_TIMEOUT_S))
        except Exception as exc:  # noqa: BLE001
            d = {"status": "ERROR", "message": str(exc)}
        # Result and message.
        ok = isinstance(d, dict) and d.get("status") == "SUCCESS"
        msg = (d or {}).get("message", "") if isinstance(d, dict) else ""
        logger.log(logging.INFO if ok else logging.ERROR, "OS-UPDATE: fix-access on %s → %s (%s)",
                   n["label"], "ok" if ok else "FAILED", msg)
        if ok:
            # Re-check just this node so the "blocked" badge clears right away.
            target = next((t for t in self._osu_targets()
                           if f"{t['kind']}:{t['id']}" == node_key), None)
            if target is not None:
                row = await self._osu_check_one(target, False)
                row.pop("_boot_id", None)  # internal to the reboot check; never stored
                row.pop("_scan_token", None)
                row.pop("_strict_ok", None)
                row.pop("_reboot_evidence", None)
                row.pop("_scan_entry_at_start", None)
                row.pop("_scan_checked_mono", None)
                self._osu_state()["nodes"][node_key] = row
                self._osu_save()
        return {"status": "SUCCESS" if ok else "ERROR",
                "message": msg or ("access fixed" if ok else "fix failed")}

    def osu_snapshot(self, only: "Optional[set[str]]" = None) -> Dict[str, Any]:
        """Panel state. ``only``: just these node keys (a tenant admin's view);
        the run then lists only their items."""
        # Saved state.
        st = self._osu_state()
        # Merge in the CURRENTLY connected targets so a spoke/agent that is
        # installed and reporting in over the control plane always appears in
        # the panel — even before it's ever been probed (fresh hub boot / a
        # newly-approved node / the hub just restarted, wiping this in-memory,
        # never-persisted cache). Without this, "checked_at == 0" or a node
        # that connected after the last Check silently vanishes from the list,
        # which reads as "there are no nodes" rather than "not checked yet".
        live = {f"{t['kind']}:{t['id']}": t for t in self._osu_targets()}
        # Merge saved results with live targets.
        merged: Dict[str, Any] = {}
        for key, t in live.items():
            cached = st["nodes"].get(key)
            if cached is not None and "_scan_owner" in cached:
                if (_osu_route(cached) != _osu_route(t)
                        or not _osu_same_owner(cached["_scan_owner"], self._osu_node_tenant_id(t))):
                    cached = None
            if cached is not None:
                # Live routing wins over a persisted entry (an agent's raw name
                # or owning spoke can change across a hub restart).
                merged[key] = {"checked": True, **cached,
                               "spoke_id": t.get("spoke_id", ""),
                               "spoke_module_type": t.get("spoke_module_type", ""),
                               "agent_id": t.get("agent_id", "")}
                merged[key].pop("_scan_owner", None)
            else:
                merged[key] = {
                    "kind": t["kind"], "id": t["id"], "label": t["label"],
                    "module_type": t["module_type"], "spoke_id": t.get("spoke_id", ""),
                    "agent_id": t.get("agent_id", ""),
                    "spoke_module_type": t.get("spoke_module_type", ""), "checked": False, "eligible": None, "unmanaged": False,
                    "unreachable": False, "reason": "not checked yet", "count": 0,
                }
        # Mark which nodes have auto-patch and auto-reboot, and which tenant
        # owns each (the hub belongs to none). The panel shows "tenant" (a name)
        # and groups by "tenant_key" (the id, case-folded like same_tenant does),
        # so two tenants sharing a name stay apart and one id in two cases merges.
        import access
        ap_cfg = self.osu_autopatch_config()
        approved, reboot = set(ap_cfg["nodes"]), set(ap_cfg["reboot_nodes"])
        for key, n in merged.items():
            n["auto_patch"] = key in approved
            n["auto_reboot"] = key in reboot
            tenant_id = self._osu_node_tenant_id(live[key])
            n["tenant"] = self._osu_tenant_name(tenant_id)
            n["tenant_key"] = access._norm_tenant_id(tenant_id)
            entry = getattr(self, "_osu_scan_events", {}).get(_osu_route(n))
            if (entry and entry["display"] != "verified"
                    and self._osu_scan_target(_osu_route(n), entry["owner"])):
                status = entry["display"]
                n.update(eligible=None, checked=True, scan_status=status, count=0,
                         security_count=0, other_count=0, packages=[], reboot_required=False,
                         check_failed=status == "error",
                         reason="Startup package scan failed or is unavailable" if status == "error"
                         else "Startup package scan in progress")
                n.pop("checked_at", None)
            if n["kind"] == "agent" and isinstance(n.get("pve_cluster"), dict) and n["pve_cluster"]:
                n["reboot_readiness"] = self._osu_cluster_readiness(n, "drain")
                n["evacuation_observation"] = self._osu_cluster_observation(n)
        # Nodes we cannot patch (appliances, unsupported OS) are left out of
        # the panel entirely; only their count is reported.
        # Hide unmanaged nodes but count them.
        hidden = [k for k, n in merged.items() if n.get("unmanaged") and not n.get("unreachable")]
        if only is not None:
            hidden_n = sum(1 for k in hidden if k in only)
        else:
            hidden_n = len(hidden)
        for k in hidden:
            merged.pop(k)
        # Link nodes to their VMs.
        self._osu_vm_links(merged)
        # Restrict to the caller's nodes.
        if only is not None:
            merged = {k: n for k, n in merged.items() if k in only}
        # Hub first, then by label.
        nodes = sorted(merged.values(), key=lambda n: (n["kind"] != "hub", n["label"]))
        # The run, filtered to the caller's nodes.
        run = st.get("run")
        if only is not None and run:
            run = {**run, "items": [i for i in run.get("items") or [] if i["key"] in only]}
        # Nodes with patchable updates.
        pending = [n for n in nodes if n.get("eligible") and n.get("count")
                   and not n.get("apply_blocker")]
        # Panel payload with totals.
        return {
            "checked_at": st["checked_at"],
            "nodes": nodes,
            "totals": {
                "nodes": len(nodes),
                "eligible": sum(1 for n in nodes if n.get("eligible")),
                "unmanaged": hidden_n,
                "unreachable": sum(1 for n in nodes if n.get("unreachable")),
                "with_updates": len(pending),
                "packages": sum(int(n.get("count") or 0) for n in nodes),
                "security": sum(int(n.get("security_count") or 0) for n in nodes),
                "reboot_required": sum(1 for n in nodes if n.get("reboot_required")),
                "blocked": sum(1 for n in nodes if n.get("apply_blocker")),
                "not_checked": sum(1 for n in nodes if not n.get("checked")),
            },
            "run": run,
        }

    # ── CVE lookup: "who is affected by CVE-XXXX-YYYY?" ─────────────────────
    def _osu_feed_cache(self) -> FeedCache:
        """Debian security-feed cache, created on first use."""
        # Create lazily.
        fc = getattr(self, "_osu_cve_feeds", None)
        if fc is None:
            fc = FeedCache(getattr(self, "cache_dir", None))
            self._osu_cve_feeds = fc
        return fc

    def _osu_feeds_for(self, inventory: Dict[str, Any]) -> Dict[str, Any]:
        """Debian feed per release in use. Blocking (may download)."""
        # Debian release codenames in use.
        codenames = {(inv.get("os") or {}).get("codename", "")
                     for inv in inventory.values()
                     if (inv.get("os") or {}).get("id") == "debian"}
        # Feed per codename (skipping any that failed to load).
        fc = self._osu_feed_cache()
        return {c: f for c in sorted(codenames) if c and (f := fc.get(c)) is not None}

    def _osu_cve_inventory(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Exclude scan inventory whose owner, route or current scan is no longer verified."""
        st = self._osu_state()
        inventory, nodes = dict(st.get("inventory") or {}), dict(st.get("nodes") or {})
        # Reject inventory when the original route is no longer uniquely owned.
        targets = [t for t in self._osu_targets()
                   if t.get("kind") == "agent" and self._osu_agent_live(t)]
        routes = {_osu_route(t): t for t in targets}
        counts: Dict[tuple, int] = {}
        for target in targets:
            pair = (target.get("spoke_id"), target.get("agent_id"))
            counts[pair] = counts.get(pair, 0) + 1

        def valid(route: tuple, owner: str) -> bool:
            """Match only a uniquely owned, currently routed scan."""
            target = routes.get(route)
            return bool(target and counts.get((route[2], route[3])) == 1
                        and _osu_same_owner(owner, self._osu_node_tenant_id(target)))

        for key, node in list(nodes.items()):
            if "_scan_owner" in node and not valid(_osu_route(node), node["_scan_owner"]):
                nodes.pop(key, None)
        for key, inv in list(inventory.items()):
            if "_scan_owner" not in inv:
                continue
            route = inv.get("_scan_route")
            if not isinstance(route, list) or len(route) != 4:
                inventory.pop(key, None)
                continue
            route = tuple(route)
            entry = getattr(self, "_osu_scan_events", {}).get(route)
            if (not valid(route, inv["_scan_owner"])
                    or (entry and entry["display"] != "verified")):
                inventory.pop(key, None)
        return inventory, nodes

    def _osu_cve_search_sync(self, query: str,
                             only: "Optional[set[str]]" = None) -> Dict[str, Any]:
        """Blocking body of osu_cve_search: match a CVE id or package fragment against the
        inventory.
        """
        # Inventory and node results, restricted to the caller's nodes.
        inventory, nodes = self._osu_cve_inventory()
        if only is not None:
            inventory = {k: v for k, v in inventory.items() if k in only}
            nodes = {k: v for k, v in nodes.items() if k in only}
        # Feeds for the releases in use.
        feeds = self._osu_feeds_for(inventory)
        fc = self._osu_feed_cache()
        # CVE ids are upper-case; package fragments lower-case.
        is_cve = bool(CVE_RE.match(query))
        q = query.upper() if is_cve else query.lower()

        # Results by CVE, nodes we can't judge, and labels.
        results: Dict[str, Dict[str, Any]] = {}
        unknown: List[Dict[str, str]] = []
        labels = {k: n.get("label") or k for k, n in nodes.items()}
        # Explain why each eligible node can't be checked.
        for key, n in nodes.items():
            inv = inventory.get(key)
            if not n.get("eligible"):
                continue
            os_info = (inv or {}).get("os") or {}
            if inv is None:
                reason = "node has not reported its installed packages (needs a newer LM)"
            elif os_info.get("id") != "debian":
                reason = f"not Debian ({os_info.get('id') or 'unknown OS'}) — no feed"
            elif os_info.get("codename") not in feeds:
                reason = f"no security feed for Debian {os_info.get('codename') or '?'}"
            else:
                continue
            unknown.append({"node": key, "label": labels[key], "reason": reason})

        # Match each node's installed packages against its release feed.
        for key, inv in inventory.items():
            feed = feeds.get(((inv.get("os") or {}).get("codename")) or "")
            if feed is None or ((inv.get("os") or {}).get("id")) != "debian":
                continue
            # Feed lines for the CVE, or for packages containing the fragment.
            if is_cve:
                lines = feed.by_cve.get(q, [])
            else:
                lines = [ln for pkg, pkg_lines in feed.by_package.items()
                         if q in pkg for ln in pkg_lines]
            # Parse entries; note pending upgrades.
            entries = [feed.entry(ln) for ln in lines]
            pending = [p.get("package") for p in (nodes.get(key) or {}).get("packages") or []]
            # Which entries affect or are already patched on this node.
            found = match_node(feed, inv.get("installed") or [], entries, pending)
            # Add the node under each CVE result.
            for state in ("affected", "patched") if is_cve else ("affected",):
                for f in found[state]:
                    r = results.setdefault(f["cve"], {
                        "cve": f["cve"], "description": feed.descriptions.get(f["cve"], ""),
                        "urgency": f["urgency"], "remote": f["remote"],
                        "affected": [], "patched": []})
                    r[state].append({"node": key, "label": labels.get(key, key),
                                     "release": inv["os"]["codename"], **f})
            # A known CVE with no affected node still gets a result row.
            if is_cve and lines and q not in results:
                results[q] = {"cve": q, "description": feed.descriptions.get(q, ""),
                              "urgency": entries[0]["urgency"], "remote": entries[0]["remote"],
                              "affected": [], "patched": []}

        # Most affected first; package search shows only affected CVEs.
        ordered = sorted(results.values(), key=lambda r: (-len(r["affected"]), r["cve"]))
        if not is_cve:
            ordered = [r for r in ordered if r["affected"]]
        # Cap the list and report whether the query is known.
        truncated = len(ordered) > _CVE_MAX_RESULTS
        known = any(q in f.descriptions for f in feeds.values()) if is_cve else bool(ordered)
        # Search result.
        return {
            "query": q, "kind": "cve" if is_cve else "package", "known": known,
            "results": ordered[:_CVE_MAX_RESULTS], "truncated": truncated,
            "affected_nodes": len({a["node"] for r in ordered for a in r["affected"]}),
            "checked_nodes": sum(1 for inv in inventory.values()
                                 if (inv.get("os") or {}).get("codename") in feeds),
            "unknown": unknown,
            "feeds": {c: {"fetched_at": fc.fetched_at(c), "error": fc.errors.get(c, "")}
                      for c in feeds},
        }

    def _osu_fleet_cves_sync(self, only: "Optional[set[str]]" = None) -> List[Dict[str, Any]]:
        """Every CVE that affects at least one node right now, newest first:
        ``[{cve, description, urgency, nodes}]`` (``nodes`` is a count). Feeds
        the search box's suggestions. Matches each node's installed packages
        against the feed entries for just those packages, and is cached until
        the next check or feed refresh. ``only``: count just these nodes."""
        # Inventory and feeds.
        st = self._osu_state()
        inventory, _nodes = self._osu_cve_inventory()
        feeds = self._osu_feeds_for(inventory)
        fc = self._osu_feed_cache()
        # Cache key: last check time plus feed fetch times.
        stamp = (st.get("checked_at"), tuple(sorted((k, v.get("at")) for k, v in inventory.items())),
                 tuple((c, fc.fetched_at(c)) for c in feeds))
        cached = getattr(self, "_osu_fleet_cves", None)
        # Recompute only when the key changes.
        if not (cached and cached[0] == stamp):
            cached = (stamp, self._osu_fleet_cve_nodes(inventory, feeds))
            self._osu_fleet_cves = cached
        # Count nodes per CVE, restricted to the caller's nodes.
        out = []
        for r in cached[1]:
            n = len(r["nodes"] if only is None else r["nodes"] & only)
            if n:
                out.append({**r, "nodes": n})
        return out

    def _osu_fleet_cve_nodes(self, inventory: Dict[str, Any],
                             feeds: Dict[str, Any]) -> List[Dict[str, Any]]:
        """``[{cve, description, urgency, nodes: {node keys}}]``, newest first."""
        # CVE -> row with a set of affected node keys.
        found: Dict[str, Dict[str, Any]] = {}
        # Each Debian node with a feed.
        for key, inv in inventory.items():
            # Pause between nodes so this background work leaves CPU for the hub
            # (a full pass otherwise pegs the single core and trips protect mode).
            time.sleep(0.05)
            os_info = inv.get("os") or {}
            feed = feeds.get(os_info.get("codename") or "")
            if feed is None or os_info.get("id") != "debian":
                continue
            # Installed packages.
            installed = inv.get("installed") or []
            # Same lookup rule as match_node: source package if the feed knows it.
            keys = {row[2] if len(row) > 2 and row[2] in feed.by_package else row[0]
                    for row in installed if len(row) >= 2}
            # Feed entries for those packages; collect the affected CVEs.
            entries = [feed.entry(ln) for k in keys for ln in feed.by_package.get(k, [])]
            for f in match_node(feed, installed, entries)["affected"]:
                r = found.setdefault(f["cve"], {"cve": f["cve"],
                                                "description": feed.descriptions.get(f["cve"], "")[:160],
                                                "urgency": f["urgency"], "nodes": set()})
                r["nodes"].add(key)
        # Rows as a list.
        out = list(found.values())
        # Feed names also include non-numeric ids (e.g. TEMP-0000000-096B8D): rank
        # those after the real CVE-YYYY-NNNN ids instead of failing the list.
        out.sort(key=lambda r: ([-int(p) for p in r["cve"].split("-")[1:3]]
                                if re.fullmatch(r"CVE-\d+-\d+", r["cve"]) else [1]))
        return out

    async def osu_fleet_cves(self, only: "Optional[set[str]]" = None) -> List[Dict[str, Any]]:
        """Async wrapper: run _osu_fleet_cves_sync in a thread."""
        return await asyncio.to_thread(self._osu_fleet_cves_sync, only)

    async def osu_cve_search(self, query: str,
                             only: "Optional[set[str]]" = None) -> Dict[str, Any]:
        """Which nodes run a package vulnerable to ``query`` — a CVE id, or a
        package-name fragment (e.g. ``php``) listing its open CVEs. Matches the
        inventory from the last check; never probes the nodes."""
        return await asyncio.to_thread(self._osu_cve_search_sync, query.strip(), only)

    # ── rolling apply ────────────────────────────────────────────────────────
    async def osu_apply_fleet(self, node_keys: Optional[List[str]] = None,
                              actor: str = "",
                              packages: Optional[Dict[str, List[str]]] = None,
                              security_only: bool = False,
                              reboot_after: Optional[List[str]] = None,
                              until: Optional[float] = None) -> Dict[str, Any]:
        """Approve-once, rolling apply. Returns immediately; progress via snapshot.

        Scope:
          * ``node_keys`` — only these ``kind:id`` nodes (default: every node
            with pending updates).
          * ``packages`` — ``{kind:id: [pkg, ...]}``: upgrade only those packages
            on that node (the node is included even if not in ``node_keys``).
          * ``security_only`` — for nodes without an explicit package list,
            upgrade only their pending security packages; nodes with none are
            left out.
          * ``reboot_after`` — ``kind:id`` nodes to reboot after they installed
            something (auto-reboot; see ``_osu_auto_reboot``). Omitted (a
            manual deploy): just the Proxmox cluster nodes, which are rebooted
            in maintenance mode only if the update needs it.
          * ``until`` — no node is started after this time (end of the
            maintenance window); the rest are skipped.
        Everything requested is validated BEFORE anything runs, so a bad
        selection is refused outright rather than half-applied.

        One node at a time so a bad update can't hit the fleet at once, and the
        HUB LAST because applying to it restarts the process running this loop.
        """
        # Refuse if a run is already going.
        st = self._osu_state()
        run = st.get("run")
        if run and run.get("status") == "running":
            return {"status": "ERROR", "message": "an update run is already in progress"}
        # Copy package lists; nodes by key from the panel state.
        packages = {k: list(v or []) for k, v in (packages or {}).items()}
        snap = self.osu_snapshot()
        by_key = {f"{n['kind']}:{n['id']}": n for n in snap["nodes"]}
        # Requested nodes (including those named in packages); default to all with updates.
        wanted = list(dict.fromkeys(list(node_keys or []) + list(packages)))
        if not wanted:
            wanted = [k for k, n in by_key.items() if n.get("eligible") and n.get("count")
                      and not n.get("apply_blocker")]
        # Validate everything before starting.
        problems: List[str] = []
        plan: List[Dict[str, Any]] = []
        for key in wanted:
            # Node must be connected.
            n = by_key.get(key)
            if n is None:
                problems.append(f"{key}: not connected")
                continue
            if not n.get("eligible") or not n.get("count"):
                problems.append(f"{n['label']}: no pending updates")
                continue
            if n.get("apply_blocker"):
                problems.append(f"{n['label']}: {n['apply_blocker']}")
                continue
            # Pending packages on the node.
            pending = {p.get("package"): p for p in n.get("packages") or []}
            pkgs: Optional[List[str]] = None
            # Explicit package list: must be non-empty and all pending.
            if key in packages:
                pkgs = list(dict.fromkeys(packages[key]))
                unknown = [p for p in pkgs if p not in pending]
                if not pkgs:
                    problems.append(f"{n['label']}: no packages selected")
                    continue
                if unknown:
                    problems.append(f"{n['label']}: not pending: {', '.join(unknown[:10])}")
                    continue
            # Security-only: pick its security packages.
            elif security_only:
                pkgs = [name for name, p in pending.items() if p.get("security")]
                if not pkgs:
                    continue  # nothing security-related pending — leave it alone
            # Package lists need node support.
            if pkgs is not None and "packages" not in (n.get("features") or []):
                problems.append(f"{n['label']}: needs an LM update before individual "
                                "packages can be applied")
                continue
            # Add to the plan.
            planned = {**n, "key": key, "apply_packages": pkgs}
            if _is_clustered_pve(n):
                planned["_approved_tenant"] = self._osu_node_tenant_id(n)
            plan.append(planned)
        # Refuse on any problem.
        if problems:
            return {"status": "ERROR", "message": "; ".join(problems)}
        if not plan:
            return {"status": "ERROR", "message": "no eligible nodes with pending updates"
                                                  + (" (security-only)" if security_only else "")}
        # Manual deploy: reboot only cluster nodes (if needed).
        if reboot_after is None:
            reboot_after = [n["key"] for n in plan if _is_clustered_pve(n)]
        # Hub last — see the module docstring.
        plan.sort(key=lambda n: n["kind"] == "hub")
        # New run record.
        st["run"] = {
            "status": "running", "started_at": time.time(), "actor": actor,
            "total": len(plan), "done": 0, "current": "", "cancel_requested": False,
            "security_only": bool(security_only),
            "reboot_after": list(reboot_after or []),
            "until": until,
            "items": [{"key": n["key"], "label": n["label"], "status": "queued",
                       "mode": "all" if n["apply_packages"] is None else "packages",
                       "packages": n["apply_packages"] or []} for n in plan],
        }
        # Save, log the approved plan, and start the run in the background.
        self._osu_save()
        logger.info("OS-UPDATE: apply approved by %s — %s, hub last", actor or "?",
                    ", ".join(f"{n['label']}[{'all' if n['apply_packages'] is None else len(n['apply_packages'])}]"
                              for n in plan))
        asyncio.create_task(self._osu_run(plan))
        return {"status": "SUCCESS", "queued": len(plan)}

    def osu_cancel_run(self, actor: str = "") -> Dict[str, Any]:
        """Stop the roll after the node currently applying (apt can't be safely
        interrupted mid-transaction); every queued node is skipped."""
        # Need a running run.
        run = self._osu_state().get("run")
        if not run or run.get("status") != "running":
            return {"status": "ERROR", "message": "no update run in progress"}
        # Flag it; the run loop skips the remaining nodes.
        run["cancel_requested"] = True
        run["cancelled_by"] = actor
        self._osu_save()
        logger.info("OS-UPDATE: run cancel requested by %s (current node finishes)",
                    actor or "?")
        return {"status": "SUCCESS", "message": "cancelling after the current node"}

    async def osu_reboot_node(self, node_key: str, actor: str = "") -> Dict[str, Any]:
        """Explicit, operator-approved reboot of ONE node (``shutdown -r +1``) —
        the Reboot button. Refused during a run and on nodes that haven't
        reported the ``reboot`` feature."""
        # Refuse during a run.
        st = self._osu_state()
        run = st.get("run")
        if run and run.get("status") == "running":
            return {"status": "ERROR", "message": "an update run is in progress — "
                                                  "reboot after it finishes"}
        # Find the node.
        n = next((x for x in self.osu_snapshot()["nodes"]
                  if f"{x['kind']}:{x['id']}" == node_key), None)
        if n is None:
            return {"status": "ERROR", "message": f"{node_key}: not connected"}
        # Must be managed and support reboot.
        if not n.get("eligible"):
            return {"status": "ERROR", "message": f"{n['label']}: not a managed node"}
        if "reboot" not in (n.get("features") or []):
            return {"status": "ERROR", "message": f"{n['label']}: needs an LM update "
                                                  "before it can be rebooted from here"}
        # Cluster nodes go through maintenance mode.
        if _is_cluster_node(n) or n.get("pve_cluster"):
            if n.get("pve_cluster"):
                # Decide on evidence read now, not on what the badge last showed.
                await self._osu_refresh_cluster_safety(only=_osu_cluster_group(n))
                verdict = self._osu_cluster_readiness(n, "drain")
                if verdict.get("state") != "ready":
                    return {"status": "ERROR", "message": f"{n['label']}: cluster reboot safety is not "
                                                          f"verified. {verdict.get('reason') or ''}".strip()}
            else:
                doubt = await self.osu_standalone_doubt(n)
                if doubt:
                    return {"status": "ERROR", "message": f"{n['label']}: reboot safety is not verified. {doubt}"}
            # Another run may have started during that read; two runs must never overlap.
            if (self._osu_state().get("run") or {}).get("status") == "running":
                return {"status": "ERROR", "message": "an update run is in progress — "
                                                      "reboot after it finishes"}
            return self._osu_start_cluster_reboot(
                {**n, "_approved_tenant": self._osu_node_tenant_id(n)}, actor)
        res = await self._osu_reboot(n, actor)
        if res.get("status") == "SUCCESS":
            self._osu_supersede_reboot_problem(node_key)
        return res

    async def osu_standalone_doubt(self, n: Dict[str, Any]) -> str:
        """Why a Proxmox host can't be treated as standalone right now, or "" when its agent
        just reported that it has no cluster. The stored classification can be a day old, and a
        host that joined a cluster since then has peers whose safety must be checked."""
        reply = await self._osu_maintenance(n, "status")
        clustered = reply.get("clustered") if isinstance(reply, dict) else None
        # An ERROR reply (say, a failed drain) still carries the membership the agent just read.
        if clustered is False:
            return ""
        if clustered is True:
            return "The host has joined a cluster; check for updates again to assess its peers."
        return "Its agent did not confirm that the host has no cluster; try again, or update the agent."

    def _osu_supersede_reboot_problem(self, node_key: str) -> None:
        """A reboot by hand went through: the last run's "not rebooted" / "reboot
        failed" / "reboot not confirmed" mark on that node is over, so the page stops
        flagging it. Only a non-cluster node comes here (a cluster node's button
        starts a new run), and only those states: "left in maintenance" is not
        undone by a reboot."""
        run = self._osu_state().get("run") or {}
        item = next((i for i in run.get("items", []) if i.get("key") == node_key), None)
        if item and item.get("reboot_state") in (_REBOOT_NOT_STARTED, _REBOOT_FAILED,
                                                 _REBOOT_UNCONFIRMED):
            item["auto_reboot"] = "scheduled by hand"
            item["reboot_state"] = _REBOOT_OK
            self._osu_save()

    def _osu_start_cluster_reboot(self, n: Dict[str, Any], actor: str) -> Dict[str, Any]:
        """Reboot button on a Proxmox cluster node: a one-node run so the panel
        shows progress and nothing else starts until the node is back."""
        # One-item run so the panel shows progress.
        key = f"{n['kind']}:{n['id']}"
        item = {"key": key, "label": n["label"], "status": "rebooting", "mode": "reboot",
                "packages": []}
        run = {"status": "running", "started_at": time.time(), "actor": actor,
               "total": 1, "done": 0, "current": "", "cancel_requested": False,
               "security_only": False, "reboot_after": [], "until": None, "items": [item]}
        # Install it as the current run.
        self._osu_state()["run"] = run
        self._osu_save()

        async def _go():
            """Do the cluster reboot, then finish the run."""
            item["auto_reboot"], _, item["reboot_state"] = await self._osu_cluster_reboot(n, run, actor)
            item["status"] = "failed" if item["auto_reboot"].startswith("failed") else "done"
            run.update(status="finished", current="", done=1, finished_at=time.time())
            self._osu_save()
        asyncio.create_task(_go())
        return {"status": "SUCCESS",
                "message": "entering maintenance mode — HA guests move off, then it reboots"}

    async def _osu_reboot(self, n: Dict[str, Any], actor: str) -> Dict[str, Any]:
        """Send the reboot command to one node (no checks — see callers). A failure
        carries ``state`` (see ``_REBOOT_OK``): the command was never sent, the spoke
        got no answer back (it may still have run), or the reboot did not happen. A remote
        request that raised (other than the exact pre-send "Spoke <target> is not connected"),
        or whose reply is not a clear ERROR, is "unconfirmed": the reboot may already be
        scheduled, so nothing may race it."""
        # Log the request.
        node_key = f"{n['kind']}:{n['id']}"
        logger.info("OS-UPDATE: REBOOT of %s approved by %s", n["label"], actor or "?")
        state = _REBOOT_FAILED
        raised = False
        # Hub: reboot locally.
        try:
            if n["kind"] == "hub":
                try:
                    from .os_update import reboot_node
                except ImportError:
                    from os_update import reboot_node  # type: ignore
                d = await asyncio.to_thread(reboot_node)
            # Agent: relay via its owning spoke.
            elif n["kind"] == "agent":
                d = _unwrap(await self.request_response(
                    n["spoke_id"], "AGENT_OS_REBOOT",
                    {"agent_id": n.get("agent_id") or n["id"]}, timeout=_REBOOT_TIMEOUT_S))
            # Spoke: ask it directly.
            else:
                d = _unwrap(await self.request_response(
                    n["id"], "OS_REBOOT", {}, timeout=_REBOOT_TIMEOUT_S))
        except Exception as exc:  # noqa: BLE001
            d = {"status": "ERROR", "message": str(exc)}
            raised = True
            # Hub: a ConnectionError means the local send failed. A remote request is proven unsent
            # only by the transport's own pre-send refusal for the target spoke, the exact text
            # "Spoke <target> is not connected": a mid-send error can quote that text inside its
            # reason, so any other exception may have sent the reboot.
            if n["kind"] == "hub":
                if isinstance(exc, ConnectionError):
                    state = _REBOOT_NOT_STARTED
            else:
                target = n.get("spoke_id") if n["kind"] == "agent" else n["id"]
                if _refused_before_send(exc, target):
                    state = _REBOOT_NOT_STARTED
        # Result and message.
        ok = isinstance(d, dict) and d.get("status") == "SUCCESS"
        msg = (d or {}).get("message", "") if isinstance(d, dict) else ""
        if not ok and isinstance(d, dict):
            refused = d.get("status") == "ERROR"
            if d.get("updating") and d.get("draining"):
                # The hub skipped the send because the spoke is updating: nothing went out.
                state, msg = _REBOOT_NOT_STARTED, _NOT_SENT_UPDATING
            elif n["kind"] != "hub" and state != _REBOOT_NOT_STARTED and (
                    raised or not refused or _maybe_delivered(msg)):
                # Sent or maybe sent, no answer, a raised request, or a reply that is not a clear
                # ERROR (missing or unknown status): the reboot may be scheduled.
                state = _REBOOT_UNCONFIRMED
        elif not ok and n["kind"] != "hub":
            # A remote reply that is not a dict (a payload.data that is a string or a list) is not
            # a clear ERROR, and the command was already sent: the reboot may be scheduled.
            # Classifying it as failed would clear maintenance mode under a pending reboot.
            state = _REBOOT_UNCONFIRMED
            msg = "the spoke sent an unexpected reply, so the reboot may be scheduled"
        logger.log(logging.INFO if ok else logging.ERROR, "OS-UPDATE: reboot %s → %s (%s)",
                   n["label"], "scheduled" if ok else "FAILED", msg)
        # Remember when a reboot was scheduled.
        if ok:
            cached = self._osu_state()["nodes"].get(node_key)
            if cached is not None:
                cached["reboot_scheduled_at"] = time.time()
                self._osu_save()
        return {"status": "SUCCESS" if ok else "ERROR", "state": _REBOOT_OK if ok else state,
                "message": msg or ("reboot scheduled" if ok else "reboot failed")}

    async def _osu_apply_one(self, n: Dict[str, Any]) -> Dict[str, Any]:
        """Send the apply command to one node: all upgrades, or just a package list."""
        # Package list, or None for everything.
        pkgs = n.get("apply_packages")
        # Hub: apply locally in a thread.
        if n["kind"] == "hub":
            try:
                from .os_update import apply_updates
            except ImportError:
                from os_update import apply_updates  # type: ignore
            return await asyncio.to_thread(apply_updates, pkgs)
        # Agent: relay via its owning spoke.
        if n["kind"] == "agent":
            cmd = "AGENT_OS_UPDATE_APPLY" if pkgs is None else "AGENT_OS_UPDATE_APPLY_PACKAGES"
            data: Dict[str, Any] = {"agent_id": n.get("agent_id") or n["id"]}
            if pkgs is not None:
                data["packages"] = pkgs
            return _unwrap(await self.request_response(
                n["spoke_id"], cmd, data, timeout=_APPLY_TIMEOUT_S))
        # Spoke: ask it directly.
        cmd = "OS_UPDATE_APPLY" if pkgs is None else "OS_UPDATE_APPLY_PACKAGES"
        return _unwrap(await self.request_response(
            n["id"], cmd, {} if pkgs is None else {"packages": pkgs},
            timeout=_APPLY_TIMEOUT_S))

    async def _osu_run(self, targets: List[Dict[str, Any]]) -> None:
        """Apply updates node by node (hub last), then reboot and refresh."""
        # Current run.
        st = self._osu_state()
        run = st["run"]
        # One node at a time.
        for n in targets:
            # Matching run item.
            key = f"{n['kind']}:{n['id']}"
            item = next((i for i in run["items"] if i["key"] == key), None)
            # Cancelled: skip the rest.
            if run.get("cancel_requested"):
                if item:
                    item["status"] = "skipped"
                continue
            # Window ended: skip the rest.
            if run.get("until") and time.time() > run["until"]:
                if item:
                    item.update(status="skipped", message="maintenance window ended")
                continue
            # Before patching the hub, reboot the nodes already done.
            if n["kind"] == "hub":
                await self._osu_auto_reboot(run)
            cluster_host = bool(n.get("pve_cluster")) and n["kind"] == "agent" and not _is_cs_node(n)
            if cluster_host and not _is_clustered_pve(n):
                if item:
                    item.update(status="failed", message="Proxmox agent needs an update before patching",
                                cause="maintenance capability missing")
                run["done"] += 1
                run["cancel_requested"] = True
                self._osu_save()
                continue
            if cluster_host and item is None:
                logger.error("OS-UPDATE: %s has no run item; not patching", n["label"])
                run["cancel_requested"] = True
                self._osu_save()
                continue
            # Cluster hosts snapshot only after the lock preflight succeeds.
            if not cluster_host and not await self._osu_prepatch_snapshot(n, run, item):
                run["done"] += 1
                self._osu_save()
                logger.error("OS-UPDATE: %s → not patched (%s)", n["label"],
                             (item or {}).get("cause") or "pre-patch snapshot failed")
                continue
            if _is_clustered_pve(n) and item is not None:
                actor = (_AUTOREBOOT_ACTOR if run.get("actor") == _AUTOPATCH_ACTOR
                         else run.get("actor") or _AUTOREBOOT_ACTOR)
                item["status"] = "rebooting"
                item["auto_reboot"], stop, item["reboot_state"] = \
                    await self._osu_cluster_reboot(n, run, actor, apply_item=item)
                # Status records the patch result; reboot_state independently drives the UI's attention badge.
                item["status"] = "done" if item.get("apply_succeeded") else "failed"
                if not item.get("apply_succeeded") and not item.get("message"):
                    item["message"] = item["cause"] = item["auto_reboot"]
                item.pop("apply_succeeded", None)
                if item["auto_reboot"].startswith("rebooted"):
                    item["reboot_required"] = False
                run["done"] += 1
                if stop:
                    run["cancel_requested"] = True
                self._osu_save()
                continue
            # Mark it applying.
            run["current"] = n["label"]
            if item:
                item["status"] = "applying"
            self._osu_save()
            # Apply; an error must not stop the rest.
            try:
                d = await self._osu_apply_one(n)
            except Exception as exc:  # noqa: BLE001 — one failure must not abort the roll
                d = {"status": "ERROR", "message": str(exc)}
            # Record the result.
            ok = isinstance(d, dict) and d.get("status") == "SUCCESS"
            if item:
                item.update({
                    "status": "done" if ok else "failed",
                    "applied": (d or {}).get("applied"),
                    "remaining": (d or {}).get("remaining"),
                    "skipped_packages": (d or {}).get("skipped") or [],
                    "reboot_required": bool((d or {}).get("reboot_required")),
                    "message": (d or {}).get("message", ""),
                    "cause": "" if ok else self._osu_failure_cause(n, (d or {}).get("message", "")),
                })
            # Count it and log.
            run["done"] += 1
            self._osu_save()
            # A node that patched fine is routine (INFO); a failed apply is a
            # real failure (ERROR) so AB's log sentinel opens on it, and a
            # healthy node never feeds the repeated-warning backstop.
            logger.log(logging.INFO if ok else logging.ERROR, "OS-UPDATE: %s → %s (%s)",
                       n["label"], "ok" if ok else "FAILED", (d or {}).get("message", "") or "")
        # Finish the run and do the final reboots.
        run["status"] = "cancelled" if run.get("cancel_requested") else "finished"
        run["current"] = ""
        run["finished_at"] = time.time()
        self._osu_save()
        await self._osu_auto_reboot(run)
        # Refresh so the panel reflects reality (and any new reboot_required)
        # without the operator having to hit Check again.
        try:
            await self.osu_check_fleet(refresh=False)
        except Exception as exc:  # noqa: BLE001 — the run is over; a failed refresh must still be seen
            logger.error("OS-UPDATE: refresh after the run failed: %s", exc, exc_info=True)


    def _osu_failure_cause(self, n: Dict[str, Any], message: str) -> str:
        """Why a node's apply failed, worded so nodes failing for the same
        reason share it: the UI groups failed nodes by this text. A node whose
        spoke is offline names the spoke; anything else is the error itself."""
        # Owning spoke and live connections.
        sid = n.get("spoke_id") or ""
        conns = getattr(self, "active_connections", {}) or {}
        pk = getattr(self, "_primary_key", lambda k: k)
        # Spoke offline: name it, so nodes failing for the same reason group together.
        if sid and pk(sid) not in conns and sid not in conns:
            md = (self.state.system_state.get("module_metadata", {}) or {}).get(sid, {}) or {}
            return f"spoke {md.get('display_name') or md.get('name') or sid} is offline"
        return message or "update failed"

    async def _osu_maintenance(self, n: Dict[str, Any], action: str) -> Dict[str, Any]:
        """HA maintenance mode on a Proxmox host agent: enable/disable/status."""
        wire_action = (f"enable-preflight:{n['_preflight_id']}"
                       if action == "enable" and n.get("_preflight_id") else action)
        payload = {"agent_id": n.get("agent_id") or n["id"], "action": wire_action}
        if (n.get("pve_cluster") and n.get("_preflight_id")
                and wire_action == f"enable-preflight:{n['_preflight_id']}"):
            payload["_maintenance_guarded"] = True
        try:
            return _unwrap(await self.request_response(
                n["spoke_id"], "AGENT_OS_MAINTENANCE",
                payload,
                timeout=_REBOOT_TIMEOUT_S))
        except Exception as exc:  # noqa: BLE001
            d = {"status": "ERROR", "message": str(exc)}
            if action == "enable" or action.startswith("enable-preflight:"):
                # Only the exact ConnectionError type counts: a subclass (ConnectionResetError,
                # BrokenPipeError) with the same text is not the transport's pre-send refusal.
                if type(exc) is ConnectionError and _refused_before_send(exc, n["spoke_id"]):
                    # The transport refused before sending, so nothing reached the agent. The
                    # message is normalized so no word in a target's identifier (say "timeout")
                    # reads as a possible delivery.
                    # The explicit False is the proof the enable never went out; only this exact type
                    # and text earns it, never a value inferred from the message.
                    d = {"status": "ERROR", "message": "the spoke is not connected, so nothing was sent",
                         "maintenance_maybe_enabled": False}
                else:
                    # A request that raised is not proof that the enable was never sent or never ran
                    # on the agent, so the enable is marked uncertain like a timeout.
                    d["maintenance_maybe_enabled"] = True
            return d

    def _osu_cluster_peers(self, n: Dict[str, Any]) -> "tuple[List[Dict[str, Any]], Callable[[], None]]":
        """Resolve the complete same-tenant peer set and a scope recheck."""
        from access import raw_tenant_id, same_tenant, spoke_owner_tenant, tenant_is_shared

        info = n.get("pve_cluster") or {}
        cluster, node, count = info.get("name"), info.get("node"), info.get("nodes")
        peers = [{**p, "pve_cluster": dict(p.get("pve_cluster") or {})}
                 for p in self.osu_snapshot()["nodes"]
                 if p.get("kind") == "agent" and p.get("spoke_id") == n.get("spoke_id")
                 and (p.get("pve_cluster") or {}).get("name") == cluster]
        names = [(p.get("pve_cluster") or {}).get("node") for p in peers]
        routes = {p["id"]: (p.get("spoke_id"), p.get("agent_id") or p["id"]) for p in peers}
        if (not cluster or not node or type(count) is not int or count < 1
                or len(peers) != count or len(set(names)) != count or node not in names
                or len(routes) != count or routes.get(n["id"]) !=
                (n.get("spoke_id"), n.get("agent_id") or n["id"])
                or (next((p for p in peers if p["id"] == n["id"]), {}).get("pve_cluster")
                    or {}).get("node") != node
                or any(not isinstance(name, str) or not name for name in names)
                or any(_MAINT_PREFLIGHT_FEATURE not in (p.get("features") or []) for p in peers)
                or any(_MAINT_SAFETY_FEATURE not in (p.get("features") or []) for p in peers)):
            raise RuntimeError("every cluster node needs a connected, updated Proxmox agent")
        sid = n.get("spoke_id")
        binding = raw_tenant_id(self.state.get_spoke_tenant(sid))
        shared = tenant_is_shared(binding)

        def pinned_tenant(peer: Dict[str, Any]) -> str:
            """Use only the explicit agent pin, never a shared spoke's inherited scope."""
            apk = getattr(self, "_agent_primary_key", lambda key: key)
            cfg = self.state.system_state.get("agent_config", {}) or {}
            agent = cfg.get(apk(peer["id"])) or cfg.get(peer["id"]) or {}
            cs = agent.get("client_simulation") or {}
            return raw_tenant_id(cs.get("tenant_id")) if cs.get("tenant_pinned") is True else ""

        owner = pinned_tenant(n) if shared else spoke_owner_tenant(self, sid)

        def check_scope() -> None:
            """Recheck the original tenant, spoke and routes before each guarded operation."""
            current = raw_tenant_id(self.state.get_spoke_tenant(sid))
            live = [t for t in self._osu_targets() if t.get("kind") == "agent" and t.get("id") in routes]
            live_routes = {t["id"]: (t.get("spoke_id"), t.get("agent_id") or t["id"]) for t in live}
            if (not binding or not current or not same_tenant(binding, current)
                    or not owner or tenant_is_shared(owner) or len(live) != len(routes)
                    or not n.get("_approved_tenant") or not same_tenant(n["_approved_tenant"], owner)
                    or live_routes != routes
                    or (shared and any(t.get("spoke_module_type", "").lower() != "hypervisor" for t in live))
                    or (not shared and not same_tenant(spoke_owner_tenant(self, sid), owner))
                    or any(not same_tenant(pinned_tenant(peer) if shared
                                           else self._osu_node_tenant_id(peer), owner) for peer in peers)):
                raise RuntimeError("cluster lock preflight requires a same-tenant spoke and agents "
                                   "(shared hypervisor spokes require explicit matching tenant pins)")

        check_scope()
        return peers, check_scope

    def _osu_safety_state(self) -> Dict[str, Dict[Any, Any]]:
        """Readiness bookkeeping per cluster group, created on first use: ``lock`` (one read at a
        time), ``tried`` (when it was last read) and ``changes`` (how often it was invalidated)."""
        if not hasattr(self, "_osu_safety_groups"):
            self._osu_safety_groups = {"lock": {}, "tried": {}, "changes": {}}
            self._osu_safety_cache = {}
        return self._osu_safety_groups

    def _osu_safety_store(self, group: "tuple[str, str]", entries: Dict[Any, Any]) -> None:
        """Replace one cluster's evidence in one step, so the badge keeps the last verified state
        while a read runs. Empty ``entries`` drop it to unknown."""
        self._osu_safety_cache = {
            **{route: entry for route, entry in self._osu_safety_cache.items() if entry["group"] != group},
            **entries}

    def osu_cluster_safety_changed(self, spoke_id: Any, cluster: Any) -> None:
        """Drop a cluster's evidence because LM is changing one of its nodes. It reads unknown
        until the next tick, and a read already in flight is thrown away."""
        groups, group = self._osu_safety_state(), (str(spoke_id or ""), str(cluster or ""))
        groups["changes"][group] = groups["changes"].get(group, 0) + 1
        groups["tried"].pop(group, None)
        self._osu_safety_store(group, {})

    async def _osu_cluster_safety_tick(self) -> None:
        """Re-read the clusters whose evidence is due and forget clusters that are gone."""
        groups = self._osu_safety_state()
        present = {group for group in map(_osu_cluster_group, self.osu_snapshot()["nodes"]) if group}
        for group in {entry["group"] for entry in self._osu_safety_cache.values()} - present:
            self._osu_safety_store(group, {})
        for group in set(groups["tried"]) - present:
            groups["tried"].pop(group)
        finished = (self._osu_state().get("run") or {}).get("finished_at") or 0
        for group in sorted(present):
            entries = [e for e in self._osu_safety_cache.values() if e["group"] == group]
            active = any(e["drain"]["state"] == "not_ready" for e in entries)
            tried = groups["tried"].get(group)
            if (tried is None or any(e["checked_at"] <= finished for e in entries)
                    or time.monotonic() - tried >= (_PVE_SAFETY_ACTIVE_S if active else _PVE_SAFETY_INTERVAL_S)):
                await self._osu_refresh_cluster_safety(only=group)

    async def _osu_refresh_cluster_safety(self, only: "Optional[tuple[str, str]]" = None) -> None:
        """Read the safety evidence of every cluster (or just ``only``) from its agents. Read-only:
        it never starts maintenance or changes guests."""
        groups = self._osu_safety_state()
        leaders: Dict[Any, Dict[str, Any]] = {}
        for node in self.osu_snapshot()["nodes"]:
            group = _osu_cluster_group(node)
            if group and only in (None, group):
                leaders.setdefault(group, node)
        for group, leader in leaders.items():
            async with groups["lock"].setdefault(group, asyncio.Lock()):
                groups["tried"][group] = time.monotonic()
                before = groups["changes"].get(group, 0)
                entries = await self._osu_read_cluster_safety(group, leader)
                # A change made through LM during the read makes the samples worthless.
                if groups["changes"].get(group, 0) == before:
                    self._osu_safety_store(group, entries)

    async def _osu_read_cluster_safety(self, group: "tuple[str, str]",
                                       leader: Dict[str, Any]) -> Dict[Any, Any]:
        """Sample every member of one cluster and return its cache entries, or {} when the
        members, their owners or the tenant can't be verified before and after the read."""
        gate = asyncio.Semaphore(8)
        approved = {**leader, "_approved_tenant": self._osu_node_tenant_id(leader)}
        try:
            peers, check_scope = self._osu_cluster_peers(approved)
        except RuntimeError as exc:
            logger.warning("OS-UPDATE: cluster safety evidence unavailable: %s", exc)
            return {}
        owners = {(peer["spoke_id"], peer.get("agent_id") or peer["id"]) for peer in peers}
        if len(owners) != len(peers):
            logger.warning("OS-UPDATE: cluster safety evidence has ambiguous agent ownership")
            return {}
        start_wall, start_mono = time.time(), time.monotonic()

        async def probe(peer: Dict[str, Any], command: str) -> Any:
            """Read one peer and recheck tenant ownership after the reply."""
            try:
                async with gate:
                    check_scope()
                    started = time.monotonic()
                    response = await self.request_response(
                        peer["spoke_id"], "SPOKE_RELAY",
                        {"target_agent_id": peer.get("agent_id") or peer["id"],
                         "command": command, "data": {}},
                        timeout=_PVE_SAFETY_TIMEOUT_S)
                    check_scope()
                    if time.monotonic() - started >= _PVE_SAFETY_TIMEOUT_S:
                        return None
                    return _unwrap(response)
            except Exception as exc:  # noqa: BLE001 - a failed peer is unknown, never ready
                logger.warning("OS-UPDATE: cluster safety evidence failed (%s)", type(exc).__name__)
                return None

        commands = ("PXMX_SAFETY_EVIDENCE", "PXMX_EVAC_OBSERVATION")
        replies = await asyncio.gather(*(probe(peer, command) for peer in peers for command in commands))
        # The members, their routes and the tenant must be the same as before the read.
        try:
            check_scope()
            current, _ = self._osu_cluster_peers(approved)
            expected_routes = {(_osu_route(peer), peer["pve_cluster"]["node"]) for peer in peers}
            if {(_osu_route(peer), peer["pve_cluster"]["node"]) for peer in current} != expected_routes:
                raise RuntimeError("cluster membership changed during the safety check")
        except RuntimeError as exc:
            logger.warning("OS-UPDATE: discarded cluster safety evidence: %s", exc)
            return {}
        if time.monotonic() - start_mono >= _PVE_SAFETY_TTL_S:
            return {}
        samples, observations, outdated = {}, {}, []
        received_wall = start_wall + time.monotonic() - start_mono
        for index, peer in enumerate(peers):
            node = peer["pve_cluster"]["node"]
            # An answer that was not sampled for this request proves nothing about now.
            pair = [None if pxmx_sample_out_of_date(reply, start_wall, received_wall) else reply
                    for reply in replies[index * 2:index * 2 + 2]]
            if pair != replies[index * 2:index * 2 + 2]:
                outdated.append(node.upper())
            samples[node] = pair[0]
            try:
                observations[node] = validate_pxmx_evac_observation(pair[1], node)
            except ValueError:
                observations[node] = None
        members, moving = sorted(samples), assess_pxmx_evac_observations(observations)

        def assess(node: str, mode: str) -> Dict[str, Any]:
            """Combine the safety rules with the guest movement seen on every member."""
            verdict = assess_pxmx_safety(samples, members, node, mode)
            if verdict["state"] == "not_ready":
                return verdict
            if moving:
                return moving
            if outdated:
                return {"state": "unknown", "reason": f"The safety check from {', '.join(outdated)} is out of "
                                                      "date; compare its clock with the hub's."}
            if verdict["state"] == "ready" and None in observations.values():
                return {"state": "unknown", "reason": "Guest movement could not be checked on every node."}
            return verdict

        entries = {}
        for peer in peers:
            node = peer["pve_cluster"]["node"]
            entries[_osu_route(peer)] = {
                "group": group, "cluster": peer["pve_cluster"].copy(), "check_scope": check_scope,
                "expires_mono": start_mono + _PVE_SAFETY_TTL_S,
                "checked_at": start_wall, "expires_at": start_wall + _PVE_SAFETY_TTL_S,
                "drain": assess(node, "drain"), "reboot": assess(node, "reboot"),
                "observation": observations[node],
            }
        return entries

    def _osu_cluster_readiness(self, n: Dict[str, Any], mode: str) -> Dict[str, Any]:
        """Return a fresh scoped assessment, or unknown if it cannot be trusted."""
        unknown = {"state": "unknown", "reason": "Cluster safety evidence is unavailable."}
        run = self._osu_state().get("run") or {}
        if run.get("status") == "running":
            return {"state": "not_ready", "reason": "An OS update run is in progress."}
        entry = (getattr(self, "_osu_safety_cache", {}) or {}).get(_osu_route(n))
        if not entry or entry["cluster"] != n.get("pve_cluster"):
            return unknown
        try:
            entry["check_scope"]()
        except RuntimeError:
            return unknown
        # Evidence from before the last run ended can't show what that run did to the cluster.
        if time.monotonic() >= entry["expires_mono"] or entry["checked_at"] <= (run.get("finished_at") or 0):
            return {**unknown, "checked_at": entry["checked_at"], "expires_at": entry["expires_at"]}
        return {**entry[mode], "checked_at": entry["checked_at"], "expires_at": entry["expires_at"]}

    def _osu_cluster_observation(self, n: Dict[str, Any]) -> Dict[str, Any]:
        """Return a scoped, fresh redacted observation without inferring progress."""
        unknown = {"state": "unknown"}
        # Only evidence read for this same cluster and scope counts, and only until it expires.
        entry = (getattr(self, "_osu_safety_cache", {}) or {}).get(_osu_route(n))
        if not entry or entry["cluster"] != n.get("pve_cluster"):
            return unknown
        try:
            entry["check_scope"]()
        except RuntimeError:
            return unknown
        if time.monotonic() >= entry["expires_mono"] or entry.get("observation") is None:
            return unknown
        # Leave out guest kinds, counts and times: other tenants' guests may be on the host.
        detail = entry["observation"]["drain_failure_detail"]
        safe_detail = {"state": detail["state"]}
        if detail["state"] == "failed":
            safe_detail.update(code=detail["code"], provenance="historical")
        return {"state": "observed", "progress": "unknown", "terminal": "unknown",
                "drain_failure_detail": safe_detail, "checked_at": entry["checked_at"],
                "expires_at": entry["expires_at"]}

    async def _osu_preflight_cluster(self, n: Dict[str, Any], run: Dict[str, Any]
                                     ) -> "tuple[str, Callable[[], None]]":
        """Wait for cluster locks on their owning agents before entering maintenance."""
        peers, check_scope = self._osu_cluster_peers(n)
        cluster = (n.get("pve_cluster") or {}).get("name")
        names = [(p.get("pve_cluster") or {}).get("node") for p in peers]
        expected = sorted(names)
        request_id = uuid.uuid4().hex
        completed = False
        gate = asyncio.Semaphore(8)

        async def command_peers(targets: List[Dict[str, Any]], action: str) -> List[Dict[str, Any]]:
            """Bound concurrent requests and settle them before cancelling a failed preflight."""
            async def command(peer: Dict[str, Any]) -> Dict[str, Any]:
                """Recheck scope after queueing and again after the reply."""
                async with gate:
                    check_scope()
                    reply = await self._osu_maintenance(peer, action)
                    check_scope()
                    return reply

            replies = await asyncio.gather(*(command(peer) for peer in targets), return_exceptions=True)
            for reply in replies:
                if isinstance(reply, BaseException):
                    raise reply
            return replies

        def validate(replies: List[Dict[str, Any]]) -> bool:
            """Refuse a failed, stale, cross-cluster or malformed response."""
            for peer, reply in zip(peers, replies):
                if (not isinstance(reply, dict) or reply.get("status") != "SUCCESS"
                        or reply.get("maintenance_safety_v2") is not True
                        or reply.get("preflight") not in ("running", "ready", "unlock-required")
                        or reply.get("cluster") != cluster
                        or reply.get("node") != (peer.get("pve_cluster") or {}).get("node")
                        or reply.get("nodes") != expected):
                    raise RuntimeError(f"maintenance preflight failed on {peer.get('label')}: "
                                       f"{reply.get('message', 'invalid response') if isinstance(reply, dict) else 'no response'}")
            return all(reply["preflight"] == "ready" for reply in replies)

        try:
            run["current"] = f"{n['label']} — waiting for VM locks and backup tasks"
            self._osu_save()
            deadline = time.monotonic() + _MAINT_PREFLIGHT_TIMEOUT_S
            replies = await command_peers(peers, f"preflight-start:{request_id}")
            ready = validate(replies)
            while not ready:
                if run.get("cancel_requested") or (run.get("until") and time.time() > run["until"]):
                    raise RuntimeError("maintenance preflight cancelled or window ended")
                if time.monotonic() >= deadline:
                    raise RuntimeError("maintenance preflight timed out")
                pending = [peer for peer, reply in zip(peers, replies)
                           if reply["preflight"] == "unlock-required"]
                if pending:
                    grants = await command_peers(pending, f"preflight-unlock:{request_id}")
                    if any(not isinstance(grant, dict) or grant.get("status") != "SUCCESS"
                           for grant in grants):
                        raise RuntimeError("maintenance unlock authorization failed")
                await asyncio.sleep(_MAINT_POLL_S)
                replies = await command_peers(peers, f"preflight-status:{request_id}")
                ready = validate(replies)
            if run.get("cancel_requested") or (run.get("until") and time.time() > run["until"]):
                raise RuntimeError("maintenance preflight cancelled or window ended")
            completed = True
            return request_id, check_scope
        finally:
            if not completed:
                try:
                    replies = await command_peers(peers, f"preflight-cancel:{request_id}")
                    for peer, reply in zip(peers, replies):
                        if not isinstance(reply, dict) or reply.get("status") != "SUCCESS":
                            logger.warning("OS-UPDATE: %s preflight cancellation unconfirmed: %s",
                                           peer.get("label"), reply)
                except Exception as exc:  # noqa: BLE001 - preserve the original failure
                    logger.warning("OS-UPDATE: preflight cancellation unconfirmed: %s", exc)

    async def _osu_leave_maintenance(self, n: Dict[str, Any]) -> "tuple[bool, str]":
        """Turn maintenance mode off and return ``(cleared, text)``. The disable can fail too,
        which leaves the node drained and must not be reported as cleared. Only a legacy standalone
        Proxmox target (no ``pve_cluster`` and no maintenance-safety-v1/v2 feature) may omit ``busy``
        from its clear reply; every other target, and every present ``busy`` value, must be strictly
        False. Every path that hands a node back uses this one policy."""
        # Why: old standalone agents never sent busy; clustered and safety-capable ones must prove it.
        legacy_standalone = (not n.get("pve_cluster")
                             and not any(f in (n.get("features") or [])
                                         for f in ("maintenance-safety-v1", _MAINT_SAFETY_FEATURE)))
        r = await self._osu_maintenance(n, "disable")
        return _maint_disable_outcome(r, allow_missing_busy=legacy_standalone,
                                      require_safety_v2=bool(n.get("pve_cluster")))

    async def _osu_cluster_reboot(self, n: Dict[str, Any], run: Dict[str, Any],
                                  actor: str = _AUTOREBOOT_ACTOR, *,
                                  apply_item: Optional[Dict[str, Any]] = None
                                  ) -> "tuple[str, bool, str]":
        """``_osu_cluster_reboot_steps`` that never raises: an unexpected error must
        not escape and leave the run "running" forever. It can strike while an enable,
        drain or reboot is still running on the agent, so the node is never handed back
        (a disable could race it), even when the error came before dispatch. It stays
        drained, the run stops, and the operator reconciles it. ``reached["reboot"]``
        only says in the text whether the reboot command had been sent."""
        reached = {"reboot": False}
        try:
            return await self._osu_cluster_reboot_steps(n, run, actor, reached, apply_item=apply_item)
        except Exception as exc:  # noqa: BLE001
            logger.exception("OS-UPDATE: %s cluster reboot failed unexpectedly", n["label"])
            if apply_item is not None and "apply_succeeded" not in apply_item:
                apply_item.update(message=str(exc), cause=str(exc), apply_succeeded=False)
            if apply_item is not None and not reached.get("maintenance"):
                return (f"failed: preflight or snapshot: {exc} — not patched, rest of the run stopped",
                        True, _REBOOT_NOT_STARTED)
            sent = "reboot command sent" if reached["reboot"] else "reboot command not yet sent"
            return (f"failed: unexpected error: {exc} — {sent}, not handed back, maintenance "
                    "mode may still be on, operator reconciliation required, rest of the run "
                    "stopped"), True, _REBOOT_DRAINED

    async def _osu_cluster_reboot_steps(self, n: Dict[str, Any], run: Dict[str, Any],
                                        actor: str, reached: Dict[str, bool], *,
                                        apply_item: Optional[Dict[str, Any]] = None
                                        ) -> "tuple[str, bool, str]":
        """Maintenance mode -> wait for HA guests to leave -> reboot -> wait
        until the node is back without a pending reboot -> maintenance off.
        Sets ``reached["reboot"]`` just before the reboot command is sent.
        Returns ``(result text for the run item, stop the rest of the run,
        reboot state)``; the states are listed at ``_REBOOT_OK``."""
        # Show progress and log.
        key, label = f"{n['kind']}:{n['id']}", n["label"]
        # A clustered node must prove its maintenance state with the safety-v2 fields (see
        # _maint_state_ok); a standalone host keeps the legacy checks.
        clustered = bool(n.get("pve_cluster"))
        # Only a cluster node (pve_cluster set) is preflighted: its peers can hold locks. A standalone
        # Proxmox host has no peers, so its Reboot button keeps the legacy maintenance route, with no
        # preflight and no "_preflight_id".
        preflight_id = ""
        check_scope = None
        if n.get("pve_cluster"):
            # Every clustered reboot, the Reboot button included, first proves through the preflight that
            # every peer is clear (no active or aborted drain left by an earlier run). A refused preflight
            # sends no enable, so the node is not drained and nothing is handed back.
            try:
                preflight_id, check_scope = await self._osu_preflight_cluster(n, run)
                check_scope()
            except Exception as exc:  # noqa: BLE001 — refused before any maintenance request was sent
                logger.error("OS-UPDATE: %s preflight refused, not rebooted: %s", label, exc)
                if apply_item is not None:
                    apply_item.update(message=str(exc), cause=str(exc), apply_succeeded=False)
                return (f"failed: preflight: {exc} — maintenance mode not entered, not rebooted, rest of "
                        "the run stopped"), True, _REBOOT_NOT_STARTED
        if preflight_id:
            n = {**n, "_preflight_id": preflight_id}
        if preflight_id and apply_item is not None:
            preflight_completed = time.monotonic()
            # Stop the roll too: the next clustered node must not be patched past a failed snapshot.
            if not await self._osu_prepatch_snapshot(n, run, apply_item):
                return "failed: pre-patch snapshot failed", True, _REBOOT_NOT_STARTED
            if run.get("cancel_requested") or (run.get("until") and time.time() > run["until"]):
                return "failed: update cancelled before maintenance", True, _REBOOT_NOT_STARTED
        if check_scope:
            try:
                check_scope()
            except Exception as exc:  # noqa: BLE001 — no maintenance has been sent
                if apply_item is not None:
                    apply_item.update(message=str(exc), cause=str(exc), apply_succeeded=False)
                return (f"failed: preflight: {exc} — maintenance mode not entered, not rebooted, rest of "
                        "the run stopped"), True, _REBOOT_NOT_STARTED
        if preflight_id and apply_item is not None:
            if time.monotonic() - preflight_completed > 45:
                status = await self._osu_maintenance(n, f"preflight-status:{preflight_id}")
                if status.get("status") != "SUCCESS" or status.get("preflight") != "ready":
                    raise RuntimeError("maintenance preflight is no longer ready")
                check_scope()
        run["current"] = f"{label} — entering maintenance mode"
        self._osu_save()
        logger.info("OS-UPDATE: %s (Proxmox %s) → maintenance mode before reboot by %s",
                    label, (n.get("pve_cluster") or {}).get("name") or "standalone", actor)
        # Turn on maintenance mode. An enable whose outcome is unknown (timed out, broke
        # mid-send, or marked maintenance_maybe_enabled) may still be running on the agent, so
        # the node is NOT handed back and NOT rebooted: a disable could race it. Until the
        # outcome is reconciled durably, fail closed and stop the run. Only the hub's own skip
        # (updating AND draining, nothing sent) and a definitive refusal are safe to report
        # as not started.
        if apply_item is not None:
            reached["maintenance"] = True
        # PXMX rechecks cluster-wide locks and tasks when enabling preflight maintenance.
        r = await self._osu_maintenance(n, "enable")
        if r.get("status") != "SUCCESS":
            msg = r.get("message", "")
            # Only an explicit False proves the enable never went out. Any other flag value, or none,
            # leaves the outcome unknown, even when the text carries no timeout wording.
            if r.get("maintenance_maybe_enabled") is not False:
                logger.error("OS-UPDATE: %s maintenance enable outcome unknown (%s), not rebooted, "
                             "not handed back; operator reconciliation required", label, msg)
                return (f"failed: maintenance mode: {msg} — enable outcome unknown, the node may "
                        "be in maintenance mode, not rebooted and not handed back; operator "
                        "reconciliation required, rest of the run stopped"), True, _REBOOT_DRAINED
            if r.get("updating") and r.get("draining"):
                # The hub skipped the send because the spoke is updating: nothing went out. Only
                # the proven (exact False) refusal is read as a skip; see main.py.
                msg = _NOT_SENT_UPDATING
                logger.error("OS-UPDATE: %s could not enter maintenance mode, not rebooted: %s",
                             label, msg)
                return f"failed: maintenance mode: {msg}", False, _REBOOT_NOT_STARTED
            logger.error("OS-UPDATE: %s could not enter maintenance mode, not rebooted: %s",
                         label, msg)
            return f"failed: maintenance mode: {msg}", False, _REBOOT_NOT_STARTED
        # A SUCCESS without trustworthy guest state is not proof that the drain finished: guests may
        # already be migrating or stopping. Never disable or reboot on it; stop and reconcile.
        if not _maint_state_ok(r, require_safety_v2=clustered) or (
                apply_item is not None and not isinstance(r.get("maintenance"), bool)):
            logger.error("OS-UPDATE: %s maintenance mode reply is malformed, not rebooted, not "
                         "handed back; operator reconciliation required", label)
            return ("failed: maintenance mode: malformed reply — not rebooted, not handed back; "
                    "enable outcome unknown, operator reconciliation required, rest of the run "
                    "stopped"), True, _REBOOT_DRAINED
        # Wait for HA guests to move off, with a time limit.
        deadline = time.time() + _MAINT_MIGRATE_TIMEOUT_S
        guests = r["ha_guests"] + r["local_guests"]
        # A clustered node also waits while maintenance is not yet True or a mutation is still busy:
        # a False maintenance or True busy is pending, never a reason to reboot.
        while (guests or r["draining"] or ((apply_item is not None or clustered)
                                           and r.get("maintenance") is not True)
               or (clustered and r.get("busy") is not False)):
            if time.time() > deadline:
                # A migration may still be in flight: a disable could race it, so the node
                # stays in maintenance mode and the run stops.
                logger.error("OS-UPDATE: %s guests did not move off in time (%s), not rebooted, "
                             "not handed back; operator reconciliation required", label,
                             ", ".join(guests))
                return (f"failed: guests did not move off in time ({', '.join(guests)}) — "
                        "not rebooted, not handed back; operator reconciliation required, "
                        "rest of the run stopped"), True, _REBOOT_DRAINED
            run["current"] = f"{label} — waiting for evacuation ({len(guests)} guest(s) remaining; movement unverified)"
            await asyncio.sleep(_MAINT_POLL_S)
            r = await self._osu_maintenance(n, "status")
            if not _maint_state_ok(r, require_safety_v2=clustered) or (
                    apply_item is not None and not isinstance(r.get("maintenance"), bool)):
                # ERROR, or a SUCCESS without trustworthy guest state: stop waiting. Never reboot
                # on it, and never hand the node back: the reply may hide a migration still running.
                cause = ("malformed reply" if r.get("status") == "SUCCESS"
                         else r.get("message") or "status error")
                # A timed-out status call can hide a server task still running (a qm client
                # gone while its task goes on), so a disable could race it: stop and reconcile.
                logger.error("OS-UPDATE: %s maintenance status failed (%s), not rebooted, not "
                             "handed back; operator reconciliation required", label, cause)
                return (f"failed: maintenance status: {cause} — not rebooted, not handed back; "
                        "operator reconciliation required, rest of the run stopped"), True, \
                    _REBOOT_DRAINED
            guests = r["ha_guests"] + r["local_guests"]
        if apply_item is not None:
            if run.get("cancel_requested") or (run.get("until") and time.time() > run["until"]):
                cleared, message = await self._osu_leave_maintenance(n)
                apply_item.update(message="update cancelled before patching", cause=message)
                return f"failed: update cancelled — {message}", not cleared, \
                    _REBOOT_NOT_STARTED if cleared else _REBOOT_DRAINED
            run["current"] = f"{label} — applying updates"
            apply_item["status"] = "applying"
            self._osu_save()
            try:
                result = await self._osu_apply_one(n)
            except Exception as exc:  # noqa: BLE001 — outcome may be unknown
                result = {"status": "ERROR", "message": str(exc)}
            if not isinstance(result, dict):
                result = {"status": "ERROR", "message": "invalid update reply"}
            ok = result.get("status") == "SUCCESS"
            apply_item.update(apply_succeeded=ok, applied=result.get("applied"),
                              remaining=result.get("remaining"),
                              skipped_packages=result.get("skipped") or [],
                              reboot_required=bool(result.get("reboot_required")),
                              message=result.get("message", ""),
                              cause="" if ok else self._osu_failure_cause(n, result.get("message", "")))
            if not ok:
                return ("failed: patch outcome not confirmed — left in maintenance mode, "
                        "rest of the run stopped"), True, _REBOOT_DRAINED
            if type(result.get("reboot_required")) is not bool:
                return ("failed: reboot requirement unknown — left in maintenance mode, "
                        "rest of the run stopped"), True, _REBOOT_DRAINED
            if run.get("cancel_requested"):
                return ("failed: update cancelled after patching — left in maintenance mode, "
                        "rest of the run stopped"), True, _REBOOT_DRAINED
            if not result["reboot_required"] or key not in (run.get("reboot_after") or []):
                cleared, message = await self._osu_leave_maintenance(n)
                result_text = "not needed" if not result["reboot_required"] else "not rebooted: not requested"
                # Maintenance off without a reboot is not a reboot success: say so in the state.
                state = _REBOOT_MAINT_CLEARED if not result["reboot_required"] else _REBOOT_NOT_STARTED
                return (result_text if cleared else f"failed: {message}"), not cleared, \
                    state if cleared else _REBOOT_DRAINED
            apply_item["status"] = "rebooting"
            self._osu_save()
        # A node that advertises reboot-boot-id is confirmed by its boot ID. Read it now, while the
        # node is drained, and refuse to reboot unless the node is still eligible, still advertises
        # the capability, and reports a valid ID. Nothing has been sent yet, but the node is
        # drained, so it is not handed back. Old agents (no capability) keep the plain check.
        boot_capable = _BOOT_ID_FEATURE in (n.get("features") or [])
        pre_boot = ""
        if boot_capable:
            target = next((t for t in self._osu_targets() if f"{t['kind']}:{t['id']}" == key), None)
            pre = await self._osu_check_one(target, False) if target is not None else {}
            if "_reboot_evidence" in pre:
                pre = pre["_reboot_evidence"] or {}
            pre_boot = pre.pop("_boot_id", "")
            pre_strict = pre.pop("_strict_ok", False)
            if not (pre.get("eligible") and _BOOT_ID_FEATURE in (pre.get("features") or [])
                    and _valid_boot_id(pre_boot) and pre_strict):
                logger.error("OS-UPDATE: %s boot ID not readable before reboot, not rebooted, not "
                             "handed back; operator reconciliation required", label)
                return ("failed: boot ID not readable before reboot — not rebooted, not handed "
                        "back; operator reconciliation required, rest of the run stopped"), True, \
                    _REBOOT_DRAINED
            # The rolling apply said a reboot was needed. A fresh check that no longer says so is a
            # conflict, not a reason to reboot: stay drained and let the operator reconcile. A manual
            # reboot (apply_item None) does not require reboot_required.
            if apply_item is not None and pre.get("reboot_required") is not True:
                logger.error("OS-UPDATE: %s reboot requirement changed after the update said a reboot "
                             "was needed, not rebooted, not handed back; operator reconciliation "
                             "required", label)
                return ("failed: reboot requirement changed after the update said a reboot was "
                        "needed — not rebooted, not handed back; operator reconciliation required, "
                        "rest of the run stopped"), True, _REBOOT_DRAINED
        # Reboot; clear maintenance mode if that fails. _osu_reboot has already
        # logged the failed reboot at ERROR, so only a node left in maintenance
        # mode (new information) is logged at ERROR again.
        reached["reboot"] = True
        res = await self._osu_reboot(n, actor)
        if res.get("status") != "SUCCESS" and res.get("state") == _REBOOT_UNCONFIRMED:
            # No answer: the node may be about to reboot. Handing it back would let its guests
            # return and the next node start while it goes down, so it stays in maintenance mode
            # and the run stops; the operator checks it and takes it out of maintenance.
            logger.error("OS-UPDATE: %s got no answer to its reboot command, left in maintenance "
                         "mode, stopping the run", label)
            return (f"failed: {res.get('message', '')} — reboot not confirmed, left in "
                    "maintenance mode, rest of the run stopped"), True, _REBOOT_DRAINED
        if res.get("status") != "SUCCESS":
            cleared, left = await self._osu_leave_maintenance(n)
            logger.log(logging.INFO if cleared else logging.ERROR,
                       "OS-UPDATE: %s after its failed reboot: %s", label, left)
            return (f"failed: {res.get('message', '')} — {left}", not cleared,
                    res.get("state", _REBOOT_FAILED) if cleared else _REBOOT_DRAINED)
        # Wait for it to go down.
        run["current"] = f"{label} — rebooting"
        self._osu_save()
        await asyncio.sleep(_REBOOT_GRACE_S)
        # Wait until it's back with no reboot pending, with a time limit.
        deadline = time.time() + _REBOOT_RETURN_TIMEOUT_S
        while True:
            target = next((t for t in self._osu_targets()
                           if f"{t['kind']}:{t['id']}" == key), None)
            if target is not None:
                chk = await self._osu_check_one(target, False)
                has_live_contract = "_reboot_evidence" in chk
                evidence = chk.pop("_reboot_evidence", chk)
                boot = (evidence or {}).get("_boot_id", "")
                strict = (evidence or {}).get("_strict_ok", False)
                chk.pop("_boot_id", None)
                chk.pop("_strict_ok", None)
                # A boot-ID node is released only by a strict clean check (SUCCESS, eligible, a bool
                # reboot_required that is False) and a valid boot ID that differs from the pre-reboot
                # one. Same ID or none: the reboot did not happen, so keep polling until the timeout.
                if boot_capable:
                    released = (strict and (evidence or {}).get("reboot_required") is False
                                and _valid_boot_id(boot) and boot != pre_boot)
                elif has_live_contract:
                    released = strict and (evidence or {}).get("reboot_required") is False
                else:
                    released = chk.get("eligible") and not chk.get("reboot_required")
                if released:
                    chk.pop("_scan_token", None)
                    chk.pop("_covered", None)
                    chk.pop("_inventory", None)
                    chk.pop("_scan_entry_at_start", None)
                    chk.pop("_scan_checked_mono", None)
                    self._osu_state()["nodes"][key] = chk
                    break
            if time.time() > deadline:
                logger.error("OS-UPDATE: %s did not come back from its auto-reboot — "
                             "left in maintenance mode, stopping the run", label)
                return ("failed: did not come back within "
                        f"{int(_REBOOT_RETURN_TIMEOUT_S // 60)} min — left in maintenance mode, "
                        "rest of the run stopped"), True, _REBOOT_DRAINED
            await asyncio.sleep(_MAINT_POLL_S)
        # Clear maintenance mode and report.
        cleared, left = await self._osu_leave_maintenance(n)
        logger.log(logging.INFO if cleared else logging.ERROR,
                   "OS-UPDATE: %s back from its reboot; %s", label, left)
        if not cleared:
            # The node is rebooted but still drained: the next node must not go down meanwhile.
            return (f"rebooted, but {left}", True, _REBOOT_DRAINED)
        return "rebooted (cluster maintenance mode)", False, _REBOOT_OK

    async def _osu_auto_reboot(self, run: Dict[str, Any]) -> None:
        """Reboot the run's ``reboot_after`` nodes that are done and installed
        something, each at most once. Called before the hub is patched and
        again when the run ends, so the hub is always rebooted last. Skipped
        if the run was cancelled. The result is kept on the run item as
        ``auto_reboot`` so the panel can show it."""
        # Not after a cancel.
        if run.get("cancel_requested"):
            return
        # Nodes to reboot, and panel nodes by key.
        wanted = set(run.get("reboot_after") or [])
        nodes = {f"{n['kind']}:{n['id']}": n for n in self.osu_snapshot()["nodes"]}
        # Each finished item that hasn't been rebooted yet.
        for item in run["items"]:
            if item["key"] not in wanted or item["status"] != "done" or item.get("auto_reboot"):
                continue
            if not (item.get("applied") or item.get("reboot_required")):
                continue  # nothing was installed — no reason to reboot
            # Node must support reboot.
            n = nodes.get(item["key"])
            if n is None or "reboot" not in (n.get("features") or []):
                item["auto_reboot"] = "failed: node can't be rebooted from LM (needs an LM update)"
                item["reboot_state"] = _REBOOT_NOT_STARTED
            elif _is_cs_node(n) or (_is_pve_host(n) and not _is_clustered_pve(n)):
                # Owner rules: a Client-Sim host (its workload can't move, even in a cluster) and a
                # Proxmox host that is not in a cluster are never rebooted or shut down by LM on
                # its own; the need is only flagged.
                if not item.get("reboot_required"):
                    item["auto_reboot"] = "not needed"  # installed, but no reboot pending: nothing to flag
                elif _is_cs_node(n):
                    item["auto_reboot"] = ("not rebooted: Client-Sim host — its workload can't move, "
                                           "reboot it by hand when needed")
                elif "maintenance" in (n.get("features") or []):
                    item["auto_reboot"] = ("not rebooted: standalone Proxmox host — reboot needed, "
                                           "do it by hand when the guests can go down")
                else:
                    # Cluster member on an agent too old for maintenance mode: a plain reboot
                    # could take several hosts down at once.
                    item["auto_reboot"] = ("not rebooted: the Proxmox agent needs an update before "
                                           "it can reboot safely (one host at a time)")
                if item["auto_reboot"] != "not needed":
                    item["reboot_state"] = _REBOOT_NOT_STARTED
            else:
                res = await self._osu_reboot(n, _AUTOREBOOT_ACTOR)
                ok = res.get("status") == "SUCCESS"
                item["auto_reboot"] = "scheduled" if ok else f"failed: {res.get('message', '')}"
                item["reboot_state"] = _REBOOT_OK if ok else res.get("state", _REBOOT_FAILED)
            self._osu_save()


def _is_pve_host(n: Dict[str, Any]) -> bool:
    """A Proxmox host node: reports a cluster, the maintenance feature (every pxmx
    host agent), or is the bare-metal host entry."""
    return bool(n.get("pve_cluster") or "maintenance" in (n.get("features") or [])
                or n.get("vm_note") == "Proxmox host (bare metal)")


def _is_clustered_pve(n: Dict[str, Any]) -> bool:
    """A Proxmox host that belongs to a cluster and can do maintenance mode: the only
    kind LM may reboot without an operator (HA guests migrate off first)."""
    return bool(n.get("pve_cluster")) and _is_cluster_node(n) and not _is_cs_node(n)


def _is_cs_node(n: Dict[str, Any]) -> bool:
    """A Client-Sim (CS) host, or an agent hosted on one: its simulated clients can't
    be moved to another node, so LM never reboots it on its own."""
    # "Client-Sim" is the current spoke type, "simulation" the legacy one (hub_spoke_registry).
    return bool({str(n.get("module_type") or "").lower(),
                 str(n.get("spoke_module_type") or "").lower()} & {"client-sim", "simulation"})


def _is_cluster_node(n: Dict[str, Any]) -> bool:
    """A Proxmox host whose agent can do maintenance mode (HA migration on a
    cluster, graceful guest shutdown on a standalone host) before a reboot."""
    return "maintenance" in (n.get("features") or [])


def _unwrap(resp: Any) -> Dict[str, Any]:
    """Pull the payload out of a request_response envelope."""
    # Envelope with a payload.data: return the data.
    if isinstance(resp, dict):
        inner = resp.get("payload", {})
        if isinstance(inner, dict) and "data" in inner:
            return inner["data"] or {}
        return resp
    # Anything else: empty.
    return {}
