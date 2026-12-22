"""LM Hub orchestrator — ``LabManagerHub``.

The Hub is the central node of the zero-trust Hub-Spoke mesh. It:

- Owns the WebSocket **control plane** that spokes (cs, pxmx, dhcp, dns, …) and
  the pxmx host agents connect to, and routes signed messages between them
  (``send_to_spoke``/``send_to_agent``/``request_response``).
- Holds the JSON **state store** (tenants, modules, spokes, users, global
  config) and runs a periodic persistence loop.
- Performs mutual HMAC-SHA256 auth + challenge/response on every spoke
  connection (``handle_connection``), with PSK self-provisioning for first-time
  spokes (``_try_psk_self_provision`` mirrors the legacy
  ``cs/webui-local /api/spokes/register`` flow).
- Drives hub self-update from GitHub and, on success, schedules
  ``lm-self-restart`` via a transient systemd unit (after flushing sessions to
  disk via ``_save_sessions``).

This module also defines the per-connection rate limiter (``TokenBucket``) and
the log-redaction helpers for command types that transit a Proxmox token
secret (``_redact``, ``_REDACT_COMMANDS``). The HTTP/WS surface itself lives in
``api.py``; this module owns the long-running Hub coroutine and the spoke/agent
plumbing. Audience: Hub developers.
"""

# ── Dependency self-heal (must run BEFORE the third-party imports below) ──────
# If a declared requirement is missing from the hub venv (skewed update, partial
# install, wiped venv), install it now so the `import httpx`/`import psutil`/
# `import websockets` lines below don't crash at import time. Cheap when all deps
# are present (no I/O); best-effort never-raises. See dep_guard.py.
# Private alias for os used only by the dependency self-heal below.
import os as _os
# Installer that adds any missing requirement to the venv.
from dep_guard import ensure_requirements as _ensure_requirements
# Install anything listed in requirements.txt that is missing.
_ensure_requirements(_os.path.join(_os.path.dirname(__file__), "..", "requirements.txt"))
# Drop the temporary names so they do not leak into the module namespace.
del _os, _ensure_requirements

# asyncio drives every long-running hub coroutine.
import asyncio
# base64, hashlib, hmac: encoding, hashing and HMAC signing for spoke auth.
import base64
# Aliased datetime for timezone-aware timestamps.
import datetime as _dt
import hashlib
import hmac
# json (de)serialises frames and state; logging for diagnostics.
import json
import logging
# re for log-line normalisation; time for timestamps and timeouts.
import re
import time
# sys and psutil for process and host resource info.
import sys
import psutil
import perf_telemetry as _perf_telemetry
# os, socket, ipaddress, ssl: environment, networking, IP checks and TLS.
import os
import socket
import ipaddress
import ssl
# uuid and secrets mint identifiers and random tokens.
import uuid
import secrets
# shutil for file and disk operations.
import shutil
# deque holds bounded in-memory buffers.
from collections import deque
# Type hints used throughout.
from typing import Dict, Any, Optional, List, Tuple, Set
# dataclass helpers for structured auth frames.
from dataclasses import asdict, dataclass
# websockets is the spoke control-plane transport.
import websockets
# Raised when a Starlette-served WebSocket disconnects.
from starlette.websockets import WebSocketDisconnect

# Signed message envelope types.
from messaging.protocol import Message, MessageHeader, MessagePayload, Acknowledgement
# Per-spoke outbound mailbox.
from messaging.mailbox import Mailbox
# Tracks spoke heartbeats.
from messaging.heartbeat import HeartbeatManager
# Key storage and frame signing helpers.
from security.key_manager import KeyManager
from security.signer import split_frame
# Persistent JSON state store.
from state.manager import StateManager
# Simulation broadcasting, storage and pollers for Central and Mist.
from simulations.broadcaster import SimulationsBroadcaster
from simulations.store import SimulationsStore
from simulations.central_hub_poller import CentralHubPoller
from simulations.mist_hub_poller import MistHubPoller
# User authentication and LDAP provider.
from security.auth_manager import AuthManager, LDAPAuthProvider
# Threat monitoring and edge scanner-probe detection.
from security.threat_monitor import ThreatMonitor
from security.probe_signatures import looks_like_probe as _edge_looks_like_probe
# Alert evaluation engine and its background loop.
from alert_engine import AlertEngine, run_alert_loop
# Friendly display names for nodes.
from display_names import node_name
# Listener-port role helpers for deployable roles.
from role_listeners import LISTENER_PORT_ROLES, listener_conflict, is_deploy_role
# App-layer frame encryption (H4) helpers.
from security.frame_crypto import (ENCRYPTED_TYPES, ENC_MARKER, REQUIRED_ENCRYPTION_TYPES,
                                   encryption_enabled, is_encrypted, wrap)
# Raised when AEAD decryption fails.
from cryptography.exceptions import InvalidTag
# HTTP/WS API server builder and module refresh helper.
from api import build_server, _invalidate_user_sessions, _refresh_module_all_tenants
# Hub behaviour mixins, each contributing a feature area to LabManagerHub.
from hub_os_updates import HubOsUpdatesMixin
# VM snapshot helpers.
import vm_snapshots
# Hardware-serial stitching of management controllers to their host OS.
import hw_serial_links
from hub_mtls_enforcement import HubMtlsEnforcementMixin
from update_pipeline import UpdatePipelineMixin, _parse_nn, _version_behind
from endpoint_sync import EndpointSyncMixin
# 802.1X just-in-time helpers.
import dot1x_jit
from llm_pool import LlmPool
from vm_sync import VmSyncMixin
from fw_discovery_sync import FwDiscoverySyncMixin
from nw_discovery_sync import NwDiscoverySyncMixin
from truenas_discovery_sync import TruenasDiscoverySyncMixin
from nw_cache import NwCacheMixin
from truenas_cache import TruenasCacheMixin
from syslog_cache import SyslogCacheMixin
from storage_perf import PERF_DEVICE_LISTS, StoragePerfStore
from le_cache import LeCacheMixin
from warm_cache import WarmCacheMixin
from account_compliance import AccountCompliance
from royal_broker import broker_for
from credential_compliance import CredentialCompliance
from dns_dhcp_sync import DnsDhcpSyncMixin
# Background sync loop runner.
from sync_loop import run_sync_loop
from henet_sync import HenetSyncMixin
from realtime_ipam_nac_sync import RealtimeIpamNacSyncMixin
from search_index import SearchIndexMixin
from staleness_sweep import StalenessSweepMixin
from self_backup import SelfBackupMixin
from key_vault import KeyVaultSchedulerMixin
from spoke_alert_sync import SpokeAlertMixin
from fleet_health_alert import FleetHealthAlertMixin
from instance_relocate import InstanceRelocateMixin
from repo_sync import RepoSyncMixin
from hub_vnc_console import HubVncConsoleMixin
from hub_cert_distribution import HubCertDistributionMixin
from hub_identity import HubIdentityMixin
from hub_agent_rename import HubAgentRenameMixin
from hub_bug_store import HubBugStoreMixin
from hub_spoke_registry import (
    SpokeRegistryMixin, nac_spoke_stale, instance_records_for_spoke, record_nac_push,
    mark_nac_push_unknown, nac_legacy_record, mark_spoke_config_pushed, spoke_socket,
)
from hub_statuspage import StatusPageMixin

# Shared logging config (lm/core/src/logging_setup.py): one source of truth for
# format/level/destination across every hub/spoke/agent entrypoint.
# Import the shared logging setup, falling back to the package path.
try:
    from logging_setup import configure_logging, truncate_log_files
except ImportError:
    # Fallback when running from the repo root as a package.
    from core.src.logging_setup import configure_logging, truncate_log_files

# Configure logging for the hub process.
configure_logging()
# Main hub logger.
logger = logging.getLogger("Hub")

# Internal / non-routable IP ranges that an edge scanner-probe report must never
# be allowed to name as the "attacker" (see _handle_edge_probe_report): RFC1918
# private space, CGNAT 100.64/10 (the hub/spoke private subnet), plus loopback/
# link-local handled inline. NSG-denying one of our own internal ranges would
# sever internal control-plane paths — a self-inflicted outage. Documentation
# (TEST-NET) ranges are deliberately NOT listed so they behave as public IPs.
# Internal IP ranges that must never be treated as an attacker.
_INTERNAL_NETS = tuple(ipaddress.ip_network(c) for c in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
))

# How long version drift (pull available, or a restart pending) may persist
# before the footer dot escalates from amber "pending" to red "stuck". Long
# enough that a routine pull + watchdog restart never trips it.
# Seconds before version drift is reported as "stuck".
# AppBuilder LLM jobs the hub runs at once on the pool; the pool queues the rest.
AB_LLM_REQUEST_TYPES = ("LLM_PR_SUMMARY", "LLM_COMPLETE")
AB_LLM_MAX_JOBS = 16
_UPDATE_STUCK_S = float(os.environ.get("LM_UPDATE_STUCK_S", "3600") or 3600)

# request_response wakes the moment its reply arrives (an asyncio.Event set by
# _route_spoke_reply). This is only the safety-net interval at which a waiter
# also re-checks response_cache and its deadline on its own, for writers that
# fill the cache without setting the event (test harnesses) and so a
# SPOKE_PROGRESS deadline extension is noticed. It does not delay replies.
# Safety-net poll interval for request_response waiters.
_RESPONSE_FALLBACK_POLL_S = 1.0

# Dedicated channel for generic-agent lifecycle diagnostics — the
# connected-but-never-authenticated signature of a protocol-incompatible
# legacy GenericLeafAgent or a crashed-on-startup agent-spoke (see
# LabManagerHub._maybe_log_unauthenticated_agent). Routing these through a
# named logger keeps them distinguishable from generic hub noise so the
# WebUI logs view / grep can surface "agent won't adopt its key" events
# without re-deriving them from Hub WARNING spam.
# Logger for generic-agent lifecycle diagnostics.
genAgentLogger = logging.getLogger("GenericAgent")

# Log-redaction helpers + the per-connection TokenBucket rate limiter live in
# log_redaction.py (pure, framework-free, no ``self``); imported back here so
# behavior is unchanged. ``_redact``/``_REDACT_COMMANDS`` gate secret-hygiene
# for DEBUG request_response logging; see that module for the full policy.
# Redaction helpers and the rate limiter, re-exported from log_redaction.
from log_redaction import (_redact, _REDACT_COMMANDS, _REDACT_FIELDS,
                           _LOGSAFE_COMMANDS, _FULLY_REDACT_COMMANDS,
                           _FULLY_REDACT_SUBSTRINGS, _SECRET_SUBSTRINGS,
                           _is_secret_field, _scrub_secret_fields,
                           _project_nw_devices, TokenBucket, _fit_log_payload,
                           _tail_lines, _request_subject, drop_security_lines)

# H4 sentinel: ``_decrypt_inbound_payload`` returns this (instead of a secret)
# to signal "drop this frame" — an encrypted payload that won't AEAD-decrypt
# under the key that HMAC-verified it (tamper / wrong key) or a marked-encrypted
# frame the hub has no secret to decrypt with. The receive loop treats identity
# with this object as "do not dispatch ciphertext"; compared with ``is``.
# Sentinel returned to mean "drop this frame".
_H4_DROP = object()


# Multi-instance config sources for modules migrated off the legacy
# single-config keys (cppm/netbox/ldap → nac_instances/ipam_instances/
# ldap_instances; see the _instance_crud registrations in api.py). Used by
# LabManagerHub.push_config_to_spoke so a spoke that (re)connects — e.g. after
# the hourly self-update restart — gets its bound instance re-pushed instead
# of coming up unconfigured (the legacy keys are cleared by the migration).
# For IPAM and Directory, `project` mirrors the payload_fn the Save path
# sends, so on-connect push and manual Save push identical shapes. NAC has no
# separate Save payload: every NAC save, move and delete, and every reconnect,
# goes through LabManagerHub.push_nac_config, which uses the "cppm" projection
# below. Keyed by the module_key used in push_config_to_spoke (the
# _type_to_key map: nac→"cppm", ipam→"netbox", directory→"ldap").
# Per-module instance list key plus a projection to the spoke payload.
_INSTANCE_CONFIG_SOURCES = {
    "cppm": ("nac_instances", lambda i: {
        "host": i.get("host"),
        "client_id": i.get("client_id"),
        "client_secret": i.get("client_secret"),
        "user": i.get("user"),
        "password": i.get("password"),
        # Always sent: a spoke whose config lacks verify_ssl is rebuilt at the
        # secure default, which would undo the per-instance "allow self-signed"
        # toggle on every spoke restart. Coerced to a real bool, matching the
        # cppm spoke's client._as_bool, so a string "false"/"0" is never read
        # as truthy.
        "verify_ssl": (lambda v: True if v is None else (
            v.strip().lower() not in {"0", "false", "no", "off", "none", "null", ""}
            if isinstance(v, str) else bool(v)))(i.get("verify_ssl")),
    }),
    "netbox": ("ipam_instances", lambda i: {
        "netbox_url": i.get("netbox_url") or i.get("url"),
        "api_token": i.get("api_token"),
        # Mirror _IPAM_PAYLOAD — same reconnect-drops-verify hazard as cppm.
        "netbox_verify_ssl": i.get("verify_ssl"),
    }),
    "ldap": ("ldap_instances", lambda i: {
        "LDAP_SERVER_URL": i.get("server_url"),
        "LDAP_BASE_DN": i.get("base_dn"),
        "LDAP_ADMIN_DN": i.get("admin_dn"),
        "LDAP_ADMIN_PW": i.get("admin_pw"),
    }),
}


# ── Module-type → key registries ───────────────────────────────────────────
# There are TWO distinct key spaces the hub maps module_type into, and they are
# NOT interchangeable. Keeping them as named module-level constants (instead of
# re-typing the literal at every call site) makes the distinction visible and
# prevents the "firewall maps to opn here but opnsense there" trap.
#
# 1) Branch-tag space — used by push_config_to_spoke to switch WHICH config
#    store to read. The values are short discriminators compared with `==` in
#    push_config's if/elif ("opn" → firewalls[], "cppm"/"netbox"/"ldap" →
#    _INSTANCE_CONFIG_SOURCES, else → global_config[module_key]).
# 2) Update-source config-key space — used by perform_update / update_spokes_only
#    to look up the repo URL in global_config["update_sources"]. Firewall is
#    "opnsense" here (with a legacy "opn" fallback at lookup time; see
#    update_spokes_only).
#
# A third map (module_type → spoke_id prefix substring) is used by the legacy
# spoke-resolution helpers for spokes that pre-date the module_type field.

# module_type → push_config branch tag (key space #1). NOTE "firewall" → "opn"
# here, NOT "opnsense". See _UPDATE_SOURCE_MODULE_KEY for the config-key space.
# Module type to push_config branch tag.
_PUSH_CONFIG_MODULE_KEY = {
    "hypervisor": "pxmx",
    "firewall":   "opn",
    "nac":        "cppm",
    "directory":  "ldap",
    "ipam":       "netbox",
    "simulation": "cs",
    "nw":         "nw",
    "certificates": "le",
    "storage":    "truenas",
    "monitoring": "monitoring",
    "logging":    "syslog",
}

# spoke_id substring → push_config branch tag. NOTE: the prefix-fallback loop
# in push_config_to_spoke iterates these KEYS (it sets module_key = key), so the
# values are NOT consumed there — they're kept aligned with _PUSH_CONFIG_MODULE_KEY
# ("opn" → "opn") purely so a reader isn't misled into thinking a firewall prefix
# resolves to the "opnsense" update-source config key (see _UPDATE_SOURCE_PREFIX_MAP,
# where "opn" → "opnsense" IS a real, used value).
# Spoke ID prefix to push_config branch tag.
_PUSH_CONFIG_PREFIX_MAP = {
    'pxmx': 'pxmx', 'opn': 'opn', 'cs': 'cs',
    'cppm': 'cppm', 'netbox': 'netbox', 'ldap': 'ldap', 'nw': 'nw',
    'le': 'le', 'truenas': 'truenas', 'syslog': 'syslog',
}

# _UPDATE_SOURCE_MODULE_KEY / _UPDATE_SOURCE_PREFIX_MAP moved to
# update_pipeline.py (used only by the update methods that now live there).


def _mdns_hub_properties(version_str: str, agent_port: int,
                         tls_port: int, advertise_tls: bool) -> Dict[str, str]:
    """Build the mDNS TXT records the hub advertises for ``_lm-hub._tcp.local.``.

    Pure (no ``self``) so the TLS-advertisement gate is unit-testable without
    constructing a LabManagerHub. ``advertise_tls`` (not ``tls_enabled``) gates
    ``tls_port`` so a reverse-proxy/TLS-termination deployment — where the hub
    serves plaintext behind the proxy (no cert → ``tls_enabled`` False) yet
    callers dial ``wss://<proxy>:443`` — can still tell discovery to use wss
    (set ``LM_HUB_ADVERTISE_TLS=1``). Without it, discovery returns
    ``ws://<ip>:443`` and a plaintext WebSocket handshake to a TLS port fails
    "did not receive a valid HTTP response".

    ``agent_port`` is the EXTERNAL dial port a pxmx agent uses to reach the
    agent-WS leg. Under the unified-443 merge that is the hub's single :443
    surface (``/ws/agent`` → byte-proxy to the co-located pxmx spoke's loopback
    ``LM_PXMX_AGENT_PORT``); the loopback port itself is NOT advertised. A
    standalone pxmx box (separate from the hub) serves ``/ws/agent`` on its own
    :443 and agents pin ``--spoke-url`` to it.
    """
    # Always advertise the version and agent port.
    props = {"version": str(version_str),
             "agent_port": str(agent_port)}
    # Only advertise the TLS port when TLS is offered.
    if advertise_tls:
        props["tls_port"] = str(tls_port)
    # Return the TXT properties.
    return props


def _log_source_label(hub, sid: str) -> str:
    """Human-readable label for a relayed spoke/agent log source.

    The ``agent_logs`` deques are keyed by the spoke/agent primary key, which
    for pxmx node-agents and many spokes is a bare UUID — useless when an
    operator is scanning the Error Log. Resolve that key to the spoke's
    registered display name / hostname (``module_metadata`` for top-level
    spokes, ``agent_info`` for relayed pxmx node-agents) and render it as
    ``cs-svr-05 (a25e89a6)`` — name first, with a short id hint so a line can
    still be correlated back to the raw key. Falls back to the raw id when no
    name is registered (so a brand-new/unnamed source is never hidden). Reads
    ``hub`` state defensively so it never breaks log collection. Mirrors
    ``SpokeAlertSync._spoke_label``.
    """
    # Normalise the source id to a string.
    sid = str(sid or "")
    # Look up the friendly name; never let a lookup error break logging.
    try:
        name = node_name(hub.state.system_state, sid, getattr(hub, "agent_info", None))
    except Exception:  # noqa: BLE001 — a label must never break log collection
        # Lookup failed: fall back to the raw id.
        name = sid
    # Show the name with a short id when they differ.
    if name != sid:
        return f"{name} ({sid[:8]})"
    # Otherwise just the id.
    return sid



# Matches UUIDs so they survive normalisation.
_SENTINEL_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
# Regex/replacement pairs for volatile tokens (timestamps, ids, durations, addresses, numbers).
_SENTINEL_VOLATILE = (
    # Full datestamp first: the bare-clock rule below would otherwise consume
    # only the time half and leave the date behind, which is exactly the bug
    # that made every sweep look "new".
    (re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[,.]\d+)?"
                 r"(?:Z|[+-]\d{2}:?\d{2})?"), "<TS>"),
    (re.compile(r"\d{2}:\d{2}:\d{2}(?:[,.]\d+)?"), "<TS>"),
    (re.compile(r"\breq=[0-9a-f]{6,}", re.IGNORECASE), "req=<ID>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|s)\b"), "<DUR>"),
    (re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE), "<ADDR>"),
    (re.compile(r"(?<![0-9a-fA-F-])\d{4,}(?![0-9a-fA-F-])"), "<N>"),
)


def _sentinel_normalize_line(line):
    """Strip the volatile tokens out of one log line so that two occurrences of
    the same underlying condition normalize to byte-identical text.

    This exists because the sentinel's "is this new?" gate hashed raw ERROR
    lines, and every such line is prefixed with its own timestamp. A condition
    that recurred every sweep therefore hashed differently every sweep, the gate
    never suppressed it, and the sentinel re-escalated it forever -- one
    unregistered device produced 50 duplicate issues in 8 days.

    UUIDs are deliberately NOT normalized: a fault on a different device is a
    genuinely different fault and must keep its own fingerprint. They are
    swapped out for unique NUL-delimited placeholders only so the numeric rules
    below cannot chew into them, then restored verbatim.
    """
    # Trim the line; empty lines normalise to "".
    line = (line or "").strip()
    if not line:
        return ""
    # Protect UUIDs with placeholders so the number rules do not mangle them.
    uuids = _SENTINEL_UUID_RE.findall(line)
    for i, u in enumerate(uuids):
        line = line.replace(u, "\x00U%d\x00" % i, 1)
    # Replace each volatile token.
    for rx, repl in _SENTINEL_VOLATILE:
        line = rx.sub(repl, line)
    # Collapse whitespace.
    line = re.sub(r"\s+", " ", line).strip()
    # Restore the protected UUIDs.
    for i, u in enumerate(uuids):
        line = line.replace("\x00U%d\x00" % i, u, 1)
    return line


def _sentinel_fingerprint(errs):
    """Stable sha256 over the DISTINCT normalized error lines, sorted.

    Set-and-sort rather than the raw ordered tail: interleaving, or the same
    handful of errors simply repeating a different number of times within the
    window, must not read as a new condition. Returns "" when nothing survives
    normalization, which callers treat as "no errors".
    """
    # Collect distinct normalised lines.
    norm = set()
    for line in errs or ():
        n = _sentinel_normalize_line(line)
        if n:
            norm.add(n)
    # No errors: empty fingerprint.
    if not norm:
        return ""
    # Hash the sorted lines.
    return hashlib.sha256("\n".join(sorted(norm)).encode("utf-8", "ignore")).hexdigest()


def _sentinel_volume_lines(lines, threshold, minutes):
    """Synthetic error lines for WARNING patterns that repeat at least
    ``threshold`` times in the window.

    The sentinel only reads error-level lines, so high-volume warnings (spoke
    request timeouts, unknown-ack floods) never reached ab. Lines are grouped
    with every id and number blanked out; the reported count is rounded down
    to threshold x 10^k so the fingerprint stays stable while the rate is
    roughly unchanged."""
    # Disabled threshold: no synthetic lines.
    if threshold <= 0:
        return []
    # Count normalised WARNING messages.
    counts = {}
    for line in lines or ():
        if " - WARNING - " not in line:
            continue
        msg = line.split(" - WARNING - ", 1)[1]
        msg = _SENTINEL_UUID_RE.sub("<ID>", msg)
        msg = re.sub(r"\d+", "N", msg)[:160].strip()
        counts[msg] = counts.get(msg, 0) + 1
    # Emit one line per message at or over the threshold, most frequent first.
    out = []
    for msg, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        if n < threshold:
            break
        # Round the count down to a power-of-ten bucket so the line stays stable.
        bucket = threshold
        while bucket * 10 <= n:
            bucket *= 10
        out.append(f"[log-volume] ERROR - at least {bucket} WARNING lines "
                   f"in {minutes}m: {msg}")
    # Return the synthetic lines.
    return out


_SENTINEL_5XX_RE = re.compile(r'"([A-Z]+) (/api/[^ ?"]*)[^"]*" (5\d\d)\b')


def _sentinel_5xx_lines(lines, modules=None, source=None):
    """Synthetic error lines for API requests the hub answered with a 5xx.

    A route that fails can log its reason at WARNING (or not at all), and the
    uvicorn access line is INFO, so the sentinel's ERROR-only gate missed real
    faults: DHCP HA discovery returned 502 for hours unseen. One line per
    distinct method + path + status (query string and client address dropped),
    so the fingerprint stays stable while the same route keeps failing.

    ``modules`` maps sentinel module names to spoke types. When the route's
    first path segment names one (``/api/dhcp/...``), the line says so: the
    finding stays with the hub, whose route answered and logged the reason
    (the DHCP HA 502 was a hub bug), but AB is told which spoke the route
    relays to, so it can look there too. ``source`` is the module whose log
    is read: in that module's own log the route is its own, so no hint."""
    # Path segment (module name or spoke type) -> module name.
    by_seg = {}
    for name, mtype in (modules or {}).items():
        by_seg.setdefault(mtype, name)
        by_seg[name] = name
    # Collect each distinct failing route once, in first-seen order.
    out = []
    for line in lines or ():
        m = _SENTINEL_5XX_RE.search(line)
        if not m:
            continue
        synth = f"[http-5xx] ERROR - {m.group(1)} {m.group(2)} returned {m.group(3)}"
        mod = by_seg.get(m.group(2).split("/")[2] if m.group(2).count("/") >= 2 else "")
        if mod and mod != source:
            synth += f" (route relays to the {mod} module)"
        if synth not in out:
            out.append(synth)
    return out


def _sentinel_gate(last_sigs, module, errs, observed=True):
    """Return the fingerprint of ``errs`` when it is new for ``module``, else None.

    A window that was read and had no errors clears the module's remembered
    fingerprint. A 5xx fingerprint (method + path + status) never changes, so
    without the reset the same route failing again after a quiet spell would
    match the stale fingerprint and never reach the analyzer. A window with
    no log lines at all (``observed`` False: read failure, relay gap) proves
    nothing, so the fingerprint is kept."""
    if not errs:
        if observed:
            last_sigs.pop(module, None)
        return None
    sig = _sentinel_fingerprint(errs)
    if last_sigs.get(module) == sig:
        return None
    last_sigs[module] = sig
    return sig


def _sentinel_analysis_text(lines, errs):
    """The log text the sentinel sends to AB's analyzer.

    The 5xx and volume findings come from a wider tail than ``lines``, so
    they may not be in it at all. Without them the analyzer could judge an
    unrelated healthy tail and never escalate what opened the gate. They go
    last because the analyzer keeps the end of the text when it truncates."""
    extra = [e for e in errs or () if e not in lines]
    if not extra:
        return "\n".join(lines)
    return "\n".join(list(lines) + ["--- sentinel findings (wider window) ---"] + extra)


def _log_cs_op_failure(source: str, cs_type: str, data: Dict[str, Any]) -> None:
    """Write a failed agent op (per-VM CS_PROGRESS result or a failed
    CS_COMMAND_RESULT terminal) to hub.log, so "VM 90012 · failed" in the UI
    has its reason on the hub instead of only on the Proxmox host's
    pxmx-agent.log. Only whitelisted, non-secret fields are logged (never the
    raw ``data``), and only on failure — successes stay silent."""
    # Ignore non-dict payloads.
    if not isinstance(data, dict):
        return
    # Only log when status or result says failed/error.
    status = str(data.get("status") or "").lower()
    result = str(data.get("result") or "").lower()
    if "failed" not in (status, result) and "error" not in (status, result):
        return
    # Pick the best available reason text.
    reason = str(data.get("error") or data.get("message") or "no reason given")
    # Log the failure with its identifying fields.
    logger.warning(
        "CS op failed: %s %s action=%s vmid=%s name=%s cs_cmd_id=%s reason=%s",
        source, cs_type, data.get("action"), data.get("vmid"),
        data.get("name") or data.get("hostname") or "-",
        data.get("cs_cmd_id"), reason[:500])


def _update_gate_local_hour(tz_name: str) -> int:
    """Current hour in ``tz_name`` (IANA) for the update_gate window; the hub's
    system local time when empty or invalid."""
    # Use the configured timezone when it is valid.
    if tz_name:
        try:
            from zoneinfo import ZoneInfo
            return _dt.datetime.now(ZoneInfo(tz_name)).hour
        except Exception as e:  # noqa: BLE001 — bad zone → system local
            logger.debug("update_gate: invalid timezone %r (%s) — using system local", tz_name, e)
    # Fall back to system local time.
    return _dt.datetime.now().hour


@dataclass
class _SpokeHello:
    """The fields a spoke presents in its first (auth) frame.

    Parsed in exactly the original order so a malformed field (e.g. a
    non-string ``install_uuid``) raises at the same point it always has,
    ending the connection through handle_connection's error handler.
    """
    # Spoke identity, secret and module type.
    spoke_id: object
    secret: object
    module_type: object
    # PSK self-provisioning fields (optional; absent on non-PSK spokes).
    onboarding_psk: str
    tenant_id_hint: str
    # Install-UUID identity tracking: a stable per-install UUID + the current
    # OS hostname, adjudicated BEFORE the secret is verified so a renamed
    # spoke's re-keyed material is in place for get_valid_key.
    install_uuid: str
    hostname: str
    # Multi-role generic agent: a role sub-spoke (spoke_id {base}-{role})
    # claims its base agent as parent so the hub can auto-approve it via the
    # parent's signed vouch. Empty on every other spoke.
    parent_spoke_id: str
    # Cert-target capabilities: a generic agent that deployed netbox-server /
    # ldap-server advertises it so the hub can route that cert to it.
    netbox_server: bool
    ldap_server: bool
    zabbix_server: bool
    # H4 app-layer encryption: the spoke advertised ``enc="v1"`` AND the hub
    # has encryption enabled (LM_APP_ENCRYPTION=0 makes a new spoke behave
    # as legacy — the hub doesn't encrypt to it).
    enc_capable: bool
    # The spoke can generate its own mTLS key + CSR (SPOKE_MTLS_CSR).
    mtls_csr_capable: bool
    # A test-feed / load-test spoke with no host of its own
    # (messaging/synthetic_spoke.py): the hub sends it no host actions.
    synthetic: bool

    @classmethod
    def from_auth_frame(cls, auth_data):
        """Parse a spoke's first (auth) frame into a _SpokeHello."""
        # Read the identity fields straight from the frame.
        spoke_id = auth_data.get("spoke_id")
        secret = auth_data.get("secret")
        module_type = auth_data.get("module_type")
        # Read optional string fields, trimmed, defaulting to "".
        onboarding_psk = (auth_data.get("onboarding_psk") or "").strip()
        tenant_id_hint = (auth_data.get("tenant_id_hint") or "").strip()
        install_uuid = (auth_data.get("install_uuid") or "").strip()
        hostname = (auth_data.get("hostname") or "").strip()
        parent_spoke_id = (auth_data.get("parent_spoke_id") or "").strip()
        # Read the capability flags as booleans.
        netbox_server = bool(auth_data.get("netbox_server"))
        ldap_server = bool(auth_data.get("ldap_server"))
        zabbix_server = bool(auth_data.get("zabbix_server"))
        # Encryption only counts when the spoke asked for it and the hub has it enabled.
        enc_capable = bool(auth_data.get("enc") == ENC_MARKER) and encryption_enabled()
        mtls_csr_capable = bool(auth_data.get("mtls_csr"))
        synthetic = bool(auth_data.get("synthetic"))
        # Build the hello record.
        return cls(spoke_id, secret, module_type, onboarding_psk, tenant_id_hint,
                   install_uuid, hostname, parent_spoke_id, netbox_server,
                   ldap_server, zabbix_server, enc_capable, mtls_csr_capable,
                   synthetic)


@dataclass
class _SpokeConn:
    """Per-connection state shared by the handle_connection phase methods.

    ``pk`` is the spoke's primary key as resolved AFTER identity
    reconciliation (it may be the install guid rather than ``spoke_id``) —
    every per-spoke state op keys through it.
    """
    # The socket, spoke id, primary key, peer address and verified secret.
    websocket: object
    spoke_id: str
    pk: str
    peer_ip: object
    secret: object
    # True while an approved spoke without its hub-CA cert is held in mTLS
    # enrollment-only mode (hub_mtls_enforcement.py): only replies to the
    # hub's in-flight requests are accepted, nothing is pushed to it.
    mtls_enroll_only: bool = False


class LabManagerHub(HubOsUpdatesMixin, UpdatePipelineMixin, EndpointSyncMixin, VmSyncMixin, FwDiscoverySyncMixin, NwDiscoverySyncMixin, TruenasDiscoverySyncMixin, NwCacheMixin, TruenasCacheMixin, SyslogCacheMixin, LeCacheMixin, WarmCacheMixin, DnsDhcpSyncMixin, HenetSyncMixin, RealtimeIpamNacSyncMixin, SearchIndexMixin, StalenessSweepMixin, SelfBackupMixin, KeyVaultSchedulerMixin, SpokeAlertMixin, FleetHealthAlertMixin, InstanceRelocateMixin, RepoSyncMixin, HubVncConsoleMixin, HubCertDistributionMixin, HubMtlsEnforcementMixin, HubIdentityMixin, HubAgentRenameMixin, HubBugStoreMixin, SpokeRegistryMixin, StatusPageMixin):
    """The LM Hub — central node of the zero-trust Hub-Spoke mesh.

    Owns the WebSocket control plane, the JSON state store, mutual auth/key
    management, the tenant cache, and the spoke/agent registry. Long-running
    coroutine host: ``run`` accepts spokes/agents, authenticates them, and
    routes signed messages between them. See the module docstring for the full
    responsibility map. Lifetime: one instance per Hub process.
    """

    def __init__(self, host="0.0.0.0", port=8765):
        """Set up all hub state: networking, TLS, stores, caches and diagnostics buffers."""
        # Address and port the plaintext control plane listens on.
        self.host = host
        self.port = port
        # TLS for remote spokes/agents. When a cert is configured the hub serves
        # plaintext on 127.0.0.1:<port> (loopback-only — co-located spokes stay
        # plain and a remote host cannot reach it) AND wss on 0.0.0.0:<tls_port>
        # for off-box callers (discovery returns wss:// via the tls_port TXT).
        # No cert → legacy single plaintext server on self.host:self.port.
        self.tls_cert_path = os.environ.get("LM_TLS_CERT", "").strip()
        self.tls_key_path = os.environ.get("LM_TLS_KEY", "").strip()
        self.tls_port = int(os.environ.get("LM_TLS_PORT", "443"))
        # pxmx agent-listener port the hub advertises in mDNS (the pxmx spoke
        # binds this; 8443 by default so an all-in-one doesn't collide with the
        # hub's 443; a standalone pxmx spoke sets 443).
        self.pxmx_agent_port = int(os.environ.get("LM_PXMX_AGENT_PORT", "8443"))
        # TLS is on only when both cert and key paths are set.
        self.tls_enabled = bool(self.tls_cert_path and self.tls_key_path)
        # "The hub owns a TLS cert" (tls_enabled → it serves wss itself) is
        # distinct from "callers reach the hub over TLS" (advertise_tls → the
        # mDNS broadcast carries a tls_port TXT so discovery returns wss://).
        # They're the same when the hub terminates TLS itself, but diverge for a
        # reverse-proxy/TLS-termination deployment: the hub behind the proxy
        # serves plaintext (no cert → tls_enabled False) yet callers dial
        # wss://<proxy>:443. Without advertise_tls the broadcast omits tls_port
        # and discovery returns ws://...:443 → a plaintext WebSocket handshake
        # to a TLS port ("did not receive a valid HTTP response"). Opt in with
        # LM_HUB_ADVERTISE_TLS=1 for that deployment shape.
        self.advertise_tls = self.tls_enabled or os.environ.get(
            "LM_HUB_ADVERTISE_TLS", "").strip() in ("1", "true", "yes")
        # Messaging, heartbeat, key and state stores.
        self.mailbox = Mailbox()
        self.heartbeat = HeartbeatManager()
        self.key_manager = KeyManager()
        self.state = StateManager()

        # Initialize Auth with LDAP. Pass ``hub=self`` so the provider can relay
        # LDAP_GET_USER_GROUPS to the directory spoke and map a directory user's
        # membership onto hub permission groups (access.groups_for_ldap_membership,
        # the same mapping the Entra OIDC callback uses).
        self.auth = AuthManager(LDAPAuthProvider({"server": "ldap://localhost", "hub": self}))

        # State is now managed via StateManager methods
        # Load approved and known modules from persisted state.
        self.approved_modules = self.state.get_approved_modules()
        self.known_modules = self.state.system_state.get("known_modules", [])
        # Re-seed the in-memory heartbeat last-seen from the persisted copy so
        # an approved spoke that WAS connected before this hub (re)start doesn't
        # flip to RED / "Never connected" — heartbeat.last_seen is in-memory and
        # wiped on restart, but spoke_last_seen survives in system.json. The
        # 15-min staleness threshold the UI uses tolerates the at-most-60s
        # granularity of the persisted copy (set via _mark_dirty, flushed by the
        # 60s persistence_loop). See state/manager.set_spoke_last_seen.
        for sid, ts in (self.state.get_spoke_last_seen() or {}).items():
            # Ignore malformed persisted timestamps.
            try:
                self.heartbeat.last_seen[sid] = float(ts)
            except (TypeError, ValueError):
                pass
        # install_uuid → id reverse index, rebuilt from persisted module_metadata +
        # agent_config on load and maintained on every connect. Lets the hub detect
        # a clone-and-rename (same install UUID, new spoke/agent id) and carry over
        # approval/tenant binding/config instead of treating it as a stranger.
        self.install_uuid_index: Dict[str, str] = {}
        # Build the install-UUID index from persisted state.
        self._rebuild_install_uuid_index()
        # Per-IP budget for the approved-install reconnect exemption (see
        # _is_approved_install_reconnect / _within_reconnect_exemption_budget):
        # peer_ip -> deque[timestamps] of exemptions granted in the last hour.
        self._known_install_glitches: Dict[str, deque] = {}
        # Phase 2 guid-primary: once a spoke is lazily migrated to
        # guid-primary, spoke_id_alias maps the spoke_id it CONNECTS with →
        # the guid its routing/approval/crypto/mailbox state lives under.
        # _primary_key consults this first. Empty until the Phase 2b
        # migration trigger fires → _primary_key returns spoke_id for every
        # spoke (legacy, zero behavior change).
        self.spoke_id_alias: Dict[str, str] = {}
        # guid → recent reimage timestamps, for the clone-collision backstop
        # (_note_reimage_collision): a burst of reimages on one guid = multiple
        # cloned boxes presenting the same identity.
        self._recent_reimages: Dict[str, list] = {}

        # Phase 2b (B2) agent-relay guid-primary: once a relayed agent is lazily
        # migrated to guid-primary, agent_id_alias maps the agent_id it REPORTS
        # on AGENT_RELAY_UP → the guid its agent_config / agent_info / agent_logs
        # / {spoke}:{agent} composite / spoke_telemetry nested entry lives under.
        # _agent_primary_key consults this first. Empty until the B2 arm fires →
        # _agent_primary_key returns agent_id for every agent (legacy, zero
        # behavior change). The relay envelope target_agent_id stays the raw
        # name (option b); guid→name translation is via agent_info[guid]["agent_id"].
        self.agent_id_alias: Dict[str, str] = {}

        # { spoke_id: str } tracking spoke versions
        self.spoke_versions: Dict[str, str] = {}
        # { spoke_id: str } opportunistic commit-SHA capture, same site as
        # spoke_versions — see the log sentinel's use in run_log_health_loop.
        self.spoke_commits: Dict[str, str] = {}
        # { spoke_id: module_type } — e.g. {"pxmx-spoke-1": "hypervisor"}
        self.spoke_module_types: Dict[str, str] = {}
        # { spoke_id: parent_spoke_id } — for multi-role generic agents: each
        # loaded role opens a sub-spoke under {base}-{role} that claims the base
        # agent as its parent in the WS auth frame. The hub auto-approves such a
        # sub-spoke only when the parent signs a vouch for it (see
        # _parent_vouches / _auto_approve_pending_subspokes, H3), binding it to
        # the parent's tenant so a Generic Node hosting N roles needs only the
        # one base-agent approval.
        self.spoke_parent_map: Dict[str, str] = {}
        self.llm_pool = LlmPool(self)
        self._ab_llm_jobs = set()

        # Generic-agent hosts that ran the "netbox-server" deploy role (they have
        # nginx + the /usr/local/bin/lm-netbox-install-cert helper and run as
        # root). Advertised in the agent's WS auth frame ("netbox_server": true);
        # used to offer + resolve a "netbox-server" cert-distribution target so LE
        # certs land on the actual NetBox web server, not the API-only IPAM spoke.
        self.netbox_server_agents: set = set()

        # Generic-agent hosts that ran the "ldap-server" deploy role (they stood
        # up OpenLDAP + the /usr/local/bin/lm-ldap-install-cert helper and run as
        # root). Advertised in the agent's WS auth frame ("ldap_server": true);
        # used to offer + resolve an "ldap-server" cert-distribution target so an
        # LE cert lands on the actual LDAP (ldaps) host. Mirrors
        # netbox_server_agents.
        self.ldap_server_agents: set = set()

        # Generic-agent hosts running the "zabbix-server" deploy role (Zabbix web
        # frontend on nginx, agent runs as root). Advertised in the auth frame
        # ("zabbix_server": true); offers + resolves a "zabbix-server" LE cert
        # target so the Monitoring web UI gets a real certificate.
        self.zabbix_server_agents: set = set()

        # Synthetic spokes (Test Data Feed / load test) — they advertise
        # "synthetic": 1 in the auth frame. They have no host of their own (the
        # feed runs as this hub's own child process), so OS Updates, Remote
        # Console and the mTLS cert pushes leave them out. Recorded only for the
        # connection that owns the spoke's slot (see _record_spoke_capabilities).
        self.synthetic_spokes: set = set()

        # --- System Diagnostics ---
        # Hub log ring buffer and per-agent log buffers.
        self.logs = deque(maxlen=500)
        self.agent_logs = {} # { agent_id: deque(logs) }
        # Per-(tenant, hostname) remote client debug-log ring buffers — populated
        # by CS_DEBUG_LOG frames (a cs client flipped into debug mode from the
        # WebUI; its agent.sh tailer streams sim.log + debug logs up via the cs
        # spoke). Ephemeral in-memory deques (same contract as agent_logs): lost
        # on hub restart, capped per host. Read via GET /api/cs/clients/{host}/
        # debug-logs (routes/client_debug.py). client_debug_sessions tracks the
        # active session (enabled_at + level) per host for the auto-off window +
        # the WebUI "active until" indicator.
        self.client_debug_logs = {}      # {(tenant, hostname): deque(lines)}
        self.client_debug_sessions = {}  # {(tenant, hostname): {enabled_at, level}}
        # Hub-side cert-distribution activity (le.distribution logger) — merged
        # into GET /setup/logs/le so it surfaces under WebUI Logs → Certificates
        # alongside the le spoke's own relayed logs. See CertDistLogHandler below
        # + setup_admin.get_module_logs.
        self.cert_dist_logs = deque(maxlen=500)
        # Hub-side CS-bridge activity (the "CSBridge" logger in
        # gateway/cs_bridge.py — per-agent ACTIVE/SKIP decisions, relay
        # re-queue / give-up / ack-failed outcomes, cycle heartbeat). The bridge
        # runs ON THE HUB, so without this its [cs-bridge] lines only land in the
        # "Hub" log view; merge them into the "Simulations" (cs) view too so an
        # Azure-hub operator sees cs-spoke relay logs + bridge decisions in one
        # place. Mirrors cert_dist_logs → Certificates. See CSBridgeLogHandler
        # below + setup_admin.get_module_logs (module == "cs").
        self.cs_bridge_logs = deque(maxlen=500)
        # Hub-side Console-module activity (the "Console" logger used by
        # routes/console.py, hub_vnc_console.py, routes/console_learn.py and
        # routes/console_llm_identify.py — VNC/serial relay setup + teardown,
        # credential decrypt failures, port-profiling, learn/identify outcomes).
        # The console module runs ENTIRELY on the hub (no spoke), so without a
        # dedicated buffer its lines only land in the general "Hub" view and
        # there is no Console log tab at all. Merge them into GET
        # /setup/logs/console so they surface under WebUI Logs → Console.
        # Mirrors cert_dist_logs → Certificates / cs_bridge_logs → Simulations.
        # See ConsoleLogHandler below + setup_admin.get_module_logs (== "console").
        self.console_logs = deque(maxlen=500)
        # Maximum stored log lines.
        self.max_log_size = 1000
        # Per-host cap for client_debug_logs rings (see init near agent_logs
        # above). Advanced level (journal+dmesg) is chatty; the deque cap is the
        # hub memory backstop on top of the 30-min client-side auto-off.
        self.client_debug_size = 2000
        # Per-agent index populated from AGENT_RELAY_UP: agent_id →
        # {spoke_id, hostname, last_seen}. Lets the hub route a command to the
        # spoke that owns the agent (pxmx-dialed → pxmx spoke, cs-dialed → cs
        # spoke) instead of assuming every agent is on the pxmx spoke. Evicted
        # when the owning spoke disconnects. See get_spoke_for_agent.
        self.agent_info: Dict[str, Dict[str, Any]] = {}
        # Per-tenant debounced VM-cache refresh (pxmx_vms + netbox_vms) for
        # agent-originated VM mutations. When an agent reports a VM-mutating
        # CS_COMMAND_RESULT (delete_vm / reclone_vm / clone_lxc /
        # provision_unassigned), the hub drops + re-fetches that tenant's cached
        # VM lists so the Hypervisors view doesn't stay stale up to the 300s TTL
        # tick. Coalesced to ≤1 refresh / _VM_REFRESH_MIN_INTERVAL (5s) with a
        # trailing refresh after a burst — a 100-delete storm collapses to a
        # refresh at t=0 then one every 5s + a final trailing refresh. See
        # _schedule_vm_cache_refresh / _run_vm_cache_refresh.
        self._vm_refresh_last: Dict[str, float] = {}      # tenant_id → last refresh ts
        self._vm_refresh_pending: Dict[str, bool] = {}    # tenant_id → refresh requested during inflight
        self._vm_refresh_inflight: set = set()            # tenant_ids with a refresh task running
        # Per-spoke connection lifecycle events. Lets the WebUI distinguish
        # "never dialed" / "flapping every few seconds" / "clean-exit after
        # self-update" / "auth failed" — all of which previously collapsed to a
        # single "OFFLINE / Never connected" string. Ring buffer per spoke.
        self.spoke_events: Dict[str, deque] = {}
        # Maximum lifecycle events kept per spoke.
        self.spoke_event_limit = 100
        # Per-spoke recovery state for the watchdog (run_spoke_recovery_loop):
        # { spoke_id: {attempts, last_attempt_ts, next_retry_ts, gave_up,
        #              manual_pause, last_crash_sig, last_action, last_error,
        #              in_progress} }. Surfaced via GET_SPOKE_STATUS + the
        # /setup/diagnostics route so the WebUI and ab see recovery state.
        self.spoke_recovery: Dict[str, Dict[str, Any]] = {}
        # Spoke out-of-contact alerting (SpokeAlertMixin). Transient runtime state —
        # never persisted/committed; re-derives within one loop cycle after a hub
        # restart. _spoke_alerts is the active-alert store surfaced via /status +
        # /setup/diagnostics + /setup/spoke-alerts; _spoke_alert_tier tracks the last
        # emitted tier so alerts fire on TRANSITION only (no per-cycle log spam);
        # _spoke_absent_since seeds a clock for approved-but-never-seen spokes so
        # they still alert at 5/30 min. Decoupled from the recovery watchdog's 300s
        # RED — see spoke_alert_sync.py.
        self._spoke_alerts: Dict[str, Dict[str, Any]] = {}
        self._spoke_alert_tier: Dict[str, str] = {}
        self._spoke_absent_since: Dict[str, float] = {}
        # Fleet-availability alerting (FleetHealthAlertMixin) — per-tenant client-
        # sim fleet health (working/eligible); a persistent degraded status fires a
        # dashboard alert on the same /status channel. Transient runtime state,
        # never persisted. See fleet_health_alert.py.
        self._fleet_alerts: Dict[str, Dict[str, Any]] = {}
        self._fleet_alert_tier: Dict[str, str] = {}
        self._fleet_bad_since: Dict[str, float] = {}
        # "File a Bug" reports from the WebUI footer button. The WebUI POSTs an
        # explanation + browser console + raw HTML + html2canvas screenshot to
        # /api/bug-report; the hub stores the full artifacts under data_dir/bugs/
        # <id>/ and keeps this in-memory index (id -> summary metadata) for
        # ab to enumerate via GET_BUG_REPORTS. The [bug-report] marker line
        # in the hub log is what ab filters on; the index avoids re-filing.
        self.bug_reports: Dict[str, Dict[str, Any]] = {}
        # Maximum bug reports kept in memory.
        self.bug_report_limit = 50
        # Counter of messages handled in the current window.
        self.message_count = 0
        # Per-spoke count of messages dropped by the rate limiter (surfaced in
        # System → Hub Status so an aggressive limiter is visible, not silent).
        self.rate_limit_drops: Dict[str, int] = {}
        # Messages per second, computed periodically.
        self.mps = 0.0
        self.bytes_count = 0 # Total bytes sent/received in the current window
        self.throughput_mbps = 0.0 # Throughput in Mbps (or MB/s)
        self.message_history = deque(maxlen=10) # Last 10 seconds of counts
        # Per-spoke inbound message rate: raw count in the current 1s window,
        # a 10s history deque per spoke, and the computed msg/s — surfaced in
        # the Spokes/Agents tiles alongside tenant + online/offline.
        # Per-spoke message counters, history and computed rates.
        self.spoke_msg_count: Dict[str, int] = {}
        self.spoke_msg_history: Dict[str, deque] = {}
        self.spoke_mps: Dict[str, float] = {}

        # Handler that copies hub log records into the in-memory buffer.
        class HubLogHandler(logging.Handler):
            """Logging handler that appends formatted records to ``hub.logs``."""
            def __init__(self, hub):
                """Remember the hub whose buffer receives records."""
                # Initialise the base handler.
                super().__init__()
                self.hub = hub
            # Append each formatted record to the hub log buffer.
            def emit(self, record):
                """Append the formatted record to the hub log buffer."""
                # Canonical format (asctime + name + level + message) so the
                # in-memory hub log buffer is byte-identical in shape to the
                # /var/log/lm/hub.log stderr capture — uniform in the WebUI Logs
                # view and trivially de-duplicated against the disk file in
                # collect_error_logs/collect_all_logs (same record, same line).
                self.hub.logs.append(self.format(record))

        # Attach the handler to the Hub logger with the canonical format.
        log_handler = HubLogHandler(self)
        log_handler.setFormatter(logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'))
        logger.addHandler(log_handler)

        # Route hub-side cert-distribution activity (the le.distribution logger
        # in cert_distribution.py / hub_cert_distribution.py — per-target push
        # outcomes, hub self-install, LE_GET_CERT failures) into a dedicated
        # buffer merged into GET /setup/logs/le so it surfaces under WebUI Logs
        # → Certificates. The le spoke's own logs reach that tab via SPOKE_LOG
        # relay (agent_logs[le_sid]); this handler puts the hub's transport
        # activity in the same view. Same canonical format as HubLogHandler.
        class CertDistLogHandler(logging.Handler):
            """Logging handler that appends formatted records to ``hub.cert_dist_logs``."""
            def __init__(self, hub):
                """Remember the hub whose buffer receives records."""
                # Initialise the base handler.
                super().__init__()
                self.hub = hub
            # Append each formatted record to the cert-distribution buffer.
            def emit(self, record):
                """Append the formatted record; never raise from logging."""
                # A failed append must not break the caller's logging.
                try:
                    self.hub.cert_dist_logs.append(self.format(record))
                except Exception:  # noqa: BLE001 — never block a log emit
                    pass
        # Create the handler with the canonical format.
        cert_dist_handler = CertDistLogHandler(self)
        cert_dist_handler.setFormatter(logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'))
        # Pin the le.distribution logger to INFO so distribution activity
        # (per-target push outcomes, no-targets / all-current skips, hub
        # self-install) is ALWAYS captured into cert_dist_logs regardless of
        # the root level — without this, flipping the root to WARNING (or a
        # stale LOG_LEVEL) would silently filter the INFO lines and the
        # Certificates tab would show no distribution activity at all.
        _le_dist_log = logging.getLogger("le.distribution")
        _le_dist_log.setLevel(logging.INFO)
        _le_dist_log.addHandler(cert_dist_handler)

        # Route hub-side CS-bridge activity (the "CSBridge" logger) into a
        # dedicated buffer merged into GET /setup/logs/cs so it surfaces under
        # WebUI Logs → Simulations alongside the cs spoke's own relayed logs.
        # The bridge poller runs on the hub; without this its per-agent
        # ACTIVE/SKIP decision + re-queue/give-up/ack-failed lines land ONLY in
        # the "Hub" view, invisible to an operator triaging a stuck agent from
        # the Simulations tab. Same canonical format as HubLogHandler. Pin the
        # logger to INFO so decisions/outcomes are ALWAYS captured regardless of
        # the root level (mirrors the le.distribution pin above).
        # Handler that copies CS-bridge records into the Simulations buffer.
        class CSBridgeLogHandler(logging.Handler):
            """Logging handler that appends formatted records to ``hub.cs_bridge_logs``."""
            def __init__(self, hub):
                """Remember the hub whose buffer receives records."""
                # Initialise the base handler.
                super().__init__()
                self.hub = hub
            # Append each formatted record to the CS-bridge buffer.
            def emit(self, record):
                """Append the formatted record; never raise from logging."""
                # A failed append must not break the caller's logging.
                try:
                    self.hub.cs_bridge_logs.append(self.format(record))
                except Exception:  # noqa: BLE001 — never block a log emit
                    pass
        # Create the handler with the canonical format.
        cs_bridge_handler = CSBridgeLogHandler(self)
        cs_bridge_handler.setFormatter(logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'))
        # Pin the CSBridge logger to INFO and attach the handler.
        _cs_bridge_log = logging.getLogger("CSBridge")
        _cs_bridge_log.setLevel(logging.INFO)
        _cs_bridge_log.addHandler(cs_bridge_handler)
        # Route the hub-side Simulations ENGINE loggers (quota engine + central
        # poller + sim routes) into the Simulations (cs) log view too, so their
        # operational INFO lines surface under WebUI Logs → Simulations instead of
        # only the general Hub log. Reuses the CSBridge handler/deque — these are
        # all hub-side Simulations activity. (Verbose per-cycle diagnostics in
        # these modules are logged at DEBUG so they don't flood either view.)
        # Also send the simulation engine loggers to the same buffer.
        for _sim_logger_name in ("SimRoutes", "SimQuota", "CentralHubPoller", "MistHubPoller"):
            logging.getLogger(_sim_logger_name).addHandler(cs_bridge_handler)

        # Route hub-side Console-module activity (the "Console" logger) into a
        # dedicated buffer merged into GET /setup/logs/console so it surfaces
        # under WebUI Logs → Console. The console module is hub-native (VNC +
        # serial relay, credential handling, port learn/identify) with no spoke
        # of its own, so without this its lines land ONLY in the general "Hub"
        # view and the Console tab would be empty/absent. Same canonical format
        # as HubLogHandler; pin the logger to INFO so setup/teardown + outcome
        # lines are ALWAYS captured regardless of the root level (mirrors the
        # le.distribution / CSBridge pins above).
        # Handler that copies Console-module records into the Console buffer.
        class ConsoleLogHandler(logging.Handler):
            """Logging handler that appends formatted records to ``hub.console_logs``."""
            def __init__(self, hub):
                """Remember the hub whose buffer receives records."""
                # Initialise the base handler.
                super().__init__()
                self.hub = hub
            # Append each formatted record to the Console buffer.
            def emit(self, record):
                """Append the formatted record; never raise from logging."""
                # A failed append must not break the caller's logging.
                try:
                    self.hub.console_logs.append(self.format(record))
                except Exception:  # noqa: BLE001 — never block a log emit
                    pass
        # Create the handler with the canonical format.
        console_handler = ConsoleLogHandler(self)
        console_handler.setFormatter(logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'))
        # Pin the Console logger to INFO and attach the handler.
        _console_log = logging.getLogger("Console")
        _console_log.setLevel(logging.INFO)
        _console_log.addHandler(console_handler)

        # Route uncaught SYNC exceptions through the "Hub" logger so they land in
        # self.logs → Error Log tab (collect_error_logs) + AppBuilder, instead of
        # only local stderr. The asyncio-task counterpart is set at the top of
        # start(). See logging-observability-contract.md req 4.
        # Keep the previous hook so it still runs after ours.
        _prev_excepthook = sys.excepthook

        # Hook that logs uncaught exceptions to the Hub logger.
        def _hub_excepthook(exc_type, exc, tb):
            """Log an uncaught exception (except Ctrl-C), then defer to the previous hook."""
            # Log anything other than a keyboard interrupt.
            try:
                if not issubclass(exc_type, KeyboardInterrupt):
                    logger.error("Uncaught exception", exc_info=(exc_type, exc, tb))
            finally:
                # Always run the previous hook too.
                _prev_excepthook(exc_type, exc, tb)

        # Install the hook.
        sys.excepthook = _hub_excepthook

        # { spoke_id: websocket_connection } — StarletteWSAdapter wrapping a
        # FastAPI/uvicorn WebSocket on the unified :443 /ws/spoke route (the
        # former bare websockets.serve listener). Typed Any so the hub doesn't
        # depend on the websockets-lib Protocol type at the I/O boundary.
        self.active_connections: Dict[str, Any] = {}
        # { spoke_id: key_id last used to authenticate the active connection }
        # Used to reject a stale (rotated-out) session key reconnecting and
        # evicting a live current-key connection (zombie-after-outage guard).
        self.active_connection_key_ids: Dict[str, Optional[str]] = {}
        # { spoke_id: True once the spoke has proved it holds its session secret
        #   — either by presenting a valid secret in the connect auth frame OR by
        #   sending at least one hub-verified signed frame. Cleared on
        #   disconnect. Distinguishes a working spoke from a protocol-incompatible
        #   one (e.g. a legacy GenericLeafAgent) that connects but can NEVER adopt
        #   a session key, so LOAD_ROLE/GET_AVAILABLE_ROLES can fail fast instead
        #   of hanging to the request_response timeout. }
        self.spoke_authenticated: Dict[str, bool] = {}
        # { spoke_id: True once the spoke advertised ``enc="v1"`` in its auth
        #   frame AND app-layer encryption is enabled — the hub may AEAD-encrypt
        #   secret-bearing outbound frames to it. Cleared on disconnect. A
        #   legacy/non-capable spoke (or ``LM_APP_ENCRYPTION=0``) stays False →
        #   plaintext, so a new hub never sends ciphertext a legacy spoke can't
        #   decrypt (fail-safe, no fleet break). }
        self.spoke_enc_capable: Dict[str, bool] = {}
        # Spokes that advertised ``mtls_csr`` in their auth frame: they generate
        # their own mTLS key and send a CSR, so the hub never handles the key.
        self.spoke_mtls_csr_capable: Dict[str, bool] = {}
        # pk → the websocket currently held in mTLS enrollment-only mode.
        self._mtls_enrolling: Dict[str, Any] = {}
        # Spokes already diagnosed as connected-but-never-authenticated this
        # connection cycle (see _maybe_log_unauthenticated_agent). Cleared on
        # authenticate + disconnect so a re-trigger after a future regression
        # (or a reconnect that's still broken) emits a fresh ERROR rather than
        # silently suppressing it after the first one.
        self._unauth_warned_spokes: Set[str] = set()
        # Per-spoke last-re-delivery timestamp for _maybe_redeliver_session_key
        # (rate-limits re-pushing the current session key to a spoke that's
        # still signing with a previous/rotated-out key — missed rotation push).
        self._rotation_repush_at: Dict[str, float] = {}
        # Per-spoke last-re-provision timestamp for
        # _maybe_reprovision_hub_secret (rate-limits re-pushing the CURRENT
        # hub root secret to a spoke that just verified this Hub via an OLDER
        # entry in the rotation-window ``signatures`` list rather than the
        # newest secret — see the mutual-auth block below). Same rate-limit
        # instinct as ``_rotation_repush_at``: this fires once per handshake
        # after a match on the fallback list, and reconnects can happen in a
        # tight loop while a spoke is offline-flapping.
        self._hub_secret_repush_at: Dict[str, float] = {}
        # Key-clone probe state (surface G). When a spoke's CURRENT and a BACKUP
        # key are seen in simultaneous use from two DIFFERENT source IPs, we
        # cannot yet tell a real clone from a legitimate DHCP move that left a
        # stale/unclosed session behind. The watch closes both sockets and waits
        # through a grace period; only a fresh recurrence after grace escalates.
        self._clone_watch: Dict[str, dict] = {}
        # NAC (CPPM) spokes that are CONNECTED but UNCONFIGURED — i.e. no
        # nac_instances entry is bound to this spoke (or the bound instance has
        # no 'host'), so push_nac_config never delivered an UPDATE_CONFIG
        # with a usable host and the spoke's CPPMClient.host stays "". Querying
        # it every cycle returns "CPPM host not configured" forever, which the
        # endpoint_sync / realtime_ipam_nac_sync / cache_refresh loops would
        # otherwise spam into the hub log every cycle. Set in
        # push_nac_config (the single point the gap is detectable); cleared
        # when a host-bearing config is pushed; read by the nac query
        # loops to skip the spoke — one WARN at push time, not per-cycle INFO.
        self._nac_unconfigured_spokes: Set[str] = set()
        # NAC config pushes: one lock per spoke primary key so pushes to a
        # spoke run one at a time (push_nac_config), and strong refs for the
        # connect-time push tasks (_push_nac_config_on_connect).
        self._nac_push_locks: Dict[str, asyncio.Lock] = {}
        self._nac_push_tasks: set = set()
        # { spoke_id: ConnectionTelemetry }
        self.spoke_telemetry: Dict[str, Dict[str, Any]] = {}
        # { spoke_id: TokenBucket } for rate limiting non-heartbeat messages
        self.rate_limiters: Dict[str, TokenBucket] = {}
        # { correlation_id: response_data } for request-response bridging
        self.response_cache: Dict[str, Any] = {}
        # Outstanding request_response msg_ids awaiting an ack. The dispatch
        # path only stores a response_cache entry while its msg_id is in this
        # set, and request_response removes it on response OR timeout — so a
        # late ack that arrives after the waiter already timed out is dropped
        # instead of leaking an entry that is never popped (unbounded growth at
        # scale with periodic commands + occasional spoke slowness).
        self._outstanding_requests: set = set()
        # { msg_id: asyncio.Event } — the wake-up signal for a request_response
        # waiter. When a reply arrives, _route_spoke_reply stores it in
        # response_cache AND sets this event, so the waiter returns at once
        # instead of on its next poll tick. See request_response for the full
        # contract (the 1s fallback poll and why the cache is still the source
        # of truth).
        self._response_waiters: Dict[str, asyncio.Event] = {}
        # { msg_id: {"soft","hard","grace"} } — keepalive-extendable deadlines
        # for in-flight request_response waiters. A spoke servicing a slow
        # command emits SPOKE_PROGRESS frames (correlation_id == the request's
        # msg_id); each one pushes "soft" forward by another "grace" window so a
        # genuinely-working spoke isn't killed at the base timeout, capped by the
        # absolute "hard" ceiling so a truly-hung spoke still fails on schedule.
        self._progress_deadlines: Dict[str, Any] = {}
        # Hard-ceiling multiplier for the above (base timeout × this). Env-
        # overridable so an operator can widen the window for a very large
        # cluster without a code change. Default 6× (e.g. 30s base → up to 180s).
        # Read the hard-ceiling multiplier from env, at least 1.0.
        try:
            self._request_progress_hard_mult = max(
                1.0, float(os.environ.get("LM_REQUEST_PROGRESS_HARD_MULT", "6") or 6))
        except (TypeError, ValueError):
            # Invalid value: use 6x.
            self._request_progress_hard_mult = 6.0
        # Default per-request base window when a caller does not pass an explicit
        # `timeout=`. Historically 5s, which is wrong for a cloud fleet: a live
        # spoke with a lot to process (a big Proxmox cluster answering
        # PXMX_LIST_VMS, a role/deploy-status query on a busy console box, a
        # relayed sub-agent enumeration via SPOKE_RELAY) routinely needs longer
        # than 5s, and 5s is *below* the 8s SPOKE_PROGRESS keepalive interval, so
        # a keepalive command with the old default could never emit its first
        # heartbeat before the base deadline fired. 60s gives ~a minute of
        # no-communication tolerance before we call it a timeout; a genuinely
        # DISCONNECTED spoke still fails fast (send_to_spoke raises
        # ConnectionError immediately), so this only extends patience for a
        # connected-but-slow spoke. Env-overridable.
        # Read the default request timeout from env, at least 1.0 second.
        try:
            self._default_request_timeout = max(
                1.0, float(os.environ.get("LM_REQUEST_DEFAULT_TIMEOUT_S", "60") or 60))
        except (TypeError, ValueError):
            # Invalid value: use 60 seconds.
            self._default_request_timeout = 60.0
        # request_response msg_ids whose waiter already returned without a reply
        # (timeout or cancel), retained briefly (TTL below) so a late ack arriving
        # after the waiter left can be recognized + logged as "late" (DEBUG) rather
        # than mislabeled "unknown message ID" (WARNING) by mailbox.acknowledge —
        # request_response ids are never in mailbox.pending_ack, so the mailbox
        # can't tell a late request/response reply from a genuinely stray ack.
        # { msg_id: expire_ts }
        self._recent_request_timeouts: Dict[str, float] = {}
        # Live event-loop lag (seconds over the 1s tick), sampled by run_mps_loop.
        # Surfaced in the WebUI hub-health card so an operator can SEE when the hub
        # loop is saturated (the cause of fleet-wide WS backpressure / 1011 drops)
        # instead of grepping logs. Total request-timeout events since boot too.
        self._loop_lag: float = 0.0
        self._loop_lag_hist: "deque" = deque(maxlen=60)   # ~60s of samples
        # Total number of request timeouts since start.
        self._request_timeouts_total: int = 0
        # Timeouts since start, keyed spoke_id -> command_type -> count.
        self._request_timeouts_by_spoke: Dict[str, Dict[str, int]] = {}
        # Aligned with DRAIN_WINDOW_S (a spoke mid self-update can take up to
        # ~180s to git-pull, os._exit, relaunch, then flush its late FAILED
        # replies). A request that times out EARLY in that window gets its late
        # reply back MORE than 60s later; a 60s TTL let those fall through to
        # "unknown message ID" (WARNING). At 180s the late reply is recognized
        # + logged DEBUG ("late reply") instead. Entries are keyed by the
        # original msg_id, so a genuinely stray/spoofed ack with an unrelated
        # id still WARNs — no security-signal loss.
        self._RECENT_TIMEOUT_TTL = 180.0
        # Fire-and-forget broadcast command message_ids (SET_LOG_LEVEL,
        # CLEAR_LOGS, …) sent via the LOW-LEVEL send_to_spoke — NOT through
        # mailbox.push, so they're never in mailbox.pending_ack. The spoke still
        # returns a COMMAND_RESULT for each (every command acks), so without
        # this set those acks fall through to mailbox.acknowledge → "Received
        # acknowledgement for unknown message ID" WARNING on every broadcast
        # (e.g. every Clear-Logs click, every Enable-Debug toggle). Registering
        # them here lets the COMMAND_RESULT dispatch recognize a broadcast ack
        # and log it DEBUG (expected) instead of WARNING (stray). TTL-bounded
        # like _recent_request_timeouts; pruned on each new registration.
        # { msg_id: expire_ts }
        self._pending_broadcast_ids: Dict[str, float] = {}
        # How long a broadcast id waits for its acknowledgement.
        self._BROADCAST_ACK_TTL = 60.0
        # Spokes currently DRAINING (mid self-update — git pull then os._exit +
        # systemd relaunch). While draining the hub does NOT fire request/reply
        # commands (CS_CONFIG_UPDATE, ...) at the spoke: the spoke is about to
        # exit, so a request_response would just hang to its 5s timeout when the
        # WS drops mid-reply (the "Request Timeout: [CS_CONFIG_UPDATE] ... after
        # 5.0s" flood on Update). Instead config pushes are queued to the durable
        # mailbox (flush_mailbox delivers them on the next STABLE reconnect).
        # Marked three ways: (1) hub marks drain the instant it pushes SPOKE_UPDATE
        # (Update button — update_pipeline fan-out), (2) the spoke reports
        # ``draining: true`` in CS_TELEMETRY (refreshes/extends the window), and
        # (3) push_or_queue_to_spoke marks drain on a live-attempt timeout
        # (fallback for a missed signal). Cleared when the spoke reports
        # ``draining: false`` after its restart, or by the window expiring.
        # { spoke_id: drain_until_ts }
        self._draining_spokes: Dict[str, float] = {}
        # How long a spoke counts as draining.
        self.DRAIN_WINDOW_S = 180.0
        # Outstanding app-layer liveness probes (HUB_PING message_ids awaiting a
        # HUB_PONG). The inbound dispatch resolves the sending adapter's ping
        # waiter when a reply carrying one of these ids arrives, BEFORE the
        # mailbox/unknown-ack branch so a probe reply isn't mislogged as a stray
        # ack. See StarletteWSAdapter.ping / _install_active_connection.
        self._pending_liveness_nonces: set = set()
        # Replay / freshness protection on inbound signed frames (item 8B). The
        # wire is HMAC-SIGNED, not encrypted, and the signature verifies over the
        # body bytes — so a captured signed frame replays verbatim (same bytes →
        # same HMAC → accepted). TLS-verify-ON (item 7) closes the *capture* path
        # but not application-level replay; a delayed/replayed frame can still
        # re-apply stale state (worst case a replayed SPOKE_UPDATE_SESSION_KEY
        # forcing a spoke back to an old secret → desync). Defense-in-depth:
        # (1) reject frames whose header.timestamp is older than the window (or
        # more than a small skew in the future), and (2) dedupe exact message_id
        # replays within a TTL-bounded seen-set. Applied AFTER signature
        # verification, only to signed frames, so unsigned heartbeats cost
        # nothing and an attacker can't use it as an unauth flood vector.
        # { msg_id: expire_ts }; bounded by _prune_seen_message_ids (time-gated
        # to at most once per second — see _seen_prune_last_mono).
        self._seen_message_ids: Dict[str, float] = {}
        # -inf (not 0.0): time.monotonic() starts near zero on some platforms
        # (macOS), so a 0.0 seed would gate off every prune in the process's
        # first second.
        self._seen_prune_last_mono = float("-inf")  # monotonic ts of last seen-set prune
        # Freshness window for inbound signed frames, from env.
        self._REPLAY_WINDOW_S = float(os.environ.get("LM_REPLAY_WINDOW_S", "120"))
        # Max clock skew (seconds) a signed frame's timestamp may be into the
        # future before it's dropped as forged. Env-configurable like the replay
        # window above. Default 120s, matching the past-side window: real fleet
        # console/edge hosts drift off NTP (a ~5s then ~18s-fast console host had
        # every signed reply discarded, surfacing as "agent connected but no
        # serial ports" and a spoke out of contact for days). Replay is still
        # bounded by _REPLAY_WINDOW_S + message_id dedupe; this only caps
        # forged-future timestamps.
        self._REPLAY_FUTURE_SKEW_S = float(os.environ.get("LM_REPLAY_FUTURE_SKEW_S", "120"))
        # Seen message ids live for the replay window.
        self._REPLAY_SEEN_TTL = self._REPLAY_WINDOW_S  # seen-set lives for the window
        # Per-spoke throttle for replay/stale warnings so a replay flood doesn't
        # spam the log: { spoke_id: last_warn_ts }.
        self._replay_warn_last: Dict[str, float] = {}
        # Minimum seconds between replay warnings for one spoke.
        self._REPLAY_WARN_INTERVAL_S = 10.0
        # VNC console sessions (agent-terminates-WSS): session_id →
        # {queue, expires, ws_token, spoke_id, agent_id, tenant_id, vmid, node,
        # unique_id}.
        # The browser WS reads Proxmox→browser frames off ``queue`` (bytes) or
        # control tuples ("ready"/"error"/"disconnect"); VNC_FRAME_DOWN sends
        # the other way via send_to_spoke_command (fire-and-forget). 60s TTL.
        self.vnc_sessions: Dict[str, Dict[str, Any]] = {}
        # VNC write-lock: (agent_id, unique_id) → the session_id currently
        # allowed to send VNC_FRAME_DOWN (keyboard/mouse). Keyed by the agent
        # too because a unique_id names no agent (_vnc_lock_key). Every viewer
        # still gets their own vnc_sessions entry/queue (QEMU multiplexes the
        # screen to everyone); this is a purely hub-side gate layered on top so
        # only one viewer's input reaches the VM at a time, with an explicit
        # force-takeover to hand it to someone else. First connecting viewer
        # becomes the writer.
        self._vnc_writers: Dict[Tuple[str, str], str] = {}
        # Host-shell (xterm terminal) sessions: session_id → {queue, expires,
        # connected, ws_token, spoke_id, agent_id, tenant_id}. Fed by SHELL_OUT
        # via _handle_agent_relay_up; browser keystrokes go down as SHELL_IN.
        self.shell_sessions: Dict[str, Dict[str, Any]] = {}
        # Console serial sessions (Console role): session_id →
        # {queue, expires, connected, ws_token, spoke_id, tenant_id, port_id}. The
        # browser /ws/console-serial relay reads device→browser bytes off ``queue``
        # (or control tuples "ready"/"error"/"disconnect"); keystrokes go the other
        # way via send_to_spoke_command (CONSOLE_DATA, fire-and-forget). The TTL
        # only reaps sessions minted by POST /open that the browser never connects;
        # once ``connected`` the session is long-lived (interactive terminals idle).
        self.console_sessions: Dict[str, Dict[str, Any]] = {}
        # { spoke_id: latest CS_TELEMETRY payload } — full Client-Sim data
        # (proxmox/clients/simulations/central/reclone) relayed by the combined
        # Client-Sim spoke over the LM websocket. Tenant-scoped at read time via
        # module_metadata[spoke_id]["tenant_id"]. Mirrors spoke_telemetry's
        # in-memory pattern; not persisted (spoke re-pushes on reconnect).
        self.simulations_cache: Dict[str, dict] = {}
        # cs full-config sync (see push_cs_full_config): last full push per pk
        # (dedups reconnect vs CS_CONFIG_REQUEST vs drift/backstop pushes), the
        # connect-phase deferral marker (spoke_id -> (marked_at, due)), and
        # strong refs for the fire-and-forget push tasks.
        self._cs_full_push_ts: Dict[str, float] = {}
        # Connect-time deferrals and in-flight push tasks for the cs full-config sync.
        self._cs_connect_defer: Dict[str, list] = {}
        self._cs_push_tasks: set = set()
        # Warm-load persistence for the Client-Sim telemetry cache: on a hub
        # restart the Clients + VM Server views were blank until EVERY spoke
        # reconnected and re-pushed CS_TELEMETRY (the cache was in-memory only).
        # Persist it (encrypted, debounced by run_sim_cache_flush_loop) and
        # reload here so those views seed from last-known data immediately —
        # parity with nw_cache_load() below and the mailbox warm start. Reloaded
        # rows read OFFLINE (spoke_online = not-in-active_connections) until the
        # spoke reconnects, so stale data is visibly stale, never shown as live.
        # Where the simulations cache is persisted, a dirty flag, and the initial load.
        self._sim_cache_path = os.path.join(self.state.data_dir, "simulations_cache.json")
        self._sim_cache_dirty = False
        self._load_simulations_cache()
        # B3: one-shot persisted-blob guid migration. simulations_cache +
        # mailbox warm-start + spoke_last_seen are guid-keyed at read sites
        # but were RAW-keyed in the pre-guid era; fold OFFLINE spokes' entries
        # into the guid key space once at boot (sentinel-guarded, idempotent).
        # Runs after install_uuid_index rebuild (559) + mailbox load (531) +
        # simulations_cache load (above) so all three blobs are warm.
        self._migrate_persisted_blobs_to_guid()
        # Simulations module: tenant-scoped browser broadcast + slim cs-config store.
        self.simulations_broadcaster = SimulationsBroadcaster()
        # Persisted simulation runs and settings.
        self.simulations_store = SimulationsStore(self.state.data_dir)
        # Resolve a tenant github_token stored as a cloud vault reference
        # (``kv:<name>``) at read time, so the token can live in whichever
        # vault (Azure Key Vault or OCI Vault) is enabled instead of on disk.
        # No-op for inline tokens / no vault (self-hosted).
        # Install a resolver for vault-referenced GitHub tokens, best-effort.
        try:
            import cloud_vault as _kv

            # Resolver that looks up a vault reference.
            async def _gh_token_resolver(ref):
                """Resolve a cloud-vault reference to its secret value."""
                return await _kv.resolve_ref(self, ref)

            # Register the resolver with the store.
            self.simulations_store.set_secret_resolver(_gh_token_resolver)
        except Exception:  # noqa: BLE001 — resolver is optional
            # The resolver is optional; log and continue.
            logger.debug("github_token KV resolver not installed", exc_info=True)
        # audit log, and (opt-in) Azure NSG deny-rule auto-block.
        self.threat_monitor = ThreatMonitor(self)
        # In-process access sentinel (application-level tripwire): route its
        # anomalies (vault-contract breaches, canary trips, read-volume spikes)
        # into the threat monitor's audit + NSG-response pipeline. See
        # security/sentinel.py and docs/security-pentest.md §5J.
        # Wire the in-process sentinel to report anomalies to the threat monitor.
        try:
            from security import sentinel as _sentinel
            _sentinel.set_reporter(self.threat_monitor.note_anomaly)
        except Exception:
            # Log wiring failures without stopping startup.
            logger.exception("failed to wire security sentinel reporter")
        # Realtime alert engine (edge-triggered per-tenant alert-rule routing).
        self.alert_engine = AlertEngine(self)
        # Hub-local Proxmox template-backup repository (vzdump archives + metadata
        # on the hub's own disk). Populated by a Global-Admin-triggered backup
        # that the owning node's agent streams up. See routes/templates.py.
        # Load the template-backup repository.
        from template_repo import TemplateRepo
        self.template_repo = TemplateRepo(self.state.data_dir)
        # Hub-side Aruba Central status for CENTRALIZED processing mode, keyed by
        # tenant_id. Populated by CentralHubPoller (the spoke has no Aruba client
        # in centralized mode); read by SimulationsService as a synthetic "Hub
        # (centralized)" spoke. See simulations/central_hub_poller.py.
        self.central_hub_status: Dict[str, dict] = {}
        # Warm-start persistence for the per-tenant Central status (the Checks /
        # Central / Hardware / Client-Count dashboards in centralized mode). Without
        # this the dict is empty on boot and stays blank until the 5-min poller
        # cycle completes (token fetch + Central API calls) — a visibly empty
        # dashboard for minutes after every reboot/update. Persisted encrypted each
        # poll cycle and reloaded here so the dashboards seed from last-known data
        # immediately (the block carries fetched_at so staleness is visible), then
        # the poller refreshes it. The 1h client-count baseline persists separately
        # in ClientCountTracker (client_count_*.json).
        # Path of the persisted Central status, then load it and start the poller.
        self._central_status_path = os.path.join(self.state.data_dir, "central_hub_status.json")
        self._load_central_hub_status()
        self.central_hub_poller = CentralHubPoller(self)
        # GreenLake account management follows Central API's centralized processing path.
        self.account_compliance = AccountCompliance(self)
        self.credential_compliance = CredentialCompliance(self.account_compliance)
        # Hub-side Juniper Mist status for CENTRALIZED processing mode, keyed by
        # tenant_id. Populated by MistHubPoller (the spoke has no Mist client in
        # centralized mode); read by SimulationsService as a synthetic "Hub
        # (centralized)" spoke. MIRRORS the central_hub_status apparatus —
        # Central and Mist are separate products (not shared). See
        # simulations/mist_hub_poller.py.
        self.mist_hub_status: Dict[str, dict] = {}
        # Warm-start persistence for the per-tenant Mist status (the Checks /
        # Mist / Hardware / Client-Count dashboards in centralized mode). Same
        # rationale as central_hub_status: without it the dict is empty on boot
        # and stays blank until the 5-min poller cycle completes. Persisted
        # encrypted each poll cycle and reloaded here so the dashboards seed from
        # last-known data immediately, then the poller refreshes it. The 1h
        # client-count baseline persists separately in MistClientCountTracker
        # (mist_client_count_*.json).
        # Path of the persisted Mist status, then load it and start the poller.
        self._mist_status_path = os.path.join(self.state.data_dir, "mist_hub_status.json")
        self._load_mist_hub_status()
        self.mist_hub_poller = MistHubPoller(self)
        # Hub-side Central On-Prem status for CENTRALIZED processing mode, keyed
        # by tenant_id. A SECOND, independent Aruba Central instance (an on-prem
        # appliance) — same ArubaClient/API as cloud Central, separate config +
        # status slot so the two never step on each other. Populated by the
        # CentralHubPoller instance="central_on_prem" (the ONE poller class is
        # parameterized by instance); read by SimulationsService as a synthetic
        # "Hub (centralized)" spoke for the Central On-Prem tab. MIRRORS the
        # central_hub_status apparatus above.
        self.central_on_prem_hub_status: Dict[str, dict] = {}
        # Warm-start persistence — same rationale as central_hub_status: without
        # it the dict is empty on boot and the Central On-Prem dashboards stay
        # blank until the first 5-min poll completes. Persisted encrypted each
        # poll cycle (separate shard file) and reloaded here so the dashboards
        # seed from last-known data immediately, then the poller refreshes it.
        # Path of the persisted Central On-Prem status, then load it and start its poller.
        self._central_on_prem_status_path = os.path.join(self.state.data_dir, "central_on_prem_hub_status.json")
        self._load_central_on_prem_hub_status()
        self.central_on_prem_hub_poller = CentralHubPoller(self, instance="central_on_prem")
        # Directory for on-disk caches.
        self.cache_dir = os.path.join(self.state.data_dir, "cache")
        # Network Devices (nw) module: in-memory fleet + per-device cache,
        # persisted to cache/nw_data.json and reloaded on startup so the
        # Network Devices UI seeds from last-known data on a restart instead
        # of 503-ing until the nw spoke reconnects. See nw_cache.NwCacheMixin.
        # Initialise and load the network-devices cache.
        self.nw_cache_init()
        self.nw_cache_load()
        # Fleet OS updates: last check + run survive a restart (HubOsUpdatesMixin).
        self.osu_load_state()
        # TrueNAS (storage) cache twin — same atomic-persist + warm-start shape
        # as nw_cache (serves last-known data when the truenas spoke is offline).
        # Initialise and load the TrueNAS cache.
        self.truenas_cache_init()
        self.truenas_cache_load()
        self.syslog_cache_init()
        self.syslog_cache_load()
        # 7 days of 5-minute storage performance averages pushed by spokes.
        self.storage_perf = StoragePerfStore(lambda: getattr(self, "cache_dir", "."))
        self.storage_perf.load()
        # Certificates warm cache — same pattern as nw_cache so the Certificates
        # page renders last-known certs instantly (stale) instead of blocking on
        # a live LE_LIST_CERTS round-trip or 503-ing until the le spoke reconnects.
        # Initialise and load the certificates cache.
        self.le_cache_init()
        self.le_cache_load()
        # The hub data cache (warm_cache.WarmCacheMixin): every page reads from
        # here and a background refresher keeps it current (60s while a viewer
        # is logged in, 5 min otherwise). Persisted per namespace to
        # cache/warm/<ns>.bin as Fernet(zlib(json)) with the hub key — it holds
        # tenant data, so it is encrypted at rest like system.json.
        # Use hub encryption for cache files when available.
        try:
            from security.encryption import hub_encryption as _he
            _cache_enc, _cache_dec = _he.encrypt_bytes, _he.decrypt_bytes
        except Exception as e:  # noqa: BLE001 - hub_encryption is fail-closed in prod
            # No encryption available: cache files are stored plain.
            logger.warning("hub cache: encryption unavailable (%s) — files not encrypted", e)
            _cache_enc = _cache_dec = None
        # Initialise and load the warm cache.
        self.warm_cache_init(encrypt=_cache_enc, decrypt=_cache_dec)
        self.warm_cache_load()
        # In-memory global-search index (SearchIndexMixin): keeps the full
        # spoke-scoped result set per observed scope so /api/search serves from
        # memory instead of a live 5-spoke fan-out (+ the 30s prefix pre-fetch).
        # Build the search index.
        self.search_index_init()
        # Warm-start the per-device cert reports so the cert drill-down survives a
        # restart instead of blanking until the hourly distribution loop repopulates.
        try:
            # Warm-load per-device cert reports; skip on failure.
            self.warm_load_cert_device_reports()
        except Exception as e:  # noqa: BLE001
            logger.debug("cert_device_reports warm load skipped: %s", e)
        # Apply the configured session idle-timeout (minutes → seconds). Unset
        # leaves access.py's 60-minute default; 0 disables. A WebUI change
        # (/setup/session-timeout) re-applies this live.
        # Apply the saved session idle timeout, converted to seconds.
        try:
            import access as _access
            _mins = (self.state.get_global_config() or {}).get("session_idle_timeout_minutes")
            if _mins is not None:
                _access.set_session_idle_timeout(float(_mins) * 60)
        except Exception as _e:  # noqa: BLE001 - never block startup on this
            # Startup continues if this fails.
            logger.debug("apply session idle timeout at startup: %s", _e)
        # Apply the mTLS master switch from config (plumbed, default-off).
        # Turn mTLS on or off from saved config.
        try:
            from security import mtls as _mtls
            _mtls.set_runtime_enabled(
                (self.state.get_global_config() or {}).get("mtls_enabled"))
        except Exception as _e:  # noqa: BLE001
            # Startup continues if this fails.
            logger.debug("apply mtls_enabled at startup: %s", _e)
        # Re-register the hub's mTLS material paths written by cert distribution
        # (the CA bundle path persisted into global_config["mtls"] by
        # _install_cert_on_hub) so the readiness check sees them immediately
        # after a restart, without waiting for the next distribution sweep.
        # Re-register saved mTLS cert/key paths, if any.
        try:
            from security import mtls as _mtls
            _mcfg = ((self.state.get_global_config() or {}).get("mtls", {}) or {})
            if _mcfg.get("ca_path") or _mcfg.get("client_cert_path") or _mcfg.get("client_key_path"):
                _mtls.set_runtime_materials(
                    ca=_mcfg.get("ca_path"),
                    client_cert=_mcfg.get("client_cert_path"),
                    client_key=_mcfg.get("client_key_path"))
        except Exception as _e:  # noqa: BLE001
            # Startup continues if this fails.
            logger.debug("re-register mtls materials at startup: %s", _e)
        # File-a-Bug artifact store: each report's console.log / dom.html /
        # screenshot.png / report.json live under data_dir/bugs/<id>/ so the
        # large payloads never bloat the 500-line self.logs deque or the hub
        # log file. AppBuilder pulls them back via GET_BUG_REPORT for fix context.
        # Create the bug-report directory.
        self.bug_dir = os.path.join(self.state.data_dir, "bugs")
        try:
            os.makedirs(self.bug_dir, exist_ok=True)
        except Exception as e:
            # Log and continue if it cannot be created.
            logger.warning(f"[bug-report] could not create bug_dir {self.bug_dir}: {e}")
        # Rebuild the bug-report index from disk so GET_BUG_REPORTS isn't empty
        # after a restart (artifacts persist under bug_dir; the index didn't).
        try:
            # Rebuild the bug-report index; skip on failure.
            self.warm_load_bug_reports()
        except Exception as e:  # noqa: BLE001
            logger.debug("bug_reports warm load skipped: %s", e)
        # The hub is not ready until startup completes.
        self.is_ready = False
        # Overload self-protection: when memory (or, later, loop-lag) crosses a
        # watermark the hub enters PROTECT MODE — it sheds heavy read endpoints
        # (503 + Retry-After so the WebUI backs off) and rejects NEW spoke
        # connections, instead of paging to death or hanging. Cleared with
        # hysteresis. Threshold configurable via global_config["protect"].
        self._protect_mode = False
        # Why protect mode is on, for diagnostics.
        self._protect_reason = ""
        # In protect mode, shed inbound frames LARGER than this (bytes) BEFORE
        # the JSON parse — the parse of big telemetry frames is the CPU cost that
        # pegs the loop; heartbeats/acks are small and keep flowing. Tunable via
        # global_config["protect"].shed_bytes.
        self._protect_shed_bytes = 2048
        # Surgical-shed threshold: during protect, shed frames ONLY from spokes
        # whose TRUE offered rate is >= this (offenders); legit low-rate spokes'
        # telemetry flows through. Cached for the hot loop; refreshed each tick.
        self._protect_shed_min_mps = 50.0
        # Hub-process CPU sampler (its own state, independent of the box-wide
        # psutil.cpu_percent() in get_system_metrics). ~100%/core when the loop
        # is pegged — the direct "loop saturated" signal for protect mode.
        # Sample this process's CPU usage; prime the first reading.
        try:
            self._proc = psutil.Process()
            self._proc.cpu_percent(interval=None)  # prime the baseline
        except Exception:
            # psutil unavailable: no CPU sampling.
            self._proc = None
        self._proc_cpu = 0.0   # last hub-process CPU% (set each tick; ladder reads it)

        # ── Graceful-degradation escalation ladder (backpressure control loop) ──
        # BEFORE the blunt protect-mode shed above, a softer ladder tries to keep
        # the fleet USABLE under a burst instead of dropping everything:
        #   Rung 1  throttle the OFFENDING spoke(s) first — signal LM_BACKPRESSURE
        #           to just the loud talkers; they coalesce/merge LOCALLY and slow
        #           their send rate (the work moves to the spoke, per design).
        #   Rung 2  if the aggregate is still hot after that, broadcast a fleet-
        #           wide slow-down so every spoke coalesces + slows.
        #   Rung 3  last resort — the hub itself coalesces inbound telemetry
        #           (latest-per-spoke, bounded drain) so must-process frames
        #           (acks/COMMAND_RESULT) still get serviced. Real merge work
        #           still belongs on the spoke; this is only the safety net.
        #   Rung 4  protect mode (existing) — OOM/CPU hard watermark, blunt shed.
        # Levels 0..3 map to "normal / offenders-throttled / fleet-throttled /
        # hub-coalescing". Signals are sent only on state CHANGE (hysteresis in
        # run_backpressure_loop) so we never spam LM_BACKPRESSURE every tick.
        # Current degradation level (0 = normal).
        self._load_level = 0
        self._spoke_backoff = set()       # spoke_ids currently told to slow down
        self._fleet_backoff = False       # rung-2 broadcast active
        self._fleet_interval = 0.0        # current adaptive fleet slow-down interval (s)
        self._backoff_signaled = {}       # spoke_id -> last level we told it (dedup)
        self._backoff_interval = {}       # spoke_id -> last min_interval we told it (adaptive re-signal)
        self._backoff_since = {}          # spoke_id -> monotonic ts throttle began (release dwell)
        # Spokes that hit their per-spoke TokenBucket (burst+refill) THIS tick.
        # The bucket is the earliest, per-frame offender detector — feeding it
        # into the ladder means a bucket breach TELLS the spoke to slow down
        # (LM_BACKPRESSURE) instead of just silently dropping its frames. Reset
        # each tick by the ladder.
        self._rl_breached = set()
        # Event-driven VM transient-state overlay for the Simulations VM Server
        # table: {tenant_id: {vmid_str: {"state": str, "ts": float}}}. Set from
        # CS_PROGRESS (deleting/recloning/provisioning) + CS_COMMAND_RESULT
        # terminals (delete completed => "deleted" so the row drops immediately
        # until telemetry catches up). Applied in service._build_proxmox_data and
        # TTL-expired so a missed terminal frame never sticks a stale state.
        self._vm_live_state = {}
        # Soft watermark (default 0.8): when a spoke has consumed ≥80% of its
        # burst bucket it is SIGNALLED to slow down (proactive). The hard limit
        # (100%) is still a HARD DROP. Cached here and refreshed each 1s tick so
        # the hot message loop reads an attribute, not a config dict, per frame.
        self._rl_soft_frac = 0.8
        # DDoS enforcement. A correct client honors the 80% signal and never hits
        # 100%. A client that KEEPS hard-dropping after being told to slow is
        # broken/hostile — track it and (if enabled) disconnect + quarantine so
        # the hub stops spending json.loads+verify on its flood. Per-tick hard-
        # drop counts + how long each has been non-compliant while signalled.
        self._rl_harddrops = {}           # spoke_id -> hard drops THIS tick
        self._noncompliant_since = {}     # spoke_id -> monotonic ts flood-after-signal began
        self._quarantine = {}             # spoke_id -> monotonic ts quarantine expires
        # TRUE offered frames per spoke, counted at the TOP of the message loop
        # BEFORE the protect pre-parse shed — so under protect (where shed frames
        # never reach spoke_msg_count) we can still identify the loudest talkers
        # to disconnect. _spoke_recv accumulates; run_mps_loop snapshots it into
        # _spoke_offered each tick for the protect source-shed.
        self._spoke_recv = {}
        # Frames offered per spoke.
        self._spoke_offered = {}
        # Rung-3 receiver-side coalesce: latest-wins telemetry buffer, drained at
        # a bounded cadence by run_coalesce_drain_loop. Superseded snapshots are
        # merged away (counted) instead of each running the full ingest path.
        self._coalesce_pending = {}       # spoke_id -> (data, received_ts)
        self._telemetry_received = 0      # CS_TELEMETRY frames seen (rolling, per tick)
        self._telemetry_processed = 0     # CS_TELEMETRY frames actually ingested
        self._telemetry_coalesced = 0     # frames merged away (received but superseded)
        # MUST-PROCESS accounting — the load-test PROBE (and any correlation-
        # bearing ack) must survive every rung. Per-spoke last_seq + gap count
        # prove zero loss even while telemetry is being coalesced/shed.
        self._probe_state = {}            # spoke_id -> {"count":int,"last_seq":int,"gaps":int}
        # Edge-reported HTTPS-port scanner reports (HTTP_PROBE_REPORT): per-reporter
        # timestamps for the rate cap that stops a compromised edge from flooding
        # forged reports to poison the NSG blocklist. See _handle_edge_probe_report.
        self._edge_probe_reports = {}     # reporter spoke_id -> [ts, ...]
        # Maximum edge probe reports accepted per reporter per 10 minutes.
        self._EDGE_PROBE_MAX = 60         # max edge probe reports per reporter / 600s
        # App-edge login failures (APP_LOGIN_FAILURE): a rejected credential
        # against an app spoke's OWN WebUI login (currently just AppBuilder),
        # relayed up so repeat attempts count toward the SAME brute-force
        # threshold as a failed login against the hub itself. Shares the probe
        # path's per-reporter rate cap (_EDGE_PROBE_MAX) — a compromised edge
        # can flood forged failures just as easily as forged probe hits.
        self._app_login_failure_reports = {}  # reporter spoke_id -> [ts, ...]
        # An edge-reported PERIMETER block (shared/infra reporter → NSG) is
        # capped to this TTL and can NEVER escalate to permanent — bounding the
        # blast radius of a compromised perimeter edge to a short, self-expiring
        # nuisance. Tenant-side reports never touch the NSG (see below).
        self._EDGE_BLOCK_TTL_S = float(
            os.environ.get("LM_EDGE_BLOCK_TTL_S", "3600") or 3600)
        # Tenant-side threat response (A3 + Hard Revoke). A probe reported by a
        # TENANT node (spoke/agent behind a tenant firewall) must NOT touch the
        # Azure NSG — the Azure resources are not under attack, the tenant node
        # is. The response is location-scoped: hard-revoke the REPORTING node
        # itself (self-scoped, so a forged report from an owned tenant node can
        # only revoke itself — no cross-victim leverage), and on a coordinated
        # sweep (≥ _TENANT_PROBE_ESCALATE_NODES distinct nodes on the same tenant
        # within _TENANT_PROBE_WINDOW_S) escalate to hard-revoking that whole
        # tenant's fleet. These high-confidence signatures never fire on normal
        # SPA/API/agent traffic, so a trip means a real recon attempt.
        self._tenant_probe_trips = {}     # tenant_id -> {node_pk -> last_ts}
        # Distinct nodes needed to escalate a tenant probe, and the window they must fall in.
        self._TENANT_PROBE_ESCALATE_NODES = max(
            2, int(os.environ.get("LM_TENANT_PROBE_ESCALATE_NODES", "2") or 2))
        self._TENANT_PROBE_WINDOW_S = float(
            os.environ.get("LM_TENANT_PROBE_WINDOW_S", "600") or 600)
        # Operator canary endpoints (NODE_CANARY_HIT). A node reports that one of
        # its hub-assigned canary endpoints was touched (a definitive intrusion —
        # nothing legitimate ever requests one). Same per-reporter rate cap as the
        # probe path guards against a compromised edge flooding forged hits. The
        # per-node canary SET is supplied at runtime by an optional operator hook
        # (a private site-extension registers it via register_node_canary_provider);
        # a stock hub has no provider → pushes nothing → the fleet stays inert, and
        # nothing in this repo reveals which paths are canaries.
        self._canary_hit_reports = {}     # reporter spoke_id -> [ts, ...]
        self._node_canary_provider = None  # Optional[callable(node_id, tenant)->list]

    def register_node_canary_provider(self, provider) -> None:
        """Register the operator hook that returns a node's canary endpoint set.

        Called by an out-of-band private site-extension (``register(app, hub,
        ctx)``) so the sensitive endpoint/bait definitions live only on the hub,
        never in this public repo. ``provider(node_id, tenant_id)`` returns a list
        of ``{"path","status"?,"ctype"?,"body"?}`` dicts (or an empty list to
        assign none). ``push_config_to_spoke`` calls it on every (re)connect and
        pushes the result as ``NODE_CANARY_SET``. No provider registered → the
        push is skipped entirely."""
        # Store the provider.
        self._node_canary_provider = provider

    # Message classes for the escalation ladder. Config-overridable via
    # global_config["backpressure"]["classes"] (type -> class) so the policy is
    # a knob, not a hardcode. Correlation-bearing frames are ALWAYS must-process
    # regardless of type (a reply someone is waiting on is never coalesced).
    _MSG_CLASS_DEFAULT = {
        "HEARTBEAT": "skippable",
        "CS_TELEMETRY": "coalesce",
        "CS_CONFIG_REQUEST": "must",
        "CS_DOT1X_PROVISION": "must",
        "CS_DOT1X_RELEASE": "must",
        "CS_DOT1X_SYNC": "must",
        "SPOKE_LOG": "coalesce",
        "COMMAND_RESULT": "must",
        "LOADTEST_PROBE": "must",
    }

    def _classify_message(self, payload_type: str, has_corr: bool) -> str:
        """Declarative classification policy (must / coalesce / skippable) — the
        tested spec (test_backpressure_ladder.py) and the operator config-override
        surface (``backpressure.classes``). NOTE: the hot receive loop in
        ``handle_connection`` enforces this policy STRUCTURALLY inline via dedicated
        per-type branches (correlation_id→must, CS_TELEMETRY/SPOKE_LOG→coalesce,
        HEARTBEAT→skippable) rather than calling this per frame — so keep the two
        in lockstep when adding or reclassifying a message type.

        must → never dropped/coalesced (acks, replies, probes).
        coalesce → latest-wins, mergeable under pressure (telemetry, logs).
        skippable → a few may be dropped under pressure (heartbeats)."""
        # Requests awaiting a reply must always be processed.
        if has_corr:
            return "must"
        # Read any configured overrides for message classes.
        try:
            classes = (self.state.get_global_config() or {}).get(
                "backpressure", {}).get("classes", {}) or {}
        except Exception:
            # Config unavailable: no overrides.
            classes = {}
        # Use the override, then the default, then "coalesce".
        return classes.get(payload_type) or self._MSG_CLASS_DEFAULT.get(payload_type, "coalesce")

    def _backpressure_params(self) -> dict:
        """Live knobs for the ladder (Setup → General later). Soft marks sit
        BELOW the protect hard watermarks so we throttle gracefully first."""
        # Read the backpressure config section.
        try:
            cfg = (self.state.get_global_config() or {}).get("backpressure", {}) or {}
        except Exception:
            # Config unavailable: use all defaults.
            cfg = {}
        # Return each knob with its default.
        return {
            "enabled": bool(cfg.get("enabled", True)),
            # A single spoke over this msg/s is an "offender" (rung 1).
            "per_spoke_soft_mps": float(cfg.get("per_spoke_soft_mps", 50.0)),
            "per_spoke_clear_mps": float(cfg.get("per_spoke_clear_mps", 25.0)),
            # Aggregate signals that trip the fleet-wide rung-2 slow-down. These
            # sit BELOW the protect (blunt-shed) marks so the GRACEFUL slow-down
            # engages first. Calibrated from load data: a single node at ~6000
            # msg/s pegged the hub CPU at 100% while mps/lag were still under the
            # old 8000/0.30 marks — so nothing throttled and the loop ground at
            # 100%. Hub-process CPU is the earliest, truest saturation signal.
            # fleet_cpu_soft = engage the graceful slow-down here (well under the
            # 90% protect mark, so we THROTTLE spokes before we ever have to SHED).
            "fleet_cpu_soft": float(cfg.get("fleet_cpu_soft", 55.0)),   # %/core
            "fleet_cpu_clear": float(cfg.get("fleet_cpu_clear", 40.0)),
            # fleet_cpu_hard = the CPU at which we ask throttled spokes for the
            # MAXIMUM slow-down (coalesce_max_interval_s). Between soft and hard
            # the requested interval scales UP with CPU — the hotter it gets, the
            # slower we tell the spokes to send. Sits just under protect (90) so
            # the adaptive throttle keeps CPU out of protect entirely.
            "fleet_cpu_hard": float(cfg.get("fleet_cpu_hard", 85.0)),
            "fleet_lag_soft_s": float(cfg.get("fleet_lag_soft_s", 0.15)),
            "fleet_lag_clear_s": float(cfg.get("fleet_lag_clear_s", 0.06)),
            "fleet_soft_mps": float(cfg.get("fleet_soft_mps", 4000.0)),
            # In fleet mode, only throttle spokes ACTUALLY contributing load (mps
            # >= this). Quiet spokes (real infra at ~0.1/s) are NEVER throttled —
            # the slow-down targets the loud talkers, loudest-first, not everyone.
            "fleet_min_mps": float(cfg.get("fleet_min_mps", 5.0)),
            # ADAPTIVE throttle band: a throttled spoke is asked to conflate to an
            # interval scaled from _min (at fleet_cpu_soft) to _max (at
            # fleet_cpu_hard). Raise _max to push the fleet down harder when the
            # hub is hot (staler telemetry, but CPU stays out of protect).
            "coalesce_min_interval_s": float(cfg.get("coalesce_min_interval_s", 2.0)),
            "coalesce_max_interval_s": float(cfg.get("coalesce_max_interval_s", 15.0)),
            # Rung-3 hub drain cadence (process one latest snapshot per spoke).
            "hub_drain_interval_s": float(cfg.get("hub_drain_interval_s", 1.0)),
            # SAFETY CAPS (learned the hard way at ~800 spokes: the ladder's own
            # per-tick work must never compound the overload it's relieving).
            #  • drain_budget / drain_max_s — the rung-3 drain processes at most
            #    this many spokes, time-boxed; the rest stay superseded (that IS
            #    coalescing — we don't owe every snapshot). Bounds drain CPU.
            #  • max_signals_per_tick — cap LM_BACKPRESSURE sends per tick so a
            #    fleet-wide transition spreads over several ticks instead of
            #    signing 800 frames in one tick on the loop we're trying to free.
            "hub_drain_budget": int(cfg.get("hub_drain_budget", 100)),
            "hub_drain_max_s": float(cfg.get("hub_drain_max_s", 0.1)),
            "max_signals_per_tick": int(cfg.get("max_signals_per_tick", 100)),
            # DAMPING: once throttled, HOLD a spoke for at least this long before
            # even considering release — because a throttled spoke's MEASURED
            # rate collapses (it's coalescing to coalesce_min_interval_s), so
            # evaluating release on that suppressed rate would flap it every
            # window (throttle → rate drops → release → rate spikes → throttle).
            # Ramp down fast, release slow. 0 disables the hold.
            "release_dwell_s": float(cfg.get("release_dwell_s", 20.0)),
            # Soft-watermark fraction of the burst bucket at which we SIGNAL a
            # slow-down (0.8 = 80%). Hard drop still happens at 100%.
            "rl_soft_fraction": float(cfg.get("rl_soft_fraction", 0.8)),
            # DDoS enforcement — DEFAULT OFF: a legacy spoke that can't honor
            # LM_BACKPRESSURE would keep hard-dropping and get disconnected. Turn
            # on only once the fleet all speaks the backpressure protocol.
            #   ddos_disconnect      — enable disconnect+quarantine escalation
            #   ddos_grace_s         — how long a SIGNALLED spoke may keep
            #                          hard-dropping before it's disconnected
            #   ddos_min_harddrops   — min hard-drops/tick to count as flooding
            #   quarantine_s         — reconnect cooldown after a disconnect
            "ddos_disconnect": bool(cfg.get("ddos_disconnect", False)),
            "ddos_grace_s": float(cfg.get("ddos_grace_s", 30.0)),
            "ddos_min_harddrops": int(cfg.get("ddos_min_harddrops", 20)),
            "quarantine_s": float(cfg.get("quarantine_s", 120.0)),
            # PROTECT SOURCE-SHED (default ON): under protect the loop is pegged
            # just READING the flood; dropping-after-read can't free it. So the
            # loudest talkers are DISCONNECTED (bounded per tick) + briefly
            # quarantined, freeing loop time for real spokes' heartbeats (keeps
            # modules ONLINE) and /status (keeps the WebUI usable). Targets by
            # TRUE offered rate, so low-rate real modules are never touched.
            #   protect_shed_source    — enable it
            #   protect_shed_top_k     — max spokes disconnected per tick
            #   protect_shed_min_mps   — only spokes offering ≥ this (frames/s)
            #                            are eligible (spares real modules)
            #   protect_quarantine_s   — short reconnect cooldown for the shed
            "protect_shed_source": bool(cfg.get("protect_shed_source", True)),
            "protect_shed_top_k": int(cfg.get("protect_shed_top_k", 20)),
            "protect_shed_min_mps": float(cfg.get("protect_shed_min_mps", 50.0)),
            "protect_quarantine_s": float(cfg.get("protect_quarantine_s", 30.0)),
        }


    async def send_to_spoke(self, message: Message, signing_secret: Optional[str] = None):
        """
        The low-level send function used by the Mailbox.

        ``signing_secret`` overrides the key used to sign THIS one message.
        Rotation delivery and liveness probes can require the previous key a
        spoke still holds. When None, use the current key.
        """
        # Find the destination and its live connection.
        spoke_id = message.header.destination_id
        pk = self._primary_key(spoke_id)  # state key (guid once 2b2 migrates; == spoke_id until then)
        ws = self.active_connections.get(pk)

        # Only send if the spoke is connected.
        if ws:
            # Sign the message before sending
            header_dict = asdict(message.header)
            # Round the timestamp so both sides sign the same value.
            if "timestamp" in header_dict:
                header_dict["timestamp"] = round(header_dict["timestamp"], 6)

            # Payload as a dict.
            payload_dict = asdict(message.payload)

            # H4: AEAD-encrypt payload.data of secret-bearing frames to a
            # capable spoke (encrypt data → build body → HMAC-sign the encrypted
            # body → send). The AEAD key is the same secret that signs this frame:
            # for SPOKE_UPDATE_SESSION_KEY that's signing_secret (the PRE-rotation
            # key the spoke still holds) — and on the FIRST-EVER push
            # signing_secret is None (the never-keyed spoke has no key to decrypt
            # with), so the bootstrap push stays plaintext (refinement #1). For
            # every other type signing_secret is None → fall back to the spoke's
            # current session key. Skipped entirely for non-secret types, a
            # non-capable (legacy / kill-switch) spoke, or when encryption is off
            # — the gate is cheap (a frozenset membership + dict get) and the hot
            # path (heartbeats/commands/replies) is untouched on the wire.
            # Encrypt secret-bearing payloads for spokes that support it.
            _ptype = payload_dict.get("type")
            _encrypted_here = False
            if (encryption_enabled() and self.spoke_enc_capable.get(pk)
                    and _ptype in ENCRYPTED_TYPES):
                # A session-key push uses the explicit secret only.
                if _ptype == "SPOKE_UPDATE_SESSION_KEY":
                    _aead_secret = signing_secret  # None on first-ever push → skip
                else:
                    # Otherwise use the given secret or the spoke's current key.
                    _aead_secret = (signing_secret if signing_secret is not None
                                    else self.key_manager.current_session_secret(pk))
                # Encrypt in place when a key is available.
                if _aead_secret is not None:
                    wrap(_aead_secret, payload_dict)
                    _encrypted_here = bool(_aead_secret) and is_encrypted(payload_dict)
            if isinstance(_ptype, str) and _ptype in REQUIRED_ENCRYPTION_TYPES and not _encrypted_here:
                raise ConnectionError(f"{_ptype} requires encrypted spoke transport")

            # Encode to the wire form <sig>.<body> (body serialized ONCE, signed
            # over those exact bytes) so the spoke verifies received bytes without
            # re-serializing. signing_secret path = SPOKE_UPDATE_SESSION_KEY.
            # Sign and encode with the explicit secret if given, else the spoke's key.
            body = {"header": header_dict, "payload": payload_dict}
            if signing_secret is not None:
                wire = self.key_manager.encode_frame_with_secret(signing_secret, body)
            else:
                wire = self.key_manager.encode_frame(pk, body)
            # Count bytes for throughput stats.
            self.bytes_count += len(wire.encode())
            try:
                # Bound the send: a half-open (black-holed ESTAB) socket makes
                # ws.send() block on a full write buffer indefinitely, and a
                # spoke mid-restart after SPOKE_UPDATE leaves its connection in
                # CLOSING state. Either can hang the caller (the repo_sync fan-out
                # stalled here when spokes reconnected). wait_for caps it.
                await asyncio.wait_for(ws.send(wire), timeout=10.0)
            except (websockets.ConnectionClosed, websockets.InvalidState,
                    RuntimeError, ConnectionError, asyncio.TimeoutError) as e:
                # The socket was closed/closing/black-holed between the
                # active_connections lookup above and this send (eviction swap,
                # duplicate-process flap, or a spoke mid-restart after SPOKE_UPDATE
                # whose connection is CLOSING → websockets InvalidState, or a wedged
                # write buffer → TimeoutError). Surface as a clean ConnectionError
                # so push_or_queue_to_spoke queues the message for redelivery on
                # reconnect instead of hanging the caller or bubbling up as a
                # traceback storm ("InvalidState: connection is closing").
                #
                # Proactively evict the wedged socket: without this, a black-holed
                # ESTAB ws lingers in active_connections (eviction normally happens
                # only in handle_connection's finally on recv() exit) and the NEXT
                # push re-fetches the same dead ws and blocks another 10s — a
                # recurring per-attempt stall across retry/fan-out cycles until the
                # keepalive finally tears the TCP connection down. Evicting here
                # makes the next push queue for reconnect immediately. The `is ws`
                # guard preserves the owns_slot invariant: a concurrent reconnect
                # that already replaced the slot is NOT evicted (we drop only OUR
                # dead ws); handle_connection's finally then sees owns_slot=False
                # and leaves the live replacement's sibling state intact.
                # Drop the connection only if it is still the current one.
                if self.active_connections.get(pk) is ws:
                    self.active_connections.pop(pk, None)
                    self.active_connection_key_ids.pop(pk, None)
                    # Close it, ignoring errors.
                    try:
                        await ws.close()
                    except Exception:
                        pass
                # Tell the caller the send failed.
                raise ConnectionError(
                    f"Spoke {spoke_id} connection closed/blocked mid-send: {e}") from e
            # Count the sent message.
            self.message_count += 1
            # Any delivered UPDATE_CONFIG (connect push, a config save, an
            # admin re-push) means this connection now runs the hub's config.
            if _ptype == "UPDATE_CONFIG":
                mark_spoke_config_pushed(self, ws)
        else:
            # Not connected: fail the send.
            raise ConnectionError(f"Spoke {spoke_id} is not connected")

    def _arm_liveness_probe(self, spoke_id: str, websocket) -> None:
        """Arm the app-layer liveness probe on a freshly installed connection.

        ``StarletteWSAdapter.ping()`` needs a signing context (the spoke's
        session key) to send a HUB_PING; the adapter itself is transport-only
        and knows nothing of keys. The hub attaches this sender once the
        connection is active so a later ``_install_active_connection`` probe of
        this socket can ping it. Best-effort: a non-adapter websocket (the test
        fakes define their own ``ping()``) is left untouched.
        """
        # Only connections that support probing get a sender.
        if hasattr(websocket, "set_probe_sender"):
            # Sender that pings the spoke with a nonce.
            async def _sender(nonce):
                """Send a liveness ping carrying ``nonce``."""
                await self._send_liveness_ping(spoke_id, nonce)
            # Install the sender; failures are only logged.
            try:
                websocket.set_probe_sender(
                    _sender, on_complete=self._pending_liveness_nonces.discard)
            except Exception:  # noqa: BLE001 — never break install over probe wiring
                logger.debug("could not arm liveness probe for %s", spoke_id)

    async def _send_liveness_ping(self, spoke_id: str, nonce: str) -> None:
        """Send a signed HUB_PING to ``spoke_id``; the spoke's
        ``handle_system_command`` echoes the nonce in a COMMAND_RESULT whose
        ``correlation_id`` is this ping's ``message_id`` (= nonce), and the
        inbound dispatch resolves the adapter's ping waiter via
        ``resolve_pong(nonce)``. Raises if the spoke is not connected so the
        caller's probe treats it as dead."""
        # Build a signed HUB_PING carrying the nonce as its id.
        msg = Message(
            header=MessageHeader(
                message_id=nonce,
                timestamp=round(time.time(), 6),
                sender_id="hub",
                destination_id=spoke_id,
            ),
            payload=MessagePayload(type="HUB_PING", data={"nonce": nonce}),
        )
        # Remember the nonce so the reply can be matched.
        self._pending_liveness_nonces.add(nonce)
        # A history-key connection cannot verify a probe signed by the current
        # key. Use the key that authenticated this active socket.
        try:
            pk = self._primary_key(spoke_id)
            ws = self.active_connections.get(pk)
            key_id = (getattr(ws, "verified_current_key_id", None)
                      or self.active_connection_key_ids.get(pk))
            current = self.key_manager.keys.get(pk)
            signing_secret = None
            if key_id and (not current or key_id != current.key_id):
                key = next((k for k in self.key_manager.history.get(pk, [])
                            if k.key_id == key_id), None)
                if key is None:
                    raise ConnectionError("liveness probe key is no longer available")
                signing_secret = key.secret
            await self.send_to_spoke(msg, signing_secret=signing_secret)
        except Exception:
            self._pending_liveness_nonces.discard(nonce)
            raise


    async def _spoke_queue_snapshot(self) -> Dict[str, Any]:
        """Command-queue stats for every connected spoke, keyed by spoke label.

        Asked in parallel with a short timeout (spokes answer inline even when
        their queue is full); a spoke that does not answer is left out."""
        # Ask each connected spoke for SPOKE_GET_QUEUE_STATS at once.
        # AppBuilder runs its own agent, which has no command queue and never answers.
        ab = self.get_spoke_by_type("ab") if hasattr(self, "get_spoke_by_type") else None
        sids = [s for s in (getattr(self, "active_connections", {}) or {}) if s != ab]

        async def _one(sid):
            try:
                resp = await self.request_response(sid, "SPOKE_GET_QUEUE_STATS", {}, timeout=8.0)
                reply = ((resp or {}).get("payload", {}) or {}).get("data", resp) or {}
                return sid, reply.get("data", reply)
            except Exception:  # noqa: BLE001
                return sid, None
        results = await asyncio.gather(*(_one(s) for s in sids))
        # Keep only real stats, labelled with the spoke's human name.
        out = {}
        for sid, stats in results:
            if isinstance(stats, dict) and "inflight" in stats:
                try:
                    label = self._spoke_label(sid)
                except Exception:  # noqa: BLE001
                    label = sid
                out[label] = stats
        return out

    def _cached_fleet_health(self) -> Dict[str, Any]:
        """The last fleet snapshot; starts a background refresh if none is running.

        The snapshot asks slow spokes one after another (minutes in the worst case),
        far longer than AppBuilder waits for GET_HEALTH_REPORT (30 s), so the report
        never waits for it. The first report after a hub start has an empty fleet."""
        cache = self.__dict__.setdefault("_hc_fleet", {"data": {}, "task": None})

        async def _refresh():
            try:
                cache["data"] = await self._fleet_health_snapshot()
            except Exception as e:  # noqa: BLE001
                logger.warning("Fleet health snapshot failed: %s", e)

        if cache["task"] is None or cache["task"].done():
            cache["task"] = asyncio.create_task(_refresh())
        return cache["data"]

    async def _fleet_health_snapshot(self) -> Dict[str, Any]:
        """Data-quality signals for AppBuilder's health check.

        * ``autorack``: devices whose rack-from-name placement conflicts or
          cannot be done (the NetBox spoke's last sweep; cheap to read).
        * ``netbox_duplicates``: duplicate device groups (serial/MAC) from a
          dry-run dedupe, refreshed at most hourly because it reads every device.
        * ``netbox_churn``: changelog write rate and flapping fields (every 30 min).
        * ``dhcp_declines``: scopes holding DECLINEd addresses.
        * ``stale_versions``: spokes still out of date long after an update.
        Each part is optional; a spoke that is down or slow is left out."""
        import access as _access
        out: Dict[str, Any] = {}

        async def _ask(spoke, cmd, data, timeout):
            """One spoke call, unwrapped; None on any failure."""
            try:
                res = _access.unwrap_spoke(await self.request_response(spoke, cmd, data, timeout=timeout))
                return res if isinstance(res, dict) and res.get("status") != "ERROR" else None
            except Exception:  # noqa: BLE001
                return None

        def _brief(rows):
            """Name + reason for the first few report rows."""
            return [{"name": r.get("name"), "reason": r.get("reason"), "wanted": r.get("wanted"),
                     "current": r.get("current")} for r in (rows or [])[:10] if isinstance(r, dict)]

        # NetBox: the last auto-rack report, plus the hourly duplicate scan.
        ipam = self.get_spoke_by_type("ipam")
        if ipam:
            ar = await _ask(ipam, "NETBOX_AUTORACK_SWEEP", {"report": True}, 20.0)
            if ar and not ar.get("pending"):
                out["autorack"] = {"ts": ar.get("ts"), "named": ar.get("named"),
                                   "conflicts": len(ar.get("conflicts") or []),
                                   "cannot": len(ar.get("cannot") or []),
                                   "sample": _brief((ar.get("conflicts") or []) + (ar.get("cannot") or []))}
            cache = self.__dict__.setdefault("_hc_dedupe", {"ts": 0.0, "data": None})
            if time.time() - cache["ts"] >= 3600:
                cache["ts"] = time.time()
                dd = await _ask(ipam, "NETBOX_DEDUPE_DEVICES", {"apply": False}, 120.0)
                if dd is not None:
                    groups = dd.get("groups") or []
                    cache["data"] = {"ts": int(cache["ts"]), "scanned": dd.get("scanned"),
                                     "groups": len(groups),
                                     "sample": [{"key": g.get("key"), "name": g.get("survivor_name"),
                                                 "duplicates": len(g.get("duplicate_ids") or [])}
                                                for g in groups[:10]]}
            if cache["data"] is not None:
                out["netbox_duplicates"] = cache["data"]

            # Write churn from the NetBox changelog (flapping fields, write rate), every 30 min.
            ch = self.__dict__.setdefault("_hc_churn", {"ts": 0.0, "data": None})
            if time.time() - ch["ts"] >= 1800:
                ch["ts"] = time.time()
                cr = await _ask(ipam, "NETBOX_CHURN_REPORT", {"window_s": 1800}, 60.0)
                if cr is not None:
                    ch["data"] = {k: v for k, v in cr.items() if k != "status"}
            if ch["data"] is not None:
                out["netbox_churn"] = ch["data"]

        # DHCP: scopes with declined addresses (ARP conflicts on the wire).
        dhcp = self.get_spoke_by_type("dhcp")
        if dhcp:
            st = await _ask(dhcp, "DHCP_STATS", {}, 25.0)
            if st:
                out["dhcp_declines"] = [
                    {"subnet": s.get("subnet"), "declined": int(s.get("declined_addresses") or 0),
                     "total": int(s.get("total_addresses") or 0)}
                    for s in st.get("subnets") or []
                    if isinstance(s, dict) and int(s.get("declined_addresses") or 0) > 0]

        # Spokes the update pipeline has not managed to bring up to date.
        out["stale_versions"] = self._stale_spoke_versions(time.time())
        return out

    def _stale_spoke_versions(self, now: float) -> List[Dict[str, Any]]:
        """Connected spokes that have looked out of date for _UPDATE_STUCK_S (1 h).

        Out of date means older than the latest build of the spoke's repo, or a
        version the hub can't read (not .NN / MAJOR.MINOR). A normal rollout
        clears within minutes, so only a spoke still stuck after the grace
        period is reported; AppBuilder files an issue for it. That catches both
        a spoke that won't update and a hub that keeps a wrong version."""
        since = self.__dict__.setdefault("_hc_behind_since", {})
        stale, seen = [], set()
        for pk in list(self.active_connections):
            # Compare what the spoke reported with the latest for its repo.
            version = self.spoke_versions.get(pk)
            latest = self.latest_version_for_module(self.spoke_module_types.get(pk, ""))
            unreadable = version not in (None, "", "unknown") and _parse_nn(version) is None
            if not (unreadable or _version_behind(version, latest)):
                continue
            # Report it once it has stayed out of date past the grace period.
            seen.add(pk)
            first = since.setdefault(pk, now)
            if now - first >= _UPDATE_STUCK_S:
                stale.append({"spoke": (self.state.get_module_name(pk)
                                        or self.spoke_module_types.get(pk) or "unnamed spoke"),
                              "version": version, "latest": latest,
                              "stale_s": int(now - first)})
        # Forget spokes that caught up or went away.
        for pk in [k for k in since if k not in seen]:
            since.pop(pk)
        return stale

    async def request_response(self, spoke_id: str, command_type: str, data: Dict[str, Any], timeout: Optional[float] = None, signing_secret: Optional[str] = None) -> Dict[str, Any]:
        """Timed wrapper: feeds per-command latency to the health report."""
        t0 = time.time()
        try:
            return await LabManagerHub._request_response_impl(self, spoke_id, command_type, data, timeout, signing_secret)
        finally:
            try:
                _perf_telemetry.TELEMETRY.record_command(self._spoke_label(spoke_id), command_type, time.time() - t0)
            except Exception:  # noqa: BLE001 - telemetry must never affect the request
                pass

    async def _request_response_impl(self, spoke_id: str, command_type: str, data: Dict[str, Any], timeout: Optional[float] = None, signing_secret: Optional[str] = None) -> Dict[str, Any]:
        """
        Sends a command to a spoke and waits for its acknowledgement.

        ``timeout`` is the base wait window in seconds; when ``None`` the fleet
        default (``self._default_request_timeout``, env
        ``LM_REQUEST_DEFAULT_TIMEOUT_S``, 60s) is used. A ``SPOKE_PROGRESS``
        keepalive for this msg_id extends the soft deadline up to the hard
        ceiling, so a long-but-live command is not killed at the base window.

        ``signing_secret`` is passed through to ``send_to_spoke`` and is used
        only for ``SPOKE_UPDATE_SESSION_KEY`` delivery (sign with the
        pre-rotation secret the spoke still holds).

        A spoke that is mid self-update (``is_draining``) is about to
        ``os._exit`` and relaunch, so it cannot answer a live query. Rather than
        SEND one and burn the full timeout window — logging a "Timed out waiting
        for spoke response" ERROR for every background sync loop / status poll
        that happens to fire during the update (the "extra errors on Update"
        flood) — short-circuit with an instant, timeout-shaped result carrying
        an ``updating`` flag. The message text is kept byte-identical to a real
        timeout so every existing consumer (``push_or_queue_to_spoke``'s queue
        fallback, ``cs_bridge._is_timeout_message``'s retry) behaves exactly as
        before, just without the 60s hang. The ``updating`` flag lets the WebUI
        badge the node as updating instead of failed. The
        ``SPOKE_UPDATE_SESSION_KEY`` delivery leg (``signing_secret`` set) MUST
        still reach an alive-but-draining spoke, so it bypasses the guard.
        Config pushes never reach here draining: ``_drain_aware_config_push`` /
        ``push_if_live_or_queue`` queue to the durable mailbox first.
        """
        # No timeout given: use the default.
        if timeout is None:
            timeout = self._default_request_timeout
        # A draining spoke would not answer; return a timeout-shaped reply at once.
        if signing_secret is None and self.is_draining(spoke_id):
            logger.debug("%s draining (updating) — skipped live %s query",
                         spoke_id, command_type)
            return {"status": "ERROR",
                    "message": "Timed out waiting for spoke response",
                    "updating": True, "draining": True}
        # New message id; log the request with secrets redacted.
        msg_id = str(uuid.uuid4())
        # Avoid copying and formatting payloads when DEBUG is disabled.
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug("Request: %s -> %s [%s] data=%s",
                         msg_id, spoke_id, command_type, _redact(command_type, data))
        # Build the request message.
        msg = Message(
            header=MessageHeader(
                message_id=msg_id,
                timestamp=time.time(),
                sender_id="hub",
                destination_id=spoke_id,
                # Tells the spoke when we stop waiting, so it can skip the
                # command if it is still queued by then.
                ttl=int(timeout) + 1,
            ),
            payload=MessagePayload(type=command_type, data=data)
        )

        # ── Waiting for the reply ─────────────────────────────────────────
        #
        # How a reply reaches us: the spoke answers with a frame whose
        # correlation_id == msg_id. _route_spoke_reply stores it in
        # response_cache[msg_id] (only while msg_id is in
        # _outstanding_requests, so a late reply cannot leak) and then sets
        # our wake event. We pop the cache entry and return it.
        #
        # R1 (docs/performance-scan.md, 2026-10 re-scan): this used to poll
        # response_cache every 100ms, which added about 50ms on average to
        # every one of the ~290 request_response call sites and woke the
        # event loop 10x a second per in-flight request. Now the reply wakes
        # us directly. Three rules keep that change safe:
        #
        # 1. response_cache stays the single source of truth. The event only
        #    means "go look". Every wake-up, including the first, checks the
        #    cache BEFORE the deadline, so a reply that lands exactly at the
        #    deadline still wins (the old loop could lose that race).
        # 2. A fallback poll (every _RESPONSE_FALLBACK_POLL_S at most) still
        #    re-checks the cache. That covers any writer that fills
        #    response_cache without setting the event (test harnesses, or a
        #    hub object built without __init__), and re-reads the deadline,
        #    which a SPOKE_PROGRESS keepalive may have pushed forward.
        # 3. Everything is registered BEFORE send_to_spoke. send_to_spoke
        #    awaits the socket write, and the old code only added msg_id to
        #    _outstanding_requests AFTER it. A fast spoke whose reply was
        #    processed during that await was treated as an "unknown ack",
        #    dropped, and the caller waited out the full timeout. The
        #    liveness ping (_send_liveness_ping) already registers first for
        #    the same reason.
        #
        # Deadlines (unchanged): "soft" starts at timeout and each
        # SPOKE_PROGRESS frame pushes it to now + timeout, never past "hard"
        # (timeout x _request_progress_hard_mult). See the
        # _progress_deadlines init.
        # Get the waiter map, creating it on hub objects built without __init__.
        waiters = getattr(self, "_response_waiters", None)
        if waiters is None:  # hub object built without __init__ (tests)
            waiters = self._response_waiters = {}
        # Wake-up event, start time and soft/hard deadlines.
        wake = asyncio.Event()
        start_time = time.time()
        prog = {"soft": start_time + timeout,
                "hard": start_time + timeout * self._request_progress_hard_mult,
                "grace": timeout}
        # Register the request as outstanding.
        self._outstanding_requests.add(msg_id)
        self._progress_deadlines[msg_id] = prog
        waiters[msg_id] = wake
        # Track whether a reply arrived and whether the send happened.
        settled = False
        sent = False
        # Send, then wait for the reply.
        try:
            # A send failure (spoke not connected, socket closed mid-send)
            # raises ConnectionError to the caller exactly as before; the
            # finally below unregisters everything.
            await self.send_to_spoke(msg, signing_secret=signing_secret)
            # Poll until a reply arrives or the deadline passes.
            sent = True
            while True:
                # Reply arrived: take it, log it and return it.
                if msg_id in self.response_cache:
                    result = self.response_cache.pop(msg_id)
                    # Bulk replies can be large: disabled DEBUG must not walk
                    # or stringify them on the hub's event loop.
                    if logger.isEnabledFor(logging.DEBUG):
                        logger.debug("Response: %s received from %s: %s",
                                     msg_id, spoke_id, _redact(command_type, result))
                    settled = True
                    # Single choke point for the durable agent→role registry:
                    # EVERY hub-issued LOAD_ROLE / UNLOAD_ROLE flows through here
                    # (WebUI load, provision, tenant install, role-pool auto-load,
                    # relocate), so recording the assignment here keeps the
                    # persisted set consistent across all of them — the role
                    # sub-spoke is re-pushed on the agent's next reconnect.
                    self._track_role_rpc(spoke_id, command_type, data, result)
                    return result
                # Stop waiting once the earlier deadline passes.
                now = time.time()
                deadline = min(prog["soft"], prog["hard"])
                if now >= deadline:
                    break
                # clear() before waiting so a stale set() can never turn this
                # into a busy loop. Nothing is lost: the cache was just
                # checked, and a reply arriving from here on sets it again.
                wake.clear()
                # Wait for the wake-up or the fallback poll interval.
                try:
                    await asyncio.wait_for(
                        wake.wait(),
                        timeout=min(deadline - now, _RESPONSE_FALLBACK_POLL_S))
                except asyncio.TimeoutError:
                    pass  # fallback poll tick or deadline: loop re-checks both

            # Subject (the hostname/appliance/device the request operates on)
            # instead of the opaque msg_id UUID — the recurring "UUID instead
            # of a name" complaint. Falls back to a short req=<first8> hint for
            # correlation with the DEBUG request/response lines (full msg_id
            # stays there) when no subject is derivable from the payload.
            # Timed out: log what was asked and how long it waited.
            _subject = _request_subject(command_type, data) or f"req={msg_id[:8]}"
            _elapsed = round(time.time() - start_time, 1)
            logger.error(f"Request Timeout: [{command_type}] {_subject} from {self._spoke_label(spoke_id)} after {_elapsed}s")
            # Count the timeout.
            try:
                self._request_timeouts_total += 1
                per_spoke = self._request_timeouts_by_spoke.setdefault(spoke_id, {})
                per_spoke[command_type] = per_spoke.get(command_type, 0) + 1
            except Exception:  # noqa: BLE001
                pass
            # Return a timeout error.
            return {"status": "ERROR", "message": "Timed out waiting for spoke response"}
        finally:
            # Drop the waiter so a late ack can't leak a response_cache entry.
            # Remove the request from all tracking maps.
            self._outstanding_requests.discard(msg_id)
            self._progress_deadlines.pop(msg_id, None)
            waiters.pop(msg_id, None)
            # Remember timed-out ids so late replies are recognised.
            if sent and not settled:
                # Waiter returned without a reply (timeout or cancel). A late ack
                # may still arrive from the spoke; remember the id briefly so the
                # receive path can log it as "late" (DEBUG) instead of "unknown".
                # Skipped when the send itself failed: nothing went out, so no
                # reply can come back.
                self._recent_request_timeouts[msg_id] = time.time() + self._RECENT_TIMEOUT_TTL
                self._prune_recent_timeouts()

    async def push_or_queue_to_spoke(self, spoke_id: str, command_type: str,
                                     data: Dict[str, Any], timeout: Optional[float] = None) -> Dict[str, Any]:
        """Best-effort synchronous push to a spoke, with a durable queue-on-
        reconnect fallback instead of an outright failure.

        Config-push routes (hub-config, central-api, sim-conf, ...) used a
        bare ``request_response`` — if the spoke happened to be mid-reconnect
        (self-update restart, brief network blip) ``send_to_spoke`` raises
        ``ConnectionError`` immediately and the caller reported "pushed to 0
        spokes" even though the spoke is genuinely approved and about to come
        back in a few seconds. This tries the live path first (the common
        case), and on failure — including a request_response timeout, which
        means "no reply", not "the spoke rejected it" — falls back to
        ``mailbox.push``, the SAME durable delivery SPOKE_UPDATE already
        relies on: the message becomes a real ``pending_ack`` entry
        (persisted to disk — survives a hub restart), retried on the
        exponential backoff schedule, and once the retry loop sees the spoke
        genuinely has no live connection, moved to its offline queue for
        delivery in full the moment it reconnects (``flush_mailbox``, called
        from ``handle_connection``). Applies equally to an agent-hosting
        spoke — an agent-targeted SPOKE_RELAY is just another command_type
        here, so the same fallback covers agent commands routed through it.

        Returns ``{"status": "ok", "queued": bool, "result"|"message": ...}``.
        Callers should surface ``queued`` distinctly (e.g. "queued — applies
        on reconnect") rather than claiming the change is live immediately.
        """
        # Try a live request first.
        try:
            result = await self.request_response(spoke_id, command_type, data, timeout=timeout)
            # A timeout return (no reply at all) means "unreachable", not "the
            # spoke rejected it" — queue it. A real ERROR reply from the spoke
            # is a genuine refusal; queuing that would just repeat the same
            # rejection forever, so only the timeout shape falls through.
            # A plain timeout is treated as "spoke unreachable".
            if (isinstance(result, dict) and result.get("status") == "ERROR"
                    and result.get("message") == "Timed out waiting for spoke response"):
                # A timeout means "no reply" — the spoke is likely mid self-update
                # (its loop free but about to os._exit, or already restarting) and
                # missed the drain signal (e.g. a non-cs spoke with no CS_TELEMETRY
                # path, or a spoke that exited before its first draining frame).
                # Mark it draining for a short window so subsequent pushes skip the
                # 5s live wait and queue directly instead of timing out again.
                # Only on a REAL timeout: re-marking on the draining short-circuit
                # itself would refresh the window forever (every 45s reconcile
                # tick < 90s window) and the spoke could never be live-pushed again.
                # Assume the spoke is restarting unless already known to be draining.
                if not result.get("draining"):
                    self.mark_draining(spoke_id, window=90.0)
                raise TimeoutError("no reply — spoke may be reconnecting")
            # Live push succeeded.
            return {"status": "ok", "queued": False, "result": result}
        except Exception as exc:
            # Live push failed: log it and queue the command in the mailbox.
            logger.warning(
                f"push_or_queue_to_spoke: live push of {command_type} to {spoke_id} "
                f"failed ({exc}); queuing for delivery on reconnect."
            )
            # Build the queued message.
            msg = Message(
                header=MessageHeader(
                    message_id=str(uuid.uuid4()), timestamp=time.time(),
                    sender_id="hub", destination_id=spoke_id,
                ),
                payload=MessagePayload(type=command_type, data=data),
            )
            # Queue for delivery when the spoke reconnects.
            await self.mailbox.push(msg, self.send_to_spoke)
            return {
                "status": "ok", "queued": True,
                "message": f"{spoke_id} temporarily unreachable — queued for delivery on reconnect.",
            }

    def _prune_recent_timeouts(self) -> None:
        """Drop expired entries from ``_recent_request_timeouts`` (called on each
        new addition so the dict stays bounded)."""
        # Keep only entries that have not expired.
        now = time.time()
        self._recent_request_timeouts = {k: v for k, v in self._recent_request_timeouts.items()
                                         if v > now}

    def _register_broadcast_ack(self, msg_id: str) -> None:
        """Register a fire-and-forget broadcast command id so its COMMAND_RESULT
        ack is recognized (logged DEBUG) instead of mislabeled "unknown message
        ID" (WARNING) by mailbox.acknowledge — broadcast sends go through the
        low-level send_to_spoke, NOT mailbox.push, so the id is never in
        pending_ack. TTL-bounded + pruned on each call."""
        # Ignore empty ids.
        if not msg_id:
            return
        # Record the id with its expiry, then prune expired ids.
        now = time.time()
        self._pending_broadcast_ids[msg_id] = now + self._BROADCAST_ACK_TTL
        self._pending_broadcast_ids = {k: v for k, v in self._pending_broadcast_ids.items()
                                       if v > now}

    async def send_setup_to_spoke(self, message: Message) -> None:
        """Send a connect-time setup push (hub secret, URL, watchdog, ...) whose
        COMMAND_RESULT ack nobody awaits; registering the id keeps that ack at
        DEBUG instead of the "unknown message ID" WARNING."""
        self._register_broadcast_ack(message.header.message_id)
        await self.send_to_spoke(message)

    # ── spoke drain state (mid self-update) ─────────────────────────────────
    def mark_draining(self, spoke_id: str, window: float = None) -> None:
        """Mark a spoke as DRAINING (mid self-update) for ``window`` seconds
        (default DRAIN_WINDOW_S). While draining the hub queues config pushes to
        the durable mailbox instead of firing a 5s request_response that would
        time out when the spoke exits mid-reply. Idempotent + refreshes the
        window on each call (a spoke reporting ``draining: true`` every 10s
        keeps the window extended across a long git pull)."""
        # Ignore empty ids; default the window.
        if not spoke_id:
            return
        if window is None:
            window = self.DRAIN_WINDOW_S
        # Record when draining ends.
        self._draining_spokes[self._drain_key(spoke_id)] = time.time() + window

    def _drain_key(self, spoke_id: str) -> str:
        """Drain state is keyed by the spoke's PRIMARY key. Callers mix the raw
        connect-id (CS_TELEMETRY ingest: ``cs-svr-01``) and the guid primary key
        (push fan-out / SPOKE_UPDATE: ``a1e70438-…``); without normalizing, the
        telemetry ``draining: false`` clear never matched the guid mark and a
        drained cs spoke stayed short-circuited forever."""
        # Map to the primary key; fall back to the raw id.
        try:
            return self._primary_key(spoke_id)
        except Exception:  # noqa: BLE001
            return spoke_id

    def is_draining(self, spoke_id: str) -> bool:
        """True if the spoke is within its drain window (mid self-update)."""
        # Ignore empty ids.
        if not spoke_id:
            return False
        # Look up when draining ends.
        spoke_id = self._drain_key(spoke_id)
        until = self._draining_spokes.get(spoke_id)
        if until is None:
            return False
        # Expired: clear the entry.
        if time.time() > until:
            # Window expired — the spoke never reported ``draining: false`` (e.g.
            # the update failed and it restarted on the old code, or it's gone).
            # Drop the entry so the hub resumes normal live pushes.
            self._draining_spokes.pop(spoke_id, None)
            return False
        # Still draining.
        return True

    def clear_draining(self, spoke_id: str) -> None:
        """Clear drain state (the spoke reported ``draining: false`` after its
        restart — it's back for good)."""
        # Remove the drain entry.
        if spoke_id:
            self._draining_spokes.pop(self._drain_key(spoke_id), None)

    def _clear_drain_on_update_reply(self, spoke_id: str, corr_id: str, reply: Any) -> None:
        """A spoke that answers its SPOKE_UPDATE is not restarting — the restart
        path os._exit(3)s without replying ("Already up to date", pull error,
        ...). End the drain now instead of short-circuiting every request to it
        as a timeout for the rest of DRAIN_WINDOW_S. Two replies still mean a
        restart/reload is under way and keep the drain."""
        # Only act on replies to a pending SPOKE_UPDATE.
        pending = self.mailbox.pending_ack.get(corr_id)
        if not pending or getattr(pending[0].payload, "type", None) != "SPOKE_UPDATE":
            return
        # "Already in progress" or "reloading" mean it really is restarting.
        message = str((reply or {}).get("message") or "") if isinstance(reply, dict) else ""
        if "already in progress" in message or "reloading" in message:
            return
        # Otherwise it is not restarting: clear draining.
        self.clear_draining(spoke_id)

    async def _drain_aware_config_push(self, spoke_id: str, command_type: str,
                                       data: Dict[str, Any], timeout: Optional[float] = None) -> Dict[str, Any]:
        """Config-push (CS_CONFIG_UPDATE) that respects spoke drain state.

        While the spoke is DRAINING (mid self-update — about to os._exit +
        relaunch), skip the 5s live ``request_response``: the spoke is about to
        drop its WS, so the request would just time out when it exits mid-reply
        (the "Request Timeout: [CS_CONFIG_UPDATE] ... after 5.0s" flood on
        Update). Queue straight to the durable mailbox instead — its immediate
        send still reaches an alive-but-draining spoke (whose loop is free: the
        update runs in asyncio.to_thread, so CS_CONFIG_UPDATE processes
        normally and writes config to disk before the restart), and if the
        spoke already exited the send fails + the message stays in pending_ack
        for flush_mailbox to deliver on the next STABLE reconnect. Either way
        the config lands once the spoke is back for good; no 5s hang, no ERROR
        log, no reconnect-flap storm.

        When NOT draining, a normal push_or_queue_to_spoke (live attempt with a
        queue-on-unreachable fallback)."""
        # Draining: queue the push instead of a live request.
        if self.is_draining(spoke_id):
            msg = Message(
                header=MessageHeader(
                    message_id=str(uuid.uuid4()), timestamp=time.time(),
                    sender_id="hub", destination_id=spoke_id,
                ),
                payload=MessagePayload(type=command_type, data=data),
            )
            await self.mailbox.push(msg, self.send_to_spoke)
            logger.info("%s draining — %s queued (skipped live request_response)",
                        spoke_id, command_type)
            return {"status": "ok", "queued": True, "draining": True}
        # Not draining: push live, queuing on failure.
        return await self.push_or_queue_to_spoke(spoke_id, command_type, data, timeout=timeout)

    def _prune_seen_message_ids(self) -> None:
        """Drop expired entries from ``_seen_message_ids`` (called on each new
        addition so the replay seen-set stays bounded — it never grows past the
        number of distinct message_ids received within the replay window).

        Time-gated to at most once per second: the rebuild is O(seen-set) and
        ran on the event loop for every inbound signed frame, which at scale
        was pure per-frame overhead. Worst case the set now carries one extra
        second of expired ids; replay-dedupe semantics are unchanged."""
        # Prune at most once per second.
        now = time.monotonic()
        if now - self._seen_prune_last_mono < 1.0:
            return
        self._seen_prune_last_mono = now
        # Keep only ids whose expiry is in the future.
        wall = time.time()
        self._seen_message_ids = {k: v for k, v in self._seen_message_ids.items()
                                  if v > wall}

    def _replay_warn(self, spoke_id: str, reason: str) -> None:
        """Emit a replay/stale WARNING at most once per
        ``_REPLAY_WARN_INTERVAL_S`` per spoke so a replay flood doesn't spam."""
        # Throttle per spoke.
        now = time.time()
        sid = self._primary_key(spoke_id)
        last = self._replay_warn_last.get(sid, 0.0)
        # Warn when the interval has passed; otherwise log at debug.
        if now - last >= self._REPLAY_WARN_INTERVAL_S:
            self._replay_warn_last[sid] = now
            logger.warning("Dropping frame from %s: %s", spoke_id, reason)
        else:
            logger.debug("Dropping frame from %s: %s (throttled)", spoke_id, reason)

    def _check_freshness_and_replay(self, spoke_id: str, msg_data: Dict[str, Any]) -> bool:
        """Replay/freshness gate for an inbound SIGNED frame (item 8B).

        Returns True to accept, False to drop. Two checks, both AFTER signature
        verification (only signed frames reach here):

        1. **Timestamp freshness**: ``header.timestamp`` must be within
           ``_REPLAY_WINDOW_S`` of now (and not more than
           ``_REPLAY_FUTURE_SKEW_S`` in the future). A frame older than the
           window is a replay candidate; a far-future timestamp is forged/skew.
           A signed frame with no timestamp (shouldn't happen — the protocol
           stamps every header) is allowed through with a debug log rather than
           dropped, so a weird-but-legitimate frame isn't bricked by v1.
        2. **message_id dedupe**: an exact message_id seen within the window is
           a verbatim replay → drop. New ids are recorded with a TTL.

        Both are cheap (dict ops) and the seen-set is pruned each add so it's
        bounded by the distinct-id count within the window."""
        # Read the frame timestamp, if present.
        header = msg_data.get("header") or {}
        ts = header.get("timestamp")
        if ts is not None:
            # Parse it as a number; unparsable means no timestamp.
            try:
                ts_f = float(ts)
            except (TypeError, ValueError):
                ts_f = None
            # Reject frames older than the replay window.
            if ts_f is not None:
                now = time.time()
                age = now - ts_f
                if age > self._REPLAY_WINDOW_S:
                    self._replay_warn(spoke_id,
                                      f"stale timestamp (age {age:.0f}s > "
                                      f"{self._REPLAY_WINDOW_S:.0f}s window) — replay")
                    return False
                # Reject frames stamped too far in the future.
                if ts_f - now > self._REPLAY_FUTURE_SKEW_S:
                    self._replay_warn(spoke_id,
                                      f"future timestamp (skew {ts_f - now:.0f}s) — forged/skew")
                    return False
            else:
                # Unparsable timestamp: skip the freshness check.
                logger.debug("Signed frame from %s has non-numeric timestamp %r — "
                             "skipping freshness check", spoke_id, ts)
        else:
            # No timestamp: skip the freshness check.
            logger.debug("Signed frame from %s has no timestamp — skipping "
                         "freshness check", spoke_id)
        # Reject a message id already seen within the window.
        msg_id = header.get("message_id")
        if msg_id:
            if msg_id in self._seen_message_ids:
                self._replay_warn(spoke_id, f"duplicate message_id {msg_id} — replay")
                return False
            # Remember this id until the window passes, then prune.
            self._seen_message_ids[msg_id] = time.time() + self._REPLAY_SEEN_TTL
            self._prune_seen_message_ids()
        # Frame is fresh and new.
        return True

    async def send_to_spoke_command(self, spoke_id: str, command_type: str,
                                    data: Dict[str, Any]) -> None:
        """Fire-and-forget command to a spoke — sends a signed Message via
        ``send_to_spoke`` WITHOUT registering a pending request, so the spoke's
        COMMAND_RESULT ack is dropped by ``handle_connection`` (its msg_id is
        not in ``_outstanding_requests``). Used for VNC down-frames + control
        (VNC_FRAME_DOWN / VNC_START / VNC_DISCONNECT) where awaiting an ack
        would stall the browser WS. Never raises — a failed send just logs."""
        # Build a signed command message.
        msg_id = str(uuid.uuid4())
        msg = Message(
            header=MessageHeader(
                message_id=msg_id,
                timestamp=time.time(),
                sender_id="hub",
                destination_id=spoke_id,
            ),
            payload=MessagePayload(type=command_type, data=data),
        )
        # Send it; failures are only logged.
        try:
            await self.send_to_spoke(msg)
        except Exception as e:
            logger.warning(f"send_to_spoke_command {command_type} -> {spoke_id} failed: {e}")

    async def _install_pending_connection(self, spoke_id: str, websocket) -> None:
        """Track a pending (unauthenticated) connection in ``active_connections``.

        A prior PENDING (unauthenticated) connection for the same spoke_id is
        evicted — its socket is closed so its hub-side handler exits — and the
        new connection takes the slot. Without this, two agents running on the
        same box under one spoke_id (e.g. a leftover legacy
        ``lm-generic-agent`` alongside the new role-capable ``lm-agent``) race
        for the single ``active_connections`` slot and whichever connected first
        keeps it forever; ``approve_and_bind_spoke`` then pushes the session key
        to THAT (possibly legacy/incompatible) ws, the newer agent never adopts
        its key, and ``LOAD_ROLE`` 503s with "connected but not authenticated".
        Evicting lets the newest connection win; once one authenticates the
        ``not prior_authed`` guard here + the authenticated-path
        ``_install_active_connection`` both protect it from a stale unauthenticated
        reconnect (the original stale-process guard this replaced).

        A prior AUTHENTICATED connection is left untouched — the new pending
        connection proceeds through ``handle_connection`` as a non-slot ghost
        (same as before this helper existed) rather than tearing down a working
        live connection.
        """
        # Look up the current connection and whether it is authenticated.
        pk = self._primary_key(spoke_id)
        prior_authed = self.spoke_authenticated.get(pk, False)
        prior_ws = self.active_connections.get(pk)
        if prior_ws is not None and prior_ws is not websocket and prior_authed:
            # An authenticated connection owns the slot — leave it. The new
            # pending ws runs on as a ghost (no slot); it can't receive hub
            # pushes but won't disrupt the live connection.
            return
        # Replace an older pending connection: log, record and close it.
        if prior_ws is not None and prior_ws is not websocket:
            logger.info(
                f"Replacing prior pending connection for {spoke_id} with a "
                f"newer connection (the prior never authenticated).")
            self.record_spoke_event(spoke_id, "replaced_pending",
                                    "newer connection took over the unauthenticated slot")
            # Close the older socket, ignoring errors.
            try:
                await prior_ws.close(1008, "Replaced by a newer connection")
            except Exception:
                pass
        # Install the new connection with no key id yet. A new connection is
        # a new spoke process, which no longer holds the NAC config the hub
        # sent the last one (mark_nac_push_unknown).
        mark_nac_push_unknown(self, spoke_id)
        self.active_connections[pk] = websocket
        self.active_connection_key_ids[pk] = None

    # Map unified-agent CS_* events to cs-spoke ingest/store commands. Keys are
    # the payload types the pxmx agent emits (see agent.send_cs_event); values are
    # the commands the cs spoke's handle_command implements.
    _CS_INGEST_MAP = {
        "CS_TELEMETRY":      "CS_INGEST_TELEMETRY",
        "CS_LOG":            "CS_INGEST_LOG",
        "CS_PROGRESS":       "CS_INGEST_PROGRESS",
        "CS_WATCHDOG_EVENT": "CS_INGEST_WATCHDOG_EVENT",
        "CS_HW_RESET_EVENT": "CS_INGEST_HW_RESET",
        "CS_COMMAND_RESULT": "CS_INGEST_COMMAND_RESULT",
        "CS_TOKEN_RESULT":   "CS_STORE_PROXMOX_TOKEN",
        # Pre-teardown expire: the agent fires this just before destroying a
        # sim VM so no stale queued command (e.g. reboot) is later delivered
        # to whatever guest reuses that vmid slot (cs_sim.destroy_vm ->
        # _expire_pending_commands). CS_CLEAR_COMMANDS already supports the
        # `target` scoping this needs (cs_spoke.py's CS_CLEAR_COMMANDS
        # handler).
        "CS_EXPIRE_PENDING_COMMANDS": "CS_CLEAR_COMMANDS",
    }

    # Agent CS_COMMAND_RESULT actions that mutate a tenant's Proxmox VM set and
    # therefore invalidate the hub's cached pxmx_vms (and the NetBox VM-sync
    # view, netbox_vms). Used by _schedule_vm_cache_refresh to gate the
    # debounced per-tenant refresh — non-mutating results (status beacons,
    # progress, failures) are ignored so a busy sim doesn't trigger refreshes.
    _VM_MUTATING_ACTIONS = frozenset({
        "delete_vm", "reclone_vm", "clone_lxc", "provision_unassigned",
    })
    # Coalesce VM-cache refreshes to at most one per tenant per this interval.
    # Minimum seconds between VM-cache refreshes for one tenant.
    _VM_REFRESH_MIN_INTERVAL = 5.0

    # ── VM Server live-state overlay ─────────────────────────────────────────
    # Map a mutating CS action to the transient state shown on the VM row while
    # the op is in flight (before the ~10-30s telemetry frame reflects reality).
    # Values match the prov_status vocabulary the pxmx agent already stamps and
    # the WebUI badge (csVmStatusBadge) already renders — tearing_down => "Deleting…",
    # recloning => "Recloning…", provisioning => "Provisioning/Configuring".
    # Agent action to the transient state shown while it runs.
    _VM_ACTION_STATE = {
        "delete_vm": "tearing_down",
        "reclone_vm": "recloning",
        "clone_lxc": "provisioning",
        "provision_unassigned": "provisioning",
    }
    _VM_LIVE_TTL = 300.0       # in-progress state auto-expires after 5 min (safety)
    _VM_DELETED_TTL = 180.0    # a "deleted" prune persists 3 min until telemetry drops the vm

    @staticmethod
    def _vmid_key(vmid) -> str:
        """Normalise a vmid to a string key, using its integer form when possible."""
        # Use the integer form when possible, otherwise the raw string.
        try:
            return str(int(vmid))
        except (TypeError, ValueError):
            return str(vmid)

    def _vm_live_set(self, tenant_id, vmid, state) -> None:
        """Stamp a transient state for one vmid (best-effort; no-op on bad input)."""
        # Ignore missing tenant or vmid.
        if not tenant_id or vmid in (None, ""):
            return
        # Record the state with the current time.
        self._vm_live_state.setdefault(str(tenant_id), {})[self._vmid_key(vmid)] = {
            "state": state, "ts": time.time()}

    def _vm_live_clear(self, tenant_id, vmid) -> None:
        """Remove the transient state for one vmid, dropping the tenant map when empty."""
        # Nothing recorded for this tenant.
        t = self._vm_live_state.get(str(tenant_id))
        if not t:
            return
        # Remove the vmid; drop the tenant map when it becomes empty.
        t.pop(self._vmid_key(vmid), None)
        if not t:
            self._vm_live_state.pop(str(tenant_id), None)

    def vm_live_states(self, tenant_id) -> Dict[str, str]:
        """TTL-pruned {vmid_str: state} overlay for a tenant — read by
        service._build_proxmox_data to stamp/prune VM rows. Expired entries are
        dropped here so a missed terminal frame can never wedge a stale state."""
        # Nothing recorded for this tenant.
        t = self._vm_live_state.get(str(tenant_id))
        if not t:
            return {}
        # Collect live states and note expired ones.
        now = time.time()
        out: Dict[str, str] = {}
        expired = []
        # Each state has its own TTL ("deleted" is shorter).
        for k, v in t.items():
            state = (v or {}).get("state")
            ts = float((v or {}).get("ts", 0) or 0)
            ttl = self._VM_DELETED_TTL if state == "deleted" else self._VM_LIVE_TTL
            if now - ts > ttl:
                expired.append(k)
            elif state:
                out[k] = state
        # Remove expired entries; drop the tenant map when empty.
        for k in expired:
            t.pop(k, None)
        if not t:
            self._vm_live_state.pop(str(tenant_id), None)
        return out

    def vm_live_drop_reappeared(self, tenant_id, present_ts) -> None:
        """Drop ``deleted`` overlay entries whose vmid has REAPPEARED in a fresh
        telemetry frame captured AFTER the deletion was stamped.

        A reused/re-cloned vmid that the spoke reports again is authoritative: the
        deleted-overlay must not keep pruning (hiding) it for the remainder of
        ``_VM_DELETED_TTL``. ``present_ts`` maps vmid_str → the newest frame
        timestamp that still carries that vmid; a stale pre-delete cached frame
        (timestamp older than the deletion stamp) does NOT clear the overlay, so
        the bridge-prune of a genuinely-deleted vmid is preserved."""
        # Need a tenant and some timestamps.
        if not tenant_id or not present_ts:
            return
        t = self._vm_live_state.get(str(tenant_id))
        if not t:
            return
        # For each "deleted" vmid, drop it when a newer telemetry frame shows it again.
        for vmid, frame_ts in present_ts.items():
            key = self._vmid_key(vmid)
            entry = t.get(key)
            if not entry or (entry or {}).get("state") != "deleted":
                continue
            try:
                if float(frame_ts or 0) > float(entry.get("ts", 0) or 0):
                    t.pop(key, None)
            except (TypeError, ValueError):
                continue
        # Drop the tenant map when empty.
        if not t:
            self._vm_live_state.pop(str(tenant_id), None)

    async def _relay_cs_event(self, spoke_id: str, agent_id: str,
                              cs_type: str, data: Dict[str, Any]) -> None:
        """Forward a relayed CS_* agent event to the tenant's cs spoke (best-effort).

        The unified pxmx agent emits CS_* events up through its pxmx spoke's
        AGENT_RELAY_UP relay; here we map each to a cs-spoke command and dispatch
        via request_response. Tenant resolution: the per-agent store
        (system_state['agent_config'][agent_id].client_simulation.tenant_id) is
        authoritative; we fall back to the relaying pxmx spoke's own tenant
        binding. Hostname comes from the relayed payload (the agent injects it).

        Security: the payload may carry a Proxmox token secret (CS_TOKEN_RESULT,
        Phase F). This method never logs ``data`` — only type/hostname/tenant, plus the
        whitelisted failure fields in ``_log_cs_op_failure`` —
        so secrets do not reach the hub log. Never raises: a missing/offline cs
        spoke or a dispatch failure must not break the agent→hub relay loop —
        this is enforced by an outer try/except because the caller fires the
        relay as a background task (see ``_handle_agent_relay_up``) and an
        unhandled exception there would only surface as a noisy "Task exception
        was never retrieved" warning.
        """
        # Run the relay; log and swallow any error.
        try:
            await self._relay_cs_event_inner(spoke_id, agent_id, cs_type, data)
        except Exception as exc:  # noqa: BLE001 — never let a background relay task raise
            logger.debug("CS_* relay: %s from %s raised: %s", cs_type, agent_id, exc)


    async def _relay_cs_event_inner(self, spoke_id: str, agent_id: str,
                                    cs_type: str, data: Dict[str, Any]) -> None:
        """Guts of ``_relay_cs_event`` — see its docstring. Split so the outer
        wrapper can guarantee never-raises for the fire-and-forget caller."""
        # Map the event type to the cs spoke command; unmapped events are dropped.
        mapped = self._CS_INGEST_MAP.get(cs_type)
        if not mapped:
            logger.debug("CS_* relay: no mapping for %s from %s — dropping", cs_type, agent_id)
            return
        # Hostname, falling back to the agent id.
        hostname = (data or {}).get("hostname") or agent_id
        # Resolve tenant: per-agent store first, then the relaying spoke's binding.
        tenant_id = None
        # Look up the tenant in the agent's config.
        try:
            ac = (self.state.system_state.get("agent_config", {}) or {}).get(
                self._agent_primary_key(agent_id), {})
            tenant_id = (ac.get("client_simulation") or {}).get("tenant_id")
        except Exception:
            tenant_id = None
        # Fall back to the relaying spoke's tenant.
        if not tenant_id:
            try:
                tenant_id = self.state.get_spoke_tenant(self._primary_key(spoke_id))
            except Exception:
                tenant_id = None
        # VM Server live state + browser live-op feed for the IN-PROGRESS phase.
        # Agent CS_PROGRESS reaches the hub HERE (via _handle_agent_relay_up →
        # AGENT_RELAY_UP), NOT the direct-spoke CS_PROGRESS handler in
        # handle_connection — so the overlay SET (tearing_down/recloning/
        # provisioning) and the /sim/ws broadcast must happen on THIS path too,
        # or a UI-initiated delete never shows "Deleting…" and the VM table
        # doesn't refresh until the next telemetry poll. Terminals are owned by
        # the CS_COMMAND_RESULT block below (delete completed => prune).
        # Log failed operations.
        if cs_type in ("CS_PROGRESS", "CS_COMMAND_RESULT"):
            _log_cs_op_failure(f"agent={agent_id}", cs_type, data)
        # Progress events: update the VM live state and notify browsers.
        if cs_type == "CS_PROGRESS":
            _pact = (data or {}).get("action")
            _pstat = str((data or {}).get("status") or "").lower()
            _pvmid = (data or {}).get("vmid")
            _pstate = self._VM_ACTION_STATE.get(_pact)
            # Only set an in-progress state while the action is still running.
            if tenant_id and _pstate and _pvmid not in (None, "") \
                    and _pstat not in ("completed", "failed", "error"):
                try:
                    self._vm_live_set(tenant_id, _pvmid, _pstate)
                except Exception:  # noqa: BLE001 — overlay is best-effort
                    pass
            # Broadcast the progress to browsers.
            try:
                await self.simulations_broadcaster.broadcast(
                    spoke_id, {"type": "cs_progress", "data": data or {}}, tenant_id)
            except Exception:  # noqa: BLE001 — live feed is best-effort
                pass
        # A VM-mutating command result (delete_vm / reclone_vm / clone_lxc /
        # provision_unassigned) invalidates this tenant's cached pxmx_vms +
        # netbox_vms — the agent already changed Proxmox, so re-read the lists
        # instead of serving a stale view up to the 300s TTL tick. Triggered
        # before the cs-spoke dispatch so it fires even if the cs spoke is
        # offline (the VM mutation is independent of it). Best-effort + scoped
        # to the acting tenant + coalesced to ≤1 refresh / 5s (trailing refresh
        # after a burst). Skipped on explicit failures (status == "failed"):
        # a failed delete changed nothing, so a refresh would be wasted work.
        # Command results: unpack action and status.
        if cs_type == "CS_COMMAND_RESULT" and tenant_id:
            action = (data or {}).get("action")
            status = (data or {}).get("status")
            # VM Server live-state overlay (see _vm_live_set): a delete that
            # COMPLETED marks the vmid "deleted" so the table drops the row at
            # once (until telemetry catches up); any other terminal clears the
            # in-progress state so the row reverts to its real telemetry status.
            _vmid = (data or {}).get("vmid")
            _st = str(status or "").lower()
            # Update the live state for VM-mutating actions.
            if action in self._VM_MUTATING_ACTIONS and _vmid not in (None, ""):
                try:
                    # Mark completed deletes as "deleted"; clear on any other terminal status.
                    if action == "delete_vm" and _st == "completed":
                        self._vm_live_set(tenant_id, _vmid, "deleted")
                    elif _st in ("completed", "failed", "error"):
                        self._vm_live_clear(tenant_id, _vmid)
                except Exception:  # noqa: BLE001 — overlay is best-effort
                    pass
                # Broadcast the terminal to the browser live-op feed so the VM
                # Server table re-fetches NOW (csHandleLiveOp treats completed/
                # failed as terminal → prompt refresh) — a completed delete's row
                # drops immediately instead of waiting for the ~15s op-burst tick.
                # Broadcast the result to browsers.
                try:
                    await self.simulations_broadcaster.broadcast(
                        spoke_id, {"type": "cs_progress", "data": data or {}}, tenant_id)
                except Exception:  # noqa: BLE001 — live feed is best-effort
                    pass
            # Refresh the tenant's VM caches after a successful mutation.
            if action in self._VM_MUTATING_ACTIONS and status != "failed":
                try:
                    self._schedule_vm_cache_refresh(tenant_id)
                except Exception as e:  # noqa: BLE001
                    logger.debug("vm cache refresh schedule failed: %s", e)
        # Deliver to the spoke that OWNS this agent, not the tenant's first one.
        #
        # ``spoke_id`` is the spoke that relayed this event, i.e. the one the
        # agent actually dials. In the one-spoke-per-server topology each pxmx
        # host dials its OWN cs spoke, so that spoke is the right home for its
        # telemetry. get_client_sim_spoke(tenant_id) returns a SINGLE spoke per
        # tenant, so with four cs spokes on one tenant every agent's telemetry
        # was funnelled into whichever one it happened to return.
        #
        # The damage was not just misfiling: sim-tag dispatch requires a DIRECT
        # agent connection, so the receiving spoke held telemetry for hosts whose
        # agents it could not command, while those agents' own spokes could
        # command them but had no telemetry. Only the one host whose agent
        # dialled the receiving spoke was ever tagged. It also cross-contaminated
        # the VM lists — one host's VMs showed up under another's entry.
        #
        # A pxmx-DIALED agent (relayed by a pxmx spoke, which cannot ingest CS_*)
        # still falls back to the tenant's cs spoke, which is the original
        # behaviour for that path.
        # Prefer the relaying spoke if it is itself a client-sim spoke.
        cs_spoke = None
        try:
            if spoke_id and self._is_client_sim_spoke(spoke_id):
                cs_spoke = spoke_id
        except Exception:  # noqa: BLE001 — fall back rather than drop the event
            cs_spoke = None
        # Otherwise use the tenant's client-sim spoke.
        if not cs_spoke:
            cs_spoke = self.get_client_sim_spoke(tenant_id)
        # No cs spoke: drop the event.
        if not cs_spoke:
            logger.debug("CS_* relay: no cs spoke for tenant=%s (agent=%s, %s) — dropping",
                         tenant_id, agent_id, cs_type)
            return
        # Defense-in-depth: before forwarding a delete_vm "completed" (which the
        # cs spoke acks completed at CS_INGEST_COMMAND_RESULT), confirm the VM
        # is actually gone from the agent's live list. The agent already verifies
        # via wait_guest_gone before reporting completed; this catches the rare
        # case it's wrong. If still present, ack the original FAILED and ENQUEUE
        # A FRESH delete_vm — re-delivering the same cs_cmd_id would only re-ack
        # the cached terminal (the agent's liveness-dedup), not re-run, so a new
        # command is required. Bounded to ONE re-enqueue per (agent,vmid) within
        # a TTL so a genuinely-undeletable VM can't loop forever; on the second
        # still-present we accept the completed and log. Best-effort: on any
        # verify error/timeout fall through to ack (never wedge a delete on a
        # verify failure). delete_vm only — reclone's "completed" means a new VM
        # exists, not an absence to verify.
        # Completed delete results get a defense-in-depth check before forwarding.
        if cs_type == "CS_COMMAND_RESULT":
            action = (data or {}).get("action")
            status = str((data or {}).get("status") or "").lower()
            if action == "delete_vm" and status == "completed":
                vmid = (data or {}).get("vmid")
                cs_cmd_id = (data or {}).get("cs_cmd_id")
                # Ask the hypervisor whether the VM is really gone.
                gone = await self._verify_delete_vm_gone(tenant_id, agent_id, vmid)
                # Still present: re-run the delete once.
                if gone is False and cs_cmd_id is not None:
                    reran = await self._rerun_delete_if_needed(
                        cs_spoke, agent_id, hostname, vmid, cs_cmd_id)
                    if reran:
                        return  # fresh command owns the retry; original acked failed
                    # Already re-enqueued within the TTL — accept and log.
                    logger.warning(
                        "delete_vm cs_cmd_id=%s vmid=%s still present after "
                        "re-enqueue on agent=%s — accepting completed (bound)",
                        cs_cmd_id, vmid, agent_id)
                # gone True/None or accepted-above → fall through to ack.
        # Forward the event to the cs spoke, adding the hostname.
        payload = {"hostname": hostname, **(data or {})}
        try:
            # 30s (not the 5s default): the cs spoke processes commands inline on
            # its event loop and CS_INGEST_COMMAND_RESULT does a blocking atomic
            # disk write (command_queue.ack_command) that can exceed 5s under
            # load — a too-tight timeout produces late replies the hub then warns
            # about as "unknown message ID". See request_response / dispatch.
            await self.request_response(cs_spoke, mapped, payload, timeout=30.0)
            # Log success at debug.
            logger.debug("CS_* relay: %s -> %s for %s (tenant=%s)",
                         cs_type, mapped, hostname, tenant_id)
        except Exception as exc:
            # Log failure at debug.
            logger.debug("CS_* relay: %s -> %s failed for %s: %s",
                         cs_type, mapped, hostname, exc)

    def refresh_module_cache(self, key: str) -> None:
        """Refresh a hub-cache module (legacy key, e.g. ``netbox_devices``) for
        ALL tenants now.

        Thin hub-method wrapper around api._refresh_module_all_tenants so the
        background-sync mixins (endpoint_sync / vm_sync / realtime_ipam_nac /
        nw_discovery / fw_discovery) — which deliberately avoid importing api to
        dodge an import cycle — can refresh the cache at sync completion without
        a local import. Called after a sync cycle that actually changed spoke
        data so a non-admin viewer (whose list reads the tenant cache, not a
        live relay) sees the new state immediately instead of waiting for the
        next refresh cycle.
        """
        # Refresh the module for all tenants; failures are only logged.
        try:
            _refresh_module_all_tenants(self, key)
        except Exception as e:  # noqa: BLE001 — never let a cache refresh kill a sync loop
            logger.debug("refresh_module_cache(%s) failed: %s", key, e)

    # --- Agent-result → debounced per-tenant VM-cache refresh ──────────────
    # An agent mass-delete (CS_COMMAND action=delete_vm) reports completion via
    # CS_COMMAND_RESULT up AGENT_RELAY_UP, but that path never refreshed the
    # hub's cached VM lists (only hub-originated routes did, via
    # _refresh_module_all_tenants). So the Hypervisors VM list stayed stale
    # until the next refresh cycle. This debounced refresh closes that gap, scoped to
    # the acting tenant (pxmx_vms + netbox_vms) and coalesced to ≤1 / 5s with a
    # trailing refresh after a burst. See _VM_MUTATING_ACTIONS.
    def _schedule_vm_cache_refresh(self, tenant_id: str) -> None:
        """Schedule a debounced VM-cache refresh for ``tenant_id``."""
        # Ignore an empty tenant.
        if not tenant_id:
            return
        if tenant_id in self._vm_refresh_inflight:
            # A refresh is already running — request one more trailing refresh
            # so the final state (after the whole burst) is re-read, then return.
            self._vm_refresh_pending[tenant_id] = True
            return
        # Mark inflight NOW (before create_task) so a rapid follow-up schedule
        # call — which runs synchronously before the coroutine even starts —
        # sees inflight set and coalesces into pending instead of spawning a
        # second task. Without this, a tight burst of N schedules would spawn N
        # tasks (each marks inflight only once its coroutine runs).
        # Start the refresh task.
        self._vm_refresh_inflight.add(tenant_id)
        asyncio.create_task(self._run_vm_cache_refresh(tenant_id))

    async def _run_vm_cache_refresh(self, tenant_id: str) -> None:
        """Refresh the tenant's VM caches, rate-limited, until no more are requested."""
        # Always clear the in-flight flag when finished.
        try:
            while True:
                # Rate-limit: never refresh more often than the min interval. The
                # first call (last unset) waits 0 → leading-edge immediate refresh.
                # Wait out the minimum interval since the last refresh.
                now = time.time()
                wait = self._VM_REFRESH_MIN_INTERVAL - (now - self._vm_refresh_last.get(tenant_id, 0.0))
                if wait > 0:
                    await asyncio.sleep(wait)
                try:
                    # This tenant's VM lists + the admin (all-tenant) view.
                    self.cache_refresh("pxmx_vms", (f"{tenant_id}|", "_all_|"))
                except Exception as e:  # noqa: BLE001 — best-effort, never break the loop
                    # Log refresh failures and continue.
                    logger.debug("vm cache refresh %s failed: %s", tenant_id, e)
                # Record when this refresh happened.
                self._vm_refresh_last[tenant_id] = time.time()
                # Trailing edge: if another mutating result arrived during this
                # refresh, loop once more (rate-limited by the interval above) so
                # the post-burst state is re-read. Else the task exits.
                if not self._vm_refresh_pending.pop(tenant_id, False):
                    break
        finally:
            self._vm_refresh_inflight.discard(tenant_id)

    async def _verify_delete_vm_gone(self, tenant_id: Optional[str],
                                     agent_id: str, vmid: Any) -> Optional[bool]:
        """Defense-in-depth post-completion check for delete_vm. Returns
        ``True`` if ``vmid`` is absent from the agent's live VM list, ``False``
        if still present, ``None`` on error/timeout (caller falls through to ack
        so a verify failure never wedges a delete). Scoped to the owning agent
        via PXMX_LIST_VMS{agent_id} — sim VMIDs can collide across hosts."""
        # No vmid: cannot verify.
        if vmid is None or vmid == "":
            return None
        # The vmid must be numeric.
        try:
            vid = int(vmid)
        except (TypeError, ValueError):
            return None
        # Find the tenant's hypervisor spoke, falling back to any hypervisor spoke.
        pxmx_spoke = None
        try:
            pxmx_spoke = self.get_hypervisor_spoke_for_tenant(tenant_id)
        except Exception:
            pxmx_spoke = None
        if not pxmx_spoke:
            try:
                pxmx_spoke = self.get_hypervisor_spoke()
            except Exception:
                pxmx_spoke = None
        # No hypervisor spoke: cannot verify.
        if not pxmx_spoke:
            return None
        # List the agent's VMs with a short timeout.
        try:
            raw = await asyncio.wait_for(
                self.request_response(pxmx_spoke, "PXMX_LIST_VMS",
                                      {"agent_id": agent_id}),
                timeout=10.0)
        except Exception as exc:  # noqa: BLE001
            # Query failed: unknown.
            logger.debug("delete verify PXMX_LIST_VMS agent=%s failed: %s",
                         agent_id, exc)
            return None
        # Unwrap the reply data.
        data = raw.get("payload", {}).get("data", raw) if isinstance(raw, dict) else {}
        # If the vmid is still listed, the delete did not happen.
        for v in (data or {}).get("vms") or []:
            try:
                if int(v.get("vmid")) == vid:
                    return False
            except (TypeError, ValueError):
                continue
        # Not listed: the VM is gone.
        return True

    # One defense-in-depth re-enqueue per (agent, vmid) per TTL so a genuinely
    # undeletable VM can't loop: completed-but-present → fresh delete → if THAT
    # also completes-but-present we accept it (bound) and log. Re-delivering the
    # same cs_cmd_id would only re-ack the cached terminal (agent liveness-dedup),
    # so a fresh command is required to actually re-run the destroy.
    _DELETE_RERUN_TTL = 600.0

    async def _rerun_delete_if_needed(self, cs_spoke: str, agent_id: str,
                                       hostname: str, vmid: Any,
                                       cs_cmd_id: str) -> bool:
        """If this (agent, vmid) hasn't been re-enqueued within the TTL: ack the
        original command FAILED and enqueue a FRESH delete_vm. Returns True if a
        fresh command was enqueued (caller skips the completed ack); False if
        already re-enqueued within the TTL (caller accepts the completed)."""
        # The vmid must be numeric.
        try:
            vid = int(vmid)
        except (TypeError, ValueError):
            return False
        # Key for this agent and vmid.
        key = f"{agent_id}|{vid}"
        now = time.time()
        # Get the re-run map, creating it on first use.
        reran = getattr(self, "_delete_verify_reran", None)
        if reran is None:
            reran = self._delete_verify_reran = {}
        # Drop expired entries.
        for k in [k for k, ts in reran.items() if now - ts > self._DELETE_RERUN_TTL]:
            reran.pop(k, None)
        # Already re-run recently: do not repeat.
        if key in reran:
            return False
        # Record this re-run and log it.
        reran[key] = now
        logger.warning(
            "delete_vm cs_cmd_id=%s vmid=%s reported completed but still present "
            "on agent=%s — acking original failed + enqueuing fresh delete_vm",
            cs_cmd_id, vid, agent_id)
        # Acknowledge the original command as failed.
        try:
            await self.request_response(
                cs_spoke, "CS_ACK_COMMAND",
                {"id": cs_cmd_id, "status": "failed",
                 "message": "post-completion verify: VM still present — re-enqueued"},
                timeout=5.0)
        except Exception as exc:  # noqa: BLE001
            logger.debug("delete verify ack-failed %s failed: %s", cs_cmd_id, exc)
        # Queue a fresh delete for the same VM.
        try:
            await self.request_response(
                cs_spoke, "CS_QUEUE_COMMAND",
                {"target": hostname or agent_id, "action": "delete_vm",
                 "args": {"vmid": vid}, "type": None},
                timeout=10.0)
        except Exception as exc:  # noqa: BLE001
            logger.warning("delete verify fresh enqueue vmid=%s failed: %s",
                           vid, exc)
        # A re-run was queued.
        return True

    async def push_config_to_spoke(self, spoke_id: str):
        """Pushes the module-specific configuration from global state to the spoke."""
        # The connection this push configures, captured before any send so a
        # reconnect mid-push is not marked by this (older) push.
        pushed_ws = spoke_socket(self, spoke_id)
        push_ok = True
        # Every step is wrapped so one failure does not stop the others.
        try:
            # Always push the hub secret first so mutual auth works even when there
            # is no module config to send (e.g. cs-spoke before it is configured).
            # Build and send the current hub secret.
            hub_secret = self.key_manager.hub_secrets[0]
            secret_msg = Message(
                header=MessageHeader(
                    message_id=str(uuid.uuid4()),
                    timestamp=time.time(),
                    sender_id="hub",
                    destination_id=spoke_id
                ),
                payload=MessagePayload(type="SPOKE_SET_HUB_SECRET", data={"hub_secret": hub_secret})
            )
            await self.send_setup_to_spoke(secret_msg)
            logger.info(f"Pushed hub secret to {spoke_id}")

            # Durable recovery PSK, re-pushed on EVERY approved connect so a
            # spoke that predates this feature picks one up the first time it
            # reconnects. Unlike the hub secret above this value never changes,
            # so the spoke keeps a working proof of Hub identity even after it
            # drifts past the 3-deep root-secret rotation window — the state
            # that bricked cs-svr-0* until they were physically reinstalled.
            # Best-effort: a failure here must never cost us the hub-secret push
            # or the config push below.
            # Push the recovery PSK; failures are only logged.
            try:
                await self.send_setup_to_spoke(Message(
                    header=MessageHeader(
                        message_id=str(uuid.uuid4()),
                        timestamp=time.time(),
                        sender_id="hub",
                        destination_id=spoke_id
                    ),
                    payload=MessagePayload(
                        type="SPOKE_SET_RECOVERY_PSK",
                        data={"recovery_psk": self.key_manager.recovery_psk_for(spoke_id)})
                ))
            except Exception:  # noqa: BLE001
                logger.debug("Recovery PSK push to %s failed", spoke_id, exc_info=True)

            # A synthetic (Test Data Feed / load-test) spoke has no host of its
            # own, so the hub URL, watchdog and TLS-verify re-pushes below skip
            # it, as the save-time fan-outs do (_host_push_targets). The marker
            # is recorded at connect, before this push, under the primary key.
            synthetic = self._primary_key(spoke_id) in getattr(self, "synthetic_spokes", ())

            # Reconcile the operator-set hub URL on every (re)connect: if
            # global_config["hub"]["url"] is set, re-push SPOKE_SET_HUB_URL so a
            # spoke that was offline when the hub's DNS name changed (or that
            # is reconnecting after its own repoint restart) receives the
            # current desired address. Fire-and-forget (send_to_spoke, no ack):
            # the spoke's handler is idempotent — a spoke already on the URL
            # no-ops, a pinned remote spoke persists + restarts onto it, and a
            # loopback/auto spoke skips. This runs for EVERY spoke (agents and
            # dedicated modules) BEFORE the module_key early-return below (that
            # return is what otherwise skips agents, which have no module_key).
            try:
                # Re-push the hub URL when one is configured.
                hub_url = self.state.get_global_config().get("hub", {}).get("url")
                if hub_url and not synthetic:
                    url_msg = Message(
                        header=MessageHeader(
                            message_id=str(uuid.uuid4()),
                            timestamp=time.time(),
                            sender_id="hub",
                            destination_id=spoke_id,
                        ),
                        payload=MessagePayload(
                            type="SPOKE_SET_HUB_URL", data={"hub_url": hub_url}),
                    )
                    await self.send_setup_to_spoke(url_msg)
                    logger.debug(f"Re-pushed hub URL to {spoke_id}")
            except Exception as e:
                logger.warning(f"Failed to re-push hub URL to {spoke_id}: {e}")

            # Push the fleet-wide hub-contact watchdog config to EVERY spoke/agent
            # on (re)connect (before the module_key early-return below, which skips
            # agents). The spoke persists it locally so it still applies when the
            # hub is later unreachable — the exact case the watchdog recovers from.
            try:
                # Push the watchdog config when one is configured.
                wd = self.state.get_global_config().get("hub_contact_watchdog")
                if wd is not None and not synthetic:
                    wd_msg = Message(
                        header=MessageHeader(
                            message_id=str(uuid.uuid4()),
                            timestamp=time.time(),
                            sender_id="hub",
                            destination_id=spoke_id,
                        ),
                        payload=MessagePayload(type="SPOKE_SET_WATCHDOG", data=wd),
                    )
                    await self.send_setup_to_spoke(wd_msg)
                    logger.debug(f"Pushed hub-contact watchdog config to {spoke_id}")
            except Exception as e:
                logger.warning(f"Failed to push watchdog config to {spoke_id}: {e}")

            # Resume the saved public-model preparation after an LLM reconnect.
            if not synthetic and self.spoke_module_types.get(spoke_id) == "llm":
                self.llm_pool.reconcile_bootstrap(spoke_id)

            # Fleet hub-TLS-verify policy (Setup → Hub TLS Verification). Only
            # pushed once an admin has set it; the spoke handler is idempotent
            # (restarts only when its effective mode changes). Role sub-spokes
            # share the parent's connection and are skipped.
            try:
                # Push the TLS-verify policy to non-role spokes when set.
                tv = self.state.get_global_config().get("hub_tls_verify")
                if tv and not synthetic and not self._is_role_subspoke(spoke_id):
                    await self.send_setup_to_spoke(Message(
                        header=MessageHeader(
                            message_id=str(uuid.uuid4()),
                            timestamp=time.time(),
                            sender_id="hub",
                            destination_id=spoke_id,
                        ),
                        payload=MessagePayload(type="SPOKE_SET_TLS_VERIFY",
                                               data={"mode": tv}),
                    ))
            except Exception as e:
                logger.warning(f"Failed to push hub TLS verify policy to {spoke_id}: {e}")

            # Operator canary endpoints (optional; provider registered out-of-band
            # by a private site-extension). Push this node's assigned canary set on
            # every (re)connect so a reinstalled node re-arms with no operator
            # action. Stock hub has no provider → nothing is pushed and the node
            # stays inert. Runs before the module_key early-return so agents (no
            # module_key) receive it too. Fire-and-forget; never blocks the loop.
            try:
                # Push canary endpoints when a provider is registered and returns any.
                provider = getattr(self, "_node_canary_provider", None)
                if callable(provider):
                    pk_c = self._primary_key(spoke_id)
                    tenant_c = self.state.get_spoke_tenant(pk_c)
                    entries = provider(spoke_id, tenant_c) or []
                    if entries:
                        canary_msg = Message(
                            header=MessageHeader(
                                message_id=str(uuid.uuid4()),
                                timestamp=time.time(),
                                sender_id="hub",
                                destination_id=spoke_id,
                            ),
                            payload=MessagePayload(
                                type="NODE_CANARY_SET", data={"entries": entries}),
                        )
                        await self.send_setup_to_spoke(canary_msg)
                        logger.debug("Pushed %d canary endpoint(s) to %s",
                                     len(entries), spoke_id)
            except Exception as e:
                logger.debug("node canary push skipped for %s: %s", spoke_id, e)

            # Re-seed the le (certificates) spoke's DNS-01 hook creds from the
            # Credential Vault on every (re)connect, BEFORE the module_key
            # early-return below (certificates has no module_key so it would
            # otherwise be skipped). This is the durability guarantee: a spoke
            # that was reinstalled (its /etc/lm-le/he-login.ini wiped) gets its
            # HE account login re-pushed from the vault the moment it reconnects,
            # so autonomous renewals keep working with no operator action.
            try:
                # For the certificates spoke, sync DNS credentials in the background.
                if self.spoke_module_types.get(self._primary_key(spoke_id)) == "certificates":
                    # Background it: the sync waits for the spoke to become
                    # command-ready and does a 60s request/response, neither of
                    # which should stall the rest of this connect handler.
                    asyncio.create_task(self._le_sync_vault_dns_creds(spoke_id))
            except Exception as e:
                logger.warning(f"Failed to sync le vault DNS creds to {spoke_id}: {e}")

            # Resolve the push_config branch tag from the module_type registry
            # first, then fall back to a spoke_id prefix match for legacy spokes.
            # See _PUSH_CONFIG_MODULE_KEY / _PUSH_CONFIG_PREFIX_MAP (branch-tag
            # space — NOT the update-source config-key space).
            # Resolve the spoke's module type.
            pk = self._primary_key(spoke_id)
            mtype = self.spoke_module_types.get(pk, "")

            # Edge proxy: push its OWN assigned tenant (+ whether that tenant is
            # shared) so it can gate the Phase-2 console shortcut — a proxy only
            # relays a console locally when the target spoke's tenant matches its
            # own non-shared tenant. Runs on every (re)connect (proxy has no
            # module_key, so this must precede the early-return below) so the
            # proxy always reflects its current assignment after a restart.
            if mtype == "proxy":
                # Build and send the proxy's tenant config.
                try:
                    from royal_config import config_for_proxy
                    pconfig = config_for_proxy(self, spoke_id)
                    ptenant = pconfig["tenant_id"]
                    cfg_msg = Message(
                        header=MessageHeader(
                            message_id=str(uuid.uuid4()),
                            timestamp=time.time(),
                            sender_id="hub",
                            destination_id=spoke_id,
                        ),
                        payload=MessagePayload(type="UPDATE_CONFIG", data=pconfig),
                    )
                    await self.send_setup_to_spoke(cfg_msg)
                    logger.debug(f"Pushed tenant ({ptenant or 'unassigned'}) to proxy {spoke_id}")
                except Exception as e:
                    logger.warning(f"Failed to push tenant to proxy {spoke_id}: {e}")

            # Map the module type to a branch tag.
            module_key = _PUSH_CONFIG_MODULE_KEY.get(mtype)
            if not module_key:
                # Legacy prefix-based fallback: module_key = the matching KEY in
                # _PUSH_CONFIG_PREFIX_MAP (the dict values are unused here).
                for key in _PUSH_CONFIG_PREFIX_MAP:
                    if key in spoke_id:
                        module_key = key
                        break

            # No branch tag: nothing to push.
            if not module_key:
                return

            if module_key == 'cs':
                # CS provisioning config (usb_vidpids, usb_ignored_vidpids,
                # usb_auto_provision, image1/image2 template ids, VLAN ranges,
                # watchdog knobs) is TENANT-scoped and delivered via
                # CS_CONFIG_UPDATE — NOT the UPDATE_CONFIG/global_config["cs"]
                # path below (the cs speak's UPDATE_CONFIG handler only writes
                # simulation.conf INI and ignores usb_vidpids). Re-push it on
                # every (re)connect so a cs speak that restarts — hourly
                # self-update, reboot, or the fresh-install base_spoke crash —
                # recovers its certified vidpids + templates instead of coming up
                # with usb_vidpids="[]" (→ the pxmx agent's _dongle_vidpids
                # reads 0 → "no dongle_vidpids configured" and auto-provision
                # never fires until an admin re-saves Setup/Proxmox). Mirrors
                # the NAC/IPAM reconnect re-push (multi-instance-spoke-config-
                # push), which was never extended to cs.
                #
                # During handle_connection the push is DEFERRED until after the
                # mailbox flush: awaiting it inline ran before the message loop
                # existed, so its request_response could never see the reply →
                # always a 30s timeout → spoke marked draining → push queued, and
                # stale queued CS_CONFIG_UPDATEs then flushed on top of it.
                # During the connect-time deferral window, just flag that a push is wanted.
                _defer = self._cs_connect_defer.get(spoke_id)
                if _defer is not None and (time.time() - _defer[0]) < 120:
                    _defer[1] = True
                    return
                # Otherwise push the full cs config now.
                await self.push_cs_full_config(spoke_id, reason="config")
                return

            # Handle Firewall multi-instance config
            if module_key == 'opn':
                config = await self.opn_config_for_spoke(spoke_id)
            elif module_key == 'nw':
                # Network Devices fleet: one nw spoke manages many devices.
                # Push the devices bound to this spoke; fall back to unbound
                # devices (single-product deployments don't bind spoke_id).
                #
                # Match through _primary_key (pk, already resolved above) on
                # BOTH sides, not raw string equality: a device's spoke_id was
                # saved whenever an admin bound it, which may have been before
                # OR after this spoke's guid-primary identity migration armed
                # (hub_identity.py). Raw equality silently stops matching the
                # moment the two sides are on different identity generations
                # — this spoke would then get ZERO devices (no fallback saves
                # it, since it isn't unbound either), not a wrong spoke's.
                # Pick the devices bound to this spoke, else the unbound ones.
                devices = self.state.get_global_config().get("nw_devices", []) or []
                mine = [d for d in devices if isinstance(d, dict)
                        and self._primary_key(d.get("spoke_id") or "") == pk]
                if not mine:
                    mine = [d for d in devices if isinstance(d, dict) and not d.get("spoke_id")]
                # default_poll_interval = module-level poll cadence; the spoke
                # uses it for devices that don't set their own (device wins).
                # shared_tenant_id = the shared tenant, so the spoke's spoke-side
                # tenant filter (Stage 1) returns shared devices to ANY tenant
                # reader (shared-tenant-flag invariant). Read via access (cached
                # at startup + tenant writes) to avoid a circular import here.
                # Overlay vault secrets onto the devices.
                import access as _access
                import instance_vault as _instance_vault
                mine = [device for device in mine if _instance_vault.allow_current_on_spoke(
                    device, _access.nw_spoke_tenant(self, spoke_id))]
                mine = await _instance_vault.overlay_many(self, mine, "nw_devices")
                # Per-tenant poll knobs (jitter/caps/cadence): overlay the
                # owning tenant's overrides on the global admin defaults so each
                # tenant's spoke self-schedules with that tenant's settings.
                # Per-tenant poll settings, then the payload.
                _poll_cfg = _access.nw_poll_cfg_for_tenant(
                    self, _access.nw_spoke_tenant(self, spoke_id))
                config = {"devices": _project_nw_devices(mine),
                          "shared_tenant_id": _access.shared_tenant_id() or "",
                          **_poll_cfg}
            elif module_key == 'truenas':
                # TrueNAS (storage) fleet: one storage spoke manages many
                # appliances. Push the appliances bound to this spoke; fall back
                # to unbound appliances (single-product deployments). Mirrors
                # the nw branch.
                # Pick the appliances bound to this spoke, else the unbound ones.
                import access as _access
                import copy as _copy
                appliances = self.state.get_global_config().get("truenas_appliances", []) or []
                mine = [a for a in appliances if isinstance(a, dict)
                        and self._primary_key(a.get("spoke_id") or "") == pk]
                if not mine:
                    mine = [a for a in appliances if isinstance(a, dict) and not a.get("spoke_id")]
                # Build the payload with deep copies, the shared tenant and default poll interval.
                import instance_vault as _instance_vault
                config = {"appliances": await _instance_vault.overlay_many(
                              self, [_copy.deepcopy(a) for a in mine], "truenas_appliances"),
                          "shared_tenant_id": _access.shared_tenant_id() or "",
                          "default_poll_interval":
                              self.state.get_global_config().get("truenas_poll_default_interval")}
            elif module_key == 'ldap':
                # Directory (LDAP) spoke: the bound instance's LDAP_* connection
                # settings PLUS this node's multi-instance mirror identity
                # (LDAP_SERVER_ID + LDAP_MIRROR_PEERS for the 2-node mirror) PLUS
                # the Entra app creds (ENTRA_*) sourced from the hub's OIDC config
                # so the spoke can authenticate Entra-backed directory users
                # (ROPC). Built here (not via _INSTANCE_CONFIG_SOURCES, which only
                # projects the LDAP_* base fields) because it needs hub-global
                # OIDC config + every instance to compute the peer list. Handled
                # BEFORE the generic instance branch (ldap is also a key there).
                # Directory spoke: build the merged LDAP and Entra config.
                config = self._ldap_config_for_spoke(spoke_id)
            elif module_key == 'cppm':
                # ClearPass (NAC): push_nac_config sends the config and
                # records it once the spoke confirms. It runs as a task,
                # because the connect path that calls this cannot wait for
                # a reply. Handled BEFORE the generic instance branch (cppm
                # is also a key there).
                task = asyncio.create_task(self._push_nac_config_on_connect(spoke_id))
                self._nac_push_tasks.add(task)
                task.add_done_callback(self._nac_push_tasks.discard)
                return
            elif module_key in _INSTANCE_CONFIG_SOURCES:
                # IPAM migrated to multi-instance storage (ipam_instances), as
                # NAC and Directory did (handled above). The legacy
                # single-config keys (cppm/netbox/ldap) are cleared by that
                # migration, so reading them here — as this used to — yields an
                # empty dict and the spoke comes up UNCONFIGURED on every
                # reconnect (notably each hourly self-update restart), returning
                # "CPPM host not configured" / count=None for every query even
                # though the UI shows the server configured. Resolve the
                # instance bound to this spoke; fall back to the first unbound
                # instance (single-product deployments don't bind spoke_id).
                # Project through the same field map the Save path uses so the
                # pushed shape matches a manual Save.
                #
                # Regression this guards against: with 2+ instances each bound
                # to a DIFFERENT spoke (e.g. two ClearPass appliances, one per
                # tenant, each only reachable from its own spoke), this used to
                # fall back to "the first instance in the list" whenever the
                # direct spoke_id match missed for any reason (a race right
                # after approval, a stale connect-time id, etc.) — silently
                # pushing ANOTHER spoke's host/credentials onto this one, e.g.
                # tenant A's ClearPass host landing on tenant B's spoke, which
                # then fails every query with "no route to host" against an IP
                # that was never meant for it. Never do that: if this spoke
                # isn't bound to (and there's no unbound) instance, it simply
                # isn't configured for this module — push nothing rather than
                # someone else's config.
                # Match through _primary_key (pk, resolved above) on BOTH
                # sides, not raw string equality: an instance's spoke_id was
                # saved whenever an admin bound it, which may have been
                # before OR after this spoke's guid-primary identity
                # migration armed (hub_identity.py) — raw equality silently
                # stops matching the moment the two sides are on different
                # identity generations, and with the "never guess" fallback
                # above that means NO config at all (not a wrong spoke's).
                # Find the instance bound to this spoke, else an unbound one
                # (the same records the NAC resolvers read).
                storage_key, project = _INSTANCE_CONFIG_SOURCES[module_key]
                gc = self.state.get_global_config()
                instances = gc.get(storage_key, []) or []
                records = instance_records_for_spoke(self, instances, spoke_id)
                inst = records[0] if records else None
                # Overlay vault secrets and project the instance into the payload.
                if inst is not None:
                    import instance_vault as _instance_vault
                    inst = await _instance_vault.overlay(self, inst, storage_key)
                    config = project(inst)
                elif not instances:
                    # Pre-multi-instance deployment: push the raw legacy config.
                    config = gc.get(module_key, {})
                else:
                    # Every configured instance belongs to a DIFFERENT spoke —
                    # nothing here is this spoke's to receive.
                    config = {}
            elif module_key == 'syslog':
                # Syslog collector: its tenant's settings + archive (password
                # resolved here, at push time only; never logged).
                import syslog_archive
                tenant = self.state.get_spoke_tenant(pk) or "default"
                config = await syslog_archive.spoke_config(self, tenant)
            else:
                # Any other module: use its global config section.
                config = self.state.get_global_config().get(module_key, {})

            # Nothing to push.
            if not config:
                return

            # Send the config as UPDATE_CONFIG.
            msg = Message(
                header=MessageHeader(
                    message_id=str(uuid.uuid4()),
                    timestamp=time.time(),
                    sender_id="hub",
                    destination_id=spoke_id
                ),
                payload=MessagePayload(type="UPDATE_CONFIG", data=config)
            )
            await self.send_to_spoke(msg)
            logger.info(f"Pushed {module_key} config to {spoke_id}")
        except Exception as e:
            # Log any failure in the push.
            push_ok = False
            logger.error(f"Failed to push config to {spoke_id}: {e}")
        finally:
            # Record how this connection's push ended: once sent (or with
            # none to get), commands sent to it from now on run on the hub's
            # config; after a failure it may still run its defaults.
            mark_spoke_config_pushed(self, pushed_ws, ok=push_ok)

    async def push_nac_config(self, spoke_id: str) -> Optional[str]:
        """Send NAC spoke ``spoke_id`` its ClearPass config (UPDATE_CONFIG) and,
        once the spoke confirms it, remember what the spoke holds. Returns the
        id of the NAC instance record whose config the spoke confirmed
        (``LEGACY_NAC_RECORD_ID`` for the legacy single config), or None when
        no config was confirmed.

        The spoke gets the first NAC instance record that configures it
        (``instance_records_for_spoke``), with vault secrets resolved and
        projected by ``_INSTANCE_CONFIG_SOURCES["cppm"]``. With no NAC
        instance at all it gets the legacy ``global_config["cppm"]``, which
        the push ledger tracks like the hub's own record
        (``hub_spoke_registry.nac_legacy_record``), and when every record is
        bound to another spoke it gets nothing.

        A config without a host is never sent: the spoke would only keep
        answering "CPPM host not configured", which the three NAC query loops
        (endpoint sync, realtime NAC, dashboard cache) would log every cycle.
        The spoke is marked unconfigured instead, so those loops skip it, with
        one warning. It still holds the last config it was sent, so a spoke
        the hub had sent a record's config is now stale
        (``hub_spoke_registry.nac_spoke_stale``) and gets no NAC reads or
        writes until a NAC instance is bound to it again.

        NAC reads and writes are routed by what each spoke holds, so a push
        is recorded only when the spoke answers SUCCESS and has not
        reconnected meanwhile (a new connection is a new process). A spoke
        can refuse the command (its command queue is full, or the command
        expired there) or not answer, and then still holds its old
        ClearPass. While a different config is on its way the spoke counts
        as stale (``mark_nac_push_unknown``). Pushes to one spoke run one at
        a time (``_nac_push_locks``) and each reads the config inside the
        lock, so an older config can never reach the spoke after a newer one.
        """
        # One push per spoke at a time, each sending the newest config.
        pk = self._primary_key(spoke_id)
        lock = self._nac_push_locks.setdefault(pk, asyncio.Lock())
        async with lock:
            # The config this spoke should hold now.
            storage_key, project = _INSTANCE_CONFIG_SOURCES["cppm"]
            gc = self.state.get_global_config()
            instances = gc.get(storage_key, []) or []
            records = instance_records_for_spoke(self, instances, spoke_id)
            # A copy: the key recorded below must be the one sent, even if
            # the stored record is edited in place while the spoke answers.
            record = dict(records[0]) if records else None
            if record is not None:
                import instance_vault as _instance_vault
                config = project(await _instance_vault.overlay(self, record, storage_key))
            elif not instances:
                # Pre-multi-instance deployment: the legacy single config,
                # tracked in the push ledger as the hub's own record.
                config = gc.get("cppm", {})
                record = nac_legacy_record(gc)
            else:
                # Every record belongs to another spoke.
                config = {}
            # No host: send nothing, and say so once.
            if not (isinstance(config, dict) and str(config.get("host") or "").strip()):
                if spoke_id not in self._nac_unconfigured_spokes:
                    logger.warning(
                        "CPPM not configured for %s — no nac_instances entry "
                        "bound to this spoke, or the bound instance has no "
                        "'host'. NAC queries (endpoint sync, realtime NAC, "
                        "dashboard cache) will be skipped until an instance "
                        "with a host is bound in Setup → CPPM/NAC.", spoke_id)
                    if nac_spoke_stale(self, spoke_id):
                        logger.warning(
                            "NAC spoke %s may still hold the ClearPass of a NAC "
                            "instance that moved or was deleted; it answers no NAC "
                            "reads or writes until a NAC instance is bound to it in "
                            "Setup → NAC.", spoke_id)
                    self._nac_unconfigured_spokes.add(spoke_id)
                return None
            # Configured: the query loops may use it again.
            self._nac_unconfigured_spokes.discard(spoke_id)
            # Stale until the spoke confirms, unless it already holds this config.
            mark_nac_push_unknown(self, spoke_id, sending=record)
            # Send it and wait for the spoke's answer.
            import access as _access
            websocket = self.active_connections.get(pk)
            reply = _access.unwrap_spoke(await self.request_response(
                spoke_id, "UPDATE_CONFIG", config, timeout=20))
            if not (isinstance(reply, dict) and reply.get("status") == "SUCCESS"):
                logger.warning(
                    "NAC spoke %s did not confirm its ClearPass config: %s", spoke_id,
                    reply.get("message") if isinstance(reply, dict) else reply)
                return None
            # A connection that replaced it meanwhile is a new process that
            # holds only its .env; its own connect push sends it the config.
            if self.active_connections.get(pk) is not websocket:
                logger.warning(
                    "NAC spoke %s reconnected before it confirmed its ClearPass "
                    "config; the new connection is sent it again", spoke_id)
                return None
            # Confirmed: remember what the spoke now holds.
            record_nac_push(self, spoke_id, record)
            logger.info(f"Pushed cppm config to {spoke_id}")
            return str((record or {}).get("id") or "")

    async def _push_nac_config_on_connect(self, spoke_id: str) -> None:
        """Push NAC spoke ``spoke_id`` its ClearPass config after it connects
        or is approved, and try again while the spoke stays stale.

        Runs as a task (``push_config_to_spoke``): the connect path cannot
        wait for a reply, because the hub reads a spoke's replies only once
        its message loop has started (see ``_push_zero_touch_session_key``).
        A push the spoke does not confirm is tried again after 30 s and after
        2 more minutes, while the same connection is up and the spoke is
        still stale. After that the next reconnect or NAC save pushes again.
        """
        pk = self._primary_key(spoke_id)
        websocket = self.active_connections.get(pk)
        for delay in (0, 30, 120):
            # Before a retry: stop when the connection changed or the spoke
            # holds its config by now (a NAC save may have pushed it).
            if delay:
                await asyncio.sleep(delay)
                if self.active_connections.get(pk) is not websocket or not nac_spoke_stale(self, spoke_id):
                    return
            # Push; a failure is logged and tried again.
            try:
                await self.push_nac_config(spoke_id)
            except Exception as e:  # noqa: BLE001
                logger.warning(f"Failed to push cppm config to {spoke_id}: {e}")
            # Done once the spoke holds the config it should.
            if not nac_spoke_stale(self, spoke_id):
                return

    async def reconcile_nac_spokes(self, *, drop_caches: bool = True) -> dict:
        """Re-send every connected, approved NAC spoke its ClearPass config
        (``push_nac_config``) after a NAC instance record is added, changed,
        moved or deleted. A move or delete changes what other spokes should
        hold too, not only the record's own spoke. The spokes are sent their
        configs at the same time (at most 8 at once) and each reply is
        awaited; a spoke that fails is logged and skipped. Returns
        ``{spoke primary key: id of the record it confirmed}`` for the spokes
        that confirmed a config (``LEGACY_NAC_RECORD_ID`` for the legacy
        single config, which the legacy ``POST /setup/cppm-config`` sends
        this way too).

        Such a change can change which ClearPass answers for a tenant, so
        the cached NAC lists are dropped too (``routes.cppm.drop_nac_caches``),
        once the spokes have answered. A failover or rebalance keeps the
        record, its tenant and its ClearPass, so instance relocation passes
        ``drop_caches=False``: it runs every 30 s and must not reset the
        Access Tracker query floor."""
        # Approved NAC spokes only.
        sids = [sid for sid in sorted(self.get_all_spokes_by_type("nac") or [])
                if self.approved_modules.get(sid, False)]
        sem = asyncio.Semaphore(8)

        async def _push(sid):
            """One spoke's push; at most 8 run at once."""
            async with sem:
                return await self.push_nac_config(sid)

        # Push to all of them, then collect the confirmed record ids.
        results = await asyncio.gather(*(_push(sid) for sid in sids), return_exceptions=True)
        sent = {}
        for sid, record_id in zip(sids, results):
            if isinstance(record_id, BaseException):
                logger.warning(f"Failed to push cppm config to {sid}: {record_id}")
            elif record_id is not None:
                sent[self._primary_key(sid)] = record_id
        # Forget data read under the old ownership.
        if drop_caches:
            from routes.cppm import drop_nac_caches  # lazy: routes import the hub's api
            drop_nac_caches(self)
        return sent

    async def opn_config_for_spoke(self, spoke_id: str) -> Dict[str, Any]:
        """The UPDATE_CONFIG payload for an OPNsense spoke: its first bound
        firewall as the default, plus ``firewalls`` (every bound firewall,
        connection fields only), with vault secrets resolved. Used by the
        reconnect push and by the Setup → Firewalls save routes, so both send
        the same list."""
        # Load the configured firewalls.
        firewalls = self.state.get_global_config().get("firewalls", [])
        # Match through _primary_key on both sides (see the nw branch):
        # a binding saved before/after the guid-identity migration must
        # still resolve to this spoke.
        mine = [f for f in firewalls if isinstance(f, dict) and f.get("spoke_id")
                and f.get("model") not in ("juniper", "pfsense")
                and self._primary_key(f.get("spoke_id")) == self._primary_key(spoke_id)]
        # Use only this spoke's firewalls (the first is the default for
        # commands without a firewall_id). There is no fallback to an unbound
        # firewall: the hub can't route commands or certs to one anyway
        # (_fw_spoke_cmd needs a spoke_id), and guessing would undo an unbind
        # or hand another spoke's or tenant's box to this one.
        chosen = mine
        if not chosen:
            logger.warning("[firewall] no firewall is bound to spoke %s — it stays 'No firewall "
                           "configured' until one is bound in Setup → Firewalls", spoke_id)
        if not chosen:
            # An empty list with no default id tells the spoke to drop every
            # firewall and its credentials (e.g. the last one was deleted or
            # moved away). Older spokes ignore it.
            return {"firewalls": []}
        # Overlay any Credential Vault api_key/api_secret so a vault-backed
        # firewall still authenticates (mirrors the nw push), keep the first
        # as the top-level default, and list them all (connection fields
        # only) so a command's firewall_id reaches the right box. Before,
        # only the first was pushed and every command went to it. Older
        # spokes ignore the list.
        import instance_vault as _instance_vault
        resolved = await _instance_vault.overlay_many(self, chosen, "firewalls")
        _fields = ("id", "name", "host", "port", "opn_host", "opn_port", "api_key", "api_secret")
        config = {**resolved[0], "firewalls": [
            {k: f[k] for k in _fields if k in f} for f in resolved]}
        # Warn about any pushed firewall missing a required field.
        for fw in config["firewalls"]:
            _missing = [k for k, ok in (("host", fw.get("host") or fw.get("opn_host")),
                                        ("api_key", fw.get("api_key")),
                                        ("api_secret", fw.get("api_secret"))) if not ok]
            if _missing:
                logger.warning(
                    "[firewall] firewall '%s' pushed to %s is missing %s — the spoke "
                    "will report 'No firewall configured' (cert installs, DHCP/ARP "
                    "discovery all fail) until it is re-entered in Setup → Firewalls",
                    fw.get("name"), spoke_id, ", ".join(_missing))
        return config

    def _ldap_config_for_spoke(self, spoke_id: str):
        """Build the full UPDATE_CONFIG payload for a directory (LDAP) spoke.

        Combines three sources into the shared config contract the ldap spoke is
        built to consume:

        * the bound ``ldap_instances`` entry's connection settings —
          ``LDAP_SERVER_URL`` / ``LDAP_BASE_DN`` / ``LDAP_ADMIN_DN`` /
          ``LDAP_ADMIN_PW``;
        * this node's multi-instance mirror identity — ``LDAP_SERVER_ID`` (this
          instance's replication id) + ``LDAP_MIRROR_PEERS`` (a JSON list of the
          OTHER instances' ``{server_id, url}`` for the 2-node OpenLDAP mirror);
        * the Entra app credentials from the hub's OIDC config —
          ``ENTRA_TENANT_ID`` / ``ENTRA_CLIENT_ID`` / ``ENTRA_CLIENT_CERT`` /
          ``ENTRA_CLIENT_KEY`` / ``ENTRA_ROPC_SCOPE`` — so the spoke can
          password-authenticate Entra-backed directory users. The cert/key are
          pushed as PEM **content** (not the hub-local path, which is meaningless
          on the remote spoke), resolved via the credential store so a Key Vault
          ref works too.

        Returns None when no ldap instance is configured (nothing to push)."""
        # Read the global config.
        gc = self.state.get_global_config()
        # Setup → Directory (LDAP) SERVER config (global_config["ldap"]) is the
        # Global-Admin-set source of truth. It takes PRECEDENCE over the legacy
        # ldap_instances entry (and the dc=example,dc=org install default) per
        # field via merge_ldap_connection, so the Setup values actually flow to
        # the spoke instead of the install-time fallback.
        # Global LDAP server config and the instance list.
        gldap = gc.get("ldap") or {}
        instances = gc.get("ldap_instances", []) or []
        # Match through _primary_key on BOTH sides, not raw string equality —
        # an instance's spoke_id was saved whenever an admin bound it, which
        # may have been before OR after this spoke's guid-primary identity
        # migration armed (hub_identity.py); raw equality silently stops
        # matching the moment the two sides are on different identity
        # generations. And never fall back to "the first instance in the
        # list" (mirrors the NAC/IPAM fix) — that would silently push
        # ANOTHER spoke's directory server/credentials onto this one; gldap
        # (the global Setup source, not a specific spoke's secret) is the
        # only safe fallback, handled by the empty-check right below.
        # Find the instance bound to this spoke, else an unbound one.
        pk = self._primary_key(spoke_id)
        inst = next((x for x in instances
                     if isinstance(x, dict) and self._primary_key(x.get("spoke_id") or "") == pk), None)
        if inst is None:
            inst = next((x for x in instances
                         if isinstance(x, dict) and not x.get("spoke_id")), None)
        # Nothing to push only when BOTH sources are empty.
        if inst is None and not gldap:
            return None
        # Merge the server config with the instance's connection settings.
        from routes.ldap import merge_ldap_connection, normalize_mirror_peers
        # Fill the server id.
        inst = inst or {}
        cfg = merge_ldap_connection(gldap, inst)
        cfg["LDAP_SERVER_ID"] = str(gldap.get("server_id") or inst.get("server_id")
                                    or inst.get("id") or spoke_id)
        # Mirror peers: the Setup panel's list wins; otherwise derive the peer set
        # from the OTHER ldap_instances (legacy 2-node mirror wiring).
        gpeers = normalize_mirror_peers(gldap.get("mirror_peers"))
        # Use the Setup panel's peers, else derive peers from the other instances.
        if gpeers:
            peers = gpeers
        else:
            peers = []
            for other in instances:
                if not isinstance(other, dict) or other is inst:
                    continue
                purl = other.get("server_url")
                if purl:
                    peers.append({
                        "server_id": str(other.get("server_id") or other.get("id") or ""),
                        "url": purl,
                    })
        # Serialise the peers.
        cfg["LDAP_MIRROR_PEERS"] = json.dumps(peers)
        # Add Entra credentials from the OIDC config.
        try:
            from security.oidc import get_oidc_config
            from security.credential_store import resolve_private_key_material
            oc = get_oidc_config(self)
            cfg["ENTRA_TENANT_ID"] = oc.tenant_id
            cfg["ENTRA_CLIENT_ID"] = oc.client_id
            cert_pem = resolve_private_key_material(oc.cert_path) if oc.cert_path else None
            key_pem = resolve_private_key_material(oc.key_path) if oc.key_path else None
            cfg["ENTRA_CLIENT_CERT"] = cert_pem.decode("utf-8", "replace") if cert_pem else ""
            cfg["ENTRA_CLIENT_KEY"] = key_pem.decode("utf-8", "replace") if key_pem else ""
            cfg["ENTRA_ROPC_SCOPE"] = ((gc.get("oidc") or {}).get("ropc_scope")
                                       or "openid")
        except Exception as e:  # noqa: BLE001 — Entra optional; push LDAP anyway
            # Missing OIDC config: log and fill blanks.
            logger.warning("ldap config: could not source Entra creds from OIDC: %s", e)
            for k in ("ENTRA_TENANT_ID", "ENTRA_CLIENT_ID",
                      "ENTRA_CLIENT_CERT", "ENTRA_CLIENT_KEY"):
                cfg.setdefault(k, "")
            cfg.setdefault("ENTRA_ROPC_SCOPE", "openid")
        # Return the payload.
        return cfg

    async def push_ldap_config_all(self) -> None:
        """Re-push the full LDAP + Entra config to EVERY connected directory
        spoke. Called on OIDC-config change so the directory mirror picks up new
        Entra creds immediately instead of waiting for a reconnect. Multi-instance
        aware — ``push_config_to_spoke`` resolves each node to its own instance
        (its ``LDAP_SERVER_ID`` + peer list)."""
        # List directory spokes.
        try:
            spokes = self.get_all_spokes_by_type("directory") or []
        except Exception:  # noqa: BLE001
            spokes = []
        # Push to each; failures are only logged.
        for sid in spokes:
            try:
                await self.push_config_to_spoke(sid)
            except Exception as e:  # noqa: BLE001
                logger.warning("push_ldap_config_all: %s failed: %s", sid, e)

    async def provision_tenant_ou(self, tenant_id: str) -> None:
        """Provision (idempotently) a tenant's OU on every connected directory
        spoke: ``ou=<tenant_slug>,<base_dn>``. TENANT == OU, 1:1 — the tenant
        slug IS the OU RDN. Best-effort: a disconnected mirror node re-syncs the
        OU from its peer (or on the next touch). The spoke's
        ``LDAP_PROVISION_TENANT_OU`` is idempotent case-insensitively so a repeat
        never creates both ``LRB`` and ``lrb``."""
        # Find the tenant's LDAP slug; none means nothing to do.
        from access import ldap_tenant_slug
        slug = ldap_tenant_slug(self, tenant_id)
        if not slug:
            return
        # List directory spokes.
        try:
            spokes = self.get_all_spokes_by_type("directory") or []
        except Exception:  # noqa: BLE001
            spokes = []
        # Ask each one to provision the OU; failures are only logged.
        for sid in spokes:
            try:
                await self.request_response(sid, "LDAP_PROVISION_TENANT_OU",
                                            {"tenant_slug": slug}, timeout=60.0)
            except Exception as e:  # noqa: BLE001
                logger.warning("provision_tenant_ou %s on %s: %s", slug, sid, e)

    # Window in which a second full push to the same spoke is skipped as a
    # duplicate (reconnect push + the spoke's CS_CONFIG_REQUEST land together).
    _CS_FULL_PUSH_DEDUP_S = 60.0

    def _spawn_cs_push(self, coro) -> None:
        """Start a cs push task and keep a reference until it finishes."""
        # Keep a reference so the task is not garbage-collected mid-run.
        t = asyncio.create_task(coro)
        self._cs_push_tasks.add(t)
        t.add_done_callback(self._cs_push_tasks.discard)

    async def push_cs_full_config(self, spoke_id: str, reason: str = "reconnect") -> None:
        """Deliver the tenant's FULL cs config (every hub-owned key) to one
        spoke as a single ``CS_CONFIG_UPDATE`` (``full_config`` + ``config_hash``),
        via the routes-registered ``_cs_full_config_push`` so it gets the same
        effective-list / config_source / quota-apportionment treatment as the
        save routes. Falls back to the legacy reconnect push
        (``push_cs_hub_config``) when the simulations routes aren't registered
        or the full push fails. Never raises."""
        # Record when this push happened.
        try:
            self._cs_full_push_ts[self._primary_key(spoke_id)] = time.time()
        except Exception:  # noqa: BLE001
            pass
        # Use the full-config push when available; it returns True on success.
        full = getattr(self, "_cs_full_config_push", None)
        if callable(full):
            try:
                if await full(spoke_id, reason=reason):
                    return
            except Exception as exc:  # noqa: BLE001
                # Fall back to the legacy push on failure.
                logger.warning("cs full-config push (%s) to %s failed, falling back "
                               "to legacy re-push: %s", reason, spoke_id, exc)
        # Legacy re-push of the hub-owned config.
        try:
            await self.push_cs_hub_config(spoke_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("cs legacy config re-push to %s failed: %s", spoke_id, exc)

    async def _handle_cs_config_request(self, spoke_id: str, spoke_hash: str) -> None:
        """CS_CONFIG_REQUEST: the spoke asks for config after connecting. Push the
        full config unless its hash already matches, or a full push to it went
        out within the dedup window (the reconnect push is usually in flight)."""
        # Skip if a full push just happened.
        try:
            pk = self._primary_key(spoke_id)
            if (time.time() - self._cs_full_push_ts.get(pk, 0.0)) < self._CS_FULL_PUSH_DEDUP_S:
                return
            # Skip if the spoke's config hash already matches.
            expected_fn = getattr(self, "_cs_expected_config_hash", None)
            if spoke_hash and callable(expected_fn):
                try:
                    if spoke_hash == await expected_fn(spoke_id):
                        return
                except Exception:  # noqa: BLE001 — unknown expected hash → push
                    pass
            # Otherwise push the full config.
            await self.push_cs_full_config(spoke_id, reason="request")
        except Exception as exc:  # noqa: BLE001
            # Log any failure.
            logger.warning("CS_CONFIG_REQUEST from %s failed: %s", spoke_id, exc)

    async def _cs_github_pull_if_empty(self, tenant_id: str) -> None:
        """Hub is the sole GitHub client: for a github-managed tenant whose config
        the hub hasn't pulled yet, pull it NOW so a push delivers the real config
        (not an empty hub-owned override). Best-effort."""
        # Read the tenant's source of truth and whether config is already stored.
        try:
            _sot = await self.simulations_store.get_source_of_truth(tenant_id)
            _have = bool((await self.simulations_store.get_sim_conf_content(tenant_id) or "").strip())
            # GitHub-managed but empty: pull from GitHub if configured.
            if _sot == "github" and not _have:
                from simulations import github_config_client as _ghc
                _gh_cfg = await self.simulations_store.get_github_config(tenant_id, resolve=True) or {}
                if _ghc.is_configured(_gh_cfg):
                    _pulled = await _ghc.pull(_gh_cfg)
                    # Store the pulled sim config and user overrides.
                    if _pulled:
                        if _pulled.get("sim_conf") is not None:
                            await self.simulations_store.set_sim_conf_content(
                                tenant_id, _pulled["sim_conf"])
                        if _pulled.get("user_overrides") is not None:
                            await self.simulations_store.set_user_overrides_content(
                                tenant_id, _pulled["user_overrides"])
        except Exception as exc:  # noqa: BLE001 — best-effort pull, never block a push
            # Log and continue on failure.
            logger.debug("cs github pull-if-empty for %s failed: %s", tenant_id, exc)

    async def push_cs_hub_config(self, spoke_id: str) -> None:
        """Re-push the tenant's hub-owned CS provisioning config
        (``usb_vidpids``/``usb_ignored_vidpids``/``usb_auto_provision``,
        image1/image2 template ids, VLAN ranges, watchdog knobs, ...) to a
        (re)connecting Client-Sim spoke as a ``CS_CONFIG_UPDATE``.

        The cs speak applies these via ``_apply_hub_config``
        (``CS_CONFIG_UPDATE``), NOT its ``UPDATE_CONFIG`` handler (which only
        writes ``simulation.conf`` INI and ignores ``usb_vidpids``). Without this
        re-push a cs speak that restarts comes up with ``usb_vidpids="[]"`` and
        no templates until an admin re-saves Setup/Proxmox, so the pxmx agent's
        ``_dongle_vidpids`` reads 0 and auto-provision never fires ("no
        dongle_vidpids configured"). Called from ``push_config_to_spoke`` on
        every cs (re)connect.

        USB certified/ignored are the EFFECTIVE (global + tenant) lists so a
        globally-certified vid:pid reaches the spoke even when the tenant's own
        ``usb_vidpids`` is empty; the remaining keys come straight from the
        tenant ``hub_config`` (mirrors ``PUT /sim/api/tenant/{t}/hub-config``).
        No-op when the spoke has no tenant binding or the tenant's hub_config
        isn't enabled, so an unbound/non-cs spoke is left untouched. Best-effort:
        a transport failure is logged, not raised (the spoke retries on the next
        reconnect and the cs_bridge still re-syncs usb_config every cycle)."""
        # Find the spoke's tenant; none means nothing to push.
        try:
            tenant_id = self.state.get_spoke_tenant(spoke_id)
        except Exception:
            tenant_id = None
        if not tenant_id:
            return
        # Hub is the sole GitHub client: pull a github-managed tenant's config
        # now if the hub doesn't have it yet. Called unbound so the stub hubs in
        # the unit tests (which only carry the attributes used here) still work.
        # Pull from GitHub first if needed.
        await LabManagerHub._cs_github_pull_if_empty(self, tenant_id)
        # Advertise follower mode to the (re)connecting spoke: 'hub' once the hub
        # has the config (hub-owned, or github pulled above) so repo_sync no-ops
        # and the spoke serves hub-delivered files as its whole config; 'github'
        # only in the brief bootstrap window before the hub's first pull lands.
        # Decide whether the spoke follows the hub or GitHub.
        try:
            _sot2 = await self.simulations_store.get_source_of_truth(tenant_id)
            _have2 = bool((await self.simulations_store.get_sim_conf_content(tenant_id) or "").strip())
            _spoke_src = "hub" if (_sot2 == "hub" or _have2) else "github"
        except Exception:  # noqa: BLE001
            _spoke_src = "hub"
        # Re-push hub-managed sim/user config overrides (the Sim Config editor
        # saves these as sim_conf_override / user_conf_override INI text → the
        # spoke writes configs/hub-*-overrides.conf, merged on top of the repo
        # base files by sim_config.load_configs). Without this re-push a spoke
        # that restarts (hourly self-update, reboot, fresh-install base_spoke
        # crash) drops the override until an admin re-saves the Sim Config tab.
        # Independent of hub_config_enabled — overrides are their own bucket.
        # Read the stored sim and user overrides.
        try:
            sim_override = await self.simulations_store.get_sim_conf_content(tenant_id)
            user_override = await self.simulations_store.get_user_overrides_content(tenant_id)
        except Exception as exc:  # noqa: BLE001
            logger.debug("push_cs_hub_config: override read for %s failed: %s",
                         spoke_id, exc)
            sim_override = user_override = ""
        # Collect the overrides to push.
        override_cfg: dict = {}
        if sim_override:
            override_cfg["sim_conf_override"] = sim_override
        if user_override:
            override_cfg["user_conf_override"] = user_override
        # Advertise follower mode ONLY alongside actual config delivery, so the
        # spoke serves the hub-delivered files as its whole config. A tenant with
        # no hub config adds nothing here (preserves the no-op-when-empty push).
        if sim_override or user_override:
            override_cfg["config_source"] = _spoke_src
        # Spoke-side agent-relay timeouts (Setup → General → global_config): push
        # to every (re)connecting cs spoke so its SPOKE_RELAY forward uses the
        # configured long-op / fast windows (WAN + busy-agent tuning). Global
        # for now; a per-tenant override can override these later.
        # Copy any relay timeout settings.
        try:
            _gc = self.state.get_global_config() or {}
            for _rk in ("agent_relay_timeout_long_s", "agent_relay_timeout_fast_s"):
                if _gc.get(_rk) is not None:
                    override_cfg[_rk] = _gc.get(_rk)
        except Exception:  # noqa: BLE001 — best-effort
            pass
        # Re-deliver the in-memory github_config (repo_url/branch) so a spoke has
        # it back on reconnect. The PAT is stripped below for a follower spoke —
        # the hub is the sole GitHub client, so an attached spoke neither pulls
        # nor commits; the creds ride along only for the brief 'github' bootstrap
        # window (before the hub's first pull) and for repo_url/branch display.
        # Read the tenant's GitHub config.
        try:
            _gh = await self.simulations_store.get_github_config(tenant_id, resolve=True) or {}
        except Exception as exc:  # noqa: BLE001 — best-effort
            _gh = {}
        # Include it, without the token for hub-following spokes.
        if _gh:
            # Follower spoke: strip the PAT — the hub is the sole GitHub client,
            # so an attached spoke must never pull/push GitHub. Kept only during
            # the brief 'github' bootstrap window (before the hub's first pull).
            if _spoke_src == "hub" and isinstance(_gh, dict) and _gh.get("github_token"):
                _gh = {k: v for k, v in _gh.items() if k != "github_token"}
            override_cfg["github_config"] = _gh
        # Re-deliver the tenant's effective sim quotas (global defaults merged
        # with tenant overrides, enabled-only) so a reconnecting cs spoke's
        # SimQuotaEngine reconciles immediately instead of waiting for the next
        # Config → Sim Quotas save. Mirrors the effective-USB re-push above.
        # Compute the tenant's effective sim quotas.
        try:
            from simulations.routes import _effective_sim_quotas as _eff_sq
            eff_sq = await _eff_sq(tenant_id)
        except Exception as exc:  # noqa: BLE001 — best-effort
            eff_sq = []
            logger.debug("push_cs_hub_config: effective_sim_quotas for %s failed: %s",
                         spoke_id, exc)
        # Include them when present.
        if eff_sq:
            override_cfg["effective_sim_quotas"] = eff_sq
        # Push the overrides, queued if the spoke is draining or offline.
        if override_cfg:
            try:
                outcome = await self._drain_aware_config_push(
                    spoke_id, "CS_CONFIG_UPDATE", override_cfg, timeout=30.0)
                # Log whether the push was queued or delivered.
                if outcome.get("queued"):
                    logger.info("CS override re-push to %s %s (tenant %s)",
                                spoke_id,
                                "draining — queued" if outcome.get("draining")
                                else "queued (spoke unreachable)", tenant_id)
                else:
                    logger.info("Re-pushed CS sim/user overrides to %s (tenant %s)",
                                spoke_id, tenant_id)
            except Exception as exc:  # noqa: BLE001
                logger.warning("CS override re-push to %s failed: %s",
                               spoke_id, exc)
        # Read the tenant's hub config.
        try:
            hc = await self.simulations_store.get_hub_config(tenant_id)
        except Exception as exc:  # noqa: BLE001
            logger.debug("push_cs_hub_config: hub_config read for %s failed: %s",
                         spoke_id, exc)
            return
        # Treat a non-dict as empty.
        hc = hc if isinstance(hc, dict) else {}
        if not hc.get("hub_config_enabled"):
            # Hub-owned sim config is OFF for this tenant — but GLOBAL USB dongle
            # approvals are PLATFORM-WIDE and must still reach the spoke on
            # reconnect (a globally-certified vid:pid the tenant never set). The
            # full hub_config push below carries these when hub_config IS enabled;
            # when it's disabled we deliver just the effective certified/ignored
            # lists on their own, mirroring the approval-time _push_usb_to_tenant.
            # Without this a spoke whose tenant hasn't enabled hub_config never
            # picks up a global dongle cert after a restart, so its pxmx agent
            # won't provision that dongle ("no eligible dongles" for a dongle the
            # admin approved globally).
            # Hub config off: still push the effective USB lists.
            try:
                from simulations.routes import (_normalize_usb_vidpids,
                                                _normalize_usb_ignored)
            except Exception:  # noqa: BLE001 — lazy import; routes pulls FastAPI
                return
            # Tenant config and global approved/ignored USB lists.
            thc = dict(hc.get("hub_config") or {})
            try:
                g_cert = await self.simulations_store.get_global_usb_vidpids()
            except Exception:  # noqa: BLE001
                g_cert = []
            try:
                g_ign = await self.simulations_store.get_global_usb_ignored_vidpids()
            except Exception:  # noqa: BLE001
                g_ign = []
            # Merge global and tenant approved devices, deduplicated by vidpid.
            seen: set = set()
            cert: list = []
            for d in (_normalize_usb_vidpids(g_cert)
                      + _normalize_usb_vidpids(thc.get("usb_vidpids"))):
                vp = d.get("vidpid", "") if isinstance(d, dict) else ""
                if vp and vp not in seen:
                    seen.add(vp)
                    cert.append(d)
            # Merge the ignored lists.
            ign = sorted(set(_normalize_usb_ignored(g_ign))
                        | set(_normalize_usb_ignored(thc.get("usb_ignored_vidpids"))))
            # Nothing to push.
            if not cert and not ign:
                return
            # Push only the USB lists.
            usb_only = {"usb_vidpids": json.dumps(cert),
                        "usb_ignored_vidpids": json.dumps(ign)}
            try:
                outcome = await self._drain_aware_config_push(
                    spoke_id, "CS_CONFIG_UPDATE", usb_only, timeout=30.0)
                # Log whether the push was queued or delivered.
                if outcome.get("queued"):
                    logger.info("CS effective-USB re-push to %s %s (tenant %s, "
                                "hub_config off)", spoke_id,
                                "draining — queued" if outcome.get("draining")
                                else "queued (spoke unreachable)", tenant_id)
                else:
                    logger.info("Re-pushed effective USB approvals to %s (tenant "
                                "%s, hub_config off)", spoke_id, tenant_id)
            except Exception as exc:  # noqa: BLE001
                logger.warning("CS effective-USB re-push to %s failed: %s",
                               spoke_id, exc)
            return
        # Hub config on: start from the tenant's hub config.
        cfg = dict(hc.get("hub_config") or {})
        # Effective USB lists (global + tenant, deduped) — the cs speak
        # re-filters dongles on these, so a global-only certification still
        # reaches a spoke whose tenant hub_config.usb_vidpids is empty.
        # Import the USB normalisers lazily.
        try:
            from simulations.routes import (_normalize_usb_vidpids,
                                            _normalize_usb_ignored)
        except Exception:  # noqa: BLE001  (lazy import; routes pulls FastAPI)
            _normalize_usb_vidpids = None
            _normalize_usb_ignored = None
        # Merge global and tenant USB lists into the config.
        if _normalize_usb_vidpids is not None:
            try:
                g_cert = await self.simulations_store.get_global_usb_vidpids()
            except Exception:  # noqa: BLE001
                g_cert = []
            try:
                g_ign = await self.simulations_store.get_global_usb_ignored_vidpids()
            except Exception:  # noqa: BLE001
                g_ign = []
            seen: set = set()
            cert: list = []
            for d in (_normalize_usb_vidpids(g_cert)
                      + _normalize_usb_vidpids(cfg.get("usb_vidpids"))):
                vp = d.get("vidpid", "") if isinstance(d, dict) else ""
                if vp and vp not in seen:
                    seen.add(vp)
                    cert.append(d)
            ign = sorted(set(_normalize_usb_ignored(g_ign))
                        | set(_normalize_usb_ignored(cfg.get("usb_ignored_vidpids"))))
            cfg["usb_vidpids"] = json.dumps(cert)
            cfg["usb_ignored_vidpids"] = json.dumps(ign)
        # Nothing to push.
        if not cfg:
            return
        # Push the config, queued if needed.
        try:
            outcome = await self._drain_aware_config_push(
                spoke_id, "CS_CONFIG_UPDATE", cfg, timeout=30.0)
            # Log whether the push was queued or delivered.
            if outcome.get("queued"):
                logger.info("CS hub config re-push to %s %s (tenant %s)",
                            spoke_id,
                            "draining — queued" if outcome.get("draining")
                            else "queued (spoke unreachable)", tenant_id)
            else:
                logger.info("Re-pushed CS hub config to %s (tenant %s)",
                            spoke_id, tenant_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("CS_CONFIG_UPDATE re-push to %s failed: %s",
                           spoke_id, exc)

    async def broadcast_log_level(self, enabled: bool):
        """Broadcasts the desired logging level to all connected spokes."""
        # Log the change and build a template message.
        logger.info(f"Broadcasting debug mode: {'ENABLED' if enabled else 'DISABLED'}")
        msg_id = str(uuid.uuid4())
        msg = Message(
            header=MessageHeader(
                message_id=msg_id,
                timestamp=time.time(),
                sender_id="hub",
                destination_id="broadcast" # Internal marker for broadcast
            ),
            payload=MessagePayload(type="SET_LOG_LEVEL", data={"enabled": enabled})
        )

        # We iterate over active connections and send to each specifically
        # Send a separate message to each connected spoke.
        tasks = []
        for sid in list(self.active_connections.keys()):
            # Create a copy of the message for each spoke with the correct destination_id
            spoke_msg = Message(
                header=MessageHeader(
                    message_id=str(uuid.uuid4()),
                    timestamp=time.time(),
                    sender_id="hub",
                    destination_id=sid
                ),
                payload=MessagePayload(type="SET_LOG_LEVEL", data={"enabled": enabled})
            )
            # Fire-and-forget: send via low-level send_to_spoke (NOT mailbox.push),
            # and register the id so the spoke's COMMAND_RESULT ack is recognized
            # as an expected broadcast ack (DEBUG) instead of "unknown message ID"
            # (WARNING) — see the COMMAND_RESULT dispatch in handle_connection.
            # Track the id for acknowledgement and queue the send.
            self._register_broadcast_ack(spoke_msg.header.message_id)
            tasks.append(self.send_to_spoke(spoke_msg))

        # Send them all in parallel, ignoring individual failures.
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def broadcast_clear_logs(self):
        """Broadcast ``CLEAR_LOGS`` to every connected spoke/agent so each box
        truncates its own on-disk ``/var/log/lm/*.log`` in place. Mirrors
        ``broadcast_log_level``. Fire-and-forget (no ack-wait): the hub clears
        its OWN in-memory view synchronously in ``clear_all_logs`` before this,
        so the UI is empty the instant the route returns; the spoke-side disk
        truncation lands whenever each spoke dispatches the command."""
        # Send CLEAR_LOGS to each connected spoke.
        logger.info("Broadcasting CLEAR_LOGS to connected spokes/agents")
        tasks = []
        for sid in list(self.active_connections.keys()):
            spoke_msg = Message(
                header=MessageHeader(
                    message_id=str(uuid.uuid4()),
                    timestamp=time.time(),
                    sender_id="hub",
                    destination_id=sid,
                ),
                payload=MessagePayload(type="CLEAR_LOGS", data={}),
            )
            # Fire-and-forget: low-level send (not mailbox.push) + register the id
            # so the spoke's COMMAND_RESULT ack is recognized as an expected
            # broadcast ack (DEBUG) instead of "unknown message ID" (WARNING) —
            # which fired on every Clear-Logs click before this.
            # Track the id for acknowledgement and queue the send.
            self._register_broadcast_ack(spoke_msg.header.message_id)
            tasks.append(self.send_to_spoke(spoke_msg))
        # Send them all in parallel, ignoring individual failures.
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def clear_all_logs(self):
        """Wipe every log source the Hub Log UI can show — the hub's own
        in-memory deque, every relayed agent/spoke deque in ``agent_logs``,
        and the on-disk ``/var/log/lm/*.log`` files on the hub box (the hub's
        own ``hub.log`` plus any co-located spoke files). Then broadcasts
        ``CLEAR_LOGS`` to every connected spoke so each remote box truncates
        its OWN on-disk logs too. Used by the WebUI "Clear Logs" button
        (``POST /setup/logs/clear``, admin-only).

        On-disk files are truncated in place (``O_TRUNC``, same inode) by
        ``truncate_log_files`` so each process's open ``RotatingFileHandler``
        keeps writing at offset 0 instead of detaching to a stale inode —
        see its docstring. Returns a summary dict for the route response."""
        # In-memory: hub's own deque + every relayed agent/spoke deque. Clear
        # each deque IN PLACE (not agent_logs.clear()) to preserve the keys
        # the UI keys its tabs on — a still-connected spoke keeps its buffer
        # entry, just empty, instead of dropping out of the agents list.
        hub_lines = len(self.logs)
        self.logs.clear()
        cert_dist_lines = len(self.cert_dist_logs)
        self.cert_dist_logs.clear()
        cs_bridge_lines = len(self.cs_bridge_logs)
        self.cs_bridge_logs.clear()
        console_lines = len(self.console_logs)
        self.console_logs.clear()
        # Clear each relayed agent buffer, counting lines.
        agent_counts = {}
        for aid, dq in list(self.agent_logs.items()):
            agent_counts[aid] = len(dq)
            dq.clear()
        agent_lines = sum(agent_counts.values())

        # On-disk on this box (hub's own + co-located spokes). Off the hub
        # loop: os.listdir + N open()s shouldn't block heartbeats.
        files = await asyncio.to_thread(truncate_log_files)

        # Remote spokes' on-disk logs — best-effort broadcast; failures are
        # per-spoke (return_exceptions=True above) and don't fail the call.
        spoke_count = len(self.active_connections)
        await self.broadcast_clear_logs()

        # Log a summary of what was cleared.
        logger.warning(
            "[diag] Clear Logs: hub deque %d + cert-dist %d + cs-bridge %d + "
            "console %d + agent/spoke %d lines across %d buffer(s); truncated %d "
            "on-disk file(s) on hub; broadcast to %d connected spoke(s)",
            hub_lines, cert_dist_lines, cs_bridge_lines, console_lines, agent_lines,
            len(agent_counts), len(files), spoke_count)
        # Return the counts.
        return {
            "status": "ok",
            "hub_lines": hub_lines,
            "cert_dist_lines": cert_dist_lines,
            "cs_bridge_lines": cs_bridge_lines,
            "console_lines": console_lines,
            "agent_buffers": len(agent_counts),
            "agent_lines": agent_lines,
            "disk_files_truncated": files,
            "spokes_broadcast": spoke_count,
        }

    def bind_spoke_tenant(self, spoke_id: str, tenant_id: str) -> None:
        """Bind a spoke to a tenant (``state.set_spoke_tenant``) under the id given.

        A NAC spoke that no NAC record configures serves the tenant it is
        bound to (``_nac_spoke_serves_only``, ``get_cppm_spoke_for_tenant``,
        ``_unbound_cppm_spoke``), so a new binding can give its ClearPass a
        new owner. The cached NAC lists were read for the old owner, so they
        are dropped (``routes.cppm.drop_nac_caches``). Re-binding to the same
        tenant, which every PSK reconnect does, keeps them. An active Remote USB
        pairing must be removed first so its old peer address cannot survive a
        cross-tenant parent move."""
        # Read the old binding before allowing a cross-tenant move.
        old = self.state.get_spoke_tenant(spoke_id)
        # Same tenant (case and blank insensitive): nothing moved.
        import access as _access
        same_owner = _access.same_tenant(old, tenant_id)
        if not same_owner:
            spoke_pk = self._primary_key(spoke_id)
            import console_dpa_guard
            guard = console_dpa_guard.guard_for(self)
            if tenant_id and guard.deleting(tenant_id):
                raise ValueError("A spoke cannot be assigned to a tenant being deleted")
            if guard.tenants(spoke_pk) or guard.has_pending_console(spoke_pk):
                raise ValueError("Revoke shared DPA bindings before changing the console tenant")
            configs = self.state.system_state.get("agent_config", {}) or {}
            for entry in configs.values():
                remote = (entry.get("remote_usb") or {}) if isinstance(entry, dict) else {}
                exporter = remote.get("exporter") or {}
                importer = remote.get("importer") or {}
                active = exporter.get("enabled") is True or bool(importer.get("sources"))
                owner_spoke = remote.get("owner_spoke_id")
                if (active and owner_spoke
                        and self._primary_key(owner_spoke) == spoke_pk):
                    raise ValueError(
                        "Unpair Remote USB before changing its parent spoke tenant"
                    )
        # Persist only after the ownership check passes.
        self.state.set_spoke_tenant(spoke_id, tenant_id)
        if same_owner:
            return
        # A NAC spoke moved (live type, else the type saved at registration).
        meta = (self.state.system_state.get("module_metadata") or {}).get(spoke_id) or {}
        module_type = self.spoke_module_types.get(self._primary_key(spoke_id)) or meta.get("module_type")
        if module_type == "nac":
            from routes.cppm import drop_nac_caches  # lazy: routes import the hub's api
            drop_nac_caches(self)

    async def approve_and_bind_spoke(self, spoke_id: str, tenant_id: str) -> None:
        """Approve a spoke, bind it to a tenant, persist, and — if it is
        currently connected — push it the session key + APPROVED + config so it
        begins operating immediately. Shared by the admin
        ``/setup/approve_spoke`` flow and the PSK claim flow
        (``/sim/api/tenant/{t}/spokes/{id}/claim``). Mirrors the connected-push
        in api.py approve_spoke (561-592)."""
        # Approve and bind in state, then persist immediately.
        pk = self._primary_key(spoke_id)
        self.bind_spoke_tenant(pk, tenant_id)
        self.state.register_module(pk, approved=True)
        self.approved_modules[pk] = True
        await self.state.save_state_now()
        # If connected, provision a fresh session key, approve and push config.
        if pk in self.active_connections:
            session_secret = self.key_manager.generate_first_secret(pk)
            # Zero-touch provisioning MUST be plaintext. A newly-approved spoke
            # is pending (no secret); a re-approval of an already-authenticated
            # spoke holds its current secret. The hub's key_manager RETAINS a
            # spoke's secret server-side (keys[pk] is persisted by _save_keys),
            # so current_session_secret(pk) can be NON-None even for a zero-touch
            # role sub-spoke that connected before and never persisted the key
            # (RoleConnection._persist_session_secret is a no-op). If we signed
            # the SPOKE_UPDATE_SESSION_KEY push with that retained secret, the
            # spoke-side gate would AEAD-encrypt it with a key the sub-spoke no
            # longer holds → _decode_frame defers it (encrypted + no self.secret)
            # forever → the key never arms → the never-adopted outage. Force
            # plaintext (signing_secret=None) for zero-touch spokes so the frame
            # is accepted in bootstrap decode and arms; an authenticated spoke
            # keeps the signed re-key (it can verify the pre-rotation signature).
            # Fire-and-forget (NOT request_response): awaiting the ack in this
            # connect path is structurally unreachable — the message loop hasn't
            # started, so nothing populates response_cache → a 5s timeout every
            # connect that stalls push_config and flaps the WS. The spoke-side
            # deferral (_drain_pending_encrypted) closes the back-to-back
            # encrypted UPDATE_CONFIG race without the await.
            # Sign the key push with the previous secret only if the spoke is already authenticated.
            prev_secret = self.key_manager.current_session_secret(pk)
            key_sign = None if not self.spoke_authenticated.get(pk) else prev_secret
            key_msg = Message(
                header=MessageHeader(
                    message_id=str(uuid.uuid4()), timestamp=time.time(),
                    sender_id="hub", destination_id=spoke_id),
                payload=MessagePayload(
                    type="SPOKE_UPDATE_SESSION_KEY", data={"secret": session_secret}))
            # Send the new key.
            await self.send_to_spoke(key_msg, signing_secret=key_sign)
            # Tell the spoke it is approved.
            approval_msg = Message(
                header=MessageHeader(
                    message_id=str(uuid.uuid4()), timestamp=time.time(),
                    sender_id="hub", destination_id=spoke_id),
                payload=MessagePayload(type="APPROVED", data={}))
            await self.send_to_spoke(approval_msg)
            # Push its module config.
            await self.push_config_to_spoke(spoke_id)
        # Multi-role generic agent: when a base agent (module_type "agent") gets
        # approved — by admin, PSK, or a connect-with-secret — sweep up any of
        # its role sub-spokes that connected first and are still pending. Covers
        # the sub-before-parent connect ordering; sub-after-parent is handled at
        # the sub-spoke's connect (parent-auto-approve block in handle_connection).
        if self.spoke_module_types.get(pk) == "agent":
            await self._auto_approve_pending_subspokes(spoke_id)

    async def rotate_spoke_secret_now(self, spoke_id: str) -> Dict[str, Any]:
        """On-demand, in-place session-secret rotation for one spoke (item 9b).

        Rotates the key and pushes the new secret to the spoke signed with the
        PRE-rotation secret — the same non-disruptive delivery path the 30-day
        background loop uses (``run_key_rotation_loop``). The spoke verifies +
        installs the new secret without re-onboarding and stays connected and
        approved; the old secret remains valid via the history window for
        in-flight frames until the next rotation.

        This is the routine / cyclical rotation lever. For a
        suspected-compromise rotation where the OLD secret must STOP working
        immediately, use ``revoke_spoke`` or ``reset_spoke_secret`` (wipe +
        re-onboard) instead — in-place rotation intentionally keeps the previous
        secret briefly valid, which is what makes it non-disruptive.

        If the spoke isn't connected, the key is still rotated; the new secret
        takes effect on next connect (the spoke presents the old secret, which
        is accepted via the history window, then is pushed the new key). Returns
        ``{"status", "spoke_id", "connected", "pushed", "message"}``.
        """
        # Unknown spoke: nothing to rotate.
        pk = self._primary_key(spoke_id)
        if pk not in self.key_manager.keys:
            return {"status": "ERROR", "spoke_id": spoke_id, "connected": False,
                    "pushed": False, "message": "no key for this spoke — nothing to rotate"}
        # Rotate the key, keeping the previous secret to sign the push.
        prev_secret = self.key_manager.current_session_secret(pk)
        new_key = self.key_manager.rotate_key(pk)
        connected = pk in self.active_connections
        pushed = False
        # Push the new key to a connected spoke, signed with the old one.
        if connected and prev_secret:
            msg = Message(
                header=MessageHeader(
                    message_id=str(uuid.uuid4()), timestamp=time.time(),
                    sender_id="hub", destination_id=spoke_id),
                payload=MessagePayload(
                    type="SPOKE_UPDATE_SESSION_KEY", data={"secret": new_key.secret}))
            try:
                await self.send_to_spoke(msg, signing_secret=prev_secret)
                pushed = True
            except Exception as e:  # noqa: BLE001
                logger.error(f"On-demand rotation: failed to push new key to {spoke_id}: {e}")
        # Record and log the rotation.
        self.record_spoke_event(spoke_id, "secret_rotated",
                                f"on-demand; connected={connected} pushed={pushed}")
        logger.info(f"On-demand secret rotation for {spoke_id} "
                    f"(connected={connected} pushed={pushed}).")
        # Report the result.
        return {"status": "SUCCESS", "spoke_id": spoke_id, "connected": connected,
                "pushed": pushed,
                "message": f"secret rotated; {'new key pushed to spoke' if pushed else 'new key active on next connect'}"}

    async def _maybe_redeliver_session_key(self, spoke_id: str) -> None:
        """Re-push the CURRENT session key to a spoke still signing with a
        previous (rotated-out) key.

        The spoke missed the original ``SPOKE_UPDATE_SESSION_KEY`` push (transient
        disconnect/timing), so it authenticated via the history window but never
        adopted the current key — hub→spoke replies are signed with the current
        key, which the spoke can't verify, producing the ``Bytes signature
        mismatch`` / ``GET_AGENTS`` / ``CS_INGEST_TELEMETRY`` timeout skew. The
        redelivery is signed with the PREVIOUS secret (``history[0]``, which the
        spoke still holds — that's why auth passed via history) so the spoke can
        verify and install the current key without a full re-onboard.

        Rate-limited to once per 60s per spoke. Idempotent: re-installing the
        already-current secret is a no-op on the spoke side, so a frame signed
        with an in-flight pre-rotation key (legitimately mid-adoption) triggering
        this is harmless. If the spoke's secret is no longer in history (evicted
        by a later rotation, or wiped), auth would have failed and the spoke
        would self-heal via 1008 → zero-touch instead.
        """
        # At most once a minute per spoke.
        now = time.time()
        if now - self._rotation_repush_at.get(spoke_id, 0.0) < 60:
            return
        # Only for connected spokes.
        pk = self._primary_key(spoke_id)
        if pk not in self.active_connections:
            return
        # Need both current and previous secrets.
        current = self.key_manager.current_session_secret(pk)
        prev = self.key_manager.previous_session_secret(pk)
        if not current or not prev:
            return
        # Record the attempt and build the key message.
        self._rotation_repush_at[spoke_id] = now
        msg = Message(
            header=MessageHeader(
                message_id=str(uuid.uuid4()), timestamp=time.time(),
                sender_id="hub", destination_id=spoke_id),
            payload=MessagePayload(
                type="SPOKE_UPDATE_SESSION_KEY", data={"secret": current}))
        # Send it signed with the previous secret.
        try:
            await self.send_to_spoke(msg, signing_secret=prev)
            logger.info(f"Re-delivered current session key to {spoke_id} "
                        f"(was signing with previous key — missed rotation push).")
            self.record_spoke_event(spoke_id, "session_key_redelivered",
                                    "spoke on previous key — current key re-pushed")
        except Exception as e:  # noqa: BLE001
            # Log failures.
            logger.error(f"Re-deliver session key to {spoke_id} failed: {e}")

    async def _maybe_reprovision_hub_secret(self, spoke_id: str) -> None:
        """Re-push the CURRENT hub root secret to a spoke that just verified
        this Hub via an OLDER entry in the ``signatures`` rotation window.

        Mirrors ``_maybe_redeliver_session_key``'s shape and rate-limiting
        instinct, but for the OTHER direction of the mutual-auth handshake:
        that method notices when a SPOKE's session key has drifted behind
        (still signing with a rotated-out key) and re-pushes the current one;
        this notices when the HUB's root secret has drifted behind on a spoke
        (it only verified via ``hub_secrets[1]``/``[2]``, not the newest) and
        re-pushes the current root secret the same way.

        This is what makes the 3-entry rotation window (KeyManager.
        rotate_hub_secret) self-correcting instead of merely
        forgiving-once: without it, a spoke that missed one rotation would
        keep verifying via an older-and-older window entry every reconnect,
        silently consuming its retention budget, until a THIRD missed
        rotation finally pushed it out of the window entirely and it hit the
        unverified-hub refusal this whole feature exists to avoid. Called
        only when the spoke reported ``hub_secret_index > 0`` on HUB_OK (see
        the mutual-auth block above) — a spoke that verified via index 0 is
        already current and this is never invoked for it.

        Rate-limited to once per 60s per spoke — a spoke stuck offline-flapping
        without ever completing a real reconnect would otherwise get this
        pushed on every retry. Deliberately does NOT touch the 30-day root
        rotation cadence or its fleet-wide fanout (``run_key_rotation_loop``):
        this is a narrow, best-effort top-up for one spoke that's behind, not
        a rotation trigger — it never calls ``rotate_hub_secret()``.
        """
        # At most once a minute per spoke.
        now = time.time()
        if now - self._hub_secret_repush_at.get(spoke_id, 0.0) < 60:
            return
        # Only for connected spokes.
        pk = self._primary_key(spoke_id)
        if pk not in self.active_connections:
            return
        # Record the attempt and build the hub-secret message.
        self._hub_secret_repush_at[spoke_id] = now
        current_root_secret = self.key_manager.hub_secrets[0]
        msg = Message(
            header=MessageHeader(
                message_id=str(uuid.uuid4()), timestamp=time.time(),
                sender_id="hub", destination_id=spoke_id),
            payload=MessagePayload(
                type="SPOKE_SET_HUB_SECRET", data={"hub_secret": current_root_secret}))
        # Send it.
        try:
            await self.send_setup_to_spoke(msg)
            logger.info(f"Re-provisioned current hub root secret to {spoke_id} "
                        f"(verified via an older rotation-window entry).")
            self.record_spoke_event(spoke_id, "hub_secret_reprovisioned",
                                    "spoke verified via an older retained hub secret — current root re-pushed")
        except Exception as e:  # noqa: BLE001
            # Log failures.
            logger.error(f"Re-provision hub secret to {spoke_id} failed: {e}")

    async def rotate_all_spoke_secrets_now(self) -> Dict[str, Any]:
        """On-demand in-place rotation for every approved spoke with a key
        (item 9b) — the operator's "rotate everything after an incident" lever.
        Reuses ``rotate_spoke_secret_now`` per spoke (concurrent pushes), so each
        is non-disruptive and the old secret stays briefly valid via history.
        Returns ``{"status", "rotated": [...], "failed": [...]}``."""
        # Approved spokes that have a key.
        targets = [sid for sid, ap in self.approved_modules.items() if ap
                   and sid in self.key_manager.keys]

        # Rotate one spoke, returning its id on success.
        async def _one(sid):
            """Rotate one spoke's secret; return its id on success or None."""
            try:
                r = await self.rotate_spoke_secret_now(sid)
                return sid if r.get("status") == "SUCCESS" else None
            except Exception as e:  # noqa: BLE001
                logger.error(f"rotate-all: failed for {sid}: {e}")
                return None

        # Rotate all in parallel and summarise.
        results = await asyncio.gather(*(_one(sid) for sid in targets)) if targets else []
        rotated = [r for r in results if r]
        failed = [sid for sid in targets if sid not in rotated]
        logger.info(f"On-demand rotate-all: {len(rotated)} rotated, {len(failed)} failed.")
        return {"status": "SUCCESS", "rotated": rotated, "failed": failed}

    def _host_push_targets(self):
        """Approved spokes for a fleet-wide push that changes host config, as
        ``(targets, skipped)``. A connected synthetic (Test Data Feed /
        load-test) spoke has no host of its own: it could only acknowledge the
        push without applying it, so it is listed as skipped, never as pushed."""
        synthetic = getattr(self, "synthetic_spokes", ())
        approved = [sid for sid, ap in self.approved_modules.items() if ap]
        return ([sid for sid in approved if sid not in synthetic],
                [sid for sid in approved if sid in synthetic])

    async def push_hub_url_to_all_spokes(self, hub_url: str) -> Dict[str, Any]:
        """Fan out a hub-URL change to every approved spoke immediately (the
        save-time path; the reconcile-on-every-connect path in
        ``push_config_to_spoke`` covers spokes that connect later). Uses
        ``push_or_queue_to_spoke`` so a spoke mid-reconnect (or that restarts
        onto the new URL before replying — the apply path os._exits) is queued
        in the durable mailbox and re-delivered on its next connect, where the
        idempotent handler no-ops (it's already on the new URL) and clears the
        ack. Loopback/auto spokes skip in-handler, so the fan-out is safe to
        send to everyone. Synthetic spokes are not sent it (see
        ``_host_push_targets``). Returns
        ``{"status","pushed","queued","failed","skipped"}``."""
        # Every approved spoke except synthetic ones.
        targets, skipped = self._host_push_targets()

        # Push to one spoke and report how it went.
        async def _one(sid):
            """Push the hub URL to one spoke; return (id, "pushed"|"queued"|"failed")."""
            try:
                r = await self.push_or_queue_to_spoke(
                    sid, "SPOKE_SET_HUB_URL", {"hub_url": hub_url})
                if r.get("queued"):
                    return sid, "queued"
                return sid, "pushed"
            except Exception as e:  # noqa: BLE001
                logger.error(f"push-hub-url: failed for {sid}: {e}")
                return sid, "failed"

        # Push to all in parallel and summarise.
        results = await asyncio.gather(*(_one(sid) for sid in targets)) if targets else []
        pushed = [sid for sid, kind in results if kind == "pushed"]
        queued = [sid for sid, kind in results if kind == "queued"]
        failed = [sid for sid, kind in results if kind == "failed"]
        logger.info(f"Hub-URL fan-out: {len(pushed)} pushed, {len(queued)} queued, "
                    f"{len(failed)} failed, {len(skipped)} skipped.")
        return {"status": "SUCCESS", "pushed": pushed, "queued": queued, "failed": failed,
                "skipped": skipped}

    async def push_watchdog_to_all_spokes(self, wd_cfg: Dict[str, Any]) -> Dict[str, Any]:
        """Fan out the hub-contact watchdog config to every approved spoke/agent
        immediately (the save-time path; ``push_config_to_spoke`` reconciles it on
        every connect for spokes that connect later). Uses ``push_or_queue_to_spoke``
        so an offline spoke gets it from the durable mailbox on next connect. The
        handler is idempotent (just rewrites the local config file), so the fan-out
        is safe for everyone. Synthetic spokes are not sent it (see
        ``_host_push_targets``). Returns
        ``{"status","pushed","queued","failed","skipped"}``."""
        # Every approved spoke except synthetic ones.
        targets, skipped = self._host_push_targets()

        # Push to one spoke and report how it went.
        async def _one(sid):
            """Push the watchdog config to one spoke; return (id, "pushed"|"queued"|"failed")."""
            try:
                r = await self.push_or_queue_to_spoke(sid, "SPOKE_SET_WATCHDOG", wd_cfg)
                return sid, ("queued" if r.get("queued") else "pushed")
            except Exception as e:  # noqa: BLE001
                logger.error(f"push-watchdog: failed for {sid}: {e}")
                return sid, "failed"

        # Push to all in parallel and summarise.
        results = await asyncio.gather(*(_one(sid) for sid in targets)) if targets else []
        pushed = [sid for sid, kind in results if kind == "pushed"]
        queued = [sid for sid, kind in results if kind == "queued"]
        failed = [sid for sid, kind in results if kind == "failed"]
        logger.info(f"Watchdog fan-out: {len(pushed)} pushed, {len(queued)} queued, "
                    f"{len(failed)} failed, {len(skipped)} skipped.")
        return {"status": "SUCCESS", "pushed": pushed, "queued": queued, "failed": failed,
                "skipped": skipped}

    async def push_tls_verify_to_all_spokes(self, mode: str) -> Dict[str, Any]:
        """Fan out the hub-TLS-verify policy to every approved spoke/agent (the
        save-time path; ``push_config_to_spoke`` reconciles on every connect).
        Returns pushed/queued/failed, ``refused`` — nodes that declined ``on``
        because the hub cert does not verify from them — and ``skipped``
        synthetic spokes (see ``_host_push_targets``)."""
        # Approved spokes, excluding synthetic spokes and role sub-spokes.
        targets, skipped = self._host_push_targets()
        targets = [sid for sid in targets if not self._is_role_subspoke(sid)]

        # Push to one spoke and report how it went.
        async def _one(sid):
            """Push the TLS-verify mode to one spoke; return (id, outcome, message)."""
            try:
                r = await self.push_or_queue_to_spoke(sid, "SPOKE_SET_TLS_VERIFY", {"mode": mode})
                # Queued for later delivery.
                if r.get("queued"):
                    return sid, "queued", ""
                # Unwrap the reply; an ERROR status means the spoke refused.
                res = r.get("result") or {}
                res = (res.get("payload") or {}).get("data", res) if isinstance(res, dict) else {}
                if isinstance(res, dict) and res.get("status") == "ERROR":
                    return sid, "refused", str(res.get("message") or "")
                # Delivered.
                return sid, "pushed", ""
            except Exception as e:  # noqa: BLE001
                logger.error(f"push-tls-verify: failed for {sid}: {e}")
                return sid, "failed", str(e)

        # Push to all in parallel and group by outcome.
        results = await asyncio.gather(*(_one(sid) for sid in targets)) if targets else []
        out = {"status": "SUCCESS", "pushed": [], "queued": [], "failed": [], "refused": [],
               "skipped": skipped}
        for sid, kind, msg in results:
            out[kind].append({"spoke_id": sid, "message": msg} if kind == "refused" else sid)
        # Log and return the summary.
        logger.info("Hub-TLS-verify fan-out (%s): %d pushed, %d queued, %d refused, %d failed, "
                    "%d skipped.", mode, len(out["pushed"]), len(out["queued"]),
                    len(out["refused"]), len(out["failed"]), len(skipped))
        return out

    async def revoke_spoke(self, spoke_id: str, reason: Optional[str] = None,
                           source: str = "admin") -> Dict[str, Any]:
        """Immediate, non-destructive revocation of a spoke (item 9c).

        The complement to on-demand rotation for the suspected-compromise case
        where the OLD secret must STOP working right now: closes the live
        WebSocket, drops approval (``approved=False`` — re-approval required to
        return), and wipes the crypto material so the old secret no longer
        verifies on reconnect (``get_valid_key`` returns None → auth-failed →
        close 1008). Unlike ``DELETE /setup/spokes/{id}``, the registration
        record is KEPT (the spoke remains in ``known_modules`` as a revoked /
        pending entry) so the operator can see it was revoked and re-onboard +
        re-approve the same id when ready. Also clears queued mail (the keyless
        spoke can't verify signed frames).

        ``reason``/``source`` are persisted on the module record
        (``module_metadata``) so the spokes/agents module AND the tenant view can
        surface WHY a node was revoked (admin action vs an automatic tenant-side
        threat response), and survive a hub restart. Returns ``{"status",
        "spoke_id", "was_connected", "message"}``.
        """
        # Close any live connection.
        pk = self._primary_key(spoke_id)
        was_connected = pk in self.active_connections
        ws = self.active_connections.get(pk)
        if ws is not None:
            try:
                await ws.close(code=1008, reason="Revoked by admin")
            except Exception as e:  # noqa: BLE001
                logger.warning(f"revoke_spoke: could not close live WS for {spoke_id}: {e}")
        # Mark the spoke as not approved.
        self.approved_modules[pk] = False
        self.state.register_module(pk, approved=False)
        # Persist the revoke reason so both the spokes/agents module and the
        # tenant view render WHY, and it survives a restart. Best-effort — a
        # metadata hiccup must never block the security-critical revoke below.
        try:
            self.state.update_module_metadata(pk, {
                "revoked": True,
                "revoke_reason": (reason or "admin revoke")[:400],
                "revoked_ts": time.time(),
                "revoked_by": source or "admin",
            })
        except Exception as e:  # noqa: BLE001
            # Log and continue if the metadata cannot be saved.
            logger.warning(f"revoke_spoke: could not stamp revoke metadata for {spoke_id}: {e}")
        # Persist, then delete the spoke's key.
        await self.state.save_state_now()
        self.key_manager.delete_spoke_key(pk)
        # Mailbox is guid-keyed after arm — clear by pk so a revoked armed
        # spoke's stranded queue/pending-ack (under its guid) is actually dropped.
        await self.mailbox.clear_spoke(pk)
        # Record and log the revocation.
        self.record_spoke_event(spoke_id, "revoked",
                                (reason or f"admin revoke; was_connected={was_connected}"))
        logger.warning(f"Spoke {spoke_id} revoked ({source}); was_connected={was_connected}; "
                       f"reason={reason or 'admin revoke'}; re-onboard + re-approve to return.")
        # Report the result.
        return {"status": "SUCCESS", "spoke_id": spoke_id,
                "was_connected": was_connected,
                "reason": reason or "admin revoke", "source": source,
                "message": f"revoked; old secret invalidated, approval dropped — "
                           f"re-onboard + re-approve to return"}

    # Allow old and new egress paths time to settle before escalating.
    _CLONE_WATCH_WINDOW = 120.0
    _CLONE_WATCH_IDLE = 600.0

    def _arm_clone_watch(self, pk: str, current_ip: str, backup_ip: str) -> None:
        """Start the grace period for a cross-IP current/backup key overlap."""
        now = time.monotonic()
        self._clone_watch[pk] = {
            "since": now,
            "last_conflict": now,
            "ips": {current_ip, backup_ip},
            "historical_ip": self._known_ip(pk),
        }

    def _clone_watch_confirms(self, pk: str, current_ip: str,
                              backup_ip: str) -> bool:
        """Confirm a recurring pair only after its grace period has elapsed."""
        w = self._clone_watch.get(pk)
        if not w:
            self._arm_clone_watch(pk, current_ip, backup_ip)
            return False
        now = time.monotonic()
        if (now - w["last_conflict"] > self._CLONE_WATCH_IDLE
                or {current_ip, backup_ip} != w["ips"]):
            self._arm_clone_watch(pk, current_ip, backup_ip)
            return False
        w["last_conflict"] = now
        return now - w["since"] >= self._CLONE_WATCH_WINDOW

    async def _close_key_reuse_socket(self, spoke_id: str, websocket) -> bool:
        """Bound a probe close and verify adapters did not swallow a close error."""
        try:
            await asyncio.wait_for(
                websocket.close(1008, "Key reuse from a new IP — rechecking"),
                timeout=5.0,
            )
            state = getattr(websocket, "state", None)
            if state is not None and getattr(state, "name", state) != "CLOSED":
                logger.warning("Key-reuse probe could not close socket for %s: state=%s",
                               spoke_id, state)
                return False
            return True
        except Exception:  # noqa: BLE001
            logger.warning("Key-reuse probe could not close socket for %s",
                           spoke_id, exc_info=True)
            return False

    async def _clone_socket_is_live(self, websocket) -> bool:
        """Require a fresh application-level pong before treating overlap as live."""
        try:
            waiter = await asyncio.wait_for(websocket.ping(), timeout=3.0)
            await asyncio.wait_for(waiter, timeout=3.0)
            return True
        except asyncio.CancelledError:
            if asyncio.current_task().cancelling():
                raise
            return False
        except Exception:  # noqa: BLE001
            logger.info("Key-reuse liveness probe did not receive a pong", exc_info=True)
            return False

    async def _handle_key_clone_compromise(self, spoke_id: str, pk: str,
                                           current_ip: str, backup_ip: str,
                                           ws_current, ws_backup,
                                           historical_ip: Optional[str] = None) -> None:
        """Fail-closed response to a key-clone compromise (surface G).

        Two sessions for the SAME spoke identity are live from DIFFERENT source
        IPs — one on the CURRENT session key and the other on a retained BACKUP
        (history) key — i.e. a harvested backup started alongside the live spoke.

        Response:
          * KILL BOTH sessions and invalidate EVERY credential the identity holds
            (session keys + mTLS cert + approval/PSK binding) so neither side can
            reconnect. This is scoped to the ONE compromised identity.
          * NSG-block the backup source only if the current key remains at the
            known-good IP captured at the first conflict. Otherwise attribution
            is ambiguous and no IP is blocked. In particular, never block a
            moved site or an unknown historical IP based on an assumption.
        """
        # A move can change known_ip during the watch. Only attribute the backup
        # source when the current key is still at the original known-good IP.
        to_block = ([backup_ip] if historical_ip and current_ip == historical_ip
                    and backup_ip and backup_ip != historical_ip else [])

        # 1. FLAG immediately — CRITICAL audit line + spoke event + a persisted
        #    marker the WebUI surfaces so the operator acts now.
        # Log a critical audit line and record a spoke event.
        logger.critical(
            "KEY-CLONE COMPROMISE: spoke %s used its CURRENT key from %s and a "
            "BACKUP key from %s concurrently (historical/known-good IP=%s). "
            "Killing both sessions + invalidating keys + mTLS cert + approval; "
            "NSG-blocking the new source(s) %s (sparing the historical IP so "
            "other spokes behind it are not killed). Verify the real host and "
            "re-onboard.", spoke_id, current_ip, backup_ip, historical_ip,
            to_block or "<none>")
        self.record_spoke_event(
            spoke_id, "key_clone_compromise",
            f"current-key@{current_ip} + backup-key@{backup_ip}; "
            f"historical={historical_ip}; both killed, creds invalidated; "
            f"NSG-blocked new source(s)={to_block or '[]'}")
        # Persist the compromise details.
        try:
            self.state.system_state.setdefault("key_clone_compromise", {})[pk] = {
                "spoke_id": spoke_id,
                "detected_at": time.time(),
                "current_ip": current_ip,
                "backup_ip": backup_ip,
                "historical_ip": historical_ip,
                "blocked": to_block,
            }
        except Exception:  # noqa: BLE001
            pass
        # 2. Kill both sessions outright.
        for ws in (ws_backup, ws_current):
            try:
                await ws.close(1008, "Key-clone compromise — credentials invalidated")
            except Exception:  # noqa: BLE001
                pass
        # 3. revoke_spoke closes the still-active session, wipes ALL session keys
        #    (current + history), drops approval (re-onboard required), and clears
        #    the mailbox. Then revoke the mTLS cert so a harvested cert is dead too.
        # Revoke the spoke.
        try:
            await self.revoke_spoke(spoke_id)
        except Exception as e:  # noqa: BLE001
            logger.error(f"key-clone: revoke_spoke({spoke_id}) failed: {e}")
        # Revoke its mTLS certificate.
        try:
            await self._revoke_spoke_mtls_cert(spoke_id)
        except Exception as e:  # noqa: BLE001
            logger.error(f"key-clone: mTLS revoke for {spoke_id} failed: {e}")
        # 4. NSG-block ONLY the new source(s) immediately — never the historical
        #    IP (it may front other legitimate spokes). reconcile_nsg() pushes the
        #    deny now rather than waiting for the periodic sweep.
        # Block each new source IP, then reconcile the NSG.
        tm = getattr(self, "threat_monitor", None)
        if tm and to_block:
            for ip in to_block:
                try:
                    tm.block_manual(ip, reason=f"key-clone: reused {spoke_id}'s keys "
                                               f"from a new IP (historical={historical_ip})")
                except Exception as e:  # noqa: BLE001
                    logger.error(f"key-clone: NSG block {ip} failed: {e}")
            # Apply the blocks to the NSG.
            try:
                await tm.reconcile_nsg()
            except Exception as e:  # noqa: BLE001
                logger.error(f"key-clone: NSG reconcile failed: {e}")

    async def _parent_vouches(self, spoke_id: str, parent_spoke_id: str) -> Tuple[bool, str]:
        """Signed parent attestation for parent-auto-approve (H3).

        Replaces the claim-based ``_can_parent_auto_approve`` gate. Instead of
        trusting the child's unsigned ``parent_spoke_id`` WS-auth claim, the hub
        asks the claimed parent — over the signed ``request_response`` channel —
        to vouch that ``spoke_id`` is one of the role sub-spokes it actually
        spawned (the parent's ``VOUCH_SUBSPOKE`` handler checks its in-memory
        role registry). The parent's reply is cryptographically authenticated by
        the existing inbound signature verification (HMAC-SHA256 session key),
        so a verified affirmative vouch binds auto-approve to the parent's
        identity — not the child's string claim. This closes the hostname-spoof
        sub-issue: an attacker who merely learns an approved base agent's
        observable spoke_id and connects as ``{base}-evil`` is NOT vouched for
        by the parent, so it stays pending admin approval (no session key, no
        tenant bind).

        Only a verified affirmative vouch authorizes auto-approve: status
        SUCCESS + ``vouched`` True + ``sub_spoke_id`` echo match. The echo match
        prevents a generic/replayed "yes" authorizing a different child. Anything
        else falls through to pending admin approval (today's non-auto path) —
        the connection is NOT closed. A parent that doesn't implement
        ``VOUCH_SUBSPOKE`` (older agent) returns ERROR/timeout → pending, so
        rolling this out doesn't break existing sub-spoke onboarding (they just
        need manual approval until upgraded); no fleet-wide break.

        Returns ``(True, "")`` on a verified vouch, else ``(False, reason)``
        where reason is one of ``prefix_mismatch`` / ``not_agent`` /
        ``not_connected`` / ``unauthenticated`` / ``timeout`` / ``denied`` /
        ``mismatch`` — surfaced as a ``parent_vouch_failed`` event for Setup
        diagnostics. The short 3s timeout is safe because the pre-flight guard
        already confirmed the parent can sign; it only blocks the child's
        ``handle_connection`` coroutine briefly.
        """
        # Fast local pre-filters (avoid a pointless round-trip): the child id
        # must be prefix-tied to the claimed parent (the agent's own
        # ``{parent}-{role}`` id-construction convention), and the parent must be
        # a generic agent — only agents implement VOUCH_SUBSPOKE. These no longer
        # authorize on their own; they only short-circuit an ask that can't
        # succeed.
        if not parent_spoke_id or not spoke_id.startswith(parent_spoke_id + "-"):
            return False, "prefix_mismatch"
        if self.spoke_module_types.get(self._primary_key(parent_spoke_id)) != "agent":
            return False, "not_agent"
        # Pre-flight: the parent must be connected AND hold its session key (can
        # sign a reply). A parent that structurally can't respond → immediate
        # fall-through (no 3s hang). A fresh parent still in its <10s grace
        # window passes and lets the round-trip timeout absorb a genuine failure.
        ok, reason = self.spoke_can_accept_commands(parent_spoke_id)
        if not ok:
            return False, reason  # "not_connected" or "unauthenticated"
        # Ask the parent to sign a vouch for this sub-spoke.
        try:
            res = await self.request_response(
                parent_spoke_id, "VOUCH_SUBSPOKE",
                {"sub_spoke_id": spoke_id}, timeout=3.0)
        except Exception as e:  # noqa: BLE001 - never block onboarding on a vouch error
            logger.warning("VOUCH_SUBSPOKE round-trip to %s for %s raised: %s",
                           parent_spoke_id, spoke_id, e)
            return False, "timeout"
        # request_response returns the full wire frame on success, or
        # {"status":"ERROR","message":"Timed out..."} on timeout (no payload).
        # Distinguish the two: a timeout (no payload — the round-trip itself
        # failed, or an older agent that never implemented VOUCH_SUBSPOKE and
        # never replied) vs a real spoke ERROR reply (payload present, status
        # ERROR — e.g. a handler that ran but refused). unwrap_spoke extracts
        # payload.data (the handler's return dict) when the envelope is present.
        # No payload means no real reply.
        has_payload = isinstance(res, dict) and isinstance(res.get("payload"), dict)
        if not has_payload:
            return False, "timeout"
        # Unwrap the reply body.
        try:
            import access as _access
            body = _access.unwrap_spoke(res)
        except Exception:  # noqa: BLE001 - never block onboarding on an unwrap error
            body = {}
        if not isinstance(body, dict) or body.get("status") != "SUCCESS":
            # Older agent without a VOUCH_SUBSPOKE handler → ERROR → pending.
            return False, "denied"
        # Vouched only if the parent confirms this exact sub-spoke.
        d = body.get("data") or {}
        if d.get("vouched") is True and d.get("sub_spoke_id") == spoke_id:
            return True, ""
        # Reply named a different sub-spoke.
        return False, "mismatch"

    async def _auto_approve_pending_subspokes(self, parent_spoke_id: str) -> None:
        """Approve every still-pending role sub-spoke of an approved base agent.

        Called from ``approve_and_bind_spoke`` when a base agent (module_type
        ``"agent"``) is approved. Each pending sub-spoke that claimed this parent
        (``spoke_parent_map[sid] == parent``) and is **vouched for by the parent**
        (``_parent_vouches`` — a signed ``VOUCH_SUBSPOKE`` round-trip, H3) gets
        approved + bound to the parent's tenant on its already-open connection
        (``approve_and_bind_spoke`` pushes the session key + APPROVED + config
        to the live ws). Sub-spokes whose parent isn't this one — or that the
        parent doesn't vouch for — are left pending (a ``parent_vouch_failed``
        event records why). This sweep runs right after the parent's own
        ``approve_and_bind_spoke`` pushed its session key, so the parent is
        authenticated and can sign; the 3s vouch timeout absorbs the small race
        between key-push and the vouch request landing. This is the path that
        covers sub-before-parent connect order AND boot-seeded roles (the parent
        re-spawns roles at boot without a hub ``LOAD_ROLE`` — the live round-trip
        handles these with no prior hub state)."""
        # The parent's primary key and tenant.
        parent_pk = self._primary_key(parent_spoke_id)
        tenant = self.state.get_spoke_tenant(parent_pk) or ""
        # Check every connected, not-yet-approved sub-spoke of this parent.
        for sid in list(self.active_connections.keys()):
            if sid == parent_pk:
                continue
            if self.approved_modules.get(sid, False):
                continue
            if self._primary_key(self.spoke_parent_map.get(sid, "")) != parent_pk:
                continue
            # Ask the parent to vouch; record a failure and skip if it does not.
            vouched, reason = await self._parent_vouches(sid, parent_spoke_id)
            if not vouched:
                self.record_spoke_event(sid, "parent_vouch_failed",
                                        f"parent={parent_spoke_id} reason={reason}")
                continue
            # Vouched: log, approve, bind and record it.
            logger.info(f"Parent auto-approve (sweep): {sid} via parent "
                        f"{parent_spoke_id} (tenant={tenant or 'unassigned'}).")
            try:
                await self.approve_and_bind_spoke(sid, tenant)
            except ValueError as exc:
                logger.warning("Parent auto-approve blocked for %s: %s", sid, exc)
                self.record_spoke_event(sid, "parent_vouch_failed", str(exc))
                continue
            self.record_spoke_event(sid, "parent_auto_approve",
                                    f"parent={parent_spoke_id}")
        # Refresh the cached known-module list.
        self.known_modules = self.state.system_state["known_modules"]

    async def _refresh_spoke_version(self, spoke_id: str) -> None:
        """Ask a just-connected spoke for its version (best-effort).

        The COMMAND_RESULT handler records the reply in spoke_versions.
        """
        # Wait up to 10 s for the spoke to accept commands.
        for _ in range(20):
            if self.spoke_can_accept_commands(spoke_id)[0]:
                break
            await asyncio.sleep(0.5)
        else:
            return
        # Older spokes may not answer GET_VERSION; that is fine.
        try:
            await self.request_response(spoke_id, "GET_VERSION", {}, timeout=15.0)
        except Exception as e:  # noqa: BLE001
            logger.debug("GET_VERSION on connect for %s failed: %s", spoke_id, e)

    async def _readopt_agent_roles(self, agent_spoke_id: str) -> None:
        """Re-push ``LOAD_ROLE`` for every role the hub has on record for this
        base agent whose role sub-spoke is not currently connected.

        This is the hub half of role self-healing (paired with the spoke's own
        ``LOADED_ROLES`` re-seed). If an agent loses its ``.env`` role record it
        boots ``roles=none`` and the sub-spoke never returns on its own — the
        role silently vanishes until a human re-loads it. Here the hub, on the
        agent's reconnect, re-assigns each durably-recorded role from
        ``agent_roles`` whose sub-spoke (``{base}-{role}``) isn't live. Waits
        (bounded) for the agent to prove its session key so ``LOAD_ROLE`` won't
        503, then re-pushes the missing roles one at a time. Best-effort and
        single-flight per agent; a role already running is skipped."""
        # Roles assigned to this agent; none means nothing to do.
        roles = self.agent_assigned_roles(agent_spoke_id)
        if not roles:
            return
        pushed = []  # roles re-pushed this pass (they now own their port)
        # Guard against concurrent re-adoption for the same agent.
        inflight = getattr(self, "_readopt_inflight", None)
        if inflight is None:
            inflight = self._readopt_inflight = set()
        pk = self._primary_key(agent_spoke_id)
        if pk in inflight:
            return
        inflight.add(pk)
        # Always clear the in-flight flag when done.
        try:
            # The agent authenticates a beat after the connect handler pushes its
            # session key; give it up to ~10s to become command-ready.
            # Wait up to 10 s for the agent to be ready for commands.
            for _ in range(20):
                ok, _reason = self.spoke_can_accept_commands(agent_spoke_id)
                if ok:
                    break
                await asyncio.sleep(0.5)
            else:
                logger.info("readopt[%s]: agent never became command-ready; "
                            "skipping role re-adoption this connect", agent_spoke_id)
                return
            # Re-push each role whose sub-spoke is offline.
            for role in roles:
                # Deploy roles are INSTALLS, not hosted sub-spokes: the software
                # they stand up runs as a system service (or dials in under its
                # own spoke_id), so ``{agent}-{role}`` never connects and the
                # liveness test below is permanently true. Re-pushing here re-ran
                # the installer on EVERY reconnect — a reboot of an agent with
                # dns-server/dhcp-server loaded reinstalled Unbound and Kea that
                # were already installed and running. Self-healing an install is
                # not this loop's job; the agent's own marker check owns that.
                if is_deploy_role(role):
                    logger.debug("readopt[%s]: skipping deploy role %s "
                                 "(install, not a hosted sub-spoke)",
                                 agent_spoke_id, role)
                    continue
                # Skip roles whose sub-spoke is already connected.
                sub_pk = self._primary_key(f"{agent_spoke_id}-{role}")
                if sub_pk in self.active_connections:
                    continue  # role sub-spoke already live — nothing to heal
                # Never re-create a port collision the load-role API refuses to
                # create. An agent recorded with two :443-binding roles (from
                # before that guard existed) would otherwise have the loser
                # re-pushed on EVERY reconnect, silently stealing the port back
                # from whichever role actually serves traffic. Roles already
                # live win; otherwise the first in registry order wins.
                # Skip roles that would clash on a listener port with one already live.
                effective = [r for r in roles
                             if self._primary_key(f"{agent_spoke_id}-{r}")
                             in self.active_connections] + pushed
                clash = listener_conflict(effective, role)
                if clash:
                    logger.error(
                        "readopt[%s]: NOT re-pushing LOAD_ROLE %s — role %s is "
                        "already on this host and both bind port %s. These roles "
                        "cannot share a VM; unload one of them.",
                        agent_spoke_id, role, clash,
                        LISTENER_PORT_ROLES.get(role, 443))
                    self.record_spoke_event(
                        agent_spoke_id, "role_readopt_conflict",
                        f"role={role} conflicts_with={clash}")
                    continue
                # Re-push the role and record it.
                try:
                    logger.info("readopt[%s]: re-pushing LOAD_ROLE %s "
                                "(sub-spoke offline)", agent_spoke_id, role)
                    await self.request_response(agent_spoke_id, "LOAD_ROLE",
                                                {"role": role}, timeout=120.0)
                    pushed.append(role)
                    self.record_spoke_event(agent_spoke_id, "role_readopt",
                                            f"role={role}")
                except Exception:  # noqa: BLE001 — one role's failure ≠ stop
                    logger.exception("readopt[%s]: LOAD_ROLE %s failed",
                                     agent_spoke_id, role)
        finally:
            # Clear the in-flight flag.
            inflight.discard(pk)

    # Reasons returned by spoke_can_accept_commands for the False cases.
    _CMD_NOT_CONNECTED = "not_connected"
    _CMD_UNAUTHENTICATED = "unauthenticated"

    def spoke_can_accept_commands(self, spoke_id: str) -> Tuple[bool, str]:
        """Whether a command/response round-trip to ``spoke_id`` can succeed.

        Returns ``(True, "")`` when the spoke is connected AND has proved it
        holds its session key (``spoke_authenticated`` flag — set when it
        presented a valid secret at connect or sent a hub-verified signed frame).

        Returns ``(False, "not_connected")`` when the spoke isn't connected.

        Returns ``(False, "unauthenticated")`` when the spoke IS connected but
        has been connected long enough to authenticate yet has never verified a
        signature — it never adopted a session key, so it structurally CANNOT
        respond to commands. This is the signature of a protocol-incompatible
        legacy GenericLeafAgent (installed before the installer repoint to
        agent/install_agent.sh): it connects and heartbeats but dispatches on
        top-level ``type`` instead of the hub's ``header/payload`` envelope, so
        it ignores SPOKE_UPDATE_SESSION_KEY / LOAD_ROLE and would otherwise hang
        the caller to its request_response timeout.

        The >10s grace window lets a fresh zero-touch spoke receive its pushed
        key + send its first signed frame before we declare it unauthenticated,
        so a just-approved spoke isn't falsely rejected.
        """
        # Not connected: commands cannot be delivered.
        pk = self._primary_key(spoke_id)
        if pk not in self.active_connections:
            return False, self._CMD_NOT_CONNECTED
        # Authenticated: commands can be delivered.
        if self.spoke_authenticated.get(pk):
            return True, ""
        # Work out how long ago the spoke connected.
        tel = self.spoke_telemetry.get(pk) or {}
        last_attempt = tel.get("last_attempt")
        if last_attempt is None:
            # No connect timestamp recorded -> treat as fresh (grace window),
            # NOT time.time() - 0 (which would look ancient and falsely fail-fast).
            conn_age = 0.0
        else:
            # Parse the connect time; bad values count as fresh.
            try:
                conn_age = time.time() - float(last_attempt)
            except (TypeError, ValueError):
                conn_age = 0.0
        # Connected over 10 s without authenticating: refuse.
        if conn_age > 10.0:
            return False, self._CMD_UNAUTHENTICATED
        # Fresh connection still warming up — give it the benefit of the doubt
        # and let the request_response timeout handle a genuine failure.
        return True, ""

    # A connected-but-never-authenticated spoke is only diagnosed as a broken
    # agent after this many seconds — well past the >10s command-grace window
    # and the normal zero-touch key-push/first-signed-frame round-trip, so a
    # slow-but-healthy agent isn't falsely flagged. The lm-opnsense saga ran
    # for hours in this state; 30s catches it on the first diagnostic tick
    # without racing a legitimate cold start.
    # Seconds a spoke must stay unauthenticated before it is diagnosed.
    _UNAUTH_DIAGNOSIS_THRESHOLD_S = 30.0

    def _maybe_log_unauthenticated_agent(self, spoke_id: str) -> None:
        """Emit a one-time ERROR diagnosing a connected-but-never-authenticated
        spoke — the legacy/incompatible-agent or crashed-on-startup signature.

        A protocol-compatible agent verifies a signature on its first non-
        heartbeat frame, setting ``spoke_authenticated``. A spoke that stays
        unauthenticated past the grace window AND keeps sending unsigned
        non-heartbeat frames is structurally unable to adopt a session key,
        so LOAD_ROLE / GET_AVAILABLE_ROLES will 503 (``spoke_can_accept_commands``
        returns ``_CMD_UNAUTHENTICATED``). Two root causes produce this:

        1. A legacy GenericLeafAgent (``generic_agent/src/agent.py``, service
           ``lm-generic-agent.service``) — dispatches on top-level ``type``
           and has no ``SPOKE_UPDATE_SESSION_KEY`` / ``LOAD_ROLE`` handlers, so
           it ignores the pushed key and can never sign a frame.
        2. A role-capable agent-spoke (``agent/src/control_plane.py``, service
           ``lm-agent.service``) that crash-loops on startup — typically a
           ``ModuleNotFoundError``/relative-import error from a bad PYTHONPATH
           on a fresh/updated box.

        Fires ONCE per connection (``_unauth_warned_spokes``), cleared on
        authenticate + disconnect, so the error log surfaces the condition
        once instead of flooding per-frame (a broken agent emits a frame on
        every heartbeat tick, all dropped here). Routed through the dedicated
        ``GenericAgent`` logger (``genAgentLogger``) so it's distinguishable
        from generic Hub WARNING noise and surfaceable in the WebUI logs view.
        """
        # Diagnose each spoke only once.
        pk = self._primary_key(spoke_id)
        if pk in self._unauth_warned_spokes:
            return
        # Need a connect time.
        tel = self.spoke_telemetry.get(pk) or {}
        last_attempt = tel.get("last_attempt")
        if last_attempt is None:
            return
        # Work out how long it has been connected.
        try:
            conn_age = time.time() - float(last_attempt)
        except (TypeError, ValueError):
            return
        # Too soon to diagnose.
        if conn_age < self._UNAUTH_DIAGNOSIS_THRESHOLD_S:
            return
        # Mark it diagnosed and log the remediation hint.
        self._unauth_warned_spokes.add(pk)
        genAgentLogger.error(
            f"Agent {spoke_id} has been connected for {int(conn_age)}s without "
            f"adopting its session key — it never verified a signature, so it "
            f"cannot accept commands (LOAD_ROLE / GET_AVAILABLE_ROLES will 503 "
            f"with a reinstall hint). This is the signature of either a "
            f"protocol-incompatible legacy GenericLeafAgent or an agent-spoke "
            f"that crashed on startup. Remediation: check "
            f"/var/log/lm/lm-agent.log and /var/log/lm/lm-generic-agent.log "
            f"for a crash-loop / import error; if both lm-agent and "
            f"lm-generic-agent services are enabled, disable the legacy "
            f"lm-generic-agent.service (systemctl disable --now "
            f"lm-generic-agent) and reinstall the agent via install_menu.sh "
            f"(agent/install_agent.sh), approve the base generic node, then "
            f"retry role activation."
        )

    async def _psk_is_valid(self, tenant_hint: str, psk: str) -> bool:
        """True iff ``psk`` matches one of ``tenant_hint``'s stored onboarding
        PSKs. Pure check — NO approval/binding side-effects — so it can be used
        both by ``_try_psk_self_provision`` and by the PSK-bound hub identity
        proof in ``handle_connection`` (which must decide whether to sign the
        challenge with the PSK BEFORE any approval happens). Constant-time
        compare; never logs the PSK."""
        # Need both a tenant and a PSK.
        if not tenant_hint or not psk:
            return False
        # Read the tenant's stored PSKs.
        try:
            psks = await self.simulations_store.get_psks(tenant_hint)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"PSK check: could not read PSKs for tenant {tenant_hint}: {e}")
            return False
        # No stored PSKs: invalid.
        if not psks:
            return False
        # Constant-time compare against each one.
        return any(hmac.compare_digest(str(p), psk) for p in psks)

    async def _try_psk_self_provision(self, spoke_id: str, tenant_hint: str, psk: str) -> bool:
        """Validate a spoke's onboarding PSK against the tenant's stored PSKs
        and, on a match, auto-approve + auto-bind the spoke to that tenant (PSK
        self-provisioning). Mirrors the legacy cs/webui-local
        ``/api/spokes/register`` PSK auto-approve (spokes.py:536-605).

        The PSK is a deploy-time secret presented in the WS auth frame; it is
        never logged and never persisted by the hub (compared once, then
        discarded). A spoke already approved but unbound (e.g. an approved cs
        spoke that was never tenant-bound) is re-bound on reconnect with a
        valid PSK. Idempotent: re-presenting a valid PSK re-affirms the same
        binding. Returns True on success, False on any mismatch/failure (the
        caller falls through to pending admin approval — never hard-closes)."""
        # Read the tenant's stored PSKs.
        try:
            psks = await self.simulations_store.get_psks(tenant_hint)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"PSK self-provision: could not read PSKs for tenant {tenant_hint}: {e}")
            return False
        # No stored PSKs: cannot self-provision.
        if not psks:
            return False
        # Constant-time compare against each stored PSK for the tenant.
        if not any(hmac.compare_digest(str(p), psk) for p in psks):
            return False
        # Approve, bind and persist the spoke.
        pk = self._primary_key(spoke_id)
        try:
            self.bind_spoke_tenant(pk, tenant_hint)
        except ValueError as exc:
            logger.warning("PSK self-provision blocked for %s: %s", spoke_id, exc)
            return False
        self.state.register_module(pk, approved=True)
        self.approved_modules[pk] = True
        await self.state.save_state_now()
        # Log and record the self-provision.
        logger.info(f"PSK self-provision: {spoke_id} auto-approved + bound to tenant {tenant_hint}.")
        self.record_spoke_event(spoke_id, "psk_self_provision", f"tenant={tenant_hint}")
        return True

    async def _handle_agent_onboarding_psk(self, spoke_id: str, data: Dict[str, Any]) -> None:
        """A zero-touch RELAYED node-agent (Proxmox host agent dialing a pxmx/
        cs spoke's ``/ws/agent``, NOT a hub-direct spoke) presented an
        onboarding PSK + tenant hint on connect — see agent_hosting.py's
        ``_agent_handler`` pending branch, which relays this fire-and-forget
        the instant it happens (the hub has no other way to learn about a
        pending agent until something polls GET_AGENTS). Best-effort: never
        raises, never replies on this channel — the only signal the agent
        gets is the eventual APPROVAL_SUCCESS relay on success, identical to
        an admin-triggered approval."""
        # Read the agent id, tenant hint and PSK; all are required.
        agent_id = (data.get("agent_id") or "").strip()
        tenant_hint = (data.get("tenant_hint") or "").strip()
        psk = data.get("psk") or ""
        if not agent_id or not tenant_hint or not psk:
            return
        # Try auto-approval; log any error.
        try:
            await self._try_psk_agent_auto_approve(spoke_id, agent_id, tenant_hint, psk)
        except Exception:
            logger.exception(
                f"AGENT_ONBOARDING_PSK handling failed for agent={agent_id}")

    async def _try_psk_agent_auto_approve(self, spoke_id: str, agent_id: str,
                                          tenant_hint: str, psk: str) -> bool:
        """Validate a RELAYED node-agent's onboarding PSK against
        ``tenant_hint``'s stored PSKs and, on a match, auto-approve + bind it
        to that tenant immediately — the relayed-agent counterpart to
        ``_try_psk_self_provision`` (which does the same for a hub-direct
        spoke). Returns True on success, False on any mismatch/failure (the
        agent stays pending for manual admin approval — never a hard-close,
        matching the zero-touch contract). The PSK itself is never logged."""
        # PSK must be valid.
        if not await self._psk_is_valid(tenant_hint, psk):
            return False
        # Approve the agent via the setup route helper.
        from routes.setup import _perform_agent_approval  # lazy: avoid import cycle
        try:
            await _perform_agent_approval(self, spoke_id, agent_id,
                                          explicit_tenant=tenant_hint)
        except Exception:
            logger.exception(
                f"PSK agent auto-approve: _perform_agent_approval failed for "
                f"agent={agent_id} tenant={tenant_hint}")
            return False
        # Log and record the approval.
        logger.info(
            f"PSK agent auto-approve: agent={agent_id} auto-approved + bound "
            f"to tenant {tenant_hint} via spoke {spoke_id}.")
        self.record_spoke_event(
            spoke_id, "agent_psk_auto_approve",
            f"agent={agent_id} tenant={tenant_hint}")
        return True

    @staticmethod
    def _infer_sim_spoke_tenant(proxmox_hosts, agent_config) -> Optional[str]:
        """The single tenant that a simulation spoke's backing CS-enabled agents
        agree on (from ``client_simulation.tenant_id``), else ``None``.

        Joins the spoke's ``proxmox_hosts`` (which carry the pxmx hostname, not an
        agent_id) against ``agent_config`` by hostname — entries are keyed by
        agent_id OR hostname, so do an exact hit then a tolerant value-scan on the
        stored ``hostname``/``display_name`` (mirrors service._agent_cs_enabled /
        cs_bridge._agent_config_entry). Only counts agents with CS enabled AND a
        tenant_id. Returns a tenant only when EXACTLY one distinct tenant is found
        (a shared spoke aggregating mixed tenants → ``None``, left for the
        operator); ``None`` on no match so the caller leaves the spoke unbound."""
        # No hosts: no tenant.
        if not isinstance(proxmox_hosts, list) or not proxmox_hosts:
            return None
        # Collect tenants from CS-enabled agents behind each host.
        store = agent_config if isinstance(agent_config, dict) else {}
        tenants = set()
        for h in proxmox_hosts:
            # Normalise the hostname; skip blanks.
            hn = str((h or {}).get("hostname") or "").strip().lower()
            if not hn:
                continue
            # Find the agent config by key, else by hostname or display name.
            entry = store.get(hn) if isinstance(store.get(hn), dict) else None
            if entry is None:
                for v in store.values():
                    if not isinstance(v, dict):
                        continue
                    alt = str(v.get("hostname") or v.get("display_name") or "").strip().lower()
                    if alt and alt == hn:
                        entry = v
                        break
            # Note the tenant when client simulation is enabled for it.
            cs = (entry or {}).get("client_simulation") or {}
            if cs.get("enabled") and cs.get("tenant_id"):
                tenants.add(cs.get("tenant_id"))
        # Return a tenant only if exactly one was found.
        return next(iter(tenants)) if len(tenants) == 1 else None

    async def _handle_cs_telemetry(self, spoke_id: str, cs_data) -> None:
        """Ingest a CS_TELEMETRY frame from a combined cs / unified pxmx spoke.

        The combined Client-Sim spoke pushes a CS_TELEMETRY frame on its relay
        interval carrying proxmox/clients/simulations/central/reclone data (the
        same payload it used to send to cs/webui-hub). We cache the latest per
        spoke (``simulations_cache``); the Simulations read API serves from that
        cache, and we fan the frame out to browsers subscribed on /sim/ws
        (tenant-scoped) via ``SimulationsBroadcaster.broadcast``. Called from
        ``handle_connection``; only reached for approved spokes (unapproved are
        dropped before dispatch). The inner ``continue`` belongs to the
        ``for hh in proxmox_hosts`` loop, not the message loop.
        """
        # Ignore non-dict frames.
        if not isinstance(cs_data, dict):
            return
        pk = self._primary_key(spoke_id)
        # Stamp frame arrival so the Simulations warm-start can distinguish a
        # FRESH cache (< 5 min → served as current after a restart, no notice)
        # from a STALE one (→ "cached data — check Spoke and Agent" notice). This
        # survives the encrypted warm-load. See service._cache_fields.
        try:
            cs_data["fetched_at"] = time.time()
        except Exception:  # noqa: BLE001 — never let stamping break ingest
            pass
        # SIMPLE MODEL (was: skip the side-effects when the content-signature
        # matched the last frame): every fresh frame STORES, rebuilds the
        # shaped-read memo, and broadcasts (below). The old change-gating stranded
        # real updates whenever the signature failed to capture a change — or the
        # agent stalled — which the operator saw as a frozen view that only a manual
        # cache-clear would refresh. A per-frame rebuild is cheap for this fleet;
        # correctness beats the saved CPU. (The spoke still stamps ``_content_sig``;
        # the hub just no longer gates on it.)
        # Cache the frame and mark the snapshot dirty.
        self.simulations_cache[pk] = cs_data
        self._sim_cache_dirty = True  # warm-load snapshot flushed by run_sim_cache_flush_loop
        # Self-heal an UNBOUND simulation spoke's tenant from its backing agent's
        # pinned client_simulation.tenant_id. A cs spoke that was approved without
        # a tenant (module_metadata tenant_id unset) is invisible to BOTH the
        # per-tenant Simulation VM Server view (service._spokes_for_tenant) and
        # the per-tenant Hypervisor Overview (get_hypervisor_spokes_for_tenant) —
        # they key off the SPOKE's tenant. When the spoke's own proxmox host(s)
        # are backed by a CS-enabled agent that carries a client_simulation
        # tenant_id (the operator's pin), that binding is authoritative, so
        # inherit it onto the spoke. Never overrides an existing binding; only
        # fires when the backing agents agree on ONE tenant (a shared spoke with
        # mixed tenants is left for the operator). Best-effort — never break ingest.
        # Bind an unbound spoke to the one tenant its agents imply.
        try:
            if not self.state.get_spoke_tenant(pk):
                _tid = self._infer_sim_spoke_tenant(
                    cs_data.get("proxmox_hosts"),
                    self.state.system_state.get("agent_config", {}) or {})
                if _tid:
                    self.state.set_spoke_tenant(pk, _tid)
                    self.state._mark_dirty()
                    logger.info("[cs-tenant-heal] bound unbound simulation spoke %s to "
                                "tenant %s (from pinned agent client_simulation)", pk[:8], _tid)
        except Exception:  # noqa: BLE001 — tenant self-heal must never break ingest
            pass
        # the hub from firing request/reply commands at a spoke that's about to
        # os._exit+relaunch (config pushes queue to the mailbox instead). A
        # spoke that just restarted reports ``draining: false`` on its first
        # tick → clear drain so the hub resumes normal live pushes.
        # Track drain state from the frame.
        try:
            if cs_data.get("draining"):
                self.mark_draining(spoke_id)
            else:
                self.clear_draining(spoke_id)
        except Exception:  # noqa: BLE001 — drain bookkeeping must never break ingest
            pass
        # Fan out to browsers subscribed on /sim/ws (tenant-scoped) on EVERY frame —
        # same rationale as the per-frame memo rebuild: never strand an update.
        # Broadcast to browsers.
        try:
            await self.simulations_broadcaster.broadcast(
                spoke_id, cs_data, self.state.get_spoke_tenant(spoke_id))
        except Exception as exc:
            logger.debug("simulations broadcast failed: %s", exc)
        # USB-availability diagnostic: summarize which USB keys the cs spoke sent
        # and where they live, so a missing USB count in the tenant
        # Simulations/VM Server view can be localized to the spoke payload shape
        # vs. the hub mapping. Keys + counts only — never values (a CS payload
        # may carry Proxmox tokens in other frames).
        # Log a USB availability summary at debug.
        try:
            # Count USB fields in one host's data.
            def _usb_sum(px):
                """Count the USB-related fields in one host's telemetry."""
                # Not a dict: no counts.
                if not isinstance(px, dict):
                    return {}
                return {
                    "present_usb": len(px.get("present_usb") or []) if isinstance(px.get("present_usb"), list) else px.get("present_usb"),
                    "unknown_usb": len(px.get("unknown_usb") or []) if isinstance(px.get("unknown_usb"), list) else px.get("unknown_usb"),
                    "usb_state": len(px.get("usb_state") or []) if isinstance(px.get("usb_state"), list) else px.get("usb_state"),
                    "usb_count": px.get("usb_count"),
                }
            # Multi-host frame: summarise each host.
            ph = cs_data.get("proxmox_hosts")
            if isinstance(ph, list) and ph:
                per = []
                for hh in ph:
                    if not isinstance(hh, dict):
                        continue
                    per.append({
                        "host": hh.get("hostname") or hh.get("spoke_name") or "?",
                        "proxmox.usb": _usb_sum(hh.get("proxmox")),
                        "top.usb_devices": len(hh.get("usb_devices") or []) if isinstance(hh.get("usb_devices"), list) else hh.get("usb_devices"),
                        "top.present_usb": len(hh.get("present_usb") or []) if isinstance(hh.get("present_usb"), list) else hh.get("present_usb"),
                    })
                logger.debug("CS_TELEMETRY cached for %s (multi-host usb=%s)", spoke_id, per)
            else:
                # Legacy single-host frame.
                logger.debug("CS_TELEMETRY cached for %s (legacy usb=%s top.usb_devices=%s)",
                             spoke_id, _usb_sum(cs_data.get("proxmox")),
                             len(cs_data.get("usb_devices") or []) if isinstance(cs_data.get("usb_devices"), list) else cs_data.get("usb_devices"))
        except Exception as _ue:
            logger.debug("CS_TELEMETRY usb-diagnostic failed for %s: %s", spoke_id, _ue)

    async def _handle_spoke_log(self, spoke_id: str, payload) -> None:
        """Append a SPOKE_LOG frame's entries to the in-memory agent log buffer.

        Every spoke relays its captured log entries (INFO+) here every few
        seconds, plus a final flush before a self-update restart. We append them
        to ``agent_logs[spoke_id]`` so ``collect_all_logs`` /
        ``collect_error_logs`` surface them with module = spoke_id (and AppBuilder's
        GET_LOGS). Previously SPOKE_LOG had no handler and fell through to the
        catch-all + discard, so spoke logs never reached the WebUI Logs view.
        Called from ``handle_connection``.

        Ephemeral by design: ``agent_logs[spoke_id]`` is an in-memory deque
        (``maxlen = max_log_size``) that is NOT persisted to disk and is lost on
        a hub restart (and dropped for a spoke by ``_evict_spoke`` when the spoke
        is deleted). It is a rolling recent-window view for the WebUI / ab,
        not an audit log — the spoke's own journal is the durable record. Each
        entry is stamped with the hub receive time (the spoke's original timestamp
        is inside the entry text), and the deque caps total volume per spoke so a
        chatty spoke can't starve memory at 10k-client scale.
        """
        # Read the log entries.
        log_data = payload.get("data", {})
        entries = log_data.get("entries") if isinstance(log_data, dict) else None
        # Store string entries in this spoke's buffer, creating it if needed.
        if isinstance(entries, list):
            pk = self._primary_key(spoke_id)
            if pk not in self.agent_logs:
                self.agent_logs[pk] = deque(maxlen=self.max_log_size)
            # Entries arrive already canonical-formatted by the spoke's
            # _SpokeLogRelayHandler (``<asctime> - <name> - <levelname> - <msg>``)
            # — store verbatim. Re-stamping with the hub receive time would
            # duplicate the timestamp (the record's original asctime is inside
            # the entry) and desync the WebUI view from the spoke's local log.
            for entry in entries:
                if isinstance(entry, str):
                    self.agent_logs[pk].append(entry)
            logger.debug(f"SPOKE_LOG: stored {len(entries)} entries for {spoke_id}")

    async def _handle_cs_debug_log(self, spoke_id: str, payload) -> None:
        """Append a CS_DEBUG_LOG frame's lines to the per-host client-debug buffer.

        Mirrors ``_handle_spoke_log`` but keyed by ``(tenant, hostname)`` instead
        of by spoke pk: a single cs spoke relays debug logs for many clients, so
        the spoke id is the wrong key. The cs spoke stamps ``hostname`` + the
        originating ``level`` on the frame (``server.py`` /ws/client →
        ``_relay_client_debug_log_to_hub``); the tenant comes from the spoke's
        binding (``state.get_spoke_tenant``).

        Ephemeral by design — same contract as ``agent_logs``: an in-memory
        ``deque(maxlen = client_debug_size)`` that is NOT persisted and is lost
        on hub restart. It is a rolling recent-window troubleshooting view served
        by ``GET /api/cs/clients/{host}/debug-logs`` (routes/client_debug.py),
        not an audit log. The 30-min client-side auto-off + the deque cap is the
        memory backstop; advanced level (journal/dmesg) is chatty.

        Also enforces a hub-side auto-off belt-and-suspenders: once a host's
        session is past the 30-min window (``enabled_at`` recorded by the POST
        route), new frames are dropped so a client that drops and re-streams past
        the window can't keep filling the buffer.
        """
        # Read the frame data; a hostname is required.
        data = payload.get("data", {}) if isinstance(payload.get("data"), dict) else {}
        hostname = data.get("hostname")
        if not hostname:
            return
        # Key the buffer by tenant and hostname.
        try:
            tenant = self.state.get_spoke_tenant(self._primary_key(spoke_id)) or "default"
        except Exception:  # noqa: BLE001 — tenant resolution is best-effort
            tenant = "default"
        key = (tenant, str(hostname))

        # Hub-side auto-off: drop frames past the session window. ``enabled_at``
        # is recorded by the POST /debug route; the client tailer self-stops at
        # the same window, but this guards a reconnect/re-stream after the cut.
        sess = self.client_debug_sessions.get(key) or {}
        enabled_at = sess.get("enabled_at")
        if isinstance(enabled_at, (int, float)) and time.time() - float(enabled_at) > 30 * 60:
            return

        # Ignore frames without lines.
        lines = data.get("lines") if isinstance(data.get("lines"), list) else []
        if not lines:
            return
        # Create the host's buffer if needed.
        if key not in self.client_debug_logs:
            self.client_debug_logs[key] = deque(maxlen=self.client_debug_size)
        # Stamp each line with the hub receive time + originating level so the
        # WebUI panel can render/sort/group without needing client clocks.
        _ts = time.time()
        _lvl = str(data.get("level") or (sess.get("level") or "basic"))
        for line in lines:
            if isinstance(line, str):
                self.client_debug_logs[key].append({"ts": _ts, "level": _lvl, "line": line})
        # Log the count at debug.
        logger.debug("CS_DEBUG_LOG: stored %d lines for %s/%s", len(lines), tenant, hostname)

    def _inherit_agent_tenant(self, agent_id: str, spoke_id: str) -> None:
        """Stamp the spoke's tenant onto the agent's ``client_simulation.tenant_id``.

        A pxmx agent's owning spoke can be tenant-assigned (``module_metadata``
        ``tenant_id``) while the agent's own ``agent_config[agent_id]`` entry
        has no tenant — or a stale one saved before the spoke was bound. For an
        AUTO-assigned agent (no operator override) the spoke's binding is
        authoritative, so we stamp it to correct drift. But a MANUAL override —
        ``client_simulation.tenant_pinned`` set by the dedicated Tenant button /
        Agent-Config modal (see set_pxmx_agent_config) — must WIN: a spoke can be
        shared, and the operator deliberately pins an agent to a different tenant
        than the shared spoke's. Without this guard the periodic re-inheritance
        (this runs on EVERY relayed frame) rolled the override back to the
        spoke's tenant "over time". Preserves ``enabled`` + ``usb_config``; only
        ``tenant_id`` is stamped. Tolerant (try/except + ``or {}``) like
        ``_relay_cs_event_inner`` / cs_bridge. A no-op when the spoke has no
        tenant (unassigned spoke) or the agent's tenant is pinned. Persisted via
        ``save_state``. Best-effort: never raises into the relay path."""
        # Need an agent id.
        if not agent_id:
            return
        # Find the spoke's tenant; none means nothing to inherit.
        try:
            spoke_tenant = self.state.get_spoke_tenant(self._primary_key(spoke_id))
        except Exception:
            spoke_tenant = None
        if not spoke_tenant:
            return
        # Get or create the agent's config entry.
        try:
            store = self.state.system_state.setdefault("agent_config", {})
            agent_pk = self._agent_primary_key(agent_id)
            entry = store.get(agent_pk)
            if not isinstance(entry, dict):
                entry = {"display_name": agent_id, "display_name_source": "auto"}
                store[agent_pk] = entry
            # Copy its client-simulation settings.
            cs_cfg = dict(entry.get("client_simulation") or {})
            # Operator pinned a manual tenant → never roll it back to the spoke's
            # (shared) tenant. Clearing the override in the UI unpins it, so
            # inheritance resumes for a genuinely auto-assigned agent.
            if cs_cfg.get("tenant_pinned"):
                return
            # Update the tenant if it differs and mark state dirty.
            if cs_cfg.get("tenant_id") != spoke_tenant:
                cs_cfg["tenant_id"] = spoke_tenant
                entry["client_simulation"] = cs_cfg
                self.state._mark_dirty()
        except Exception as _e:  # noqa: BLE001 — best-effort; never break relay
            # Failures are only logged.
            logger.debug("agent tenant-inheritance write failed: %s", _e)

    async def _decrypt_inbound_payload(self, spoke_id: str, src: Optional[str],
                                       msg_data: dict) -> Any:
        """H4: AEAD-decrypt ``payload.data`` of an inbound secret-bearing frame
        AFTER HMAC verify + freshness have passed, before dispatch reads ``data``.

        Resolves the AEAD key from the signature source: ``src == "history"`` →
        the spoke signed with a PREVIOUS (rotated-out) key, so decrypt with
        ``previous_session_secret`` (the key the spoke still holds at decode time,
        mirroring the hub→spoke ``SPOKE_UPDATE_SESSION_KEY`` rule); otherwise the
        current session key. (Both sides derive the AEAD key from the *same
        secret that HMAC-signed the frame*, so the verify source is the decrypt
        source.)

        Returns the resolved secret (so the caller can thread it into the nested
        ``AGENT_RELAY_UP`` decrypt) on success — including the plaintext/legacy
        passthrough case, which is a no-op and returns the resolved secret
        unchanged. Returns the ``_H4_DROP`` sentinel when the frame is marked
        encrypted but cannot be decrypted: no secret on record, a tampered or
        wrong-key ciphertext (``InvalidTag``), or a malformed b64/JSON payload
        (``ValueError``, which covers ``binascii.Error`` and ``json`` failures).
        A frame that won't AEAD-decrypt under the key that HMAC-verified it is
        corrupted or hostile — it is dropped, never dispatched as ciphertext.
        """
        # Pick the decrypt key: previous secret if the frame verified with it, else current.
        from security.frame_crypto import unwrap
        payload = msg_data.get("payload", {})
        pk = self._primary_key(spoke_id)
        if src == "history":
            dec_secret = self.key_manager.previous_session_secret(pk)
        else:
            dec_secret = self.key_manager.current_session_secret(pk)
        if (isinstance(payload, dict) and isinstance(payload.get("type"), str)
                and payload["type"] in REQUIRED_ENCRYPTION_TYPES
                and not is_encrypted(payload)):
            logger.warning("Dropping unencrypted %s frame from %s", payload["type"], spoke_id)
            return _H4_DROP
        # Plaintext frame: return the key unchanged.
        if not is_encrypted(payload):
            return dec_secret  # plaintext / legacy passthrough (may be None)
        # Encrypted but no key: drop.
        if dec_secret is None:
            logger.warning("Encrypted frame from %s but no decrypt key on record — dropping", spoke_id)
            return _H4_DROP
        # Decrypt in place; drop on failure.
        try:
            unwrap(dec_secret, payload)
        except (InvalidTag, ValueError) as e:
            logger.warning("Dropping tampered/undecryptable frame from %s: %s", spoke_id, e)
            return _H4_DROP
        # Return the key used.
        return dec_secret

    def _relay_session_owner_ok(self, sess, sender_spoke_id: str, *,
                                kind: str = "relay", remote_ip: Optional[str] = None) -> bool:
        """Surface K defense-in-depth: a console/VNC/shell ``session_id`` is a
        server-minted ``uuid4`` capability handed ONLY to the spoke the session
        was opened to. Verify an inbound relay frame's AUTHENTICATED sender owns
        the session it addresses, so a *different* compromised spoke inside the
        tunnel cannot replay a leaked/logged ``session_id`` to inject into (or
        pivot onto) another tenant's console/VNC/shell stream.

        Owner-unset → allowed (legacy/back-compat). A definite owner mismatch
        emits a critical ``spoke_session_pivot`` anomaly (→ NSG response when an
        IP is attributable) and refuses. Never raises — a guard bug must not
        break a legitimate relay."""
        # No owner or sender recorded: allow.
        try:
            owner = (sess or {}).get("spoke_id") or ""
            if not owner or not sender_spoke_id:
                return True
            # Same spoke owns the session: allow.
            if self._primary_key(owner) == self._primary_key(sender_spoke_id):
                return True
            # Different owner: report a critical anomaly (or log) and refuse.
            tm = getattr(self, "threat_monitor", None)
            if tm is not None:
                tm.note_anomaly(
                    "spoke_session_pivot",
                    f"{kind} session owned by '{owner}' addressed by '{sender_spoke_id}'",
                    remote_ip, "critical")
            else:
                logger.warning("SECURITY: %s session-pivot — owner=%s sender=%s",
                               kind, owner, sender_spoke_id)
            return False
        except Exception:
            # Errors fail open so relays never crash.
            return True

    def _note_agent_hw(self, agent_pk: str, original_msg: Dict[str, Any]) -> None:
        """Record the hardware serial an agent reports in its heartbeat/telemetry
        and re-run the controller<->host stitching when it is new or changed."""
        try:
            data = (original_msg or {}).get("payload", {}).get("data") or {}
            serial = hw_serial_links.normalize_serial(data.get("hw_serial"))
            if not serial:
                return
            info = self.agent_info[agent_pk]
            changed = info.get("hw_serial") != serial
            info["hw_serial"] = serial
            for k in ("hw_manufacturer", "hw_product"):
                if data.get(k):
                    info[k] = str(data[k])[:80]
            if changed:
                hw_serial_links.refresh_hw_serial_links(self)
        except Exception:  # noqa: BLE001 - hardware identity is best-effort
            logger.debug("agent hw serial note failed", exc_info=True)

    async def _handle_agent_relay_up(self, spoke_id: str, msg_data, payload,
                                      _dec_secret: Optional[str] = None) -> bool:
        """Dispatch a relayed agent frame (AGENT_RELAY_UP) from a pxmx spoke.

        The spoke forwards ``original_payload`` from a unified agent. We branch on
        the inner payload's ``type``: AGENT_LOG → buffer per-agent log line,
        HEARTBEAT → update per-agent heartbeat, AGENT_TELEMETRY → store telemetry,
        CS_* → forward to the tenant's cs spoke via ``_relay_cs_event``.

        Fall-through contract (CRITICAL — preserve exactly):
            Returns True  → a sub-type matched and was handled; caller MUST
                ``continue`` (do not fall through to HUB_REQUEST / catch-all).
            Returns False → no sub-type matched; caller MUST NOT ``continue``.
                The frame falls through to the HUB_REQUEST check and the catch-all
                INFO log in ``handle_connection``, identical to the pre-extraction
                inline behavior. Unlike CS_TELEMETRY/SPOKE_LOG/HUB_REQUEST (which
                always continue), unmatched AGENT_RELAY_UP frames are intentionally
                allowed to fall through — do not change this.
        """
        # Unpack the relay envelope.
        relay_data = payload.get("data", {})
        agent_id = relay_data.get("agent_id")
        original_msg = relay_data.get("original_payload", {})

        # Two live machines sharing one agent id: keep the first holder's state
        # untouched, drop this frame, and ask the newcomer to take its tenant-
        # prefixed id (the spoke's tenant is all we know about it).
        _agent_uuid = (relay_data.get("install_uuid") or "").strip()
        if agent_id and _agent_uuid and self._agent_id_collides(agent_id, _agent_uuid, spoke_id):
            _stid = self.state.get_spoke_tenant(self._primary_key(spoke_id))
            # A shared spoke's agents take the SHARED prefix.
            if _stid:
                self._maybe_rename_agent(agent_id, _agent_uuid, spoke_id, _stid)
            return True
        self._note_agent_uuid_seen(_agent_uuid)

        # Reconcile agent identity (clone-and-rename detection) BEFORE any
        # per-agent processing, so a renamed node's agent_config/heartbeat/telemetry
        # are re-keyed to the new agent_id here. install_uuid/hostname ride the
        # relay envelope from the pxmx spoke's _relay_agent_msg_up.
        # Reconcile the agent's identity.
        self._reconcile_spoke_identity(
            agent_id,
            (relay_data.get("install_uuid") or "").strip(),
            (relay_data.get("hostname") or "").strip(),
            is_agent=True,
            parent_spoke_id=spoke_id,
        )

        # The agent primary key (guid once B2 has armed it via the reconcile
        # above, else the raw name). All per-agent hub state below keys through
        # agent_pk; the relay envelope target_agent_id stays the raw name (option
        # b), translated from the guid via agent_info[guid]["agent_id"] where a
        # guid-keyed internal caller needs the wire name.
        agent_pk = self._agent_primary_key(agent_id) if agent_id else None

        # Index the agent → its owning spoke so command routing (CS bridge,
        # SET_AGENT_CONFIG) reaches the right spoke: a pxmx-dialed agent indexes
        # to the pxmx spoke, a cs-dialed agent indexes to the cs spoke. Updated
        # on every relayed frame (heartbeat/telemetry/log/CS_*), so the index is
        # fresh and the hostname tracks a rename. Evicted on spoke disconnect.
        # agent_id (raw name) is stored for guid→name relay translation; spoke_id
        # is the raw connect name (relay destinations resolve via _primary_key).
        if agent_id and agent_pk is not None:
            _spk_pk = self._primary_key(spoke_id)
            _now = time.time()
            _prev_info = self.agent_info.get(agent_pk) or {}
            self.agent_info[agent_pk] = {
                "spoke_id":  _spk_pk,
                "agent_id":  agent_id,
                "hostname":  (relay_data.get("hostname") or "").strip() or agent_id,
                "last_seen": _now,
                # Hardware identity survives the per-frame rewrite until re-reported.
                **{k: _prev_info[k] for k in ("hw_serial", "hw_manufacturer", "hw_product",
                                              "linked_controller") if _prev_info.get(k)},
            }
            _note = getattr(self, "_note_agent_hw", None)
            if _note:
                _note(agent_pk, original_msg)
            # Durable last-seen for the agent card: stamp the PERSISTED composite
            # heartbeat key ({spoke_pk}:{agent_pk}) on EVERY relayed frame — not
            # only AGENT_HEARTBEAT (which for a pxmx agent may never land under
            # this key, see routes/pxmx.py:107-127). ``agent_info[pk]`` above is
            # evicted on spoke disconnect and wiped on hub restart, so without a
            # durable signal a pxmx agent that isn't actively relaying reads as
            # "Never connected" — both liveness signals gone. The composite key
            # survives via spoke_last_seen (persisted; re-seeded into
            # heartbeat.last_seen on boot in __init__), so the card shows the
            # agent's REAL last-seen age after a disconnect/hub-restart instead of
            # "Never connected". get_status derives GREEN/YELLOW/RED from this age,
            # so a genuinely-dead agent still ages out.
            # Update the agent's in-memory and persisted last-seen.
            _hb_key = f"{_spk_pk}:{agent_pk}"
            self.heartbeat.last_seen[_hb_key] = _now
            try:
                self.state.set_spoke_last_seen(_hb_key, _now)
            except Exception:  # noqa: BLE001
                pass

        # Inherit the spoke's tenant onto the agent's client_simulation.tenant_id
        # so a pxmx server attached to a tenant-assigned cs spoke carries that
        # tenant — the agent's own config can drift from the spoke's binding.
        # Inherit the spoke's tenant onto the agent.
        self._inherit_agent_tenant(agent_id, spoke_id)

        # A tenant-assigned (non-shared) agent takes the id <TENANT>-<base id>.
        if agent_id and _agent_uuid:
            self._rename_agent_for_tenant(agent_id, _agent_uuid, spoke_id, agent_pk)

        # Log the relay at debug.
        logger.debug(f"Relayed message from Agent {agent_id} via Spoke {spoke_id}: {original_msg.get('payload', {}).get('type')}")

        # Handle Agent Logs
        if original_msg.get("payload", {}).get("type") == "AGENT_LOG":
            # Store the agent's log line in its buffer.
            log_data = original_msg.get("payload", {}).get("data", {})
            # The agent's WebSocketLogHandler sends ``message`` already
            # canonical-formatted (``<asctime> - <name> - <levelname> - <msg>``)
            # — store it verbatim so the line carries ONE timestamp (the
            # record's emit time) and the canonical shape, matching the
            # SPOKE_LOG path and the agent's local pxmx-agent.log. The prior
            # ``[hostname] (agent_type) LEVEL:`` prefix + hub receive-time
            # stamp duplicated the timestamp and the name/level already in the
            # canonical record; the WebUI prepends the ``[agent_id]`` source
            # label itself, so agent identity is not lost.
            msg = log_data.get('message') or ''
            if agent_pk not in self.agent_logs:
                self.agent_logs[agent_pk] = deque(maxlen=self.max_log_size)
            if msg:
                self.agent_logs[agent_pk].append(msg)
            return True

        # If the original message was a heartbeat, update heartbeat for that
        # specific agent (keyed spoke_pk:agent_pk — both guid-primary post-B2).
        # pxmx unified agents emit "AGENT_HEARTBEAT" (30s); accept the legacy
        # "HEARTBEAT" type too.
        # Heartbeats update the agent's heartbeat.
        _orig_type = original_msg.get("payload", {}).get("type")
        if _orig_type in ("HEARTBEAT", "AGENT_HEARTBEAT"):
            self.heartbeat.update_heartbeat(f"{self._primary_key(spoke_id)}:{agent_pk}")
            return True

        # Otherwise, process the original payload as if it came from the agent
        if original_msg.get("payload", {}).get("type") == "AGENT_TELEMETRY":
            # Telemetry is stored under the spoke and agent.
            pk = self._primary_key(spoke_id)
            if pk not in self.spoke_telemetry:
                self.spoke_telemetry[pk] = {}
            self.spoke_telemetry[pk][agent_pk] = original_msg.get("payload", {}).get("data")
            return True

        # --- Client-Simulation event relay (Phase D1) ---
        # A unified pxmx agent emits CS_* events (CS_TELEMETRY, CS_LOG,
        # CS_WATCHDOG_EVENT, CS_HW_RESET_EVENT, CS_PROGRESS,
        # CS_COMMAND_RESULT, CS_TOKEN_RESULT) up via its pxmx spoke's
        # AGENT_RELAY_UP relay. Forward each to the tenant's cs spoke,
        # which ingests it (CS_INGEST_*) and re-relays CS_TELEMETRY into
        # simulations_cache for the Simulations/VM Server view. The
        # payload already carries hostname + agent_id (the agent's
        # send_cs_event injects both), so we map type → cs-spoke command
        # and resolve the tenant from the per-agent store.
        _orig_type = original_msg.get("payload", {}).get("type")
        if _orig_type and _orig_type.startswith("CS_"):
            # H4 (refinement #2): the spoke's _encode_frame encrypted the NESTED
            # original_payload.payload (e.g. CS_TOKEN_RESULT, whose data carries a
            # Proxmox API token) while leaving the AGENT_RELAY_UP envelope
            # plaintext (so the hub can read agent_id/hostname routing fields).
            # Decrypt the inner payload (with the same verify-source secret)
            # BEFORE reading _cs_data — a tampered/undecryptable inner is dropped
            # (return True: AGENT_RELAY_UP matched, do not fall through).
            # Decrypt an encrypted nested payload; drop it if that fails.
            _inner_payload = original_msg.get("payload")
            if is_encrypted(_inner_payload):
                if _dec_secret is None:
                    logger.warning("Encrypted nested CS payload from %s but no decrypt key — dropping", spoke_id)
                    return True
                try:
                    from security.frame_crypto import unwrap
                    unwrap(_dec_secret, _inner_payload)
                except (InvalidTag, ValueError) as e:
                    logger.warning("Dropping tampered/undecryptable nested CS payload from %s: %s", spoke_id, e)
                    return True
                # Use the decrypted type.
                _orig_type = _inner_payload.get("type", _orig_type)
            # The event data.
            _cs_data = original_msg.get("payload", {}).get("data", {}) or {}
            # Fire-and-forget — do NOT ``await``. ``_relay_cs_event`` dispatches to
            # the tenant's cs spoke via ``request_response`` (up to 30s) and a cs
            # spoke that also hosts cs-dialed agents (LM_CS_AGENT_LISTENER=1, the
            # install default) relays its OWN agent's CS_* events up this same
            # spoke's receive loop. Awaiting the relay inline blocks THIS loop up
            # to 30s waiting for the cs spoke's COMMAND_RESULT — but the very loop
            # that must read that reply is the one blocked waiting for it → a
            # self-deadlock that surfaces as the steady "Request Timeout:
            # [CS_INGEST_TELEMETRY] from <cs-spoke> after 30.0s" at the agent
            # telemetry cadence. Detaching lets the receive loop keep draining +
            # read the reply (populating response_cache) while the relay runs in a
            # background task. ``_relay_cs_event`` never raises, so the task is
            # safe to detach; the relay is best-effort (telemetry ingest does not
            # need its ack on the hot path). See spoke-update-storm memory: the
            # SPOKE_UPDATE storm (600s bursts) was a DIFFERENT failure mode; this
            # self-deadlock is what remains once that storm is gated.
            asyncio.create_task(self._relay_cs_event(spoke_id, agent_id, _orig_type, _cs_data))
            return True

        # --- VNC console relay (agent-terminates-WSS) ---
        # The agent emits VNC_FRAME_UP (Proxmox→browser bytes, b64), VNC_READY
        # (WSS open), VNC_ERROR (vncproxy/WSS failed), VNC_DISCONNECT (Proxmox
        # side closed). Route each to the session's queue; the browser WS reads
        # bytes off the queue and sends them to the client. Control signals are
        # tuples so the WS loop can distinguish them from frame bytes.
        if _orig_type and _orig_type.startswith("VNC_"):
            # Find the VNC session, refusing if the sender does not own it.
            _vnc_data = original_msg.get("payload", {}).get("data", {}) or {}
            _sid = _vnc_data.get("session_id")
            _sess = self.get_vnc_session(_sid) if _sid else None
            if _sess and not self._relay_session_owner_ok(_sess, spoke_id, kind="vnc"):
                _sess = None  # sender does not own this session — refuse (surface K)
            # Queue screen data, ready, error or disconnect for the session.
            if _orig_type == "VNC_FRAME_UP" and _sess:
                try:
                    raw = base64.b64decode(_vnc_data.get("data") or "")
                    await _sess["queue"].put(raw)
                except Exception:
                    pass
            elif _orig_type == "VNC_READY" and _sess:
                await _sess["queue"].put(("ready",))
            elif _orig_type == "VNC_ERROR" and _sess:
                await _sess["queue"].put(("error", str(_vnc_data.get("error", "vnc error"))[:300]))
            elif _orig_type == "VNC_DISCONNECT" and _sess:
                await _sess["queue"].put(("disconnect",))
            return True

        # --- Host-shell (xterm terminal) relay (agent-terminates-PTY) ---
        # Same shape as VNC: SHELL_OUT (PTY→browser bytes, b64), SHELL_READY
        # (PTY up), SHELL_ERROR, SHELL_DISCONNECT (bash exited / torn down).
        if _orig_type and _orig_type.startswith("SHELL_"):
            # Find the shell session, refusing if the sender does not own it.
            _sh_data = original_msg.get("payload", {}).get("data", {}) or {}
            _sid = _sh_data.get("session_id")
            _sess = self.get_shell_session(_sid) if _sid else None
            if _sess and not self._relay_session_owner_ok(_sess, spoke_id, kind="shell"):
                _sess = None  # sender does not own this session — refuse (surface K)
            # Queue output, ready, error or disconnect for the session.
            if _orig_type == "SHELL_OUT" and _sess:
                try:
                    await _sess["queue"].put(base64.b64decode(_sh_data.get("data") or ""))
                except Exception:
                    pass
            elif _orig_type == "SHELL_READY" and _sess:
                await _sess["queue"].put(("ready",))
            elif _orig_type == "SHELL_ERROR" and _sess:
                await _sess["queue"].put(("error", str(_sh_data.get("error", "shell error"))[:300]))
            elif _orig_type == "SHELL_DISCONNECT" and _sess:
                await _sess["queue"].put(("disconnect",))
            return True

        # Unmatched sub-type: return False so handle_connection falls through
        # to the HUB_REQUEST check and catch-all INFO log (see docstring).
        return False

    async def _handle_hub_request(self, spoke_id: str, msg_data, payload,
                                 peer_cert_identity=None, *, allow_llm=True,
                                 reply_socket=None) -> None:
        """Dispatch a spoke/agent-initiated HUB_REQUEST and reply with a signed
        HUB_RESPONSE.

        Used by agents that need something from the hub (e.g. AppBuilder asking for
        logs or to trigger updates). The request carries NO top-level
        correlation_id (it uses ``header.message_id``) so it isn't consumed as an
        ack in the correlation_id branch of ``handle_connection``; we reply with a
        HUB_RESPONSE carrying that message_id as ``correlation_id``. Only approved
        senders reach here, so ``key_manager.sign_message`` will succeed.

        ``peer_cert_identity`` is the verified client-cert identity (SAN DNS
        names) captured for this connection by the ``/ws/spoke`` route (H1); it
        is the only thing ``handle_hub_request`` authorizes the channel on.
        """
        # Read the request and its id, and run the handler.
        req = payload.get("data", {}) or {}
        req_id = msg_data.get("header", {}).get("message_id")
        if isinstance(req, dict) and req.get("type") == "ROYAL_CONFIG_GET":
            pk = self._primary_key(spoke_id)
            if (reply_socket is not None and self.active_connections.get(pk) is reply_socket
                    and self.spoke_authenticated.get(pk) is True
                    and self.approved_modules.get(pk) is True
                    and self.spoke_module_types.get(pk) == "proxy"):
                from royal_config import config_for_proxy
                result = {"status": "SUCCESS", "config": config_for_proxy(self, spoke_id)}
            else:
                result = {"status": "ERROR", "message": "proxy is not authorized"}
        elif (not allow_llm and isinstance(req, dict) and req.get("type") in AB_LLM_REQUEST_TYPES
                and self._hub_request_authorized(spoke_id, peer_cert_identity)):
            result = {"status": "ERROR", "code": "no_capacity", "retryable": True}
        else:
            on_status = None
            if isinstance(req, dict) and req.get("type") == "LLM_COMPLETE" and req.get("notify_progress") is True:
                async def _send_progress(info):
                    """Push signed HUB_PROGRESS queue/running updates while LLM_COMPLETE waits."""
                    if (reply_socket is not None
                            and self.active_connections.get(self._primary_key(spoke_id)) is not reply_socket):
                        return
                    prog_msg = Message(
                        header=MessageHeader(
                            message_id=str(uuid.uuid4()),
                            timestamp=time.time(),
                            sender_id="hub",
                            destination_id=spoke_id,
                        ),
                        payload=MessagePayload(
                            type="HUB_PROGRESS",
                            data={**info, "correlation_id": req_id,
                                  "request_id": req.get("request_id"),
                                  "task": req.get("task")},
                        ),
                    )
                    try:
                        await self.send_to_spoke(prog_msg)
                    except Exception as e:  # noqa: BLE001 — progress updates are best-effort
                        logger.debug(f"Failed to send HUB_PROGRESS to {spoke_id}: {e}")
                on_status = _send_progress
            result = await self.handle_hub_request(
                spoke_id, req, peer_cert_identity, on_status=on_status)
        if (reply_socket is not None
                and self.active_connections.get(self._primary_key(spoke_id)) is not reply_socket):
            return
        # Build the signed HUB_RESPONSE carrying the request id.
        resp_msg = Message(
            header=MessageHeader(
                message_id=str(uuid.uuid4()),
                timestamp=time.time(),
                sender_id="hub",
                destination_id=spoke_id,
            ),
            payload=MessagePayload(
                type="HUB_RESPONSE",
                data={"correlation_id": req_id, "result": result},
            ),
        )
        # Send it; failures are only logged.
        try:
            await self.send_to_spoke(resp_msg)
        except Exception as e:
            logger.error(f"Failed to send HUB_RESPONSE to {spoke_id}: {e}")

    def _forget_console_creds_seed(self, spoke_id: str) -> None:
        """Drop ``spoke_id`` from the console credential-seed cache so the hub
        re-pushes CONSOLE_SET_CREDENTIALS to it on the next console API touch.

        The console spoke holds its auto-login credentials in memory only, so a
        restart loses them; without this the hub's one-shot-per-process seed
        marker would suppress the re-push and auto-login would fall back to
        factory-default creds only. Safe no-op if seeding was never used.
        """
        # No cache: nothing to forget.
        seeded = getattr(self, "_console_creds_seeded", None)
        if not seeded:
            return
        # Forget both the raw id and the primary key.
        seeded.discard(spoke_id)
        try:
            seeded.discard(self._primary_key(spoke_id))
        except Exception:  # noqa: BLE001
            pass

    async def _install_active_connection(self, spoke_id: str, websocket, key_id: Optional[str]) -> bool:
        """Register ``websocket`` as the active connection for ``spoke_id``.

        Evicts a pre-existing connection for the same spoke_id (e.g. a zombie
        process left over from a prior outage / port-move crash-loop) so its
        inbound frame loop ends instead of continuing to emit signed frames
        that fail verification. Key-id aware: a stale (rotated-out, history)
        session key reconnecting while a *current-key* connection is already
        live is REJECTED (closed) rather than allowed to evict the live
        process — this prevents a zombie from displacing the real spoke and
        avoids reconnect ping-pong.

        Returns True if ``websocket`` is now the active connection, False if it
        was rejected as a stale-key reconnect (caller should return).
        """
        # Primary key for this spoke.
        pk = self._primary_key(spoke_id)
        # A newly-installed socket means a FRESH spoke process. A console spoke
        # keeps its auto-login credential list in memory only, so a restart
        # wipes it; the hub, however, tracks which spokes it has already seeded
        # (``_console_creds_seeded``) and would otherwise never re-push them —
        # leaving auto-identify to try only the factory-default creds and report
        # "auth rejected" for devices whose real (operator-saved) creds are
        # correct. Forget the marker on (re)connect so the next console API touch
        # re-seeds the credentials into the fresh process.
        self._forget_console_creds_seed(spoke_id)
        # Another socket already holds the slot.
        existing = self.active_connections.get(pk)
        watch = self._clone_watch.get(pk)
        if watch and (watch.get("confirmed") or watch.get("confirm_in_progress")):
            await self._close_key_reuse_socket(spoke_id, websocket)
            return False
        if (existing is not None and existing is not websocket and watch
                and watch.get("closing_socket") is existing):
            # A socket closed by the probe is not a second connection, even if
            # its handler has not yet released the slot.
            if not watch.get("close_complete"):
                if watch.get("close_in_progress"):
                    await self._close_key_reuse_socket(spoke_id, websocket)
                    return False
                watch["close_in_progress"] = True
                try:
                    watch["close_complete"] = await self._close_key_reuse_socket(
                        spoke_id, existing)
                finally:
                    watch["close_in_progress"] = False
                if self.active_connections.get(pk) is not existing:
                    return await self._install_active_connection(spoke_id, websocket, key_id)
                if not watch["close_complete"]:
                    await self._close_key_reuse_socket(spoke_id, websocket)
                    return False
            watch.pop("closing_socket", None)
            mark_nac_push_unknown(self, spoke_id)
            self.active_connections[pk] = websocket
            self.active_connection_key_ids[pk] = key_id
            self._arm_liveness_probe(spoke_id, websocket)
            return True
        if existing is not None and existing is not websocket:
            # Which key each side authenticated with.
            current = self.key_manager.keys.get(pk)
            current_kid = current.key_id if current else None
            new_is_current = key_id is not None and key_id == current_kid
            old_is_current = (
                current_kid is not None
                and self.active_connection_key_ids.get(pk) == current_kid
            )
            # Key-clone compromise (surface G): one side is on the CURRENT key
            # and the other on a RETAINED BACKUP (history) key — i.e. a harvested
            # backup running alongside the live spoke — AND the two are from
            # DIFFERENT source IPs. A same-IP overlap is exempt: that is a legit
            # backup/restore on the same running VM (or a same-box zombie), not a
            # clone, and is handled by the stale-key / liveness logic below.
            #
            # Cross-source overlap is NOT nuked on first sighting, because a
            # legitimate DHCP lease change moves the spoke to a NEW IP without a
            # graceful close — leaving a stale/unclosed session on the OLD IP.
            # That looks identical to a clone (same keys, two IPs) at the instant
            # of detection. So we PROBE, per the operator's disambiguation rule:
            #   * Close both and watch the pair during a grace period.
            #   * Escalate only if fresh sockets recreate the conflict after
            #     grace, not if the previously closed socket is still in the slot.
            # One side on the current key and the other on a backup key looks like a clone.
            old_kid = self.active_connection_key_ids.get(pk)
            hist_kids = {k.key_id for k in self.key_manager.history.get(pk, [])}
            one_current_other_backup = (
                (new_is_current and old_kid in hist_kids)
                or (old_is_current and key_id in hist_kids)
            )
            if one_current_other_backup:
                # Only meaningful when the two sockets come from different IPs.
                new_ip = self._peer_ip(websocket)
                old_ip = self._peer_ip(existing)
                if new_ip and old_ip and new_ip != old_ip:
                    # Orient the pair: whichever side holds the CURRENT key is
                    # current_ip (the live spoke), the other is backup_ip.
                    if new_is_current:
                        current_ip, backup_ip = new_ip, old_ip
                        ws_current, ws_backup = websocket, existing
                    else:
                        current_ip, backup_ip = old_ip, new_ip
                        ws_current, ws_backup = existing, websocket
                    confirmed = self._clone_watch_confirms(pk, current_ip, backup_ip)
                    watch = self._clone_watch[pk]
                    if confirmed:
                        watch["confirm_in_progress"] = True
                        try:
                            alive = await self._clone_socket_is_live(existing)
                        finally:
                            watch["confirm_in_progress"] = False
                        if self.active_connections.get(pk) is not existing:
                            return await self._install_active_connection(
                                spoke_id, websocket, key_id)
                        if not alive:
                            self._arm_clone_watch(pk, current_ip, backup_ip)
                            watch = self._clone_watch[pk]
                            confirmed = False
                    watch["closing_socket"] = existing
                    watch["close_complete"] = False
                    watch["close_in_progress"] = True
                    if confirmed:
                        watch["confirmed"] = True
                        try:
                            await self._handle_key_clone_compromise(
                                spoke_id, pk, current_ip, backup_ip,
                                ws_current, ws_backup,
                                historical_ip=watch["historical_ip"])
                        finally:
                            if self._clone_watch.get(pk) is watch:
                                self._clone_watch.pop(pk, None)
                        return False
                    logger.warning(
                        "KEY-REUSE PROBE: spoke %s used its CURRENT key from %s "
                        "and a BACKUP key from %s (two IPs). Closing both; "
                        "watching for a fresh conflict after the grace period.",
                        spoke_id, current_ip, backup_ip)
                    self.record_spoke_event(
                        spoke_id, "key_reuse_probe",
                        f"current-key@{current_ip} + backup-key@{backup_ip} from "
                        f"two IPs — closed both, watching after grace")
                    try:
                        watch["close_complete"] = await self._close_key_reuse_socket(
                            spoke_id, existing)
                    finally:
                        watch["close_in_progress"] = False
                    await self._close_key_reuse_socket(spoke_id, websocket)
                    return False
            if old_is_current and not new_is_current:
                # Live current-key connection already active; this socket auth'd
                # with a stale history key — reject so the zombie can't take over.
                # Log, record and reject the stale-key connection.
                logger.warning(
                    f"Spoke {spoke_id} connected with a stale session key while a "
                    f"current-key connection is active; closing stale connection."
                )
                self.record_spoke_event(
                    spoke_id, "stale_key_rejected",
                    "history-key connect while current-key connection active",
                )
                # Close it, ignoring errors.
                try:
                    await websocket.close(1008, "Stale session key — current connection active")
                except Exception:
                    pass
                return False
            # Both auth'd with the same current key — this is either a normal
            # reconnect after a blip (the existing socket is a TCP-half-open
            # zombie whose process already moved on) OR a DUPLICATE spoke
            # process / clone sharing the same spoke_id + secret (the existing
            # socket is alive and actively serving). The two are
            # indistinguishable by key alone, so probe the existing connection's
            # liveness with a ping before deciding:
            #   • alive (pongs within 2s) → duplicate/needless reconnect. Keep
            #     the live existing connection and REJECT the new one, so the
            #     two processes can't mutually evict each other into a
            # reconnect flap (the "newer connection took over" repeats in the
            #     spoke event log). The rejected duplicate backs off and retries,
            #     but never displaces the live connection — flap stops.
            #   • dead (no pong) → zombie; evict it and take over.
            # Both auth'd with the same current key — either a normal reconnect
            # after a blip (the existing socket is a half-open zombie: TCP still
            # ESTABLISHED but the peer died, so no frames arrive and last_seen
            # goes stale) OR a DUPLICATE spoke process / clone sharing the same
            # secret (the existing socket is alive and actively serving, so
            # last_seen is fresh). Distinguish by last_seen freshness — a
            # stronger signal than a single ping pong: a pong only confirms the
            # peer's TCP stack replied, not that the spoke process is actively
            # handling requests, and during a hub freeze a live duplicate's pong
            # can be delayed >2s and false-evict it into a mutual-eviction flap
            # (the regression that got the earlier pong-only probe reverted).
            #   • last_seen fresh (<30s — a live spoke sends telemetry ~every
            #     10s) → live duplicate; keep the existing connection, REJECT
            #     the new one so the two processes can't mutually evict.
            #   • last_seen stale/absent → half-open zombie; confirm with a pong
            #     probe (awaiting the pong WAITER, not ping() — ping() returns
            #     the instant the frame is BUFFERED, false-alive on a half-open
            #     socket) and evict if no pong so the real reconnect takes over.
            alive = False
            # Read by PRIMARY KEY. Heartbeats are written as
            # update_heartbeat(pk) (the guid), while this read used the bare
            # spoke_id (the name) — so for every guid-keyed spoke the lookup was
            # always None, the "live duplicate" fast path never fired, and the
            # guard silently degraded to the pong probe below on EVERY duplicate
            # connect. That is the exact failure this fast path exists to avoid:
            # a live duplicate whose pong is delayed >2s gets false-evicted, the
            # evicted side reconnects and evicts the other, and the two boxes
            # mutually evict forever (the regression that got the earlier
            # pong-only probe reverted). Invisible until duplicates exist —
            # which is what replacing a host under the same name, or cloning a
            # spoke, creates. Bare-id fallback mirrors routes/setup.py:1407 for
            # spokes that are still name-keyed.
            # Treat the existing socket as alive if it was heard from recently.
            last_seen = (self.heartbeat.last_seen.get(pk)
                         or self.heartbeat.last_seen.get(spoke_id))
            if last_seen is not None and (time.time() - last_seen) < 30.0:
                alive = True
            else:
                # Otherwise ping it with a short timeout.
                try:
                    pong_waiter = await existing.ping()
                    await asyncio.wait_for(pong_waiter, timeout=2.0)
                    alive = True
                except Exception:
                    alive = False
            # Existing is alive: log, record and reject the new one.
            if alive:
                old_ip, new_ip = self._peer_ip(existing), self._peer_ip(websocket)
                ip_detail = (f" (existing={old_ip}, incoming={new_ip})"
                             if old_ip and new_ip and old_ip != new_ip else "")
                logger.warning(
                    f"Spoke {spoke_id} connected but an existing live connection "
                    f"is already active; rejecting the duplicate to prevent a "
                    f"mutual-eviction reconnect flap. This usually means a second "
                    f"spoke process or a cloned LXC is sharing {spoke_id}'s "
                    f"secret — find and remove it on the spoke host "
                    f"(pgrep -af control_plane; systemctl status lm-cs).{ip_detail}"
                )
                self.record_spoke_event(
                    spoke_id, "duplicate_rejected",
                    "existing connection is live — rejecting duplicate connect "
                    f"(likely a second spoke process / clone sharing the secret){ip_detail}",
                )
                # Close the new socket, ignoring errors.
                try:
                    await websocket.close(1008, "Duplicate connection — existing is live")
                except Exception:
                    pass
                return False
            # Existing is a zombie — install the NEW connection FIRST so any
            # concurrent sender (push_config_to_spoke, flush_mailbox, mailbox
            # retry_loop, key-rotation push) reads the live socket from
            # active_connections instead of the one we're about to close. This
            # closes the read-then-send TOCTOU that surfaced as
            # "WebSocket is not connected. Need to call 'accept' first" errors
            # during the swap window.
            # Existing is a zombie: log, record and take over the slot.
            logger.warning(f"Spoke {spoke_id} reconnected; closing previous (zombie) connection.")
            self.record_spoke_event(
                spoke_id, "replaced_connection",
                "newer connection took over (previous was unresponsive)",
            )
            # Install the new socket and arm its liveness probe. The new
            # process no longer holds the NAC config the hub sent the old one.
            mark_nac_push_unknown(self, spoke_id)
            self.active_connections[pk] = websocket
            self.active_connection_key_ids[pk] = key_id
            self._arm_liveness_probe(spoke_id, websocket)
            # Close the old socket, ignoring errors.
            try:
                await existing.close(1008, "Replaced by newer connection")
            except Exception:
                pass
            return True
        # Slot was free: install the new socket. A new process does not hold
        # the NAC config the hub sent an earlier one.
        mark_nac_push_unknown(self, spoke_id)
        self.active_connections[pk] = websocket
        self.active_connection_key_ids[pk] = key_id
        self._arm_liveness_probe(spoke_id, websocket)
        return True

    # ══════════════════════════════════════════════════════════════════════
    # Spoke connection lifecycle  (SECURITY-CRITICAL — read before editing)
    # ══════════════════════════════════════════════════════════════════════
    #
    # ``handle_connection`` is the hub's front door: every spoke, role
    # sub-spoke and generic agent connects through it. It used to be one
    # 1,375-line method; it is now split into the phase methods below, which
    # run in exactly the order the original code did (the split was verified
    # with an old-vs-new differential fuzz — every call, log line, state
    # change and close code identical).
    #
    #   handle_connection                     the skeleton + error handling
    #   ├─ _recv_auth_frame                   1. read the spoke's first frame
    #   ├─ _authenticate_spoke                2. decide whether to trust it
    #   │   ├─ _settle_spoke_identity            rename / install binding
    #   │   ├─ _verify_spoke_secret              session-secret check
    #   │   ├─ _hold_unauthenticated_spoke       no / wrong secret
    #   │   ├─ _take_spoke_slot                  right secret
    #   │   └─ _prove_hub_identity               hub proves itself to spoke
    #   ├─ _admit_spoke                       3. register + approve + greet
    #   ├─ _flush_spoke_backlog               4. deliver queued mail
    #   ├─ _handle_spoke_frame (per frame)    5. filter, then route
    #   │   └─ _dispatch_spoke_message           _SPOKE_MESSAGE_HANDLERS table
    #   └─ _on_spoke_connection_closed / _on_spoke_connection_error /
    #      _release_spoke_slot                6. cleanup
    #
    # ORDERING RULES. Each was a real incident or pen-test finding; the git
    # commit is named so the full story is one ``git show`` away. Do not
    # reorder these steps without re-reading the commit:
    #
    #  * Install-binding check runs BEFORE _reconcile_spoke_identity
    #    (1d2f5aae). Reconcile persists the claim; checking afterwards would
    #    let one refused attacker lock the real spoke out.
    #  * A rename (same install_uuid, new spoke_id) migrates approval + keys
    #    ONLY when the caller proves the OLD id's secret (CC2, 67ca8701).
    #  * pk is re-resolved after reconcile: it may arm guid-primary (B1,
    #    e72c46f1), and all later state must land under the guid.
    #  * Wrong secret closes the socket; NO secret stays open to negotiate
    #    (zero-touch). An approved install presenting a stale secret is not
    #    counted as an attack, within a budget (6b35ad9e, 25d7590d).
    #  * A stale-key reconnect may not evict a live current-key connection
    #    (_install_active_connection, 9ae39980).
    #  * The hub proof is always sent; its additive fields (signatures,
    #    recovery_signature, enc, psk_signature) never block a connect
    #    (4a135d01).
    #  * PSK self-provisioning runs after register_module(approved=False) and
    #    before the approval check, so the approval wins.
    #  * Parent auto-approve needs a SIGNED parent vouch (H3, dbc4e8e4).
    #  * Per frame: signature verify → replay/freshness → H4 decrypt, in that
    #    order (f50d1822, 4e50918f). Unsigned frames: HEARTBEAT only.
    #  * Replies (correlation_id) are handled BEFORE the rate limiter, so an
    #    ack is never dropped (4fe0916e).
    #  * Cleanup only touches shared state if THIS socket still owns the
    #    spoke's slot — an evicted zombie must not wipe its live replacement
    #    (9ae39980).
    #  * No synchronous save_state() on the connect path (727ae321 —
    #    reconnect storms stalled the event loop).

    async def handle_connection(self, websocket):
        """Handle the full lifecycle of a single Spoke/Agent connection.

        Performs the mutual-auth challenge/response handshake, registers the
        peer (spoke or pxmx agent), rate-limits it, then dispatches inbound
        signed messages to the right router until the socket closes. Cleans up
        the registry + per-spoke event buffer on exit (clean or crash).

        See the "Spoke connection lifecycle" banner above for the phase map
        and the ordering rules. Every phase that refuses the spoke closes the
        socket itself and returns a falsy value; this method then just
        returns (the ``finally`` cleanup still runs).
        """
        # Bound before anything can fail so the except/finally handlers know
        # which spoke this socket belonged to (None until the auth frame is
        # parsed — then cleanup is skipped, nothing was registered yet).
        spoke_id = None
        try:
            # Peer IP for the threat monitor. The hub serves /ws/spoke directly
            # (no reverse proxy), so the WebSocket peer IS the real client IP —
            # safe to feed to threat_monitor without X-Forwarded-For trust.
            peer_ip = self._ws_peer_ip(websocket)

            # 1. Authentication handshake
            ok, auth_data = await self._recv_auth_frame(websocket, peer_ip)
            if not ok:
                return
            # Read spoke_id FIRST and on its own: if a later field is malformed
            # and parsing raises, the error handlers must still know the id.
            spoke_id = auth_data.get("spoke_id")
            # Parse the hello and authenticate.
            hello = _SpokeHello.from_auth_frame(auth_data)
            conn = await self._authenticate_spoke(websocket, hello, peer_ip)
            if conn is None:
                return

            # Register, auto-approve if entitled, greet (config/key push).
            if not await self._admit_spoke(conn, hello):
                return

            # 2. Flush mailbox (+ deferred cs config push)
            await self._flush_spoke_backlog(conn)

            # 3. Message loop
            async for message_json in websocket:
                await self._handle_spoke_frame(conn, message_json)

        except (websockets.ConnectionClosed, WebSocketDisconnect):
            # Clean disconnect.
            self._on_spoke_connection_closed(spoke_id, websocket)
        except Exception as e:
            # Unexpected error.
            self._on_spoke_connection_error(spoke_id, websocket, e)
        finally:
            # Always release the slot.
            self._release_spoke_slot(spoke_id, websocket)

    # ── Phase 1: the auth frame ─────────────────────────────────────────

    @staticmethod
    def _ws_peer_ip(websocket):
        """The socket's remote IP, or None. Never raises — a connect is never
        blocked on IP capture."""
        # Remote address, or None if unavailable.
        try:
            return websocket.remote_address[0] if websocket.remote_address else None
        except Exception:  # noqa: BLE001 — never block a connect on IP capture
            return None

    async def _recv_auth_frame(self, websocket, peer_ip):
        """Read the spoke's first frame and JSON-decode it.

        Returns ``(True, decoded)`` — ``decoded`` may be any JSON value; a
        non-object fails later on ``.get`` exactly as it always has — or
        ``(False, None)`` after closing the socket on undecodable input.
        """
        # Read the first frame.
        auth_json = await websocket.recv()
        # Decode it as JSON.
        try:
            return True, json.loads(auth_json)
        except (ValueError, TypeError):
            # Malformed first frame = a probe, not a real spoke. Feed the
            # threat monitor so repeated garbage from one IP trips the block.
            self._record_spoke_auth_failure(peer_ip, None, "malformed_auth_frame")
            await websocket.close(1008, "Malformed auth frame")
            return False, None

    # ── Phase 2: authentication ─────────────────────────────────────────

    async def _authenticate_spoke(self, websocket, hello, peer_ip):
        """Decide whether to trust the connecting spoke.

        Returns a ``_SpokeConn`` when the connection may proceed — either
        authenticated with its session secret, or secret-less (zero-touch,
        "pending negotiation"). Returns None after closing the socket when it
        must not: missing id, quarantined, identity mismatch, wrong secret, or
        the spoke rejected the hub's identity proof.
        """
        # Unpack the identity and secret.
        spoke_id, secret = hello.spoke_id, hello.secret

        # DEBUG-only + length-only: a 64-char session key's 4+4 prefix/suffix
        # is a 12.5% entropy reduction, and this fires on EVERY connect
        # attempt, so the log would accumulate prefix/suffix for every spoke
        # over time. Length is enough to distinguish a real key from a
        # missing/short one for debugging without leaking key material.
        logger.debug(f"Auth attempt: spoke_id={spoke_id}, "
                     f"secret={'<%d chars>' % len(secret) if secret else '***'}")
        self.record_spoke_event(spoke_id, "auth_attempt", f"secret={'yes' if secret else 'no'} module_type={hello.module_type}")

        # No spoke id: record a failure and reject.
        if not spoke_id:
            self._record_spoke_auth_failure(peer_ip, None, "missing_spoke_id")
            await websocket.close(1008, "Missing spoke_id")
            return None

        # Resolve the primary key.
        pk = self._primary_key(spoke_id)

        # DDoS quarantine: a spoke disconnected for ignoring the slow-down
        # signal and flooding is refused reconnect until its cooldown expires
        # — so it can't just reconnect and immediately resume the flood. 1013
        # = Try Again Later (the spoke's reconnect backoff honors it).
        # Reject quarantined spokes for now.
        if self._is_quarantined(spoke_id):
            self.record_spoke_event(spoke_id, "quarantine_reject",
                                    "reconnect refused — still in DDoS quarantine")
            await websocket.close(1013, "Quarantined (flooding) — retry later")
            return None

        # Settle install identity; stop if rejected.
        if not await self._settle_spoke_identity(websocket, hello, pk, peer_ip):
            return None
        # Re-resolve the primary key: _reconcile_spoke_identity may have
        # armed guid-primary (spoke_id_alias[spoke_id]=install_uuid), so pk
        # now resolves name→guid. Every state op below keys through pk so
        # the spoke's routing/approval/crypto/mailbox state lands under the
        # guid (the stable primary key) instead of the connect-id name.
        pk = self._primary_key(spoke_id)

        # Verify the secret: take the slot on success, otherwise hold the spoke as pending.
        key_id = self._verify_spoke_secret(hello, pk, peer_ip)
        if key_id:
            if not await self._take_spoke_slot(websocket, hello, pk, key_id, peer_ip):
                return None
        elif not await self._hold_unauthenticated_spoke(websocket, hello, pk, peer_ip):
            return None

        # Prove the hub's identity to the spoke.
        if not await self._prove_hub_identity(websocket, hello, pk):
            return None
        # Return the connection state.
        return _SpokeConn(websocket=websocket, spoke_id=spoke_id, pk=pk,
                          peer_ip=peer_ip, secret=secret)

    async def _settle_spoke_identity(self, websocket, hello, pk, peer_ip):
        """Adjudicate install identity (rename / clone), then record it.

        Returns False (socket closed) when a VALID secret is presented from an
        install that is not the one the key was issued to. Otherwise runs
        ``_reconcile_spoke_identity`` and returns True.

        Everything before the reconcile call is read-only on purpose — see
        the ordering rules in the lifecycle banner (1d2f5aae, CC2).
        """
        # Unpack identity fields.
        spoke_id, secret, install_uuid = hello.spoke_id, hello.secret, hello.install_uuid

        # Detect a clone-and-rename (same install UUID, new id) and migrate
        # approval/tenant binding + key material to the new id — but ONLY if
        # the caller proves it owns the OLD id's secret (CC2: a bare
        # install_uuid + a new spoke_id with NO secret used to migrate the
        # victim's approval + key material BEFORE any auth verify, then the
        # zero-touch re-key path minted the attacker a fresh session key —
        # full spoke/tenant takeover with no secret knowledge). Verify the
        # presented secret against the OLD id (the UUID's current owner)
        # first; only a proven rename is allowed to migrate. An unproven
        # rename is left as a fresh spoke (pending approval / PSK), never an
        # inheritance. get_valid_key is a pure constant-time compare — safe
        # to call on old_id as a proof check without consuming/rotating it.
        rename_proven = False
        # A valid secret under the old id proves a rename.
        if install_uuid and secret:
            _old_id = self.install_uuid_index.get(install_uuid)
            if _old_id and _old_id != spoke_id \
                    and self.key_manager.get_valid_key(self._primary_key(_old_id), secret):
                rename_proven = True
        # Key↔install binding. A valid secret proves possession of key
        # material, not that the box presenting it is the install the hub
        # issued it to. Run this BEFORE _reconcile_spoke_identity: reconcile
        # repoints install_uuid_index, overwrites the recorded uuid and can
        # re-arm the guid, so adjudicating afterwards would persist the
        # claim we are about to refuse — and the REAL spoke would then
        # mismatch on its next reconnect and be locked out by its own
        # attacker. Nothing here mutates state.
        #
        # Ordered cheapest-first so the normal reconnect pays only a string
        # compare: no baseline / identical uuid short-circuits, and the key
        # is verified only once a mismatch actually needs adjudicating.
        # get_valid_key is a pure constant-time compare — safe to call as a
        # proof check without consuming or rotating the key.
        # Reject a valid secret presented from a different, unproven install.
        prev_install_uuid = self._recorded_install_uuid(pk)
        if secret and not rename_proven and prev_install_uuid \
                and install_uuid != prev_install_uuid \
                and self.key_manager.get_valid_key(pk, secret) \
                and not self._verify_install_uuid_binding(
                    spoke_id, pk, install_uuid, prev_install_uuid, peer_ip):
            self.record_spoke_event(
                spoke_id, "auth_rejected",
                "valid secret presented from an install_uuid that does not "
                "match the install on record — connection refused")
            await websocket.close(
                1008, "Identity mismatch — re-approval required")
            return False
        # Record the identity, migrating on a proven rename. The claimed parent
        # only names a role sub-spoke ("{host}-{role}"); it grants nothing.
        self._reconcile_spoke_identity(spoke_id, install_uuid, hello.hostname,
                                       parent_spoke_id=hello.parent_spoke_id or None,
                                       migrate_if=rename_proven)
        return True

    def _verify_spoke_secret(self, hello, pk, peer_ip):
        """Check the presented session secret.

        Returns the matching key id when it verifies (the spoke is
        authenticated), else None — for both a wrong secret and no secret at
        all; the caller tells those apart via ``hello.secret``.
        """
        # No secret: zero-touch pending negotiation.
        spoke_id, secret = hello.spoke_id, hello.secret
        if not secret:
            logger.info(f"Spoke {spoke_id} connected without secret. Entering pending-negotiation state.")
            self.record_spoke_event(spoke_id, "pending_negotiation", "no secret — zero-touch")
            return None

        # Check the secret; reject if invalid.
        key_id = self.key_manager.get_valid_key(pk, secret)
        if not key_id:
            logger.warning(f"Authentication failed for spoke {spoke_id}: Invalid secret.")
            self.record_spoke_event(spoke_id, "auth_failed", "invalid secret — spoke will retry / fall back to zero-touch")
            return None

        # Mark the spoke authenticated.
        self.spoke_authenticated[pk] = True
        # It adopted its key — clear any prior "never authenticated"
        # diagnosis so a future regression re-triggers a fresh ERROR.
        self._unauth_warned_spokes.discard(pk)
        # Established-good IP: shield it from a false-positive
        # threat block if it later glitches during a key rotation.
        # Tell the threat monitor this IP authenticated.
        if peer_ip:
            tm = getattr(self, "threat_monitor", None)
            if tm:
                try:
                    tm.record_success(peer_ip)
                except Exception:  # noqa: BLE001
                    pass
        # Log and record success, returning the key id.
        logger.info(f"Spoke {spoke_id} authenticated successfully with secret.")
        self.record_spoke_event(spoke_id, "auth_ok", "secret verified")
        return key_id

    async def _hold_unauthenticated_spoke(self, websocket, hello, pk, peer_ip):
        """Handle a spoke whose secret did not verify (or that sent none).

        No secret → keep the socket open (returns True) so the hub can
        negotiate one (zero-touch / pending approval). Wrong secret → close
        it (returns False), counting it as an attack signal unless the peer
        proves it is an already-approved install.
        """
        # Unpack identity fields.
        spoke_id, secret = hello.spoke_id, hello.secret
        # Register as known if not already
        if pk not in self.known_modules:
            self.state.register_module(pk, approved=False)
            self.known_modules = self.state.system_state["known_modules"]

        # Update telemetry
        self.spoke_telemetry[pk] = {
            "last_attempt": time.time(),
            "status": "PENDING_SECRET" if not secret else "AUTH_FAILED",
            "error": None if not secret else "Invalid secret"
        }

        # If they provided a secret and it was wrong, we close.
        # If they provided no secret, we KEEP the connection open to negotiate one.
        # No secret: keep the connection open as pending.
        if not secret:
            return True

        # Invalid session secret = a credential-guessing attempt —
        # UNLESS the peer proves it is an already-approved install
        # (matching 128-bit install_uuid). A generic agent fans out
        # several role sub-spokes from ONE IP; after a reboot or a key
        # rotation that outlived the 3600s success-grace, their
        # stale-but-legit secrets would otherwise rack up spoke_auth
        # failures from that single IP and NSG-block the whole agent.
        # An attacker cannot forge a valid install_uuid that maps to an
        # approved identity, so this exempts the reboot/rotation glitch
        # without weakening detection of a real guessing source (which
        # has no such identity proof and still trips the block).
        # A stale secret from a known, approved install is treated as a glitch.
        if (self._is_approved_install_reconnect(spoke_id, hello.install_uuid)
                and self._within_reconnect_exemption_budget(peer_ip)):
            self.record_spoke_event(
                spoke_id, "auth_glitch_known_install",
                "invalid secret from an approved install (reboot/rotation) "
                "— not counted as an attack; will re-negotiate")
            logger.info(
                "Spoke %s presented a stale secret but proved an approved "
                "install (uuid match) — treating as a rotation/reboot glitch, "
                "not a threat signal.", spoke_id)
        else:
            # Established-good IPs are also success-grace exempt (above),
            # so a probing source with neither identity proof nor grace
            # — or a proven identity that BLEW the reconnect budget (a
            # sustained stale-secret stream, i.e. not a bounded reboot) —
            # trips the block at threshold.
            self._record_spoke_auth_failure(peer_ip, spoke_id, "invalid_secret")
        # Close the connection.
        await websocket.close(1008, "Authentication failed")
        return False

    async def _take_spoke_slot(self, websocket, hello, pk, key_id, peer_ip):
        """Make this authenticated socket the spoke's active connection.

        Returns False when ``_install_active_connection`` refuses (a stale
        history-key reconnect must not evict a live current-key connection —
        it has already closed this socket).
        """
        # Log success.
        spoke_id = hello.spoke_id
        logger.info(f"Spoke {spoke_id} authenticated successfully.")
        # Evict any prior connection for this spoke_id (e.g. a zombie
        # left over from a prior outage / port-move crash-loop). A stale
        # (history-key) reconnect that would evict a live current-key
        # connection is rejected instead — see _install_active_connection.
        # Install the socket; stop if rejected.
        if not await self._install_active_connection(spoke_id, websocket, key_id):
            return False
        # Record the connection.
        self.record_spoke_event(spoke_id, "connected", "authenticated with secret")
        # Record the observed IP only for an approved current-key connection.
        # A watched conflict retains its earlier snapshot for safer attribution.
        # Remember this IP when the spoke used its current key and is approved.
        try:
            _cur = self.key_manager.keys.get(pk)
            if (peer_ip and _cur and key_id == _cur.key_id
                    and self.approved_modules.get(pk, False)):
                self._note_known_ip(pk, peer_ip)
        except Exception:  # noqa: BLE001
            pass
        # A history-key reconnect (missed a rotation push while offline)
        # is re-synced by _maybe_redeliver_session_key on the first
        # history-signed frame in the message loop (_verify_signed_frame) —
        # no connect-time push needed here.
        # Slot taken.
        return True

    async def _prove_hub_identity(self, websocket, hello, pk):
        """Send the hub's signed identity proof and read the spoke's verdict.

        Mutual authentication: the spoke verifies the hub before trusting it.
        Returns True to continue — the spoke replied HUB_OK, or it is
        secret-less and simply didn't answer within 2 s. Returns False after
        the socket is closed: the spoke rejected the hub, timed out while
        holding a secret, closed on us, or anything here raised.
        """
        # Unpack identity fields.
        spoke_id, secret = hello.spoke_id, hello.secret
        # Send a signed challenge proof.
        try:
            challenge = secrets.token_urlsafe(32)
            proof = await self._build_hub_proof(hello, challenge)
            await websocket.send(json.dumps(proof))

            # If the spoke has a secret, it will respond. If not, it might just ignore or respond HUB_OK.
            # Wait briefly for the spoke's verdict.
            try:
                hub_response_json = await asyncio.wait_for(websocket.recv(), timeout=2.0)
                hub_response = json.loads(hub_response_json)

                # Spoke rejected the hub: record and close.
                if hub_response.get("status") != "HUB_OK":
                    logger.warning(f"Mutual auth failed: Spoke {spoke_id} rejected Hub identity.")
                    self.record_spoke_event(spoke_id, "mutual_auth_failed", "spoke rejected hub identity — likely stale HUB_SECRET after hub restart")
                    await websocket.close(1008, "Hub identity rejected")
                    return False
                # Accepted: log, record and re-provision the hub secret if behind.
                logger.info(f"Mutual authentication complete for {spoke_id}.")
                self.record_spoke_event(spoke_id, "mutual_auth_complete", "")
                await self._reprovision_if_behind_on_hub_secret(spoke_id, hub_response)
            except asyncio.TimeoutError:
                # No reply is expected from secret-less spokes; otherwise it is a failure.
                if not secret:
                    logger.info(f"No response for Hub proof from {spoke_id} (expected for secret-less connection).")
                    self.record_spoke_event(spoke_id, "mutual_auth_skipped", "no secret — HUB_OK not required (zero-touch)")
                else:
                    logger.error(f"Mutual authentication timed out for {spoke_id}")
                    self.record_spoke_event(spoke_id, "mutual_auth_timeout", "spoke did not respond to hub proof within 2s")
                    await websocket.close(1008, "Mutual authentication timed out")
                    return False
            except websockets.ConnectionClosed as e:
                # The spoke closes the socket (instead of replying HUB_OK)
                # when it refuses this Hub's identity proof — see
                # control_plane.py's "Hub identity unverified (TLS verify
                # off)" refuse branch: every known hub_secret (plus the
                # signatures/psk_signature fallbacks) failed to verify,
                # and TLS isn't authenticating the hub either, so the
                # spoke keeps its stale secret(s) and drops the connection
                # rather than risk trusting a possible MITM hub. Before
                # this, the Hub recorded NOTHING for this case — the
                # operator only ever saw the spoke as "offline" with no
                # cause, even though the Hub is the side watching the
                # close frame go by. Surface it through record_spoke_event
                # + spoke_telemetry so it flows into /setup/diagnostics
                # (last_status/last_error/flapping) instead of vanishing.
                # The decision + recording is factored into
                # _record_hub_identity_rejection (rather than kept inline)
                # so it's unit-testable without driving a full fake-
                # websocket handshake through this method.
                # Read the close code and reason; record identity rejections.
                close_code = e.rcvd.code if getattr(e, "rcvd", None) else None
                close_reason = ((e.rcvd.reason if getattr(e, "rcvd", None) else "") or "")
                identity_rejected = self._record_hub_identity_rejection(
                    spoke_id, pk, close_code, close_reason)
                if not identity_rejected:
                    # Not an identity-rejection close — preserve the prior
                    # fallback behavior (this used to fall through to the
                    # generic "Mutual authentication error" handler below).
                    logger.error(f"Mutual authentication error for {spoke_id}: {e}")
                    try:
                        await websocket.close(1008, "Mutual authentication failed")
                    except Exception:
                        pass
                return False
        except Exception as e:
            # Any other error fails mutual auth.
            logger.error(f"Mutual authentication error for {spoke_id}: {e}")
            await websocket.close(1008, "Mutual authentication failed")
            return False
        # Mutual auth succeeded or was skipped.
        return True

    async def _build_hub_proof(self, hello, challenge):
        """The HUB_VERIFIED frame: ``challenge`` signed with the hub secret.

        Only ``signature`` is required. Every other field is an ADDITIVE
        fallback for a spoke whose stored hub secret has drifted, and none of
        them may ever block a connect (each failure just omits its field).
        The spoke verifies over ``challenge`` only — it never re-serializes
        this dict — so adding fields is signature-safe and legacy spokes
        ignore the ones they don't know.
        """
        # Sign the challenge with the current hub secret.
        spoke_id = hello.spoke_id
        signature = self.key_manager.sign_hub_challenge(challenge.encode())

        # The base proof.
        proof = {
            "status": "HUB_VERIFIED",
            "challenge": challenge,
            "signature": signature
        }
        # Rotation-window proof: the KeyManager retains the last 3 hub
        # root secrets specifically "so spokes can verify the Hub's
        # identity even if they have not yet received the latest
        # rotation update or if they were restored from a backup"
        # (key_manager.rotate_hub_secret docstring) — but that window
        # was dead unless the spoke happened to hold hub_secrets[0].
        # Ship a signature for every retained secret so a spoke
        # holding an older-but-still-retained secret can verify via
        # ``signatures`` instead of only the single newest-secret
        # ``signature`` above. Additive field — the spoke verifies
        # over ``challenge`` only (see the ``enc`` comment below), so
        # a legacy spoke that only reads ``signature`` is unaffected.
        # Add signatures from every retained hub secret.
        try:
            proof["signatures"] = self.key_manager.sign_hub_challenge_all(
                challenge.encode())
        except Exception:  # noqa: BLE001 — never block the legacy proof on this
            logger.debug("sign_hub_challenge_all failed; proceeding with single signature only", exc_info=True)
        # Rotation-INDEPENDENT proof. ``signatures`` above only rescues a
        # spoke still inside the 3-deep root window; one that missed more
        # rotations than that has nothing left to check and hard-refuses
        # us forever when LM_HUB_TLS_VERIFY=0 (the cs-svr-0* lockout —
        # 77k log lines, only a reinstall cleared it). The per-spoke
        # recovery PSK is derived from a root that never rotates, so a
        # spoke that persisted it on ANY prior good connect can still
        # verify us regardless of how far behind it has drifted. Signed
        # per spoke_id and one-way, so a stranger claiming some other
        # spoke's id learns nothing it can replay. Additive — verified
        # over ``challenge`` only, so legacy spokes ignore it.
        # Add the per-spoke recovery signature.
        try:
            if spoke_id:
                proof["recovery_signature"] = self.key_manager.sign_hub_challenge_recovery(
                    challenge.encode(), spoke_id)
        except Exception:  # noqa: BLE001 — never block connect on the escape hatch
            logger.debug("sign_hub_challenge_recovery failed; proceeding without it", exc_info=True)
        # H4: advertise app-layer-encryption capability to the spoke. The
        # spoke verifies the signature over ``challenge`` ONLY (it never
        # re-serializes or re-signs this proof dict), so adding an
        # additive ``enc`` field is signature-safe. A new spoke reads it
        # and encrypts its outbound secret frames to the hub; a legacy
        # spoke ignores the unknown field (fail-safe → plaintext).
        if encryption_enabled():
            proof["enc"] = ENC_MARKER
        # PSK-bound hub proof (stale-hub-secret recovery): when the spoke
        # presented a VALID onboarding PSK, ALSO sign the challenge with
        # that PSK. The PSK is a deploy-time shared secret a MITM hub does
        # NOT hold, so it is an INDEPENDENT hub authenticator. This lets a
        # spoke whose stored hub_secret has gone stale (hub root-key
        # rotation / restore-from-different-install / a rotation it was
        # offline for) re-verify the hub and recover to zero-touch even
        # with LM_HUB_TLS_VERIFY=0 — instead of hard-refusing forever
        # ("Hub identity unverified (TLS verify off)") and never getting
        # the fresh hub_secret + mTLS cert that push_config_to_spoke /
        # _provision_spoke_mtls_cert deliver on the approved connect.
        # Validated against the tenant's stored PSKs first so the hub
        # never signs with attacker-supplied material.
        if hello.onboarding_psk and hello.tenant_id_hint:
            # Add the PSK-bound signature when the presented PSK is valid.
            try:
                if await self._psk_is_valid(hello.tenant_id_hint, hello.onboarding_psk):
                    proof["psk_signature"] = hmac.new(
                        hello.onboarding_psk.encode(), challenge.encode(),
                        hashlib.sha256).hexdigest()
            except Exception:  # noqa: BLE001 — never block connect on this
                logger.debug("PSK-bound hub proof skipped (psk check failed)",
                             exc_info=True)
        # Return the proof.
        return proof

    async def _reprovision_if_behind_on_hub_secret(self, spoke_id, hub_response):
        """Push the current hub secret to a spoke that verified us with an
        older one. Best-effort; never breaks the handshake.

        The spoke told us (additive/optional ``hub_secret_index``) which
        entry of our ``signatures`` rotation-window list it matched. Index 0
        = our current root secret — nothing to do. Index > 0 = it's still
        holding an OLDER retained secret (missed one or more root rotations);
        proactively push it the current one now instead of leaving it to keep
        drifting — a spoke that never reconnects during a rotation's brief
        propagation window would otherwise accumulate rotations behind until
        it eventually falls OUT of the 3-entry window and hits the
        unverified-hub refusal this whole feature exists to prevent. A legacy
        spoke omits the field entirely and this is a no-op.
        """
        # A match on an older hub secret (index above 0) means the spoke is behind.
        try:
            matched_index = hub_response.get("hub_secret_index")
            if isinstance(matched_index, int) and matched_index > 0:
                await self._maybe_reprovision_hub_secret(spoke_id)
        except Exception:  # noqa: BLE001 — best-effort, never break the handshake
            # Failures are only logged.
            logger.debug("hub_secret reprovision check failed for %s", spoke_id, exc_info=True)

    # ── Phase 3: admission ──────────────────────────────────────────────

    async def _admit_spoke(self, conn, hello):
        """Register the connection, auto-approve it if entitled, greet it.

        Runs for both authenticated and secret-less (pending) spokes. Returns
        False only when the approved-spoke mTLS gate refuses the connection
        (the socket is already closed).
        """
        # Unpack the connection.
        spoke_id, pk, websocket = conn.spoke_id, conn.pk, conn.websocket

        # Ensure connection is tracked even if not fully auth'd (for negotiation).
        # See _install_pending_connection: a prior PENDING connection is
        # evicted (so a newer connection wins the slot), but a prior
        # AUTHENTICATED connection is NOT clobbered (stale-process guard).
        await self._install_pending_connection(spoke_id, websocket)

        # Update telemetry — capture remote IP so the UI can auto-fill service URLs
        self.spoke_telemetry[pk] = {
            "last_attempt": time.time(),
            "status": "CONNECTED",
            "error": None,
            "remote_ip": conn.peer_ip,
        }

        # Track this module as known for approval lists
        if pk not in self.known_modules:
            self.state.register_module(pk, approved=False)
            self.known_modules = self.state.system_state["known_modules"]

        # Initialize the per-spoke rate limiter from config (applied on each
        # (re)connect, so a knob change propagates as spokes reconnect). The
        # default (burst=400 / 200 msg/s, from _rate_limit_params) is a FLOOD
        # guard sized well ABOVE a RELAY spoke's legit peak — it fans many
        # hosted agents and re-flushes its queue on reconnect — so normal
        # traffic is never dropped. Raise global_config["rate_limit"] as the
        # fleet/scale grows. Aggregate overload is the fleet layer's job, not
        # this bucket. See docs/backpressure-throttling.md §4.
        _rl_cap, _rl_rate = self._rate_limit_params()
        self.rate_limiters[pk] = TokenBucket(capacity=_rl_cap, fill_rate=_rl_rate)
        # Record the module type when given.
        if hello.module_type:
            self._record_spoke_module_type(spoke_id, pk, hello.module_type)

        # PSK self-provisioning: a spoke that presented the tenant's
        # predefined onboarding PSK (+ a tenant_id_hint) auto-approves and
        # auto-binds to that tenant without admin action (mirrors the legacy
        # cs/webui-local /api/spokes/register PSK flow). This runs AFTER the
        # register_module(approved=False) calls above so the approval wins,
        # and BEFORE the approval check so the approved branch handles
        # session-key/config push. A wrong/missing PSK is not fatal — the
        # spoke simply falls through to pending admin approval as today.
        if hello.onboarding_psk and hello.tenant_id_hint:
            await self._psk_auto_approve(conn, hello)

        # Record advertised capabilities and link role sub-spokes to their parent.
        self._record_spoke_capabilities(pk, hello, self._owns_spoke_slot(spoke_id, websocket))
        if hello.parent_spoke_id:
            await self._link_role_subspoke(conn, hello.parent_spoke_id)

        # Check if the module is already approved
        if not self.approved_modules.get(pk, False):
            # We don't return; the message loop runs but drops everything
            # except heartbeats until an admin approves the spoke.
            await self._send_approval_required(conn)
            return True
        # Approved: greet the spoke.
        return await self._greet_approved_spoke(conn, hello)

    def _record_spoke_module_type(self, spoke_id, pk, module_type):
        """Remember the spoke's module type, in memory and in metadata.

        Persist the type into module_metadata so the Spoke Management list can
        show a cs/simulation spoke's type even while it is offline (the
        in-memory spoke_module_types dict is popped on disconnect). Free-form
        merge — no migration needed.

        DEFER the disk write: update_module_metadata already marks the state
        dirty, and the (offloaded) 60s persistence flush writes it. A
        synchronous save_state() HERE did a full-state encrypt+write on the
        event loop on EVERY connect — under a 600-spoke reconnect storm that
        repeatedly stalled the loop for seconds (py-spy: save_state →
        _write_encrypted inside handle_connection), delaying heartbeats enough
        to flip modules offline. Durability to the next flush is fine: a
        reconnecting spoke re-registers its type anyway. Only log/event on a
        genuinely NEW type so a reconnect storm doesn't spam either.
        """
        # Store the type and update metadata, logging only on change.
        self.spoke_module_types[pk] = module_type
        _prev_type = self.state.system_state.get("module_metadata", {}).get(
            pk, {}).get("module_type")
        self.state.update_module_metadata(pk, {"module_type": module_type})
        if _prev_type != module_type:
            logger.info(f"Spoke {spoke_id} registered as module type: {module_type}")
            self.record_spoke_event(spoke_id, "registered", f"module_type={module_type}")

    async def _psk_auto_approve(self, conn, hello):
        """Approve + tenant-bind a spoke that presented a valid onboarding PSK.

        A wrong PSK is not fatal (the spoke stays pending admin approval) but
        IS fed to the threat monitor: a legit PSK spoke has the right PSK and
        a legit zero-touch spoke sends none, so a wrong one is an unambiguous
        guessing signal and repeats from one IP trip the NSG block.
        """
        # Try self-provisioning; on success refresh the known-module list.
        spoke_id, tenant_id_hint = conn.spoke_id, hello.tenant_id_hint
        if await self._try_psk_self_provision(spoke_id, tenant_id_hint, hello.onboarding_psk):
            self.known_modules = self.state.system_state["known_modules"]
            return
        # Invalid PSK: log, record and count an auth failure.
        logger.warning(
            f"PSK self-provision failed for {spoke_id} "
            f"(tenant_hint={tenant_id_hint}): invalid/missing PSK — pending admin approval.")
        self.record_spoke_event(spoke_id, "psk_self_provision_failed",
                                f"tenant_hint={tenant_id_hint}")
        self._record_spoke_auth_failure(conn.peer_ip, spoke_id, "invalid_onboarding_psk")

    def _record_spoke_capabilities(self, pk, hello, owns_slot):
        """Record what the spoke advertised in its auth frame.

        Recorded on every connect, authenticated or not (zero-touch too), and
        cleared when a capability is no longer advertised:

        * netbox_server / ldap_server / zabbix_server — the agent runs that deploy role, so
          the hub can route that service's cert to it.
        * H4 encryption — a non-capable or kill-switched spoke records False
          and its outbound frames stay plaintext.
        * mTLS CSR — the spoke can generate its own key + CSR.
        * synthetic — a Test Data Feed / load-test spoke, which OS Updates,
          Remote Console and the mTLS cert pushes leave out. Recorded only
          when ``owns_slot`` (this socket holds the spoke's active slot): a
          ghost connection that reuses a live spoke's id must not be able to
          hide that spoke from patching, or un-mark a live synthetic one.
        """
        # Track netbox-server, ldap-server and zabbix-server capabilities.
        if hello.netbox_server:
            self.netbox_server_agents.add(pk)
        else:
            self.netbox_server_agents.discard(pk)
        if hello.ldap_server:
            self.ldap_server_agents.add(pk)
        else:
            self.ldap_server_agents.discard(pk)
        if hello.zabbix_server:
            if pk not in self.zabbix_server_agents:
                logger.info("[cert] %s advertises zabbix-server (Monitoring web UI) "
                            "cert-target capability", pk)
            self.zabbix_server_agents.add(pk)
        else:
            self.zabbix_server_agents.discard(pk)
        # Record encryption and CSR capabilities.
        self.spoke_enc_capable[pk] = hello.enc_capable
        self.spoke_mtls_csr_capable[pk] = hello.mtls_csr_capable
        # Record the synthetic marker, only for the slot owner.
        if owns_slot:
            if hello.synthetic:
                self.synthetic_spokes.add(pk)
            else:
                self.synthetic_spokes.discard(pk)

    async def _link_role_subspoke(self, conn, parent_spoke_id):
        """Record a role sub-spoke's parent agent; auto-approve on a vouch.

        Multi-role generic agent: a role sub-spoke (spoke_id
        ``{base}-{role}``) claims its base agent as parent. The claim is
        recorded either way, so a later base-agent approval can sweep up
        waiting sub-spokes (_auto_approve_pending_subspokes covers the
        sub-before-parent connect order).

        If the sub-spoke is not yet approved, the parent must SIGN a vouch
        that it spawned this sub-spoke (H3) — the child's unsigned claim is
        never trusted on its own. A verified vouch auto-approves + binds it to
        the parent's tenant via the same approve_and_bind_spoke state machine
        as admin/PSK approval. Any failure (parent not connected /
        unauthenticated / timeout / denied / echo mismatch / not an agent /
        prefix mismatch) falls through to pending admin approval; the
        connection is NOT closed.
        """
        # Remember the parent.
        spoke_id, pk = conn.spoke_id, conn.pk
        self.spoke_parent_map[pk] = parent_spoke_id
        # B4: persist the parent linkage + role name into the sub-spoke's
        # metadata so the WebUI can match a role sub-spoke to its parent
        # agent AFTER B1 re-keyed known_modules raw→guid (the pre-B1
        # ``{base}-{role}`` string-prefix match broke once both the base
        # and the sub-spoke became independent guid keys). Stamped raw
        # (the parent name the sub-spoke claimed) + resolved to the
        # parent's current primary key at emit time (``_primary_key``),
        # which matches whatever the parent's own pending_spokes row emits
        # as ``spoke_id`` (guid once armed, raw until then). Persisted →
        # the linkage survives the sub-spoke going offline (the in-memory
        # ``spoke_parent_map`` does not).
        # Persist the parent and role names.
        if spoke_id.startswith(parent_spoke_id + "-"):
            self.state.update_module_metadata(pk, {
                "parent_name": parent_spoke_id,
                "role_name": spoke_id[len(parent_spoke_id) + 1:],
            })
        # Already approved: nothing more to do.
        if self.approved_modules.get(pk, False):
            return
        # Ask the parent to vouch; approve and bind to its tenant on success.
        vouched, reason = await self._parent_vouches(spoke_id, parent_spoke_id)
        if vouched:
            tenant = self.state.get_spoke_tenant(self._primary_key(parent_spoke_id)) or ""
            logger.info(f"Parent auto-approve: {spoke_id} via parent "
                        f"{parent_spoke_id} (tenant={tenant or 'unassigned'}).")
            try:
                await self.approve_and_bind_spoke(spoke_id, tenant)
            except ValueError as exc:
                logger.warning("Parent auto-approve blocked for %s: %s", spoke_id, exc)
                self.record_spoke_event(spoke_id, "parent_vouch_failed", str(exc))
                return
            self.known_modules = self.state.system_state["known_modules"]
            self.record_spoke_event(spoke_id, "parent_auto_approve",
                                    f"parent={parent_spoke_id}")
        else:
            # Record the failed vouch.
            self.record_spoke_event(spoke_id, "parent_vouch_failed",
                                    f"parent={parent_spoke_id} reason={reason}")

    async def _send_approval_required(self, conn):
        """Tell a not-yet-approved spoke to wait for admin approval."""
        # Log, record and build the APPROVAL_REQUIRED frame.
        spoke_id, pk = conn.spoke_id, conn.pk
        logger.info(f"Module {spoke_id} is pending approval.")
        self.record_spoke_event(spoke_id, "pending_approval", "awaiting admin approval")
        approval_msg = {
            "header": {"message_id": str(uuid.uuid4()), "timestamp": time.time(),
                       "sender_id": "hub", "destination_id": spoke_id},
            "payload": {"type": "APPROVAL_REQUIRED", "data": {}}
        }
        # Only sign if we have a key
        try:
            approval_msg["signature"] = self.key_manager.sign_message(pk, {
                "header": approval_msg["header"],
                "payload": approval_msg["payload"]
            })
        except Exception:
            approval_msg["signature"] = None

        # Send it.
        await conn.websocket.send(json.dumps(approval_msg))

    async def _greet_approved_spoke(self, conn, hello):
        """Bring an approved spoke up: session key, mTLS gate, config push.

        Returns False only when the mTLS gate rejects it (socket closed).
        A cert-less spoke may instead be held in mTLS enrollment-only mode
        (``conn.mtls_enroll_only``): no config push and no mailbox flush,
        only the CSR exchange, until it reconnects presenting its cert.
        """
        # Secret-less spoke: push it a session key first.
        spoke_id, pk = conn.spoke_id, conn.pk
        if not conn.secret:
            await self._push_zero_touch_session_key(spoke_id, pk)
        # mTLS enforcement (hub_mtls_enforcement.py): bind the presented
        # hub-CA cert to this spoke, refuse revoked / foreign certs and
        # bound spokes that show up cert-less, and hold a cert-less spoke
        # in enrollment-only mode until it presents its issued cert.
        # Run the mTLS connect gate; errors fall back to "ok".
        try:
            _mtls_gate, _mtls_why = self._mtls_connect_gate(
                spoke_id, pk, conn.websocket, hello.module_type or "")
        except Exception as e:  # noqa: BLE001 - never block connect on a gate bug
            logger.warning(f"[mtls] connect gate for {spoke_id} errored: {e}")
            _mtls_gate, _mtls_why = "ok", "gate-error"
        # Reject when the gate says so.
        if _mtls_gate == "reject":
            await self._mtls_reject(spoke_id, pk, conn.websocket, _mtls_why)
            return False
        # Note spokes that never completed mTLS enrollment.
        if _mtls_why == "enroll-exhausted":
            logger.warning(f"[mtls] {spoke_id} never presented its hub-CA cert "
                           f"after repeated enrollment — allowing degraded "
                           f"cert-less operation (set mtls_require_cert to forbid)")
            self.record_spoke_event(spoke_id, "mtls_enroll_exhausted", "")
        # Enrollment-only mode: start enrollment and stop here.
        if _mtls_gate == "enroll":
            conn.mtls_enroll_only = True
            await self._mtls_begin_enrollment(spoke_id, pk, conn.websocket)
            return True
        # Otherwise push the connect-time config.
        await self._push_connect_config(spoke_id, hello.module_type)
        return True

    async def _push_zero_touch_session_key(self, spoke_id, pk):
        """Mint and push a session key to an approved spoke that connected
        without one (zero-touch reconnect).

        Provision PLAINTEXT: signing_secret=None → no AEAD wrap → accepted in
        the spoke's bootstrap decode (which ignores signatures when
        self.secret is unset). Never sign with a retained prev_secret here —
        the hub persists keys[pk] so current_session_secret(pk) can be a
        secret a prior-session sub-spoke armed but never persisted
        (RoleConnection no-op), and encrypting the push with it traps the
        sub-spoke in _decode_frame's defer-buffer forever (the never-adopted
        outage). Fire-and-forget (NOT request_response): the ack is
        unreachable in the connect path (the message loop hasn't started) →
        a 5s timeout every connect that stalls push_config and flaps the WS.
        The spoke-side deferral closes the back-to-back encrypted
        UPDATE_CONFIG race.
        """
        # Mint the first secret and push it unsigned.
        session_secret = self.key_manager.generate_first_secret(pk)
        key_msg = Message(
            header=MessageHeader(
                message_id=str(uuid.uuid4()), timestamp=time.time(),
                sender_id="hub", destination_id=spoke_id),
            payload=MessagePayload(
                type="SPOKE_UPDATE_SESSION_KEY",
                data={"secret": session_secret}))
        await self.send_to_spoke(key_msg, signing_secret=None)

    async def _push_connect_config(self, spoke_id, module_type):
        """Everything an approved, admitted spoke gets on connect."""
        # Arm the cs reconnect push; _flush_spoke_backlog fires it after the
        # mailbox so it lands AFTER any queued (older) CS_CONFIG_UPDATE.
        self._cs_connect_defer[spoke_id] = [time.time(), False]
        # Push the module config.
        await self.push_config_to_spoke(spoke_id)

        # Role self-heal (hub half): if this is a base agent, re-push
        # LOAD_ROLE for any role the hub durably assigned to it whose
        # sub-spoke isn't currently connected (the agent may have booted
        # roles=none after losing its .env LOADED_ROLES). Fire-and-forget
        # so it never blocks the connect path; it waits for the agent to
        # authenticate before pushing.
        if module_type == "agent":
            asyncio.create_task(self._readopt_agent_roles(spoke_id))

        # A reconnect usually follows an update, so refresh the cached version;
        # otherwise the spoke shows out of date and gets re-pushed updates.
        asyncio.create_task(self._refresh_spoke_version(spoke_id))

        # Fleet mTLS: deliver a Hub-Local-CA clientAuth client cert so the
        # spoke can present a VERIFIED mTLS identity (public CAs no longer
        # issue clientAuth). Idempotent — skips when a current cert exists.
        # Gated by the mtls_ca_auto_provision toggle (default ON); a revoked
        # spoke (mtls_revoked set) is skipped until manually re-issued.
        # Run as a task: a CSR-capable spoke answers SPOKE_MTLS_CSR over
        # request_response, which needs the message loop running.
        # Provision an mTLS client cert in the background when enabled and not revoked.
        try:
            _gc = self.state.system_state.get("global_config", {}) or {}
            _revoked = self.state.system_state.get("mtls_revoked", {}) or {}
            if (_gc.get("mtls_ca_auto_provision", True)
                    and self._primary_key(spoke_id) not in _revoked):
                asyncio.create_task(self._provision_spoke_mtls_cert_safe(spoke_id))
        except Exception as e:  # noqa: BLE001 - never block connect on this
            logger.warning(f"[mtls] provision client cert for {spoke_id} failed: {e}")

        # Request version AFTER the session key is established so the spoke
        # can sign its response and the hub can verify it.
        try:
            version_msg = Message(
                header=MessageHeader(
                    message_id=str(uuid.uuid4()),
                    timestamp=time.time(),
                    sender_id="hub",
                    destination_id=spoke_id
                ),
                payload=MessagePayload(type="get_version", data={})
            )
            await self.send_to_spoke(version_msg)
        except Exception as e:
            logger.error(f"Failed to request version from {spoke_id}: {e}")

    # ── Phase 4: backlog ────────────────────────────────────────────────

    async def _flush_spoke_backlog(self, conn):
        """Deliver mail queued while the spoke was offline, then the deferred
        cs reconnect config push. Both are skipped in mTLS enrollment-only
        mode.

        The mailbox is keyed by pk (guid once armed): _arm_guid_primary in
        _reconcile_spoke_identity re-keyed the offline queue name→guid, so
        flush must read the guid-keyed queue or a reconnecting spoke's
        pending messages would be stranded under the stale name.
        """
        # Normal connections get their queued mail.
        spoke_id = conn.spoke_id
        if not conn.mtls_enroll_only:
            # A fresh connection is a fresh spoke process, so any self-update
            # it was draining for is over. Without this, spokes that never send
            # "draining: false" telemetry (everything except cs) had every
            # request short-circuited as a timeout for the full DRAIN_WINDOW_S
            # (3 min) after each hub restart's SPOKE_UPDATE fan-out.
            self.clear_draining(conn.pk)
            # Deliver queued mail; queued updates mean the spoke will restart soon.
            updates_sent = await self.mailbox.flush_mailbox(conn.pk, self.send_to_spoke)
            if updates_sent:
                self.mark_draining(conn.pk)

        # cs reconnect config push, deferred from push_config_to_spoke so it
        # lands AFTER any queued (older) CS_CONFIG_UPDATE and runs as a task
        # while the message loop receives its reply. Always popped, so a
        # stale defer entry never outlives this connect.
        _cs_defer = self._cs_connect_defer.pop(spoke_id, None) if spoke_id else None
        if _cs_defer and _cs_defer[1] and not conn.mtls_enroll_only:
            self._spawn_cs_push(self.push_cs_full_config(spoke_id, reason="reconnect"))

    # ── Phase 5: the message loop (one call per inbound frame) ─────────

    async def _handle_spoke_frame(self, conn, message_json):
        """Filter one inbound frame, then route it.

        The filters run in a fixed order and each may drop the frame
        (return early). Before the type is known: protect-mode size shed →
        parse → signature verify / replay / H4 decrypt (signed) or
        HEARTBEAT-only (unsigned). Once the type is known: heartbeat →
        unapproved drop → mTLS enroll-only drop → replies → load-test probe
        → rate limit → dispatch.

        A non-object frame/payload raises AttributeError out of here, which
        ends the connection via handle_connection's ``except Exception`` —
        the long-standing behavior, preserved deliberately.
        """
        # Unpack the connection.
        spoke_id, pk = conn.spoke_id, conn.pk
        # TRUE offered-rate tally (before ANY shed) so the protect
        # source-shed can find the loudest talkers to disconnect. One
        # dict op per frame — cheap. Counts frames we then drop, unlike
        # spoke_msg_count (which is post-shed). (spoke_id is always set here:
        # _authenticate_spoke refuses a connection without one.)
        self._spoke_recv[pk] = self._spoke_recv.get(pk, 0) + 1
        # Drop oversized frames early in protect mode.
        if self._protect_shed_oversized(pk, message_json):
            return

        # Wire form is <sig>.<body>: split, verify the RECEIVED body bytes
        # DIRECTLY (no re-serialization — the per-frame json.dumps that
        # dominated ingest CPU is gone), and parse the body ONCE. sig == ""
        # means unsigned (a bootstrap heartbeat before the spoke has a key).
        sig, body_str = split_frame(message_json)
        # Parse the body; drop unparsable frames.
        try:
            msg_data = json.loads(body_str)
        except Exception:
            logger.debug("Unparseable frame from %s — dropping", spoke_id)
            return

        # H4: the AEAD-decrypt secret for an inbound secret-bearing frame.
        # Resolved (and the payload decrypted) only on signed frames after
        # HMAC verify + freshness pass; None for unsigned heartbeats (never
        # encrypted). Threaded into _handle_agent_relay_up for the nested
        # CS_TOKEN_RESULT decrypt (refinement #2).
        # Verify signed frames; unsigned ones may only be heartbeats.
        dec_secret = None
        if sig:
            accepted, dec_secret = await self._verify_signed_frame(conn, body_str, sig, msg_data)
            if not accepted:
                return
        elif msg_data.get("payload", {}).get("type") != "HEARTBEAT":
            # No signature: allow ONLY heartbeats. A non-heartbeat frame from
            # a spoke that never adopted its session key, if it persists past
            # the grace window, is the signature of a legacy/incompatible or
            # crashed-on-startup agent — emit ONE actionable ERROR via the
            # GenericAgent logger (throttled per-connection) instead of
            # flooding WARNING per frame.
            # Unsigned non-heartbeat: diagnose and drop.
            self._maybe_log_unauthenticated_agent(pk)
            logger.debug(
                f"Unauthenticated non-heartbeat from {spoke_id} "
                f"(only HEARTBEAT allowed). Dropping.")
            return

        # Count received bytes.
        payload = msg_data.get("payload", {})
        self.bytes_count += len(message_json)  # Track received bytes
        # Per-spoke inbound rate (relayed agent frames count toward the
        # hosting spoke) — reset + averaged each 1s tick in run_mps_loop.
        self.spoke_msg_count[pk] = self.spoke_msg_count.get(pk, 0) + 1
        # Inbound trace: one line per frame so the full dispatch flow is
        # greppable when DEBUG is on. Heartbeats are the bulk of traffic,
        # so this stays at DEBUG (not INFO) to avoid flooding the log.
        logger.debug("inbound type=%s from spoke=%s", payload.get("type"), spoke_id)

        # Heartbeats are always allowed — even for pending spokes — so the
        # connection stays alive while it waits for approval.
        if payload.get("type") == "HEARTBEAT":
            self._on_spoke_heartbeat(pk)
            return

        # If the module is not approved, ignore all other messages
        if not self.approved_modules.get(pk, False):
            logger.debug(f"Dropping message from unapproved module {spoke_id}")
            return

        # mTLS enrollment-only: nothing but replies to the hub's own
        # in-flight requests (the CSR exchange) until the spoke reconnects
        # presenting its cert.
        if conn.mtls_enroll_only:
            _cid = msg_data.get("correlation_id")
            if not (_cid and _cid in self._outstanding_requests):
                logger.debug(f"Dropping message from {spoke_id} (mTLS enrollment-only)")
                return

        # Replies are routed BEFORE the rate limiter so an ack/reply is
        # never dropped.
        if "correlation_id" in msg_data:
            await self._route_spoke_reply(conn, msg_data, payload)
            return

        # MUST-PROCESS probe: carries no correlation_id, so it is handled
        # here — above the rate limiter + protect shed — to prove
        # must-process frames survive every rung of the ladder.
        if payload.get("type") == "LOADTEST_PROBE":
            self._count_loadtest_probe(pk, payload)
            return

        if not self._passes_inbound_rate_limit(conn, payload):
            return

        # Count the message and dispatch it.
        self.message_count += 1
        await self._dispatch_spoke_message(conn, msg_data, payload, dec_secret)

    def _protect_shed_oversized(self, pk, message_json):
        """PROTECT MODE early shed — True means drop the frame unparsed.

        Shed by SIZE, BEFORE the expensive JSON parse. At a CPU-pegged loop
        the parse of large telemetry frames IS the bottleneck, so dropping
        them here (not after parsing) is what actually frees the loop. Small
        frames (heartbeats/acks, < shed_bytes) still parse + flow, so
        liveness/acks are kept. BUT dropping-after-read still costs the READ;
        a sustained flood is only relieved by DISCONNECTING the source — see
        the protect source-shed in run_mps_loop / _protect_source_shed.

        SURGICAL: drop a large frame ONLY if this spoke is a high-offered-rate
        OFFENDER. Legit low-rate spokes' telemetry flows even during protect
        — the point is to shed the FLOOD, not everyone. _spoke_offered is the
        TRUE pre-shed per-tick count, so it isn't corrupted by the shedding.
        """
        # Only active in protect mode.
        if not self._protect_mode:
            return False
        # Drop large frames from high-rate spokes and count the drop.
        try:
            if (len(message_json) > self._protect_shed_bytes
                    and self._spoke_offered.get(pk, 0) >= self._protect_shed_min_mps):
                self.rate_limit_drops[pk] = self.rate_limit_drops.get(pk, 0) + 1
                return True
        except Exception:
            pass
        return False

    async def _verify_signed_frame(self, conn, body_str, sig, msg_data):
        """Authenticate a signed frame. Returns ``(accepted, dec_secret)``.

        Order is security-relevant (f50d1822, 4e50918f): HMAC verify →
        replay/freshness → H4 decrypt. Rejected at any step → the frame is
        dropped (``accepted`` False). On success ``msg_data`` has had its
        payload decrypted in place and ``dec_secret`` is the AEAD key used.
        """
        # Unpack the connection and verify the signature against current or previous keys.
        spoke_id, pk = conn.spoke_id, conn.pk
        src = self.key_manager.verify_signature_source(pk, body_str.encode(), sig)
        current = self.key_manager.keys.get(pk) if src == "current" else None
        verified_current_key_id = current.key_id if current else None
        # Invalid signature: drop.
        if src is None:
            logger.warning(f"Invalid signature from spoke {spoke_id}")
            return False, None
        # A verified signature proves the spoke installed its session key.
        # Mark it authenticated (idempotent — also set at connect when a
        # secret was presented). A spoke that never reaches here
        # (legacy/incompatible agent that can't adopt a key) stays
        # unauthenticated, so command routes can fail fast.
        self.spoke_authenticated[pk] = True
        # The spoke is signing with a PREVIOUS (rotated-out) key — it
        # authenticated via the history window but never adopted the current
        # key (missed the SPOKE_UPDATE_SESSION_KEY push). That is exactly the
        # skew that produces "Bytes signature mismatch" on hub→spoke replies
        # + GET_AGENTS/telemetry timeouts: the spoke→hub direction verifies
        # (history), hub→spoke does not (spoke lacks the current key).
        # Re-deliver the current key signed with the previous secret so the
        # spoke can adopt it without a full re-onboard. Rate-limited per spoke.
        if src == "history":
            await self._maybe_redeliver_session_key(pk)
        # First signed frame clears any prior "never authenticated"
        # diagnosis (idempotent with the connect-time discard).
        self._unauth_warned_spokes.discard(pk)
        # Replay/freshness gate (item 8B): drop a captured/delayed signed
        # frame that replays verbatim (same bytes → same HMAC) or whose
        # timestamp is outside the freshness window. Runs only on signed
        # frames, after verification, so unsigned heartbeats cost nothing and
        # it's not an unauth flood vector.
        if not self._check_freshness_and_replay(pk, msg_data):
            return False, None
        # H4: AEAD-decrypt payload.data of secret-bearing inbound frames
        # (after HMAC verify + freshness pass) BEFORE dispatch reads data.
        # _decrypt_inbound_payload resolves the AEAD key from src (history →
        # previous_session_secret, else current), is a no-op on
        # plaintext/legacy frames, and returns _H4_DROP on tamper / wrong key
        # / marked-encrypted-with-no-decrypt-key (the frame is dropped —
        # ciphertext is never dispatched).
        # Decrypt any encrypted payload; drop on failure.
        dec_secret = await self._decrypt_inbound_payload(pk, src, msg_data)
        if dec_secret is _H4_DROP:
            return False, None
        # A connection can adopt a rotated key without reconnecting. Remember
        # that verified key on this socket so its next liveness probe can be
        # signed with the key it actually has, without changing its auth origin.
        if verified_current_key_id and hasattr(conn.websocket, "verified_current_key_id"):
            conn.websocket.verified_current_key_id = verified_current_key_id
        # Accepted.
        return True, dec_secret

    def _on_spoke_heartbeat(self, pk):
        """Record a heartbeat: liveness, persisted last-seen, absent clock."""
        # Count it and update liveness.
        self.message_count += 1
        self.heartbeat.update_heartbeat(pk)
        # Persist last-contacted so a hub reboot doesn't reset this spoke to
        # "Never connected / RED". _mark_dirty (no disk write here) — the
        # 60s persistence_loop flushes. Cheap enough to run every heartbeat.
        self.state.set_spoke_last_seen(pk, self.heartbeat.last_seen[pk])
        # A heartbeat means the spoke is in contact — clear any never-seen
        # absent clock so the alert loop doesn't keep a stale
        # _spoke_absent_since entry around after first contact.
        self._spoke_absent_since.pop(pk, None)

    async def _route_spoke_reply(self, conn, msg_data, payload):
        """Handle a frame carrying ``correlation_id`` — a reply to something
        the hub sent. Replies are never rate-limited.

        A reply's correlation_id is the hub's original message_id. Several
        senders share that id space, checked in this order:

        1. SPOKE_PROGRESS keepalive for a slow request_response → extend its
           deadline; the frame carries no result.
        2. HUB_PING liveness reply → resolve the adapter's pong waiter.
        3. request_response (``_outstanding_requests``, or
           ``_recent_request_timeouts`` once the waiter gave up → "late").
        4. Fire-and-forget broadcast (``_pending_broadcast_ids``).
        5. Otherwise mailbox.push (``mailbox.pending_ack``) or a genuinely
           unknown ack → ``mailbox.acknowledge``. Routing 3/4 first keeps a
           late or broadcast reply from being mislogged as an "unknown
           message ID" WARNING.
        """
        # Unpack the connection and the correlation id.
        spoke_id, pk, remote_ip = conn.spoke_id, conn.pk, conn.peer_ip
        corr_id = msg_data["correlation_id"]
        # Keepalive: a spoke servicing a slow request emits SPOKE_PROGRESS
        # frames (correlation_id == the request's msg_id) so this hub extends
        # the request_response deadline instead of killing a genuinely-working
        # spoke at the base timeout. Bump the soft deadline (capped at the
        # hard ceiling) and drop the frame — it carries no result.
        # Progress keepalive: extend the soft deadline up to the hard cap.
        if payload.get("type") == "SPOKE_PROGRESS":
            _pd = self._progress_deadlines.get(corr_id)
            if _pd is not None:
                _pd["soft"] = min(time.time() + _pd["grace"], _pd["hard"])
                logger.debug(
                    "SPOKE_PROGRESS keepalive for %s from %s — deadline extended",
                    corr_id, spoke_id)
            self.message_count += 1
            return
        # App-layer liveness probe reply (HUB_PING → COMMAND_RESULT whose
        # correlation_id is the ping's message_id). Resolve the sending
        # adapter's ping waiter BEFORE the mailbox/unknown-ack routing so a
        # probe reply isn't mislogged as a stray ack. The spoke that REPLIED
        # is the one whose socket holds the waiter (it echoed the nonce we
        # sent it on that socket).
        # Liveness reply: resolve the pending ping.
        if corr_id in self._pending_liveness_nonces:
            self._pending_liveness_nonces.discard(corr_id)
            adapter = self.active_connections.get(pk)
            if adapter is not None and hasattr(adapter, "resolve_pong"):
                adapter.resolve_pong(corr_id)
            self.message_count += 1
            return

        # Is this a reply to a live request, or one that already timed out?
        in_flight = corr_id in self._outstanding_requests
        late_reply = (not in_flight) and (corr_id in self._recent_request_timeouts)
        if in_flight or late_reply:
            # Late reply: forget the timeout record and log.
            if late_reply:
                self._recent_request_timeouts.pop(corr_id, None)
                logger.debug(
                    "Late reply for %s from %s (request_response already "
                    "timed out) — dropped (message_type=%s, source_ip=%s)",
                    corr_id, spoke_id, payload.get("type"), remote_ip)
        elif corr_id in self._pending_broadcast_ids:
            # Fire-and-forget broadcast command ack (SET_LOG_LEVEL,
            # CLEAR_LOGS, …): sent via low-level send_to_spoke, not
            # mailbox.push, so it's not in pending_ack. Expected — log DEBUG +
            # drop instead of WARNING "unknown message ID" (which fired on
            # every Clear-Logs click / debug toggle).
            # Forget the broadcast id and log.
            self._pending_broadcast_ids.pop(corr_id, None)
            logger.debug(
                "Broadcast command ack for %s from %s — dropped "
                "(message_type=%s, source_ip=%s)",
                corr_id, spoke_id, payload.get("type"), remote_ip)
        else:
            # mailbox.push reply, or a genuinely unknown ack. Status: spoke
            # reply frames carry the real outcome in payload.data.status (not
            # a top-level "status" key, which the control plane never sets) —
            # read it from there so the "unknown ack" warning reflects reality
            # instead of always printing the stale "FAILED" default.
            # Read the reply status.
            _pdata = payload.get("data") if isinstance(payload, dict) else None
            _rstatus = str(_pdata.get("status") or "").strip().upper() \
                if isinstance(_pdata, dict) else ""
            # Build an acknowledgement for the mailbox.
            ack = Acknowledgement(
                correlation_id=corr_id,
                status="SUCCESS" if _rstatus == "SUCCESS" else "FAILED",
                error=msg_data.get("error"),
                # Thread the sender's identity + frame type + peer IP into
                # the ack so the mailbox "unknown ack" warning can name the
                # source of a stray/late ack (the envelope's own spoke_id is
                # often None for these).
                spoke_id=spoke_id,
                message_type=payload.get("type"),
                source_ip=remote_ip,
            )
            # Clear drain state when appropriate, then acknowledge.
            self._clear_drain_on_update_reply(pk, corr_id, _pdata)
            await self.mailbox.acknowledge(ack)

        # Debug: Log this response is actually expected
        if corr_id not in self.response_cache:
            logger.debug(f"Received response for correlation_id: {corr_id}")

        # A get_version reply: remember the spoke's version + commit.
        if payload.get("type") == "COMMAND_RESULT":
            # Record the version and commit SHA when present. Only a release
            # version counts: other replies (DNS_LIST, DHCP cluster status) carry
            # a desired-state counter in "version", which made the spoke look
            # out of date.
            data = payload.get("data", {})
            if isinstance(data, dict) and _parse_nn(data.get("version")) is not None:
                self.spoke_versions[pk] = data["version"]
            if isinstance(data, dict) and data.get("commit_sha"):
                self.spoke_commits[pk] = data["commit_sha"]

        # Store in response cache for API request bridging — but only if a
        # waiter is still outstanding for this msg_id, so a late ack (after
        # request_response already timed out and discarded the waiter) is
        # dropped instead of leaked.
        if hasattr(self, "response_cache") and corr_id in self._outstanding_requests:
            self.response_cache[corr_id] = msg_data
            # Wake the waiting request_response now rather than on its next
            # poll tick (R1). Always store first, then set: the waiter treats
            # the event only as "go look in response_cache". getattr because
            # test hubs built without __init__ (hc_harness) have no waiter
            # dict; their waiters fall back to the 1s poll.
            _wake = getattr(self, "_response_waiters", {}).get(corr_id)
            if _wake is not None:
                _wake.set()

        # Count the message.
        self.message_count += 1

    def _count_loadtest_probe(self, pk, payload):
        """Load-test verification hook: per-spoke seq/gap counter, no ingest.

        A gap here would be a real must-process LOSS (a bug); telemetry gaps
        are expected.
        """
        # Count it and get this spoke's probe state.
        self.message_count += 1
        st = self._probe_state.setdefault(
            pk, {"count": 0, "last_seq": -1, "gaps": 0})
        # Read the sequence number; bad values become -1.
        try:
            seq = int((payload.get("data") or {}).get("seq", -1))
        except (TypeError, ValueError):
            seq = -1
        # A jump in sequence numbers counts as gaps.
        if st["last_seq"] >= 0 and seq > st["last_seq"] + 1:
            st["gaps"] += seq - st["last_seq"] - 1
        # Count the probe and advance the last sequence.
        st["count"] += 1
        if seq > st["last_seq"]:
            st["last_seq"] = seq

    def _passes_inbound_rate_limit(self, conn, payload):
        """Per-spoke flood guard for non-reply frames. False = drop it.

        Only reached by frames WITHOUT a correlation_id (replies return
        earlier), so a reply can never be dropped here.
        """
        # Unpack the connection.
        spoke_id, pk = conn.spoke_id, conn.pk
        # PROTECT MODE: SHED inbound telemetry/logs — but SURGICALLY, only
        # from high-offered-rate OFFENDERS. A legit low-rate spoke's
        # telemetry is processed even during protect, so real modules keep
        # flowing while the flood is shed. Heartbeats (handled earlier)
        # always flow. Survive > fresh, but spare the innocent.
        if (self._protect_mode
                and self._spoke_offered.get(pk, 0) >= self._protect_shed_min_mps):
            self.rate_limit_drops[pk] = self.rate_limit_drops.get(pk, 0) + 1
            return False
        # No limiter yet: allow.
        limiter = self.rate_limiters.get(pk)
        if not limiter:
            return True
        # Take a token.
        ok = limiter.consume()
        # SOFT WATERMARK (default 80% of burst consumed): flag the spoke so
        # the ladder (next 1s tick) TELLS it to slow + coalesce locally —
        # proactively, BEFORE the hard drop. Cheap set add (deduped); the
        # ladder does the signalling with its dedup/dwell/cap. A correct
        # client backs off here and never reaches the hard limit below.
        if limiter.capacity and limiter.tokens <= (1.0 - self._rl_soft_frac) * limiter.capacity:
            self._rl_breached.add(pk)
        # Token available: allow.
        if ok:
            return True
        # HARD LIMIT (100%) → DROP the frame (enforcement). A client still
        # hard-dropping here IGNORED the 80% slow-down — track the hard drops
        # so the ladder can escalate a persistent flooder to
        # disconnect+quarantine (DDoS defense: stop parsing its frames).
        self.rate_limit_drops[pk] = self.rate_limit_drops.get(pk, 0) + 1
        self._rl_harddrops[pk] = self._rl_harddrops.get(pk, 0) + 1
        # Log the drop and reject.
        logger.debug(
            "Rate limit HARD-DROP for spoke %s (type=%s, total drops=%d).",
            spoke_id, payload.get('type'), self.rate_limit_drops[pk])
        return False

    # ── Phase 5b: dispatch of verified, approved, rate-limited frames ──

    # Message type → handler method. Every handler has the signature
    # ``(conn, msg_data, payload, dec_secret)``. A handler may return False
    # to mean "not handled" (only AGENT_RELAY_UP does, for an unmatched
    # sub-type); the frame then gets the unhandled-type INFO log, exactly as
    # the old if-chain fell through. Types not listed here get that log too.
    # Message type to handler method name.
    _SPOKE_MESSAGE_HANDLERS = {
        "LLM_WORKER_STATUS": "_spoke_msg_llm_worker_status",
        "CS_TELEMETRY": "_spoke_msg_cs_telemetry",
        "CS_CONFIG_REQUEST": "_spoke_msg_cs_config_request",
        **{_t: "_spoke_msg_dot1x" for _t in dot1x_jit.MESSAGE_TYPES},
        "CS_PROGRESS": "_spoke_msg_cs_progress",
        "SPOKE_LOG": "_spoke_msg_spoke_log",
        "CS_DEBUG_LOG": "_spoke_msg_cs_debug_log",
        **{_t: "_spoke_msg_console" for _t in (
            "CONSOLE_DATA_UP", "CONSOLE_READY", "CONSOLE_ERROR",
            "CONSOLE_CLOSED", "CONSOLE_DOWNGRADED")},
        "CONSOLE_PROBE_RESULT": "_spoke_msg_console_probe_result",
        "NW_POLL_RESULT": "_spoke_msg_nw_poll_result",
        "NW_REACHABILITY": "_spoke_msg_nw_reachability",
        "TRUENAS_POLL_RESULT": "_spoke_msg_truenas_poll_result",
        "STORAGE_PERF_SAMPLE": "_spoke_msg_storage_perf_sample",
        "LE_CERT_RENEWED": "_spoke_msg_le_cert_renewed",
        "LE_CERT_RENEW_FAILED": "_spoke_msg_le_cert_renew_failed",
        "STATUS_RUN_DEMO": "_spoke_msg_status_run_demo",
        "HTTP_PROBE_REPORT": "_spoke_msg_http_probe_report",
        "APP_LOGIN_FAILURE": "_spoke_msg_app_login_failure",
        "NODE_CANARY_HIT": "_spoke_msg_node_canary_hit",
        "AGENT_ONBOARDING_PSK": "_spoke_msg_agent_onboarding_psk",
        "AGENT_RELAY_UP": "_spoke_msg_agent_relay_up",
        "ROYAL_SSH_REQUEST": "_spoke_msg_royal_ssh_request",
        "HUB_REQUEST": "_spoke_msg_hub_request",
    }

    async def _dispatch_spoke_message(self, conn, msg_data, payload, dec_secret):
        """Route a fully-vetted frame to its handler (see the table above)."""
        # Look up the handler for this type.
        mtype = payload.get("type")
        # A non-string type (e.g. a list) is never a valid key — and an
        # unhashable one would raise on dict lookup — so it goes straight to
        # the unhandled-type log, as it did under the old if-chain.
        handler_name = self._SPOKE_MESSAGE_HANDLERS.get(mtype) if isinstance(mtype, str) else None
        # Run it; a False result falls through to the generic log line.
        if handler_name:
            handled = await getattr(self, handler_name)(conn, msg_data, payload, dec_secret)
            if handled is not False:
                return
        # Fallback for verified-but-unhandled message types. Logged at INFO
        # (not DEBUG) so a new/unknown spoke frame is visible by default.
        logger.info(f"Received verified message from {conn.spoke_id}: {payload.get('type')}")

    async def _spoke_msg_llm_worker_status(self, conn, msg_data, payload, dec_secret):
        """Record only the authenticated worker's current availability."""
        self.llm_pool.report(conn.pk, conn.websocket, payload.get("data"))

    async def _spoke_msg_cs_telemetry(self, conn, msg_data, payload, dec_secret):
        """Client-Sim telemetry (combined spoke relays its full state).

        Ingest + fan-out + USB diagnostic live in _handle_cs_telemetry.
        CS_TELEMETRY is the "coalesce" class — this IS the live enforcement of
        _classify_message's policy; keep them in lockstep. Rung-3: if this
        spoke is under backpressure, COALESCE its telemetry (latest-wins) into
        the drain buffer instead of running the full ingest inline. A prior
        un-drained snapshot for this spoke is merged away (counted).
        """
        # Count the frame.
        pk = conn.pk
        self._telemetry_received += 1
        # Throttled spoke: keep only the latest frame for later processing.
        if pk in self._spoke_backoff:
            if pk in self._coalesce_pending:
                self._telemetry_coalesced += 1
            self._coalesce_pending[pk] = (payload.get("data", {}), time.time())
            return
        # Otherwise ingest now and count it.
        await self._handle_cs_telemetry(conn.spoke_id, payload.get("data", {}))
        self._telemetry_processed += 1

    async def _spoke_msg_cs_config_request(self, conn, msg_data, payload, dec_secret):
        """Client-Sim config pull (sent once per spoke connect).

        Re-push the full config when the spoke's hash differs from what the
        hub would send now. Runs as a task: the push's reply arrives through
        this same loop.
        """
        # Push config in the background, passing the spoke's config hash.
        _rd = payload.get("data", {}) or {}
        self._spawn_cs_push(self._handle_cs_config_request(
            conn.spoke_id, str(_rd.get("config_hash") or "")))

    async def _spoke_msg_dot1x(self, conn, msg_data, payload, dec_secret):
        """JIT 802.1X accounts (cs engine → hub broker). See dot1x_jit.py.

        Spawned: provisioning round-trips to the backend spoke and then
        replies to THIS spoke (CS_DOT1X_CREDENTIAL), whose answer arrives
        through this same loop.
        """
        # Hand the message to the 802.1X broker in the background.
        self._spawn_cs_push(dot1x_jit.handle_spoke_message(
            self, conn.spoke_id, payload.get("type"), payload.get("data", {}) or {}))

    async def _spoke_msg_cs_progress(self, conn, msg_data, payload, dec_secret):
        """Client-Sim per-op progress (realtime operations feed).

        The agent emits CS_PROGRESS per phase (destroying/cloning/starting/…)
        for reclone/provision/delete — far faster than the ~30s CS_TELEMETRY
        frame. Fan these out to the tenant's /sim/ws browsers for a live
        feed. Fire-and-forget passthrough (no ingest/state); every step is
        best-effort.
        """
        # Log failures and look up the tenant.
        spoke_id = conn.spoke_id
        _pdata = payload.get("data", {}) or {}
        _log_cs_op_failure(f"spoke={spoke_id}", "CS_PROGRESS", _pdata)
        try:
            _ptenant = self.state.get_spoke_tenant(conn.pk)
        except Exception:  # noqa: BLE001
            _ptenant = None
        # Drive the VM Server table's per-VM live state from the op feed
        # (instant, one vmid per event). Non-terminal progress sets the
        # in-progress state; terminals are owned by the CS_COMMAND_RESULT
        # handler.
        # Mark in-progress VM states.
        try:
            _pstate = self._VM_ACTION_STATE.get(_pdata.get("action"))
            _pstat = str(_pdata.get("status") or "").lower()
            if _ptenant and _pstate and _pstat not in ("completed", "failed", "error"):
                self._vm_live_set(_ptenant, _pdata.get("vmid"), _pstate)
        except Exception:  # noqa: BLE001 — overlay is best-effort
            pass
        # Broadcast the progress to browsers.
        try:
            await self.simulations_broadcaster.broadcast(
                spoke_id, {"type": "cs_progress", "data": _pdata}, _ptenant)
        except Exception:  # noqa: BLE001 — feed is best-effort
            pass

    async def _spoke_msg_spoke_log(self, conn, msg_data, payload, dec_secret):
        """Spoke log forwarding — see _handle_spoke_log."""
        # Store the log entries.
        await self._handle_spoke_log(conn.spoke_id, payload)

    async def _spoke_msg_cs_debug_log(self, conn, msg_data, payload, dec_secret):
        """Remote client debug-log streaming.

        A cs client flipped into "debug mode" from the WebUI has its agent.sh
        tailer stream sim.log + debug-* logs (advanced adds journal/dmesg) up
        through the cs spoke, which relays them here. Ingested into a
        per-(tenant,hostname) ring buffer and served via
        GET /api/cs/clients/{host}/debug-logs (routes/client_debug.py).
        """
        # Store the debug lines.
        await self._handle_cs_debug_log(conn.spoke_id, payload)

    async def _spoke_msg_console(self, conn, msg_data, payload, dec_secret):
        """Console serial relay (CONSOLE_DATA_UP / READY / ERROR / CLOSED /
        DOWNGRADED).

        The console role sub-spoke pushes live serial output + control
        signals straight up its own connection. Route each to the browser
        session's queue; the /ws/console-serial relay reads bytes off it.
        Control signals are tuples so the WS loop can tell them from data
        bytes (mirrors the VNC ready/error/disconnect discipline — a
        bare-return there once killed the queue consumer). A sender that does
        not own the session is refused (surface K).
        """
        # Find the session, refusing if the sender does not own it.
        _ctype = payload.get("type")
        _cdata = payload.get("data", {}) or {}
        _csess = self.get_console_session(_cdata.get("session_id")) if _cdata.get("session_id") else None
        if _csess and not self._relay_session_owner_ok(
                _csess, conn.spoke_id, kind="console", remote_ip=conn.peer_ip):
            _csess = None  # sender does not own this session — refuse (surface K)
        # No session: ignore.
        if not _csess:
            return
        # Queue data or a ready/error/closed/downgraded event for the session.
        if _ctype == "CONSOLE_DATA_UP":
            try:
                await _csess["queue"].put(base64.b64decode(_cdata.get("data") or ""))
            except Exception:
                pass
        elif _ctype == "CONSOLE_READY":
            await _csess["queue"].put(("ready",))
        elif _ctype == "CONSOLE_ERROR":
            await _csess["queue"].put(("error", str(_cdata.get("error", "console error"))[:300]))
        elif _ctype == "CONSOLE_CLOSED":
            await _csess["queue"].put(("disconnect",))
        elif _ctype == "CONSOLE_DOWNGRADED":
            # Another session forced a write-lock takeover on this port —
            # tell the dispossessed browser to drop to read-only without
            # closing the connection.
            await _csess["queue"].put(("downgraded",))

    async def _spoke_msg_console_probe_result(self, conn, msg_data, payload, dec_secret):
        """Console auto-identify result → NetBox (event-driven).

        A console spoke fingerprinted a device; match/create a NetBox device
        from the harvested identity. Fire-and-forget so the dispatch loop
        doesn't block on a NetBox round-trip.
        """
        # Handle the probe result in the background.
        asyncio.create_task(self._handle_console_probe(conn.pk, payload.get("data", {}) or {}))

    async def _spoke_msg_nw_poll_result(self, conn, msg_data, payload, dec_secret):
        """NW autonomous per-device poll result (spoke-driven).

        Fold it into the per-device nw cache so every sub-view
        (info/arp/macs/interfaces/endpoints/vlans) serves instantly without a
        live SSH round-trip. ``data`` is the flattened poll — exactly what
        nw_cache_set_poll reads. Fire-and-forget.
        """
        # Unpack the device id and poll data.
        _nwd = payload.get("data", {}) or {}
        _nw_did = _nwd.get("device_id")
        _nw_pdata = _nwd.get("data") if isinstance(_nwd.get("data"), dict) else _nwd
        if _nw_did and isinstance(_nw_pdata, dict):
            # Warm cache + per-device NetBox inventory sync.
            asyncio.create_task(self.apply_nw_auto_poll(_nw_did, _nw_pdata))

    async def _spoke_msg_nw_reachability(self, conn, msg_data, payload, dec_secret):
        """NW lightweight reachability sweep result (spoke-driven).

        The nw spoke ICMP-pings each device on a ~5-min cadence and pushes
        just the up/down/unknown verdict. Fold it into the cached fleet row so
        the badge stays fresh between the hours-apart data polls.
        ``reachable`` may be None (UNKNOWN). Fire-and-forget.
        """
        # Update the device's reachability in the background.
        _nwr = payload.get("data", {}) or {}
        _nwr_did = _nwr.get("device_id")
        if _nwr_did:
            asyncio.create_task(self.nw_cache_set_reachability(
                _nwr_did, _nwr.get("reachable"),
                _nwr.get("latency_ms")))

    async def _spoke_msg_truenas_poll_result(self, conn, msg_data, payload, dec_secret):
        """TrueNAS autonomous per-appliance poll result (spoke-driven).

        Fold it into the per-appliance truenas cache so every Storage sub-view
        serves instantly without a live WS JSON-RPC round-trip. ``data`` is
        the flattened poll. Fire-and-forget.
        """
        # Unpack the appliance id and poll data, then cache in the background.
        _td = payload.get("data", {}) or {}
        _tn_aid = _td.get("appliance_id")
        _tn_pdata = _td.get("data") if isinstance(_td.get("data"), dict) else _td
        if _tn_aid and isinstance(_tn_pdata, dict):
            # Pass the failed parts too, so they keep their last good value.
            asyncio.create_task(self.truenas_cache_set_poll(
                _tn_aid, {"data": _tn_pdata, "errors": _td.get("errors") or []}))

    async def _spoke_msg_storage_perf_sample(self, conn, msg_data, payload, dec_secret):
        """5-minute performance averages from a spoke (storage appliances,
        firewalls). Only kept for devices that exist and aren't bound to a
        different spoke."""
        data = payload.get("data", {}) or {}
        module = data.get("module")
        if module not in PERF_DEVICE_LISTS:
            return
        devices = {a.get("id"): a for a in
                   (self.state.system_state.get("global_config", {}) or {})
                   .get(PERF_DEVICE_LISTS[module], []) or [] if isinstance(a, dict)}
        me = self._primary_key(conn.spoke_id)

        def _mine(s):
            """True if the sample's device exists and isn't another spoke's."""
            a = devices.get(s.get("device_id")) if isinstance(s, dict) else None
            return a is not None and (not a.get("spoke_id")
                                      or self._primary_key(a["spoke_id"]) == me)
        samples = [s for s in data.get("samples") or [] if _mine(s)]
        self.storage_perf.add(module, samples)

    async def _spoke_msg_le_cert_renewed(self, conn, msg_data, payload, dec_secret):
        """LE cert renewed → re-push the material to its targets now.

        Saves waiting up to 1h for run_cert_distribution_loop (the hourly
        loop remains the fallback). Fire-and-forget. A successful renew also
        clears any prior cert-renew-failed alert edge (recovery email) —
        tenant from the spoke's binding, never the payload.
        """
        # Unpack the domain and targets.
        spoke_id = conn.spoke_id
        ev = payload.get("data", {}) or {}
        _ev_domain = ev.get("domain")
        _ev_targets = ev.get("targets") or []
        # Re-push the renewed cert when targets are known.
        if _ev_domain and _ev_targets:
            asyncio.create_task(self._on_le_cert_renewed(
                spoke_id, _ev_domain, _ev_targets))
        else:
            logger.debug("LE_CERT_RENEWED from %s missing "
                         "domain/targets; hourly loop will cover it",
                         spoke_id)
        # Clear any renewal-failure alert for the domain.
        if _ev_domain:
            _rn_tenant = self.state.get_spoke_tenant(spoke_id) or "default"
            asyncio.create_task(self.alert_engine.evaluate(
                _rn_tenant, "cert_renew_failed", _ev_domain, False,
                "", severity="ok"))

    async def _spoke_msg_le_cert_renew_failed(self, conn, msg_data, payload, dec_secret):
        """LE cert renewal FAILED → realtime cert-renewal-failed alert.

        The ledger's last_error is the persisted record; this event is the
        prompt transport. Tenant from the spoke's binding (security: never
        trust the payload tenant).
        """
        # Raise a renewal-failure alert for the domain.
        spoke_id = conn.spoke_id
        ev = payload.get("data", {}) or {}
        _fr_domain = ev.get("domain")
        if _fr_domain:
            _fr_tenant = self.state.get_spoke_tenant(spoke_id) or "default"
            asyncio.create_task(self.alert_engine.evaluate(
                _fr_tenant, "cert_renew_failed", _fr_domain, True,
                ev.get("message") or "renew failed", severity="error"))
        else:
            logger.debug("LE_CERT_RENEW_FAILED from %s missing domain",
                         spoke_id)

    async def _spoke_msg_status_run_demo(self, conn, msg_data, payload, dec_secret):
        """Status-page public demo trigger (relayed by a statuspage sub-spoke).

        SECURITY: the sub-spoke holds NO tenant authority —
        _handle_status_run_demo resolves the tenant from ITS binding, never
        the payload. Fire-and-forget.
        """
        # Run the demo in the background.
        asyncio.create_task(self._handle_status_run_demo(
            conn.spoke_id, payload.get("data", {}) or {}))

    async def _spoke_msg_http_probe_report(self, conn, msg_data, payload, dec_secret):
        """Edge-reported HTTPS-port scanner → block the source centrally.

        _handle_edge_probe_report re-classifies the path server-side and
        rate-caps the reporter so a compromised edge can't poison the
        blocklist.
        """
        # Handle the scanner report.
        self._handle_edge_probe_report(
            conn.spoke_id, conn.peer_ip, payload.get("data", {}) or {})

    async def _spoke_msg_app_login_failure(self, conn, msg_data, payload, dec_secret):
        """App-edge (AppBuilder) login failure → shared brute-force counter.
        _handle_app_login_failure rate-caps the reporter."""
        # Count the login failure.
        self._handle_app_login_failure(
            conn.spoke_id, conn.peer_ip, payload.get("data", {}) or {})

    async def _spoke_msg_node_canary_hit(self, conn, msg_data, payload, dec_secret):
        """A node's hub-assigned canary endpoint was touched — a definitive
        intrusion attempt. _handle_node_canary_hit rate-caps the reporter and
        routes the response by the reporter's location."""
        # Handle the canary hit.
        self._handle_node_canary_hit(
            conn.spoke_id, conn.peer_ip, payload.get("data", {}) or {})

    async def _spoke_msg_agent_onboarding_psk(self, conn, msg_data, payload, dec_secret):
        """Relayed node-agent zero-touch onboarding PSK.

        On a valid PSK the agent is auto-approved + bound to that tenant
        immediately; on any mismatch it just stays pending manual approval.
        """
        # Try PSK auto-approval for the agent.
        await self._handle_agent_onboarding_psk(
            conn.spoke_id, payload.get("data", {}) or {})

    async def _spoke_msg_agent_relay_up(self, conn, msg_data, payload, dec_secret):
        """Scale-out relay of a hosted agent's frame.

        Returns False when _handle_agent_relay_up did not match the sub-type —
        CRITICAL: an unmatched AGENT_RELAY_UP must get the unhandled-type INFO
        log (the dispatcher does that on False), matching the pre-extraction
        behavior.
        """
        # Dispatch the relayed frame; False means it was not handled.
        return bool(await self._handle_agent_relay_up(
            conn.spoke_id, msg_data, payload, _dec_secret=dec_secret))

    async def _spoke_msg_royal_ssh_request(self, conn, msg_data, payload, dec_secret):
        """Record a request only for the authenticated proxy's own tenant."""
        accepted = broker_for(self).begin(conn, payload.get("data"))
        if not accepted:
            logger.warning("Rejected Royal SSH request from proxy %s", conn.spoke_id)
        if self.active_connections.get(conn.pk) is not conn.websocket:
            return
        response = Message(
            header=MessageHeader(message_id=str(uuid.uuid4()), timestamp=time.time(),
                                 sender_id="hub", destination_id=conn.spoke_id),
            payload=MessagePayload(type="HUB_RESPONSE", data={
                "correlation_id": msg_data.get("header", {}).get("message_id"),
                "result": {"status": "SUCCESS" if accepted else "ERROR"},
            }),
        )
        await self.send_to_spoke(response)

    async def _spoke_msg_hub_request(self, conn, msg_data, payload, dec_secret):
        """Agent-initiated request (e.g. AppBuilder asking for logs or to
        trigger updates). See _handle_hub_request for the dispatch + signed
        HUB_RESPONSE reply."""
        # Slow inference must not block the websocket's receive/heartbeat loop.
        data = payload.get("data")
        identity = getattr(conn.websocket, "peer_cert_identity", None)
        # LLM_COMPLETE runs concurrently too: AppBuilder shares one connection, and
        # handling each job inline let only one run on the pool at a time.
        if isinstance(data, dict) and data.get("type") in AB_LLM_REQUEST_TYPES:
            if (self._hub_request_authorized(conn.spoke_id, identity)
                    and len(self._ab_llm_jobs) < AB_LLM_MAX_JOBS):
                task = asyncio.create_task(self._handle_hub_request(
                    conn.spoke_id, msg_data, payload, identity, reply_socket=conn.websocket))
                self._ab_llm_jobs.add(task)
                task.add_done_callback(self._ab_llm_jobs.discard)
                return
            await self._handle_hub_request(
                conn.spoke_id, msg_data, payload, identity, allow_llm=False)
        else:
            await self._handle_hub_request(conn.spoke_id, msg_data, payload, identity)

    # ── Phase 6: connection end ─────────────────────────────────────────
    #
    # A replaced ("zombie") connection — evicted by _install_active_connection
    # — can still be blocked in recv() when its replacement arrives, and its
    # belated exit must not clobber the live replacement's state. So all
    # three handlers below act only if THIS websocket still owns the slot
    # (9ae39980 — the cs-spoke-1 zombie class).

    def _owns_spoke_slot(self, spoke_id, websocket):
        """True if ``websocket`` is still the active connection for ``spoke_id``."""
        # Same socket still holds the slot.
        return bool(spoke_id and self.active_connections.get(self._primary_key(spoke_id)) is websocket)

    def _on_spoke_connection_closed(self, spoke_id, websocket):
        """Clean WebSocket close."""
        # Log; mark disconnected only if this socket held the slot.
        logger.info(f"Connection closed for spoke {spoke_id}")
        if self._owns_spoke_slot(spoke_id, websocket):
            self._mark_spoke_disconnected(spoke_id)
            self.record_spoke_event(spoke_id, "connection_closed", "clean websocket close")

    def _on_spoke_connection_error(self, spoke_id, websocket, e):
        """Any other exception ended the connection."""
        # Log; record the error only if this socket held the slot.
        logger.error(f"Error handling connection for {spoke_id}: {e}")
        if self._owns_spoke_slot(spoke_id, websocket):
            self.spoke_telemetry[self._primary_key(spoke_id)] = {
                "last_attempt": time.time(),
                "status": "ERROR",
                "error": str(e)
            }
            self.record_spoke_event(spoke_id, "connection_error", str(e))

    def _release_spoke_slot(self, spoke_id, websocket):
        """Always-run cleanup (handle_connection's ``finally``).

        Ends any mTLS enrollment hold, then — only if this socket still owns
        the slot — drops every piece of per-connection registry state. Ownership
        is checked BEFORE deleting active_connections (the delete would
        otherwise make it False).
        """
        # Finish any mTLS enrollment for this socket.
        if spoke_id:
            try:
                self._mtls_enrollment_done(self._primary_key(spoke_id), websocket)
            except Exception:  # noqa: BLE001
                pass
            watch = getattr(self, "_clone_watch", {}).get(self._primary_key(spoke_id))
            if watch and watch.get("closing_socket") is websocket:
                watch.pop("closing_socket", None)
        # Nothing to clean if another socket holds the slot.
        if not self._owns_spoke_slot(spoke_id, websocket):
            return
        # Drop all per-connection state for this spoke.
        pk = self._primary_key(spoke_id)
        del self.active_connections[pk]
        self.active_connection_key_ids.pop(pk, None)
        self.spoke_module_types.pop(pk, None)
        if hasattr(self, "llm_pool"):
            self.llm_pool.forget(pk)
        self.spoke_parent_map.pop(pk, None)
        self.netbox_server_agents.discard(pk)
        self.ldap_server_agents.discard(pk)
        self.zabbix_server_agents.discard(pk)
        self.synthetic_spokes.discard(pk)
        self.spoke_authenticated.pop(pk, None)
        self.spoke_enc_capable.pop(pk, None)
        # Drop the per-connection "never authenticated" diagnosis state so a
        # reconnect that's still broken re-emits the ERROR once past the
        # grace window (instead of staying suppressed).
        self._unauth_warned_spokes.discard(pk)
        # Evict every agent hosted by this spoke from the agent→spoke index.
        # They'll re-index on reconnect (next AGENT_RELAY_UP). Iterate over a
        # snapshot — mutating the dict during iteration would raise.
        for aid in list(self.agent_info):
            if self._primary_key(self.agent_info.get(aid, {}).get("spoke_id")) == pk:
                self.agent_info.pop(aid, None)

    # ── Update pipeline (extracted) ───────────────────────────────────────
    # get_local_version / get_remote_version / _is_git_repo / _download_update /
    # _git_update / perform_update / update_spokes_only / update_agents_only now
    # live in core/src/update_pipeline.py as UpdatePipelineMixin (inherited via
    # the class bases below). They operate on `self` unchanged, so hub.perform_update
    # / self.get_local_version() etc. resolve exactly as before via inheritance.

    def _log_source_label(self, sid: str) -> str:
        """Instance shim for the module-level resolver (kept for callers/tests
        that have a real hub)."""
        # Delegate to the module-level helper.
        return _log_source_label(self, sid)

    def collect_all_logs(self):
        """Aggregate every log source the Hub can see.

        Extracted from GET /setup/logs/all so the HTTP endpoint and the
        HUB_REQUEST GET_LOGS handler (used by the AppBuilder agent) share one
        implementation. Returns {"logs": [{"module": str, "log": str}, ...]}.
        """
        # Snapshot before processing: logging threads append while this reader
        # runs, and the hub loop can add or clear relayed buffers concurrently.
        all_logs = []
        for log in list(self.logs):
            all_logs.append({"module": "hub", "log": log})

        # Add each relayed agent/spoke buffer from a stable snapshot.
        for agent_id, logs in list(self.agent_logs.items()):
            for log in list(logs):
                all_logs.append({"module": _log_source_label(self, agent_id), "log": log})

        # Add the tail of each on-disk log file.
        try:
            log_dir = "/var/log/lm"
            if os.path.exists(log_dir):
                for filename in os.listdir(log_dir):
                    if filename.endswith(".log"):
                        module_name = filename.replace(".log", "")
                        # Seek-tail the last 500 lines instead of iterating the
                        # whole file: hub.log can reach 100s of MB / millions of
                        # lines, and a full walk on every GET_LOGS poll pushed the
                        # AppBuilder round-trip past its 20s timeout ("cannot read
                        # hub logs").
                        for line in _tail_lines(os.path.join(log_dir, filename), 500):
                            all_logs.append({"module": module_name, "log": line})
        except Exception as e:
            # Log read errors.
            logger.error(f"Error reading module logs from disk: {e}")

        # Defense-in-depth against the 16 MiB WS frame ceiling: if the
        # serialized payload would exceed GET_LOGS_MAX_BYTES (default 12 MiB —
        # safely under the 16 MiB max_size set on websockets.serve), trim to the
        # newest entries that fit. This keeps GET_LOGS responsive as spoke count
        # and per-module heartbeat lines grow, without ever tripping a 1009
        # "message too big" close on the ab agent.
        #
        # The trim is a binary search over the tail length (O(log N) json.dumps
        # passes), NOT the prior `while ... pop(0)` loop which re-serialized the
        # whole list on every pop — O(N²) in log lines, which at 100s of spokes
        # × 1000-line deques stalled the event loop on every AppBuilder poll.
        # Trim the payload to the size limit.
        max_bytes = getattr(self, "get_logs_max_bytes", lambda: 12 * 1024 * 1024)()
        all_logs = _fit_log_payload(all_logs, max_bytes)

        # Return the logs.
        return {"logs": all_logs}

    def collect_error_logs(self):
        """Aggregate ONLY error-level lines from every log source the Hub can see.

        Same sources as collect_all_logs (hub deque, agent_logs, /var/log/lm/*.log)
        but filtered to lines that read as errors — ERROR / CRITICAL / Exception /
        Traceback (case-insensitive). Each line is prefixed with its source module
        so the WebUI's Error Log tab and the AppBuilder agent get one copy-pasteable
        list of everything that has gone wrong across the whole stack, without
        having to comb each spoke's logs by hand.
        """
        # Local import of re.
        import re
        # Match an actual ERROR/CRITICAL *level*, not the word "error" in prose.
        # Our log format is ``… - LEVEL - msg`` and LEVEL is always UPPERCASE
        # (``%(levelname)s``), so keying ERROR/CRITICAL case-SENSITIVELY excludes
        # lowercase prose: the benign INFO summary
        # ``provisioning_repos: 10 ok, 0 error, 0 skipped`` (a COUNT of zero
        # errors) no longer lands in the Error Log, and the ``uvicorn.error``
        # logger name (lowercase, carrying INFO lifecycle lines) drops out for
        # free. The old ``\berror\b`` + IGNORECASE matched that bare lowercase
        # word despite the comment claiming otherwise. The ``[sync-error]`` family
        # of tags is lowercase by convention → matched explicitly; Traceback/
        # Exception (case-insensitive) catch Python failures whose header line
        # carries no level token.
        pat = re.compile(
            r"(?<!\.)\b(?:ERROR|CRITICAL)\b"        # uppercase level (not prose "error")
            r"|\[[a-z][a-z-]*-error\]"              # [sync-error] and kin
            r"|(?i:\btraceback\b|\bexception\b)")    # Python failure indicators
        # Filter snapshots, not live deques that logging threads can mutate.
        errs = []
        for log in list(self.logs):
            if pat.search(log):
                errs.append(f"[hub] {log}")
        # Snapshot the registry too: this collector also runs in a worker.
        for agent_id, logs in list(self.agent_logs.items()):
            for log in list(logs):
                if pat.search(log):
                    errs.append(f"[{_log_source_label(self, agent_id)}] {log}")
        # Collect matching lines from the tail of each on-disk log file.
        try:
            log_dir = "/var/log/lm"
            if os.path.exists(log_dir):
                for filename in os.listdir(log_dir):
                    if filename.endswith(".log"):
                        module_name = filename.replace(".log", "")
                        try:
                            for line in _tail_lines(os.path.join(log_dir, filename), 500):
                                if pat.search(line):
                                    errs.append(f"[{module_name}] {line}")
                        except Exception:
                            # Skip unreadable files.
                            continue
        except Exception as e:
            # Log read errors.
            logger.error(f"Error reading module logs from disk: {e}")
        # Globally newest-first in the WebUI Error Log tab. The WebUI does
        # `.slice().reverse()` on whatever we return (main.js), and the three
        # sources above are each oldest-first, so reversing alone only flips
        # each source independently — a newer hub line ends up below an older
        # disk line because the sources are concatenated, not interleaved. Sort
        # ascending by timestamp here so the WebUI reverse yields a globally
        # chronological-descending list across all sources. Lines are prefixed
        # "[source] <raw line>"; strip that prefix to reach the leading
        # "YYYY-MM-DD HH:MM:SS" timestamp. Lines with no parseable timestamp
        # (traceback continuations, agent relay preambles) sort first ascending
        # → land at the BOTTOM after the WebUI reverse, so they don't crowd the
        # top of the error log.
        ts_re = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")

        # Sort key: lines with a timestamp sort by it; lines without sort first.
        def _ts_key(line: str):
            """Sort key: (1, timestamp) when a timestamp is found, else (0, "")."""
            # Strip the source prefix, then find the timestamp.
            body = line.split("] ", 1)[1] if line.startswith("[") else line
            m = ts_re.search(body[:40])
            return (0, "") if not m else (1, m.group(1))

        # Sort by timestamp.
        errs.sort(key=_ts_key)

        # De-duplicate across sources. The hub's OWN records reach this list
        # twice: once from ``self.logs`` (the HubLogHandler buffer) and once
        # from ``/var/log/lm/hub.log`` (the root stderr capture) — same record,
        # now byte-identical since HubLogHandler adopted the canonical format.
        # Strip the leading ``[source] `` prefix and drop exact duplicates,
        # keeping the first (oldest after the ascending sort) so each error
        # appears once. Spoke/agent relayed logs (``agent_logs``) have no
        # on-disk counterpart on the hub, so they survive untouched.
        # Keep the first copy of each line, ignoring the source prefix.
        seen = set()
        deduped = []
        for line in errs:
            key = line.split("] ", 1)[1] if line.startswith("[") else line
            if key in seen:
                continue
            seen.add(key)
            deduped.append(line)
        # Return the deduplicated lines.
        return {"logs": deduped}

    def _is_loopback_spoke(self, spoke_id: str) -> bool:
        """True if this spoke connected over the plaintext loopback listener
        (co-located on the hub box → ws://127.0.0.1, NOT wss://). Such a
        connection has NO TLS leg, so the spoke can NEVER present an mTLS client
        cert — mTLS is remote-only. This is why only remote modules (e.g.
        ab over wss://) can go mtls_active; issuing a cert to a co-located
        spoke just writes files it can't present. remote_ip is captured at
        connect into spoke_telemetry. Unknown IP → NOT treated as loopback (don't
        suppress issuance on missing telemetry)."""
        # Look up the spoke's remote IP.
        pk = self._primary_key(spoke_id)
        tel = ((self.spoke_telemetry or {}).get(pk)
               or (self.spoke_telemetry or {}).get(spoke_id) or {})
        ip = str(tel.get("remote_ip") or "").strip().lower()
        # Loopback addresses only.
        return ip in ("127.0.0.1", "::1", "localhost")

    def _is_role_subspoke(self, spoke_id: str) -> bool:
        """True if this spoke is a ROLE sub-spoke sharing a parent agent's
        process and TLS connection. Same class of case as ``_is_loopback_spoke``:
        it can NEVER present its own mTLS client cert, because the spoke-side
        ``SPOKE_SET_MTLS_CLIENT_CERT`` handler returns early for any spoke with a
        ``parent_spoke_id`` ("skipped — role sub-spoke; parent carries the mTLS
        client cert"). The parent IS the transport endpoint and gets its own
        push."""
        # A recorded parent means it is a role sub-spoke.
        pk = self._primary_key(spoke_id)
        _pm = getattr(self, "spoke_parent_map", None) or {}
        return bool(_pm.get(pk) or _pm.get(spoke_id))

    # Consecutive failed cert-less self-heals before the hub stops re-issuing.
    # Each re-issue restarts the spoke, so an unbounded retry is an outage loop.
    # Maximum self-heal attempts before giving up.
    _MTLS_HEAL_MAX_ATTEMPTS = 3

    async def _provision_spoke_mtls_cert(self, spoke_id: str, force: bool = False) -> Dict[str, Any]:
        """Fleet mTLS: issue + deliver a Hub-Local-CA clientAuth client cert to a
        spoke so it presents a VERIFIED mTLS identity (public CAs no longer issue
        clientAuth). Idempotent — skips when the registry holds a current (>30d to
        expiry) cert unless ``force``. AppBuilder's cert SANs include the pinned
        ``ab_cert_identities`` so the HUB_REQUEST gate matches; other spokes
        get SAN=spoke_id. The hub keeps only cert METADATA.

        Key custody: a spoke that advertised ``mtls_csr`` generates its own key
        and answers ``SPOKE_MTLS_CSR`` with a CSR — the private key never leaves
        the spoke. Legacy spokes (and AppBuilder's separate agent) still get a
        hub-generated key in ``SPOKE_SET_MTLS_CLIENT_CERT``; that frame is in
        ``ENCRYPTED_TYPES`` so the key is AEAD-wrapped on the wire."""
        # Import the CA module from either location.
        try:
            from security import mtls_ca
        except Exception:  # noqa: BLE001
            try:
                import mtls_ca  # type: ignore
            except Exception:  # noqa: BLE001
                return {"status": "error", "message": "mtls_ca unavailable"}
        # Primary key.
        pk = self._primary_key(spoke_id)
        # Synthetic (Test Data Feed / load-test) spokes have no host of their own
        # to hold a client cert: they refuse SPOKE_MTLS_CSR and skip the cert
        # install, so issuing could only fail — and would retry on every connect.
        # Checked first: the hub's own feeder connects from 127.0.0.1 over wss,
        # so the loopback reason below would misreport it as plaintext ws.
        if pk in getattr(self, "synthetic_spokes", ()):
            return {"status": "skipped", "reason": "synthetic",
                    "message": "synthetic test-feed / load-test spoke — it has no host "
                               "of its own to hold a client cert"}
        # Co-located spokes connect over plaintext loopback (ws://127.0.0.1) — no
        # TLS leg, so a client cert can never be presented. Skip: issuing one just
        # writes files the spoke can't use and shows a misleading "issued but never
        # active". mTLS is remote-only (wss); this is why only ab works.
        if self._is_loopback_spoke(spoke_id):
            return {"status": "skipped", "reason": "loopback",
                    "message": "co-located spoke connects over loopback (ws://127.0.0.1) — "
                               "mTLS is remote-only (wss); no client cert can be presented"}
        # Role sub-spokes share the parent agent's process + TLS connection and
        # the spoke-side handler refuses to install a cert for them ("parent
        # carries the mTLS client cert"). Issuing anyway is not merely wasted
        # work: the cert-less self-heal below can never observe a verified
        # identity on a sub-spoke, so it re-issued every 10 minutes forever.
        if self._is_role_subspoke(spoke_id):
            return {"status": "skipped", "reason": "role-subspoke",
                    "message": "role sub-spoke shares its parent agent's connection — "
                               "the parent carries the mTLS client cert"}
        # A (re)issue clears any revocation — this IS the "un-revoke".
        # Clear any revocation.
        try:
            (self.state.system_state.get("mtls_revoked", {}) or {}).pop(pk, None)
        except Exception:  # noqa: BLE001
            pass
        # Module type and the cert registry entry.
        module_type = ((self.spoke_module_types or {}).get(pk)
                       or (self.spoke_module_types or {}).get(spoke_id) or "")
        reg = self.state.system_state.setdefault("mtls_client_certs", {})
        entry = reg.get(pk)
        now = time.time()
        # Consecutive cert-less self-heal attempts carried into the rewritten
        # registry entry below, so the ceiling survives the re-issue that the
        # heal itself performs. An EXPLICIT force (operator re-issue, or the
        # <7d expiry renewal) is a deliberate "try again" and restores the full
        # budget — note `force` is still the caller's value here; the self-heal
        # sets it further down.
        heal_attempts = 0 if force else int((entry or {}).get("heal_attempts") or 0)
        # Renew 7 days before expiry (skip while the current cert has >7d left).
        if not force and entry and (entry.get("not_after_ts") or 0) - now > 7 * 86400:
            # Self-heal: the registry says a current cert exists, but if the spoke
            # is connected and NOT presenting a verified client cert, the cert file
            # is missing/stale on the spoke (e.g. the mtls-hub-client.* file-name
            # split left pre-split spokes with only the old mtls-client.* — the new
            # _present_client_cert looks for the dedicated file and presents
            # nothing). Re-push so the spoke gets a presentable cert + restarts to
            # present it — only when we can actually see the live ws (don't force
            # on unknown state).
            #
            # The 10-minute interval below PACES this; it does not bound it. Each
            # re-issue mints a fresh serial, so the spoke always sees changed=True
            # and always restarts — meaning any spoke whose cert the hub cannot
            # observe gets restarted every 10 minutes, forever. That is a real
            # fleet-wide outage loop, not a hypothetical: observed on live hosts
            # where the client cert never reaches the app (TLS terminated by an
            # intermediary), taking every role the agent hosts down with it.
            # So: give up after _MTLS_HEAL_MAX_ATTEMPTS consecutive failed heals
            # and leave the spoke connected-but-cert-less, which is degraded yet
            # STABLE, and record why. A verified identity resets the counter.
            # Spoke connected without presenting its cert.
            _ws = (self.active_connections or {}).get(pk)
            if _ws is not None and not getattr(_ws, "peer_cert_identity", None):
                _tries = int(entry.get("heal_attempts") or 0)
                # Give up after too many attempts.
                if _tries >= self._MTLS_HEAL_MAX_ATTEMPTS:
                    return {"status": "heal-exhausted",
                            "reason": "cert never presented",
                            "attempts": _tries,
                            "not_after": entry.get("not_after"),
                            "message": (
                                f"{spoke_id} has not presented a verified mTLS client "
                                f"cert after {_tries} re-push attempts; not re-issuing "
                                f"again (each re-push restarts the spoke). The cert is "
                                f"most likely never reaching the hub — check for TLS "
                                f"termination between this spoke and the hub.")}
                # At most one re-issue every 10 minutes.
                if (now - float(entry.get("issued_at") or 0)) >= 600:
                    logger.info(f"[mtls] {spoke_id} connected cert-less despite a "
                                f"current registry cert — re-pushing (cert file "
                                f"missing/stale on the spoke), attempt "
                                f"{_tries + 1}/{self._MTLS_HEAL_MAX_ATTEMPTS}")
                    heal_attempts = _tries + 1
                    force = True
            # Spoke presented its cert: reset the attempt counter.
            elif _ws is not None:
                # Verified identity observed — the heal worked (or was never
                # needed). Clear the strike count so a future genuine staleness
                # gets a full budget again.
                if entry.get("heal_attempts"):
                    entry["heal_attempts"] = 0
                    try:
                        self.state._mark_dirty()
                    except Exception:  # noqa: BLE001
                        pass
            # Cert is current: nothing to do.
            if not force:
                return {"status": "current", "not_after": entry.get("not_after")}
        # SANs: ab includes the pinned identities so _hub_request_authorized
        # matches its presented cert; other spokes just need a verified identity.
        # Start the SAN list with the spoke id; read pinned AppBuilder identities.
        sans = [spoke_id]
        gc = self.state.get_global_config() or {}
        pinned = [str(n).strip() for n in (gc.get("ab_cert_identities") or []) if str(n).strip()]
        is_bf = module_type == "ab" or spoke_id == "ab" or pk == "ab"
        if is_bf and pinned:
            # F-K4 hardening. The pinned AppBuilder SANs are not cosmetic: a cert
            # bearing them passes _hub_request_authorized (H1) and thereby unlocks
            # the fleet-wide reverse HUB_REQUEST channel — fleet RCE
            # (TRIGGER_ALL_UPDATES fans SPOKE_UPDATE to every spoke) + cross-tenant
            # log/roster harvest. But `is_bf` above is SELF-ASSERTED: module_type
            # and spoke_id are spoke-supplied at connect (main.py ~4535) and
            # spoofable. So an approved-but-ordinary spoke — e.g. one auto-approved
            # with only a *tenant-scoped* onboarding PSK — that simply claims
            # module_type "ab" would otherwise be minted this fleet-authority cert,
            # escalating one tenant's PSK into fleet-wide, cross-tenant RCE.
            #
            # Fix: bind the fleet-authority SANs to a designated AppBuilder spoke
            # (global_config["ab_spoke_ids"] = the spoke_id or primary key / stable
            # install-UUID of the real AppBuilder). It is auto-populated by TOFU
            # (trust-on-first-use) below — the first spoke to legitimately receive
            # the pinned cert after the operator labels it is locked in by UUID —
            # and can also be set explicitly by the operator. Once set it is
            # ENFORCED: only a designated spoke gets the pinned SANs; any other
            # claimant is refused them (it still receives an ordinary self-identity
            # cert) and flagged. This closes the self-assertion gap by default with
            # no operator action and without breaking the live AppBuilder.
            # Explicit allow-list of AppBuilder spoke ids.
            designated = {str(x).strip() for x in (gc.get("ab_spoke_ids") or []) if str(x).strip()}
            _autodesignated = False
            if designated:
                # Explicit allow-list set (by the operator, or by a prior TOFU
                # auto-designation below) → ENFORCE it. Only a designated spoke
                # gets the fleet-authority SANs; every other claimant is refused.
                _ab_ok = (spoke_id in designated) or (pk in designated)
            else:
                # TOFU (trust-on-first-use): no AppBuilder spoke designated yet, so
                # the FIRST spoke to legitimately receive the pinned cert (the
                # operator-deployed AppBuilder, which connects first) is locked in
                # by its stable install-UUID (pk). Persist it as ab_spoke_ids so
                # every LATER self-declared "ab" claimant is enforced against it and
                # refused — closing the self-assertion gap automatically, with no
                # operator action, without breaking the live AppBuilder. If a rogue
                # box ever wins the race it grabs the designation, but then the real
                # AppBuilder is refused → loud ab_identity_spoof + dead logs/AI, the
                # exact symptom an operator notices; they can override ab_spoke_ids.
                # The id to lock trust-on-first-use to, and any lock already held in memory.
                _lock = (pk or spoke_id or "").strip()
                _mem = getattr(self, "_ab_tofu_lock", None)
                if _mem and _mem != _lock:
                    # A prior TOFU grant this process locked a DIFFERENT spoke but
                    # its persistence to ab_spoke_ids failed (else `designated`
                    # would be set from global_config). Enforce the in-memory lock
                    # so a state-save outage cannot reopen the multi-grant window
                    # to a second self-declared "ab".
                    _ab_ok = False
                    designated = {_mem}
                else:
                    _ab_ok = bool(_lock)
                    if _ab_ok:
                        # Lock in-memory FIRST so the window is closed even if the
                        # durable write below fails.
                        self._ab_tofu_lock = _lock
                        designated = {_lock}
                        _autodesignated = True
                        try:
                            self.state.update_global_config({"ab_spoke_ids": [_lock]})
                            await self.state.save_state_now()
                        except Exception:  # noqa: BLE001
                            # Durable write failed — the in-memory lock still holds
                            # this process, so a later different claimant is refused
                            # above; it will persist on the next successful grant.
                            pass
            # Look up the spoke's remote IP for anomaly reports.
            try:
                _ab_ip = (self.spoke_telemetry.get(pk, {}) or {}).get("remote_ip")
            except Exception:  # noqa: BLE001
                _ab_ip = None
            _tm = getattr(self, "threat_monitor", None)
            # Allowed: add the pinned SANs and report the designation.
            if _ab_ok:
                sans = list(dict.fromkeys(pinned + [spoke_id]))
                # Visibility (never auto-blocks — severity warning): record every
                # grant of the fleet-authority SANs, noting whether it was an
                # operator-designated spoke or a legacy self-declared claim.
                if _tm is not None:
                    try:
                        _how = ("auto-designated (TOFU first-use)" if _autodesignated
                                else "designated" if (spoke_id in designated or pk in designated)
                                else "self-declared")
                        _tm.note_anomaly(
                            "ab_identity_autodesignated" if _autodesignated else "ab_identity_grant",
                            f"pinned AppBuilder (fleet-authority) SANs issued to "
                            f"spoke={spoke_id} pk={pk} module_type={module_type or '?'} "
                            f"tenant={self.state.get_spoke_tenant(pk) or 'unassigned'} "
                            f"basis={_how}",
                            _ab_ip, severity="warning")
                    except Exception:  # noqa: BLE001
                        pass
            else:
                # Operator designated the AppBuilder spoke(s) and this claimant is
                # NOT one of them — refuse the fleet-authority SANs (it still gets
                # an ordinary identity cert via the unchanged `sans=[spoke_id]`).
                logger.warning(
                    f"[F-K4] refused pinned AppBuilder SANs to non-designated "
                    f"spoke={spoke_id} pk={pk} (claimed module_type={module_type!r}); "
                    f"ab_spoke_ids={sorted(designated)}")
                self.record_spoke_event(spoke_id, "ab_identity_refused",
                                        f"claimed module_type={module_type!r} — not in ab_spoke_ids")
                if _tm is not None:
                    try:
                        _tm.note_anomaly(
                            "ab_identity_spoof",
                            f"non-designated spoke={spoke_id} pk={pk} claimed "
                            f"AppBuilder (module_type={module_type or '?'}) — pinned "
                            f"fleet-authority SANs REFUSED (ab_spoke_ids enforced)",
                            _ab_ip, severity="warning")
                    except Exception:  # noqa: BLE001
                        pass
        # Common name is the first SAN.
        cn = sans[0]
        key = None
        # Whether the spoke can generate its own key and CSR.
        csr_capable = bool((getattr(self, "spoke_mtls_csr_capable", None) or {}).get(pk))
        # Issue the certificate.
        try:
            # CSR-capable: ask the spoke for a CSR and sign it.
            if csr_capable:
                rr = await self.request_response(spoke_id, "SPOKE_MTLS_CSR",
                                                 {"cn": cn, "sans": sans}, timeout=30.0)
                d = rr.get("payload", {}).get("data", rr) if isinstance(rr, dict) else {}
                csr = (d or {}).get("csr") if isinstance(d, dict) else None
                # No CSR returned: fail.
                if not csr:
                    msg_ = (d or {}).get("message") if isinstance(d, dict) else None
                    logger.warning(f"[mtls] {spoke_id} returned no CSR: {msg_ or rr}")
                    return {"status": "error", "message": f"no CSR from spoke: {msg_ or 'timeout'}"}
                fullchain = mtls_ca.sign_csr(csr, cn, sans=sans, days=397)
            else:
                # Otherwise the hub generates both key and cert.
                fullchain, key = mtls_ca.issue_client_cert(cn, sans=sans, days=397)
        except Exception as e:  # noqa: BLE001
            # Issuance failed.
            logger.warning(f"[mtls] issue client cert for {spoke_id} failed: {e}")
            return {"status": "error", "message": str(e)}
        # Deliver the cert (and key, if hub-generated) to the spoke.
        try:
            _data = {"cert": fullchain, "sans": sans}
            if key:
                _data["key"] = key
            msg = Message(
                header=MessageHeader(message_id=str(uuid.uuid4()), timestamp=time.time(),
                                     sender_id="hub", destination_id=spoke_id),
                payload=MessagePayload(type="SPOKE_SET_MTLS_CLIENT_CERT", data=_data))
            await self.send_to_spoke(msg)
        except Exception as e:  # noqa: BLE001
            # Delivery failed.
            logger.warning(f"[mtls] deliver client cert to {spoke_id} failed: {e}")
            return {"status": "error", "message": str(e)}
        # Record metadata only (never the private key).
        na_iso, na_ts, serial = "", 0.0, ""
        # Parse the leaf cert for its expiry and serial.
        try:
            from cryptography import x509
            end = "-----END CERTIFICATE-----"
            leaf = x509.load_pem_x509_certificate((fullchain.split(end)[0] + end).encode())
            # Newer cryptography exposes a UTC-aware accessor.
            try:
                na = leaf.not_valid_after_utc
            except Exception:  # noqa: BLE001
                na = leaf.not_valid_after
            na_iso, na_ts, serial = na.isoformat(), na.timestamp(), format(leaf.serial_number, "x")
        except Exception:  # noqa: BLE001
            pass
        # Record the registry entry.
        reg[pk] = {"spoke_id": spoke_id, "module_type": module_type, "san": sans, "cn": cn,
                   "issued_at": now, "not_after": na_iso, "not_after_ts": na_ts,
                   "serial": serial, "source": "hub-ca", "ab": bool(is_bf),
                   "heal_attempts": heal_attempts,
                   # The superseded cert stays acceptable for binding until the
                   # spoke restarts with the new one (delivery can fail).
                   "prev_serial": (entry or {}).get("serial", ""),
                   "key_custody": "spoke-csr" if csr_capable else "hub-generated"}
        # Persist the registry.
        self.state.system_state["mtls_client_certs"] = reg
        try:
            await self.state.save_state_now()
        except Exception:  # noqa: BLE001
            pass
        # Record the event.
        try:
            self.record_spoke_event(spoke_id, "mtls_cert_provisioned",
                                    f"san={','.join(sans)} exp={na_iso}")
        except Exception:  # noqa: BLE001
            pass
        # Log and report success.
        logger.info(f"[mtls] provisioned Hub-CA client cert for {spoke_id} "
                    f"(san={sans}, exp={na_iso})")
        return {"status": "SUCCESS", "san": sans, "not_after": na_iso}

    async def _provision_spoke_mtls_cert_safe(self, spoke_id: str) -> None:
        """Fire-and-forget wrapper for the connect-time issuance task."""
        # Run the provisioning; failures are only logged.
        try:
            await self._provision_spoke_mtls_cert(spoke_id)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[mtls] provision client cert for {spoke_id} failed: {e}")

    async def _revoke_spoke_mtls_cert(self, spoke_id: str) -> Dict[str, Any]:
        """Revoke a spoke's Hub-CA mTLS client cert: tell it to delete + stop
        presenting it (reconnect cert-less), drop it from the registry, and mark it
        revoked so auto-provision won't re-mint until an explicit (re)issue."""
        # Primary key.
        pk = self._primary_key(spoke_id)
        # Tell the spoke to delete its cert.
        try:
            msg = Message(
                header=MessageHeader(message_id=str(uuid.uuid4()), timestamp=time.time(),
                                     sender_id="hub", destination_id=spoke_id),
                payload=MessagePayload(type="SPOKE_CLEAR_MTLS_CLIENT_CERT", data={}))
            await self.send_to_spoke(msg)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[mtls] clear cert on {spoke_id} failed: {e}")
        # Remove it from the registry and record the revocation.
        prev = (self.state.system_state.setdefault("mtls_client_certs", {})).pop(pk, None)
        self.state.system_state.setdefault("mtls_revoked", {})[pk] = {
            "spoke_id": spoke_id, "revoked_at": time.time(),
            "serial": (prev or {}).get("serial", "")}
        # Enforcement: the revoked serials are refused at connect even if the
        # spoke (or a thief) keeps presenting the cert; the identity loses its
        # binding so only an explicit re-issue lets it enroll again.
        # Record the current, previous and bound serials as revoked.
        try:
            _na = float((prev or {}).get("not_after_ts") or 0)
            for _s in ((prev or {}).get("serial", ""), (prev or {}).get("prev_serial", "")):
                self._mtls_record_revoked_serial(pk, _s, _na)
            _bound = (self.state.system_state.get("mtls_bound", {}) or {}).pop(pk, None)
            if _bound and _bound.get("serial"):
                self._mtls_record_revoked_serial(pk, _bound["serial"], _na)
        except Exception:  # noqa: BLE001
            pass
        # Persist.
        try:
            await self.state.save_state_now()
        except Exception:  # noqa: BLE001
            pass
        # Record the event.
        try:
            self.record_spoke_event(spoke_id, "mtls_cert_revoked", "")
        except Exception:  # noqa: BLE001
            pass
        # Actively sever any established (nailed-up) WebSocket connection to prevent zombie session persistence
        try:
            ws = self.active_connections.get(pk)
            if ws is not None:
                logger.warning(f"[mtls] Actively severing live socket for revoked spoke {spoke_id} (pk={pk})")
                await ws.close(code=4403, reason="mTLS client cert revoked")
        except Exception as e:  # noqa: BLE001
            logger.debug(f"[mtls] Socket close exception on revoke for {spoke_id}: {e}")
        # Log and report success.
        logger.info(f"[mtls] revoked Hub-CA client cert for {spoke_id}")
        return {"status": "SUCCESS", "spoke_id": spoke_id}

    async def run_mtls_renewal_loop(self):
        """Renew Hub-CA mTLS client certs 7 days before expiry. Every hour, re-issue
        (force) any CONNECTED spoke whose registry cert is within 7 days of expiry —
        spokes stay connected for months, so on-connect renewal alone would let a
        cert expire. Best-effort; never raises out of the loop."""
        # Loop forever, hourly.
        while True:
            try:
                await asyncio.sleep(3600)
                # Skip when auto-provisioning is off.
                if not (self.state.system_state.get("global_config", {}) or {}).get(
                        "mtls_ca_auto_provision", True):
                    continue
                # Registry, current time and connected spokes.
                reg = self.state.system_state.get("mtls_client_certs", {}) or {}
                now = time.time()
                active = set((self.active_connections or {}).keys())
                # CA rollover: the Hub Local CA (10y) must never silently lapse — if
                # it does, EVERY client cert stops verifying at once. Well before
                # expiry (90d), mint a fresh CA, keep the old one trusted so its
                # already-issued leaves keep working through the overlap, hot-reload
                # the listener trust, and force-reissue connected spokes onto the new
                # CA. Naturally one-shot: after rollover the CA is 10y out again.
                # Roll the CA if it is within 90 days of expiry.
                try:
                    from security import mtls_ca as _mtls_ca
                    from security import mtls as _mtls_mod
                    ca_exp = _mtls_ca.ca_not_after_ts()
                    if ca_exp and (ca_exp - now) <= 90 * 86400:
                        logger.warning("[mtls] Hub Local CA within 90d of expiry — "
                                       "rolling it over (old CA stays trusted for its "
                                       "issued leaves).")
                        _mtls_ca.rollover_ca()
                        try:
                            _mtls_mod.reload_client_ca()  # live listener trusts new+retired CA
                        except Exception as ex:  # noqa: BLE001
                            logger.warning(f"[mtls] CA rollover trust reload failed: {ex}")
                        # Reissue every connected spoke from the new CA now, so nobody
                        # waits on the 7d leaf window with a soon-dead CA.
                        # Reissue each connected spoke's cert from the new CA.
                        for pk2, e2 in list(reg.items()):
                            if pk2 not in active:
                                continue
                            sid2 = e2.get("spoke_id") or pk2
                            try:
                                await self._provision_spoke_mtls_cert(sid2, force=True)
                            except Exception as ex:  # noqa: BLE001
                                logger.warning(f"[mtls] CA-rollover reissue for {sid2} failed: {ex}")
                except Exception as ex:  # noqa: BLE001
                    logger.warning(f"[mtls] CA expiry check failed: {ex}")
                # Renew connected spokes' certs within 7 days of expiry.
                for pk, e in list(reg.items()):
                    if pk not in active:
                        continue
                    if (e.get("not_after_ts") or 0) - now <= 7 * 86400:
                        sid = e.get("spoke_id") or pk
                        logger.info(f"[mtls] renewing client cert for {sid} (<7d to expiry)")
                        try:
                            await self._provision_spoke_mtls_cert(sid, force=True)
                        except Exception as ex:  # noqa: BLE001
                            logger.warning(f"[mtls] renew for {sid} failed: {ex}")
            except asyncio.CancelledError:
                # Stop on cancellation.
                break
            except Exception as e:  # noqa: BLE001
                # Log and keep looping on other errors.
                logger.warning(f"[mtls] renewal loop error: {e}")

    def _hub_request_authorized(self, spoke_id: str,
                                peer_cert_identity=None) -> bool:
        """H1: is this connection allowed to use the reverse HUB_REQUEST channel?

        The channel is AppBuilder's tool — it finds problems and fixes them, so it
        legitimately needs every tenant's logs (GET_LOGS), the full fleet roster
        (GET_SPOKE_STATUS), the bug-report handoff, and the fleet TRIGGER_*
        update actions (to push fixes). But "approved + signed" was the ONLY
        gate, so ANY approved spoke — a malicious tenant-added one, or a
        compromised box — inherited fleet-wide RCE (TRIGGER_ALL_UPDATES fans
        SPOKE_UPDATE to every spoke/agent) and cross-tenant log harvest.

        The gate is **cert-bound**, not ``spoke_id``-bound. ``spoke_id`` is
        hostname-derived and spoofable (name a box ``ab``), and casing is a
        nuisance; identity is the verified TLS client cert instead. An operator
        labels a specific Let's Encrypt-issued cert as "the AppBuilder cert" (the
        LE-module checkbox → ``global_config['ab_cert_identities']``, a
        list of DNS names); the hub pins that cert's identity; a HUB_REQUEST is
        authorized **only** when the calling connection presented that cert over
        mTLS. mTLS off / no cert / extraction failed / mismatch → denied.

        Rule: ``AppBuilder rights ⟺ mTLS on AND the connection's verified client
        cert matches the pinned AppBuilder cert. Anything else → denied.``

        ``peer_cert_identity`` is the tuple of SAN DNS names (subject-CN fallback)
        captured for this connection by the ``/ws/spoke`` route (None when mTLS
        off / no cert presented / extraction failed). Fail-closed: None or no
        pinned cert → deny. Everything else is denied and logged so attempted
        abuse surfaces in diagnostics."""
        # AppBuilder cert identities the operator pinned.
        pinned = (self.state.get_global_config() or {}).get(
            "ab_cert_identities", []) or []
        if not pinned:
            # No cert designated as AppBuilder → the channel is closed (fail-closed
            # default). AppBuilder is dormant until the operator issues + labels a
            # dedicated cert.
            return False
        if not peer_cert_identity:
            # mTLS off / no client cert presented / extraction failed → deny.
            return False
        # Allowed only if the presented cert names a pinned identity.
        return any(name in pinned for name in peer_cert_identity)

    async def handle_hub_request(self, spoke_id: str, req: Dict[str, Any],
                                 peer_cert_identity=None, *, on_status=None) -> Dict[str, Any]:
        """Dispatch a HUB_REQUEST from an approved agent and return a result dict.

        This is the reverse of the normal Hub->spoke command direction: an
        approved agent (e.g. AppBuilder) asks the Hub to do something and
        receives a correlated, signed HUB_RESPONSE. Only approved, signed
        senders reach this method (the message loop drops everyone else),
        and only a connection presenting the pinned AppBuilder client cert over
        mTLS is authorized to use the channel (H1) — see _hub_request_authorized.
        """
        # Request type.
        req_type = req.get("type", "") if isinstance(req, dict) else ""
        # H1: the whole reverse channel (fleet RCE + cross-tenant logs + roster)
        # is AppBuilder's tool. Deny every other approved spoke before dispatch so
        # a malicious/compromised spoke can't escalate to fleet-wide action.
        # Deny and record unauthorized callers.
        if not self._hub_request_authorized(spoke_id, peer_cert_identity):
            logger.warning(
                f"[H1] denied HUB_REQUEST '{req_type}' from {spoke_id}: not "
                f"authorized (AppBuilder client cert required; label a cert in the "
                f"LE module and present it over mTLS).")
            self.record_spoke_event(spoke_id, "hub_request_denied",
                                    f"type={req_type} — AppBuilder client cert required")
            return {"status": "error",
                    "message": "not authorized for HUB_REQUEST (AppBuilder role required)"}
        # Dispatch by request type.
        try:
            if req_type == "LLM_PR_SUMMARY":
                return await self.llm_pool.ab_pr_summary(req, peer_cert_identity)
            if req_type == "LLM_COMPLETE":
                return await self.llm_pool.ab_complete(req, peer_cert_identity, on_status=on_status)
            # Return all logs, minus security lines (AB files public GitHub issues).
            if req_type == "GET_LOGS":
                out = await asyncio.to_thread(self.collect_all_logs)
                return {"logs": drop_security_lines(out.get("logs", []))}

            # Slow routes/commands, timeouts and host load for AppBuilder's health check.
            if req_type == "GET_HEALTH_REPORT":
                report = await asyncio.to_thread(_perf_telemetry.build_report, self)
                report["spoke_queues"] = await self._spoke_queue_snapshot()
                report["fleet"] = self._cached_fleet_health()
                return report

            # Return only error lines, minus security lines.
            if req_type == "GET_ERROR_LOGS":
                out = await asyncio.to_thread(self.collect_error_logs)
                return {"logs": drop_security_lines(out.get("logs", []))}

            # Trigger a hub update.
            if req_type == "TRIGGER_UPDATE":
                return await self.perform_update(force=bool(req.get("force", False)))

            # Trigger spoke updates.
            if req_type == "TRIGGER_SPOKE_UPDATES":
                return await self.update_spokes_only()

            # Trigger agent updates.
            if req_type == "TRIGGER_AGENT_UPDATES":
                return await self.update_agents_only()

            # Trigger everything.
            if req_type == "TRIGGER_ALL_UPDATES":
                hub = await self.perform_update(force=bool(req.get("force", False)))
                spokes = await self.update_spokes_only()
                agents = await self.update_agents_only()
                return {"hub": hub, "spokes": spokes, "agents": agents}

            # Report connections, approvals, types and recovery state.
            if req_type == "GET_SPOKE_STATUS":
                return {
                    "active_connections": list(self.active_connections.keys()),
                    "approved": {sid: bool(approved) for sid, approved in self.approved_modules.items()},
                    "module_types": dict(self.spoke_module_types),
                    # Per-spoke recovery state for the watchdog. ab reads
                    # this to suppress filing while the hub is recovering
                    # (in_progress) and to escalate only on give_up (so a human
                    # sees "venv/interpreter missing — needs reinstall", not a
                    # generic missing-heartbeat). The WebUI Diagnostics view
                    # renders the same fields.
                    "recovery": {
                        sid: {
                            "attempts": st.get("attempts", 0),
                            "in_progress": bool(st.get("in_progress", False)),
                            "gave_up": bool(st.get("gave_up", False)),
                            "manual_pause": bool(st.get("manual_pause", False)),
                            "last_action": st.get("last_action", ""),
                            "last_error": st.get("last_error", ""),
                            "last_crash_sig": st.get("last_crash_sig", ""),
                            "next_retry_ts": st.get("next_retry_ts", 0),
                            "last_attempt_ts": st.get("last_attempt_ts", 0),
                        }
                        for sid, st in self.spoke_recovery.items()
                    },
                }

            # "File a Bug" handoff: ab enumerates filed reports, pulls the
            # full artifacts (console/HTML/screenshot) for AI-fix context, and
            # marks them filed so the same report is never filed twice. The
            # short [bug-report] marker line in the hub log is what ab's
            # scan_bugs filters on; these handlers carry the payload.
            if req_type == "GET_BUG_REPORTS":
                # List bug reports and mark those awaiting approval.
                reports = self._list_bug_reports()
                # Feature requests are gated on admin approval: ab must not
                # file/work an unapproved feature. We still SEND them (annotated
                # gated_pending_approval=True) so ab can count "awaiting
                # approval" for its diagnostics — but scan_bugs skips filing them,
                # and GET_BUG_REPORT (below) denies the full fetch. Bugs, and any
                # feature already approved/filed/fixed, are not gated.
                for r in reports:
                    r["gated_pending_approval"] = self._bug_feature_gated(r)
                # Log counts and return them.
                gated = sum(1 for r in reports if r.get("gated_pending_approval"))
                unfiled = sum(1 for r in reports if not r.get("filed"))
                logger.info(
                    f"[bug-report] GET_BUG_REPORTS from {spoke_id}: "
                    f"{len(reports)} total, {unfiled} unfiled, {gated} feature(s) awaiting approval"
                )
                return {"reports": reports}

            if req_type == "GET_BUG_REPORT":
                # Load the report.
                rid = req.get("id", "")
                rep = await asyncio.to_thread(self._get_bug_report, rid)
                # Defense in depth: never hand a full unapproved-feature report to
                # ab (it would file + work it). The admin approves first.
                # Withhold reports still awaiting approval.
                if rep and self._bug_feature_gated(rep):
                    logger.info(
                        f"[bug-report] GET_BUG_REPORT id={rid} from {spoke_id}: "
                        f"GATED (feature awaiting admin approval)"
                    )
                    return {"gated_pending_approval": True, "id": rid}
                # Log and return the report.
                logger.info(
                    f"[bug-report] GET_BUG_REPORT id={rid} from {spoke_id}: "
                    f"{'hit' if rep else 'miss'}"
                )
                return rep

            if req_type == "MARK_BUG_FILED":
                # Mark the report as filed, log and report the outcome.
                rid = req.get("id", "")
                issue_url = req.get("issue_url", "")
                ok = await asyncio.to_thread(self._mark_bug_filed, rid, issue_url)
                logger.info(
                    f"[bug-report] MARK_BUG_FILED id={rid} url={issue_url} "
                    f"from {spoke_id}: {'ok' if ok else 'not_found'}"
                )
                return {"status": "ok" if ok else "not_found"}

            if req_type == "MARK_BUG_IN_PROGRESS":
                # ab started actively working this report's issue → the LM UI
                # shows "In Progress" so the user knows it's being worked on.
                # Mark it in progress, log and report the outcome.
                rid = req.get("id", "")
                issue_url = req.get("issue_url", "")
                ok = await asyncio.to_thread(self._mark_bug_in_progress, rid, issue_url)
                logger.info(
                    f"[bug-report] MARK_BUG_IN_PROGRESS id={rid} url={issue_url} "
                    f"from {spoke_id}: {'ok' if ok else 'not_found'}"
                )
                return {"status": "ok" if ok else "not_found"}

            if req_type == "MARK_BUG_FIXED":
                # ab closed the GitHub issue for this report → the LM UI shows
                # "Fixed" + the issue link.
                # Mark it fixed, log and report the outcome.
                rid = req.get("id", "")
                issue_url = req.get("issue_url", "")
                ok = await asyncio.to_thread(self._mark_bug_fixed, rid, issue_url)
                logger.info(
                    f"[bug-report] MARK_BUG_FIXED id={rid} url={issue_url} "
                    f"from {spoke_id}: {'ok' if ok else 'not_found'}"
                )
                return {"status": "ok" if ok else "not_found"}

            if req_type == "MARK_BUG_CLOSED":
                # The issue was closed WITHOUT a fix → distinct "Closed (not fixed)".
                # Mark it closed, log and report the outcome.
                rid = req.get("id", "")
                issue_url = req.get("issue_url", "")
                ok = await asyncio.to_thread(self._mark_bug_closed, rid, issue_url)
                logger.info(
                    f"[bug-report] MARK_BUG_CLOSED id={rid} url={issue_url} "
                    f"from {spoke_id}: {'ok' if ok else 'not_found'}"
                )
                return {"status": "ok" if ok else "not_found"}

            if req_type == "MARK_BUG_DUPLICATE":
                # ab matched this report to an EXISTING issue (recurrence/same
                # error) instead of filing a new one → the LM UI shows "Duplicate"
                # linking that same issue.
                # Mark it a duplicate, log and report the outcome.
                rid = req.get("id", "")
                issue_url = req.get("issue_url", "")
                ok = await asyncio.to_thread(self._mark_bug_duplicate, rid, issue_url)
                logger.info(
                    f"[bug-report] MARK_BUG_DUPLICATE id={rid} url={issue_url} "
                    f"from {spoke_id}: {'ok' if ok else 'not_found'}"
                )
                return {"status": "ok" if ok else "not_found"}

            # NetBox IPAM spoke (API-only, no cert helper) owns the cert-install
            # KNOWLEDGE and relays the actual install to the netbox-server agent
            # (the NetBox web host, which has nginx + the root sudoers helper).
            # The spoke validated the fullchain/privkey pair in-process before
            # sending; the hub resolves the agent from its netbox_server_agents
            # registry (no agent_id pushed to the spoke) and runs INSTALL_CERT
            # there, returning the agent's result. See _cert_target_spoke
            # (netbox-server branch) + request_response.
            if req_type == "RELAY_NETBOX_CERT":
                # DEPRECATED (tiered Hub→Spoke→Agent): the ipam spoke is now a
                # cert custodian + agent host — it installs the cert by driving
                # its OWN hosted Agent (WRITE_FILE + RUN_COMMAND), never bouncing
                # back to the hub. This handler stays only so a transitional
                # old spoke gets a clear message instead of an unknown-request
                # error. Update the netbox spoke to the agent-host build.
                logger.warning("[cert] RELAY_NETBOX_CERT from %s is DEPRECATED — "
                               "the ipam spoke now installs via its hosted Agent; "
                               "update the netbox spoke.", spoke_id)
                return {"status": "ERROR",
                        "message": ("RELAY_NETBOX_CERT is retired — the ipam spoke "
                                    "installs the cert via its hosted Agent now. "
                                    "Update the netbox spoke to the agent-host build.")}

            # Unknown request type.
            logger.warning(f"Unknown HUB_REQUEST type '{req_type}' from {spoke_id}")
            return {"status": "error", "message": f"unknown request type: {req_type}"}
        except Exception as e:
            # Any handler error is returned as an error result.
            logger.error(f"HUB_REQUEST '{req_type}' from {spoke_id} failed: {e}")
            return {"status": "error", "message": str(e)}

    # Seconds between simulations-cache flushes.
    _SIM_CACHE_FLUSH_INTERVAL_S = 30
    # Warm-load only bridges the seconds-long reconnect gap after a restart, so a
    # persisted telemetry frame older than this is dropped rather than shown —
    # stops a rename-orphaned "ghost" spoke frame from resurrecting on restart.
    _WARM_LOAD_MAX_AGE_S = 1800   # 30 min

    def _sim_cache_tenant_of(self, spoke_pk: str) -> str:
        """Group simulations_cache (keyed by spoke primary key) into per-tenant
        shards. Spokes with no tenant binding go to an ``_unassigned`` shard so
        they still persist/warm-load."""
        # Look up the tenant, defaulting to "_unassigned".
        try:
            return self.state.get_spoke_tenant(spoke_pk) or "_unassigned"
        except Exception:  # noqa: BLE001
            return "_unassigned"

    def _load_simulations_cache(self) -> None:
        """Warm-start simulations_cache from per-tenant encrypted shards (best-
        effort) so the Clients/VM Server views seed on a restart instead of
        blank-until-reconnect. One-time migration from the legacy shared file."""
        # Load per-tenant shards, migrating any legacy single file first.
        try:
            # Imports for encryption and sharded storage.
            from security.encryption import hub_encryption
            from tenant_sharded import migrate_legacy, shard_load
            # Decrypt and encrypt helpers.
            _dec = lambda b: hub_encryption.decrypt(b)  # noqa: E731
            _enc = lambda s: hub_encryption.encrypt(s)  # noqa: E731
            # Migrate the legacy file into shards.
            migrate_legacy(self.state.data_dir, "simulations", "simulations_cache.json",
                           tenant_of=self._sim_cache_tenant_of, decrypt=_dec, encrypt=_enc)
            # Load the shards.
            data = shard_load(self.state.data_dir, "simulations", "simulations_cache.json",
                              decrypt=_dec) or {}
            # Drop ANCIENT frames on warm-load. Warm-start only exists to bridge
            # the few-seconds reconnect gap after a restart, so a frame older than
            # _WARM_LOAD_MAX_AGE_S has no value — and worse, a spoke that was
            # renamed (e.g. the -spoke/-agent id change) leaves a stale entry
            # under its OLD id that the live spoke never overwrites; a restart
            # would warm-load that GHOST and show it (old agent version / VM
            # count) until the operator manually clears it. Dropping stale frames
            # here makes a restart never resurrect a ghost — the live relay
            # repopulates the real host within seconds.
            # Keep only fresh frames, counting the stale ones dropped.
            _now = time.time()
            loaded, _dropped = {}, 0
            for k, v in data.items():
                if not isinstance(v, dict):
                    continue
                _ft = v.get("fetched_at")
                if isinstance(_ft, (int, float)) and (_now - _ft) > self._WARM_LOAD_MAX_AGE_S:
                    _dropped += 1
                    continue
                loaded[str(k)] = v
            # Install the loaded cache and log what happened.
            self.simulations_cache = loaded
            if self.simulations_cache or _dropped:
                logger.info("simulations_cache: warm-loaded %d spoke payload(s) from shards"
                            "%s", len(self.simulations_cache),
                            f" ({_dropped} stale ghost frame(s) dropped)" if _dropped else "")
        except Exception as e:  # noqa: BLE001
            # Start empty on failure.
            logger.warning("simulations_cache warm load failed: %s — starting empty", e)

    def _save_simulations_cache(self) -> None:
        """Encrypted per-tenant shard write of simulations_cache. Never raises — a
        failed persist must not break telemetry ingest."""
        # Write the cache as encrypted per-tenant shards.
        try:
            from security.encryption import hub_encryption
            from tenant_sharded import shard_save
            shard_save(self.state.data_dir, "simulations", "simulations_cache.json",
                       self.simulations_cache, tenant_of=self._sim_cache_tenant_of,
                       encrypt=lambda s: hub_encryption.encrypt(s))
        except Exception as e:  # noqa: BLE001
            # Log failures only.
            logger.warning("simulations_cache persist failed: %s", e)

    def _load_central_hub_status(self) -> None:
        """Warm-start central_hub_status from per-tenant encrypted shards so the
        centralized-mode Checks/Central/Hardware dashboards seed on a restart
        instead of blank-until-first-poll. One-time migration from legacy file."""
        # Load per-tenant shards, migrating any legacy file first.
        try:
            from security.encryption import hub_encryption
            from tenant_sharded import migrate_legacy, shard_load
            _dec = lambda b: hub_encryption.decrypt(b)  # noqa: E731
            _enc = lambda s: hub_encryption.encrypt(s)  # noqa: E731
            migrate_legacy(self.state.data_dir, "simulations", "central_hub_status.json",
                           tenant_of=lambda k: k, decrypt=_dec, encrypt=_enc)
            data = shard_load(self.state.data_dir, "simulations", "central_hub_status.json",
                              decrypt=_dec) or {}
            # Keep dict entries only, and log the count.
            self.central_hub_status = {str(k): v for k, v in data.items()
                                       if isinstance(v, dict)}
            if self.central_hub_status:
                logger.info("central_hub_status: warm-loaded %d tenant status block(s) from shards",
                            len(self.central_hub_status))
        except Exception as e:  # noqa: BLE001
            # Start empty on failure.
            logger.warning("central_hub_status warm load failed: %s — starting empty", e)

    def _save_central_hub_status(self) -> None:
        """Encrypted per-tenant shard write of central_hub_status. Never raises — a
        failed persist must not break the poll loop. Called once per poll cycle."""
        # Write the status as encrypted per-tenant shards.
        try:
            from security.encryption import hub_encryption
            from tenant_sharded import shard_save
            shard_save(self.state.data_dir, "simulations", "central_hub_status.json",
                       self.central_hub_status, tenant_of=lambda k: k,
                       encrypt=lambda s: hub_encryption.encrypt(s))
        except Exception as e:  # noqa: BLE001
            # Log failures only.
            logger.warning("central_hub_status persist failed: %s", e)

    def _load_mist_hub_status(self) -> None:
        """Warm-start mist_hub_status from per-tenant encrypted shards so the
        centralized-mode Checks/Mist/Hardware dashboards seed on a restart
        instead of blank-until-first-poll. One-time migration from legacy file.
        Mirror of _load_central_hub_status (separate product, not shared)."""
        # Load per-tenant shards, migrating any legacy file first.
        try:
            from security.encryption import hub_encryption
            from tenant_sharded import migrate_legacy, shard_load
            _dec = lambda b: hub_encryption.decrypt(b)  # noqa: E731
            _enc = lambda s: hub_encryption.encrypt(s)  # noqa: E731
            migrate_legacy(self.state.data_dir, "simulations", "mist_hub_status.json",
                           tenant_of=lambda k: k, decrypt=_dec, encrypt=_enc)
            data = shard_load(self.state.data_dir, "simulations", "mist_hub_status.json",
                              decrypt=_dec) or {}
            # Keep dict entries only, and log the count.
            self.mist_hub_status = {str(k): v for k, v in data.items()
                                    if isinstance(v, dict)}
            if self.mist_hub_status:
                logger.info("mist_hub_status: warm-loaded %d tenant status block(s) from shards",
                            len(self.mist_hub_status))
        except Exception as e:  # noqa: BLE001
            # Start empty on failure.
            logger.warning("mist_hub_status warm load failed: %s — starting empty", e)

    def _save_mist_hub_status(self) -> None:
        """Encrypted per-tenant shard write of mist_hub_status. Never raises — a
        failed persist must not break the poll loop. Called once per poll cycle.
        Mirror of _save_central_hub_status."""
        # Write the status as encrypted per-tenant shards.
        try:
            from security.encryption import hub_encryption
            from tenant_sharded import shard_save
            shard_save(self.state.data_dir, "simulations", "mist_hub_status.json",
                       self.mist_hub_status, tenant_of=lambda k: k,
                       encrypt=lambda s: hub_encryption.encrypt(s))
        except Exception as e:  # noqa: BLE001
            # Log failures only.
            logger.warning("mist_hub_status persist failed: %s", e)

    def _load_central_on_prem_hub_status(self) -> None:
        """Warm-start central_on_prem_hub_status from per-tenant encrypted shards
        so the centralized-mode Central On-Prem dashboards seed on a restart
        instead of blank-until-first-poll. Mirror of _load_central_hub_status
        (separate shard file so cloud Central and Central On-Prem never share
        persisted status)."""
        # Load per-tenant shards, migrating any legacy file first.
        try:
            from security.encryption import hub_encryption
            from tenant_sharded import migrate_legacy, shard_load
            _dec = lambda b: hub_encryption.decrypt(b)  # noqa: E731
            _enc = lambda s: hub_encryption.encrypt(s)  # noqa: E731
            migrate_legacy(self.state.data_dir, "simulations", "central_on_prem_hub_status.json",
                           tenant_of=lambda k: k, decrypt=_dec, encrypt=_enc)
            data = shard_load(self.state.data_dir, "simulations", "central_on_prem_hub_status.json",
                              decrypt=_dec) or {}
            # Keep dict entries only, and log the count.
            self.central_on_prem_hub_status = {str(k): v for k, v in data.items()
                                               if isinstance(v, dict)}
            if self.central_on_prem_hub_status:
                logger.info("central_on_prem_hub_status: warm-loaded %d tenant status block(s) from shards",
                            len(self.central_on_prem_hub_status))
        except Exception as e:  # noqa: BLE001
            # Start empty on failure.
            logger.warning("central_on_prem_hub_status warm load failed: %s — starting empty", e)

    def _save_central_on_prem_hub_status(self) -> None:
        """Encrypted per-tenant shard write of central_on_prem_hub_status. Never
        raises — a failed persist must not break the poll loop. Called once per
        poll cycle by the Central On-Prem poller instance. Mirror of
        _save_central_hub_status (separate shard file)."""
        # Write the status as encrypted per-tenant shards.
        try:
            from security.encryption import hub_encryption
            from tenant_sharded import shard_save
            shard_save(self.state.data_dir, "simulations", "central_on_prem_hub_status.json",
                       self.central_on_prem_hub_status, tenant_of=lambda k: k,
                       encrypt=lambda s: hub_encryption.encrypt(s))
        except Exception as e:  # noqa: BLE001
            # Log failures only.
            logger.warning("central_on_prem_hub_status persist failed: %s", e)

    def reset_derived_cache(self, tenant: "Optional[str]" = None) -> dict:
        """Corruption recovery: wipe DERIVED/cache/history state — the sharded
        simulations stores (check_health, poll_window, client_count,
        simulations_cache, central_hub_status, mist_hub_status) — both the tenant shard FILES and
        the resident in-memory dicts, globally or for one tenant.

        INVARIANT: NEVER touches config/identity (state.json,
        simulations_store.json = tenant config + spoke PSKs, sessions, tokens), so
        a reset can't orphan a spoke or log anyone out. The derived data
        regenerates from the next poll/telemetry cycle. Clearing the in-memory
        dicts is essential — deleting files alone would let the next save re-write
        the (possibly corrupt) resident data straight back. Best-effort per store.
        """
        # Shard reset helpers and the Central poller's history stores.
        from tenant_sharded import reset_tenant_files, reset_all_tenant_files
        poller = getattr(self, "central_hub_poller", None)
        stores = [getattr(poller, a, None) for a in ("_health", "_cpw", "_cc")] if poller else []
        # MistHubPoller owns its own Mist health/poll-window/client-count stores
        # (separate product). Wipe them alongside Central's on a reset.
        mist_poller = getattr(self, "mist_hub_poller", None)
        stores += [getattr(mist_poller, a, None) for a in ("_health", "_cpw", "_cc")] if mist_poller else []
        # The Central On-Prem poller owns its own on-prem health/poll-window/
        # client-count stores (separate shard files). Wipe them too on a reset.
        on_prem_poller = getattr(self, "central_on_prem_hub_poller", None)
        stores += [getattr(on_prem_poller, a, None) for a in ("_health", "_cpw", "_cc")] if on_prem_poller else []
        # One tenant: drop its status blocks, cache entries, history and shard files.
        if tenant:
            t = str(tenant)
            try:
                # Each removal is best-effort.
                self.central_hub_status.pop(t, None)
            except Exception:  # noqa: BLE001
                pass
            try:
                self.mist_hub_status.pop(t, None)
            except Exception:  # noqa: BLE001
                pass
            try:
                self.central_on_prem_hub_status.pop(t, None)
            except Exception:  # noqa: BLE001
                pass
            try:
                # Drop that tenant's simulation frames.
                for pk in [pk for pk in list(self.simulations_cache)
                           if self._sim_cache_tenant_of(pk) == t]:
                    self.simulations_cache.pop(pk, None)
                self._sim_cache_dirty = True
            except Exception:  # noqa: BLE001
                pass
            # Forget the tenant in each history store.
            for store in stores:
                try:
                    if store:
                        store.forget(t)
                except Exception:  # noqa: BLE001
                    pass
            # Delete the tenant's shard files.
            files = reset_tenant_files(self.state.data_dir, t)
        else:
            # All tenants: clear everything.
            try:
                self.central_hub_status.clear()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.mist_hub_status.clear()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.central_on_prem_hub_status.clear()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.simulations_cache.clear()
                self._sim_cache_dirty = True
            except Exception:  # noqa: BLE001
                pass
            # Clear each history store.
            for store in stores:
                try:
                    if store:
                        store.clear()
                except Exception:  # noqa: BLE001
                    pass
            # Delete all shard files.
            files = reset_all_tenant_files(self.state.data_dir)
        # Log and report.
        logger.warning("reset_derived_cache: scope=%s removed %d shard file(s)",
                       tenant or "ALL", files)
        return {"status": "ok", "scope": tenant or "all", "files_removed": files}

    # A Proxmox host claimed by TWO cs spokes is normal-but-transient: an agent
    # that re-dials a different spoke leaves its OLD spoke re-publishing a frozen
    # copy, and relay_payload retains stale hosts on purpose (right for a briefly
    # offline agent, wrong forever). The VM view already prefers the freshest
    # copy, so this is not a correctness fix — it stops the duplicate existing at
    # all, so every other consumer of the cache sees one owner per host.
    _DUAL_HOME_STALE_S = 600.0     # loser must be this far behind the winner
    # Seconds between reconcile passes.
    _DUAL_HOME_INTERVAL_S = 300.0

    async def run_dual_home_reconcile_loop(self):
        """Evict a Proxmox host from the cs spoke that no longer owns it.

        Fires ONLY on positive evidence: another spoke reports the same host with
        a materially fresher ``last_seen``. Never evicts a host only one spoke
        claims, and never on age alone -- an agent that is merely offline keeps
        its row, which is the behaviour relay_payload deliberately protects.
        Reuses CS_PURGE_HOST, the same command the operator's "remove host"
        button sends, so there is one eviction path rather than two.
        """
        # Loop forever.
        while True:
            # Each pass waits, then reconciles; errors never stop the loop.
            try:
                await asyncio.sleep(self._DUAL_HOME_INTERVAL_S)
                # hostname -> [(last_seen, spoke_id)]
                claims: Dict[str, list] = {}
                # Collect every spoke's claim on each host with its last-seen time.
                for sid, data in list((self.simulations_cache or {}).items()):
                    for h in ((data or {}).get("proxmox_hosts") or []):
                        hn = str((h or {}).get("hostname") or "").strip().lower()
                        if not hn:
                            continue
                        try:
                            seen = float(((h or {}).get("proxmox") or {}).get("last_seen") or 0)
                        except (TypeError, ValueError):
                            seen = 0.0
                        claims.setdefault(hn, []).append((seen, sid))
                # Hosts claimed by two or more spokes.
                for hn, rows in claims.items():
                    if len(rows) < 2:
                        continue                      # single owner — nothing to do
                    # Newest claim wins.
                    rows.sort(reverse=True)
                    win_seen, win_sid = rows[0]
                    # Purge the host from each clearly-stale loser.
                    for lose_seen, lose_sid in rows[1:]:
                        if win_seen - lose_seen < self._DUAL_HOME_STALE_S:
                            continue                  # too close to call — leave both
                        try:
                            await self.request_response(
                                lose_sid, "CS_PURGE_HOST", {"hostname": hn}, timeout=8.0)
                            logger.warning(
                                "[dual-home] host %s claimed by %s (last_seen %ds "
                                "behind) and %s — evicted the stale claim from %s; "
                                "an agent that moved spokes leaves the old one "
                                "re-publishing a frozen copy.",
                                hn, lose_sid, int(win_seen - lose_seen), win_sid, lose_sid)
                        except Exception as e:  # noqa: BLE001 — never kill the loop
                            logger.debug("[dual-home] purge %s from %s failed: %s",
                                         hn, lose_sid, e)
            except asyncio.CancelledError:
                # Propagate cancellation.
                raise
            except Exception as e:  # noqa: BLE001
                # Log other errors and continue.
                logger.debug("dual-home reconcile loop error: %s", e)

    async def run_sim_cache_flush_loop(self):
        """Persist simulations_cache to disk when dirty, off the event loop.
        Decoupled from the ~10s-per-spoke telemetry rate → one bounded write per
        interval; the sync write is offloaded via asyncio.to_thread so it can't
        reproduce the on-loop I/O starvation that stalled cs-svr-02's WS link."""
        # Loop forever.
        while True:
            try:
                # Wait, then save if dirty (in a worker thread).
                await asyncio.sleep(self._SIM_CACHE_FLUSH_INTERVAL_S)
                if self._sim_cache_dirty:
                    self._sim_cache_dirty = False
                    await asyncio.to_thread(self._save_simulations_cache)
            except asyncio.CancelledError:
                # Propagate cancellation.
                raise
            except Exception as e:  # noqa: BLE001
                # Log other errors and continue.
                logger.debug("sim cache flush loop error: %s", e)

    def _update_gate_config(self) -> dict:
        """The WebUI-editable maintenance-window / idle gate for AUTO restarts
        (global_config.update_gate). Defaults to a 02:00 local-time window."""
        # Read the gate config section.
        try:
            cfg = (self.state.system_state.get("global_config", {}) or {}).get("update_gate", {}) or {}
        except Exception:  # noqa: BLE001
            # Config unavailable: defaults.
            cfg = {}
        # Return the settings with defaults.
        return {
            # window = STRICT maintenance window only (default, 2am — never on
            # daytime idle); idle_window = idle OR window; idle = when idle only;
            # immediate = always. AUTO restarts only; the footer Update is force.
            "mode": str(cfg.get("mode", "window")).lower(),
            "window_hour": int(cfg.get("window_hour", 2)),        # 0-23 in `timezone`
            "window_duration_h": int(cfg.get("window_duration_h", 2)),
            # IANA zone the window hour is evaluated in. Hubs run in UTC, so
            # without this "02:00" means 02:00 UTC (evening in the Americas).
            # Empty → LM_UPDATE_GATE_TZ → the hub's system local time.
            "timezone": str(cfg.get("timezone") or
                            os.environ.get("LM_UPDATE_GATE_TZ", "") or "").strip(),
        }

    def _gate_allows_restart_now(self) -> bool:
        """Whether an AUTO-update restart may fire right now per update_gate.
        The footer Update button bypasses this (force sentinel). Fail-open."""
        # Immediate mode always allows.
        g = self._update_gate_config()
        if g["mode"] == "immediate":
            return True
        # Idle = nobody actively logged into the WebUI (best-effort → treat
        # unknown as idle so we never strand an update).
        # Idle means no active WebUI users.
        try:
            from api import _active_user_count
            idle = _active_user_count() == 0
        except Exception:  # noqa: BLE001
            idle = True
        # Idle mode follows idleness alone.
        if g["mode"] == "idle":
            return idle
        # "idle_window" (legacy permissive): restart as soon as nobody is logged
        # in OR during the maintenance window. An idle hub updates promptly.
        if g["mode"] == "idle_window" and idle:
            return True
        # "window" (default) is STRICT and INTENTIONALLY does NOT allow on idle:
        # AUTO restarts fire ONLY inside the maintenance window (e.g. 02:00). A
        # daytime idle must NOT trigger a restart — an operator who steps away for
        # a few minutes should never come back to a hub that restarted under them
        # (that surprise is exactly what this rule prevents). The footer Update
        # button (force sentinel) still applies on demand, any time. INVARIANT:
        # do NOT re-add an `if idle: return True` here for window mode — use
        # `idle_window` mode if promptly-on-idle behavior is wanted.
        # Work out the current hour in the gate's timezone.
        try:  # window: hour (in the gate's timezone) within [start, start+duration) mod 24
            h = _update_gate_local_hour(g.get("timezone", ""))
        except Exception:  # noqa: BLE001
            return True   # clock unreadable → fail-open so an update never strands
        # Allowed if the hour falls within the window.
        start = g["window_hour"] % 24
        dur = max(1, min(24, g["window_duration_h"]))
        return any((start + i) % 24 == h for i in range(dur))

    def _compute_version_drift(self):
        """Footer version-indicator drift computation (called every watchdog
        bridge cycle). Returns ``(target_version, running_version, behind,
        update_available)``:

        - ``target_version``  — the on-disk VERSION file (latest pulled code).
        - ``running_version`` — what THIS process is actually running: the
          in-memory ``_startup_version`` captured once at boot from the same
          file. NOT a re-read of the file — a ``git pull`` rewrites VERSION, so
          re-reading it would make running == target even right after a pull
          (while the process still serves the old code) and ``behind`` would
          never flip. ``_startup_version`` only moves on a real restart, so
          disk-vs-_startup_version IS disk-vs-running. Falls back to the
          running-version FILE (written at boot) only if ``_startup_version`` is
          somehow unset.
        - ``behind``          — True when a newer VERSION is on disk but the hub
          hasn't restarted into it yet (disk != running). Both sides must be
          non-empty (never false-yellow on an unreadable file).
        - ``update_available`` — remote-ahead-not-pulled, cached by
          ``check_update_health`` (see update_pipeline). The dot is yellow on
          EITHER signal.
        """
        # Read the target version from the VERSION file.
        target_ver = ""
        try:
            vp = os.path.join(os.path.dirname(__file__), "../../VERSION")
            if not os.path.exists(vp):
                vp = os.path.join(os.path.dirname(__file__), "../VERSION")
            # _live_watchdog_status() calls this on EVERY /status; read the VERSION
            # file through the mtime-keyed cache (_read_version_cached) so a
            # repeated poll doesn't re-open it each time. The cache re-reads only
            # when the file's mtime changes (a repo pull rewrites VERSION), so the
            # value stays correct — this is disk-vs-running drift detection, so it
            # MUST reflect a pull. Direct-read fallback when the cached reader is
            # unavailable (e.g. a stub hub in unit tests).
            # Use the cached reader when available.
            _reader = getattr(self, "_read_version_cached", None)
            if _reader is not None:
                target_ver = _reader(vp) or ""
            else:
                with open(vp) as vf:
                    target_ver = vf.read().strip()
        except Exception:  # noqa: BLE001
            pass
        # Running version from startup, else from the state file.
        running_ver = getattr(self, "_startup_version", "") or ""
        if not running_ver:
            try:
                with open("/var/lib/lm/state/running-version") as rf:
                    running_ver = rf.read().strip()
            except Exception:  # noqa: BLE001
                pass
        # Behind when both are known and differ; plus whether an update is available.
        behind = bool(target_ver and running_ver and target_ver != running_ver)
        update_avail = bool(getattr(self, "_update_available", False))
        return target_ver, running_ver, behind, update_avail

    def _live_watchdog_status(self):
        """The watchdog status dict for /status, with the version-drift keys
        recomputed LIVE on every call.

        The bridge loop (run_watchdog_bridge_loop) owns the observational keys
        it alone can produce — ``armed`` (systemctl timer state), ``heartbeat``,
        ``log_mtime`` — and caches them in ``_watchdog_status``. But the footer
        version dot must reflect disk-vs-running drift on EVERY /status, not just
        after that 20s loop has run past its 8s systemctl call. So we start from
        the cached dict (for armed/heartbeat/log_mtime) and overwrite the drift
        keys with a fresh ``_compute_version_drift`` — a cheap sync file read.
        """
        # Copy the cached status.
        base = dict(getattr(self, "_watchdog_status", {}) or {})
        # Add drift and fault keys.
        try:
            target_ver, running_ver, behind, update_avail = self._compute_version_drift()
            base["target_version"] = target_ver
            base["running_version"] = running_ver
            base["behind"] = behind
            base["update_available"] = update_avail
            base.update(self._update_fault_state(behind, update_avail))
        except Exception:  # noqa: BLE001 — never let the dot break /status
            pass
        # Return the status.
        return base

    # An update that is merely PENDING and one that is STUCK or FAILED looked
    # identical to the footer dot (both amber), so a hub wedged on an old version
    # was indistinguishable from one waiting on a routine restart — the operator
    # kept pressing Update and watching nothing happen. These are the signals
    # that separate them.
    def _update_fault_state(self, behind: bool, update_avail: bool) -> dict:
        """``{update_failed, update_stuck, stuck_for_s, bad_versions, ...}``.

        ``update_failed`` — the double-failure marker exists, or the version the
        hub is trying to reach is on the bad-versions list (the auto loop skips
        those, so clicking Update genuinely cannot help until it is cleared).
        ``update_stuck``  — a pull has been available, or a restart pending, for
        longer than ``LM_UPDATE_STUCK_S`` (default 1h). Nothing is provably
        broken, but the update is not progressing on its own.

        Never raises: a fault here must not take /status with it.
        """
        # Local time import and the default result.
        import time as _t
        out: dict = {"update_failed": False, "update_stuck": False,
                     "stuck_for_s": None, "bad_versions": [],
                     "update_fault_reason": ""}
        # Read the update-recovery summary.
        try:
            import update_recovery
            summary = update_recovery.update_health_summary()
        except Exception:  # noqa: BLE001
            summary = {}
        # Record bad versions.
        bad = list(summary.get("bad_versions") or [])
        out["bad_versions"] = bad

        # The hub's own update-path self-diagnosis (check_update_health, cached by
        # repo_sync). Its `errors` list names precisely why an Update click can
        # pull but never restart — a broken systemd unit, MainPID=0, a missing
        # lm-update-restart helper, an unresolved git HEAD. It was log-only, so
        # the UI could sit "updating" indefinitely while the answer sat in a log.
        # A broken updater is a hard fault: it will not fix itself.
        # Include the hub's own update-path self-check errors.
        uh = getattr(self, "_update_health", None) or {}
        uh_errors = [str(e) for e in (uh.get("errors") or [])]
        out["update_health_errors"] = uh_errors
        out["update_health_ok"] = bool(uh.get("ok", True)) and not uh_errors
        if uh_errors:
            out["update_failed"] = True
            out["update_fault_reason"] = ("the update path itself is broken — "
                                          + uh_errors[0])

        # A failed update to boot is a failure.
        if summary.get("failed"):
            out["update_failed"] = True
            det = summary.get("failed_detail") or {}
            out["update_fault_reason"] = (
                f"update to {det.get('to_version') or '?'} failed AND the rollback "
                f"failed to boot ({det.get('reason') or 'no reason recorded'}). "
                f"Backup preserved at {det.get('backup_dir') or '?'}.")
        elif bad:
            # A bad version pins the hub: the auto loop refuses to re-pull it, so
            # every Update click is a no-op until the entry is cleared.
            out["update_failed"] = True
            out["update_fault_reason"] = (
                "version(s) " + ", ".join(bad) + " were rolled back after a failed "
                "boot and are on the bad-versions list — the updater skips them, "
                "so Update will not advance past this point until cleared.")

        # Stuck: drift that has persisted. Tracked here (the single read point)
        # rather than in the 20s loop so it is correct even if that loop dies.
        # Track when drift started; clear it when there is none.
        now = _t.time()
        drifting = bool(behind or update_avail)
        if not drifting:
            self._update_drift_since = None
        elif getattr(self, "_update_drift_since", None) is None:
            self._update_drift_since = now
        # Report how long drift has lasted and flag it stuck after the threshold.
        since = getattr(self, "_update_drift_since", None)
        if since:
            held = max(0.0, now - float(since))
            out["stuck_for_s"] = int(held)
            if held >= _UPDATE_STUCK_S:
                out["update_stuck"] = True
                if not out["update_fault_reason"]:
                    out["update_fault_reason"] = (
                        f"an update has been pending for {int(held // 60)} min "
                        "without completing — the pull or the restart is not "
                        "progressing.")
        # Return the result.
        return out

    async def run_watchdog_bridge_loop(self):
        """Bridge the ROOT lm-watchdog to the hub, every ~20s:
          1. Write the active-user count to a file the watchdog reads before a
             (non-force) restart, so it holds off while users are logged in.
          2. Relay NEW watchdog.log lines into the hub log ([watchdog] …) so its
             events land in the centralized hub log + WebUI Logs view.
          3. Cache the watchdog heartbeat/status (last run + last action) so the
             WebUI can show that auto-heal is alive (via /status → get_system_metrics).
        Purely observational + best-effort; never fatal to the hub.
        """
        # Lazy import plus file paths and cached state.
        from api import write_active_users_file  # lazy: avoid module-level dep
        wlog = "/var/log/lm/watchdog.log"
        status_file = "/var/lib/lm/watchdog-status"
        self._watchdog_status = getattr(self, "_watchdog_status", {}) or {}
        self._watchdog_log_pos = getattr(self, "_watchdog_log_pos", None)
        # Wait past boot.
        await asyncio.sleep(20)  # stagger past boot
        # Loop forever, every 20 seconds.
        while True:
            try:
                # 1. active-user count + restart-gate flag for the watchdog.
                # The gate flag (1/0) encodes the maintenance-window/idle policy
                # so the watchdog only auto-restarts when allowed (Update button
                # force-sentinel bypasses it). Fail-open: written every cycle.
                # Write the active-user count and restart-gate flag files.
                try:
                    write_active_users_file(self)
                    _allowed = "1" if self._gate_allows_restart_now() else "0"
                    _gp = os.environ.get("LM_RESTART_ALLOWED_FILE",
                                         "/var/lib/lm/state/restart-allowed")
                    os.makedirs(os.path.dirname(_gp), exist_ok=True)
                    with open(_gp, "w") as _f:
                        _f.write(_allowed + "\n")
                except Exception:  # noqa: BLE001
                    pass
                # 2. relay new watchdog.log lines into the hub log
                # Relay new watchdog.log lines into the hub log.
                try:
                    if os.path.isfile(wlog):
                        size = os.path.getsize(wlog)
                        # First pass (pos None) or rotation (file shrank) → start at
                        # end / start so we don't replay the whole history into the hub log.
                        if self._watchdog_log_pos is None or self._watchdog_log_pos > size:
                            self._watchdog_log_pos = size
                        elif size > self._watchdog_log_pos:
                            with open(wlog, "r") as f:
                                f.seek(self._watchdog_log_pos)
                                new = f.read()
                                self._watchdog_log_pos = f.tell()
                            # Restart-related lines are warnings; others are info.
                            for line in new.splitlines():
                                line = line.strip()
                                if not line:
                                    continue
                                low = line.lower()
                                if "restart" in low or "force" in low or "stale" in low or "kill" in low or "purged" in low:
                                    logger.warning("[watchdog] %s", line)
                                else:
                                    logger.info("[watchdog] %s", line)
                except Exception as e:  # noqa: BLE001
                    logger.debug("watchdog log relay failed: %s", e)
                # 3. cache watchdog heartbeat/status for the WebUI
                # Check whether the watchdog unit is active.
                try:
                    armed = False
                    if shutil.which("systemctl"):
                        proc = await asyncio.create_subprocess_exec(
                            "systemctl", "is-active", "lm-watchdog.timer",
                            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                        out, _ = await asyncio.wait_for(proc.communicate(), timeout=8.0)
                        armed = out.decode().strip() == "active"
                    # Read the watchdog heartbeat.
                    hb = ""
                    if os.path.isfile(status_file):
                        with open(status_file, "r") as f:
                            hb = f.read().strip()
                    # Version-drift for the footer indicator (extracted into
                    # _compute_version_drift so the disk-vs-running logic is
                    # unit-testable without standing up the full watchdog loop).
                    # Compute version drift and cache the full status.
                    _target_ver, _running_ver, _behind, _update_avail = (
                        self._compute_version_drift())
                    self._watchdog_status = {
                        "armed": armed,
                        "heartbeat": hb,
                        "log_mtime": (os.path.getmtime(wlog) if os.path.isfile(wlog) else 0),
                        "target_version": _target_ver,
                        "running_version": _running_ver,
                        "behind": _behind,
                        "update_available": _update_avail,
                    }
                except Exception as e:  # noqa: BLE001
                    logger.debug("watchdog status cache failed: %s", e)
            except Exception as e:  # noqa: BLE001 — never fatal
                # Log cycle failures and continue.
                logger.debug("watchdog bridge loop cycle failed: %s", e)
            # Wait before the next pass.
            await asyncio.sleep(20)

    async def run_mps_loop(self):
        """
        Calculates messages per second and throughput using a 10-second moving average.
        """
        # Log start and remember the last tick.
        logger.info("MPS and Throughput monitoring loop started.")
        _last_tick = time.time()
        # Tick once a second.
        while True:
            await asyncio.sleep(1.0)
            # LOOP LAG = how much longer than the 1s sleep this cycle actually
            # took. When the event loop is CPU-saturated by ingest (single core
            # pegged), even this sleep returns late — so the overrun is a direct
            # "loop is the bottleneck" signal, independent of memory.
            # Measure event-loop lag and record it.
            _now = time.time()
            _loop_lag = max(0.0, (_now - _last_tick) - 1.0)
            _last_tick = _now
            self._loop_lag = _loop_lag
            self._loop_lag_hist.append(_loop_lag)
            try:
                # ── Overload self-protection: memory OR loop-lag, w/ hysteresis ──
                # Enter above the high mark, leave below the low mark (no flap).
                # Memory guards OOM; loop-lag guards the single-core saturation
                # that hangs the UI. Shedding (reads + telemetry) relieves BOTH.
                try:
                    # Read the protect-mode thresholds.
                    cfg = (self.state.get_global_config() or {}).get("protect", {}) or {}
                    mem_hi = float(cfg.get("mem_high_pct", 90))
                    mem_lo = float(cfg.get("mem_low_pct", 80))
                    lag_hi = float(cfg.get("loop_lag_high_s", 0.75))
                    lag_lo = float(cfg.get("loop_lag_low_s", 0.25))
                    cpu_hi = float(cfg.get("cpu_high_pct", 90))   # hub-process %/core
                    cpu_lo = float(cfg.get("cpu_low_pct", 70))
                    self._protect_shed_bytes = int(cfg.get("shed_bytes", 2048))
                    # Sample memory and hub-process CPU.
                    memp = psutil.virtual_memory().percent
                    cpup = self._proc.cpu_percent(interval=None) if self._proc else 0.0
                    # Stash for the ladder's fleet decision — hub-process CPU is
                    # the signal that actually pegs first (a distributed load of
                    # sub-offender spokes saturates the core well before mps/lag
                    # cross their marks). The graceful fleet slow-down keys off
                    # this at a LOWER threshold than protect.
                    self._proc_cpu = cpup
                    # Decide whether we are over or under the thresholds.
                    _over = memp >= mem_hi or _loop_lag >= lag_hi or cpup >= cpu_hi
                    _under = memp <= mem_lo and _loop_lag <= lag_lo and cpup <= cpu_lo
                    dwell = float(cfg.get("min_dwell_s", 15))
                    # Enter protect mode when over.
                    if not self._protect_mode and _over:
                        self._protect_mode = True
                        self._protect_entered_ts = _now
                        self._protect_reason = (f"memory {memp:.0f}%" if memp >= mem_hi
                                                else f"cpu {cpup:.0f}%/core" if cpup >= cpu_hi
                                                else f"loop lag {_loop_lag:.1f}s")
                        logger.error("[protect] ENTER — %s (mem %.0f%%, cpu %.0f%%, lag %.1fs); "
                                     "shedding heavy reads + telemetry (pre-parse)",
                                     self._protect_reason, memp, cpup, _loop_lag)
                    # Exit protect mode once under and past the minimum dwell.
                    elif (self._protect_mode and _under
                          and (_now - getattr(self, "_protect_entered_ts", 0)) >= dwell):
                        # Min-dwell before exit so the pre-parse shed (which drops
                        # CPU fast) doesn't flap shed↔serve every second.
                        logger.warning("[protect] EXIT — mem %.0f%%, cpu %.0f%%, lag %.1fs",
                                       memp, cpup, _loop_lag)
                        self._protect_mode = False
                        self._protect_reason = ""
                except Exception as _pe:  # noqa: BLE001 — never let the guard crash the loop
                    # Sampling errors are only logged.
                    logger.debug("[protect] guard sample failed: %s", _pe)

                # Update the rolling messages-per-second average.
                self.message_history.append(self.message_count)

                if len(self.message_history) > 0:
                    self.mps = sum(self.message_history) / len(self.message_history)
                else:
                    self.mps = 0.0

                # Throughput in MB for this tick.
                self.throughput_mbps = self.bytes_count / (1024 * 1024)

                # Keep the mailbox's backlog-expiry cap in sync with the live
                # config knob (global_config["backlog_expiry"].max_age_seconds,
                # default 3600s; 0 disables the cap → 24h ttl). Cheap dict read.
                try:
                    # Refresh the backlog expiry cap.
                    _be = (self.state.get_global_config().get("backlog_expiry", {}) or {})
                    self.mailbox.backlog_max_age_s = float(_be.get("max_age_seconds", 3600))
                except Exception:
                    pass

                # Refresh the soft-watermark fraction for the hot message loop
                # (so it reads an attribute, not a config dict, per frame).
                try:
                    # Refresh the backpressure settings.
                    _bpc = (self.state.get_global_config().get("backpressure", {}) or {})
                    self._rl_soft_frac = float(_bpc.get("rl_soft_fraction", 0.8))
                    self._protect_shed_min_mps = float(_bpc.get("protect_shed_min_mps", 50.0))
                except Exception:
                    pass

                # Per-spoke msg/s: push this tick's count into each spoke's 10s
                # history and average. Prune history for spokes with no traffic
                # and no live connection so the dicts don't grow unbounded.
                # Update per-spoke rates, dropping idle disconnected spokes.
                live = set(getattr(self, "active_connections", {}) or {})
                seen = set(self.spoke_msg_count) | set(self.spoke_msg_history)
                for sid in seen:
                    hist = self.spoke_msg_history.get(sid)
                    if hist is None:
                        hist = self.spoke_msg_history[sid] = deque(maxlen=10)
                    hist.append(self.spoke_msg_count.get(sid, 0))
                    if any(hist) or sid in live:
                        self.spoke_mps[sid] = sum(hist) / len(hist)
                    else:
                        # Idle + disconnected → drop it entirely.
                        self.spoke_msg_history.pop(sid, None)
                        self.spoke_mps.pop(sid, None)
                # Reset per-tick counts.
                self.spoke_msg_count = {}
                # Snapshot the TRUE offered-frame counts for the protect source-
                # shed (per-tick ≈ frames/s), then reset for the next tick.
                # Snapshot offered-frame counts and reset them.
                self._spoke_offered = self._spoke_recv
                self._spoke_recv = {}

                # ── Escalation ladder: throttle offenders first, then fleet ──
                # Runs AFTER per-spoke mps is computed so it can name the loud
                # talkers. Sends LM_BACKPRESSURE on state-change only.
                # Run the backpressure ladder.
                try:
                    await self._apply_backpressure_ladder(_loop_lag)
                except Exception as _be:  # noqa: BLE001 — never crash the tick
                    logger.debug("[backpressure] ladder skipped: %s", _be)

                # Reset the global counters.
                self.message_count = 0
                self.bytes_count = 0
            except Exception as e:
                # Log loop errors and continue.
                logger.debug("[mps] loop iteration skipped: %s", e, exc_info=True)

    async def _apply_backpressure_ladder(self, loop_lag: float) -> None:
        """The graceful-degradation control loop (§7 of the spoke-heavy-lifting
        plan). Decides each 1s tick which spokes to slow down and signals only
        the DELTA (LM_BACKPRESSURE on level change), so it never spams.

        Rung 1 (offender-first): a spoke over ``per_spoke_soft_mps`` is told to
        slow + coalesce LOCALLY — the merge work lands on the spoke, not the hub.
        Rung 2 (fleet): only if the aggregate is STILL hot (loop-lag / mps over
        the fleet soft mark) does every spoke get the slow-down. This is the
        'throttle the loud one first, back off the whole fleet only if that
        wasn't enough' behaviour. See docs/backpressure-throttling.md §3
        (escalation ladder) for the full rung-by-rung contract."""
        # Snapshot + clear the per-tick bucket-breach set FIRST (so it clears
        # every tick even when we early-return under protect). A spoke that hit
        # its TokenBucket this tick is an instant offender — the earliest, most
        # precise detector, ahead of the 10s-average spoke_mps.
        breached = self._rl_breached
        self._rl_breached = set()
        harddrops = self._rl_harddrops
        self._rl_harddrops = {}

        # PROTECT TAKES PRECEDENCE. When protect mode is active the loop is
        # already parse-bound and shedding pre-parse — that is the ONLY relief at
        # this scale (coalescing happens AFTER json.loads, so it can't relieve a
        # parse-bound core). Doing the ladder's O(spokes) signalling + iteration
        # here would just compound the overload (this is what killed the hub at
        # ~800 spokes). So stand down and let protect shed; drop any buffered
        # coalesce work. The spoke slow-down signals we already sent still stand.
        # Under protect: max level, throttle the loudest spokes and shed sources.
        if self._protect_mode:
            self._coalesce_pending = {}
            self._load_level = max(self._load_level, 3)
            p = self._backpressure_params()
            # Standing down ENTIRELY here was the bug the operator saw: under
            # protect the loud spokes got NO slow-down, so CPU stayed pegged and
            # only the early-throttled (now-quiet) spokes showed throttled. So
            # still THROTTLE the loudest talkers (bounded, loudest-first, to the
            # MAX interval) — cheap (sort + top-K signals), and it's exactly the
            # spokes that need slowing. Then source-shed disconnects any that
            # ignore it. Quiet spokes (< fleet_min) are never touched.
            # Throttle the loudest spokes above the fleet floor.
            try:
                _cap = max(1, p["max_signals_per_tick"])
                _fmin = p["fleet_min_mps"]
                _loud = sorted(getattr(self, "active_connections", {}) or {},
                               key=lambda s: self.spoke_mps.get(s, 0.0), reverse=True)
                _now = time.monotonic()
                _sigs = []
                for _sid in _loud[:_cap]:
                    if self.spoke_mps.get(_sid, 0.0) < _fmin:
                        break  # sorted desc → the rest are quieter still
                    if self._backoff_signaled.get(_sid, 0) != 2:
                        self._backoff_since.setdefault(_sid, _now)
                        self._spoke_backoff.add(_sid)
                        _sigs.append(self._signal_backoff(_sid, 2, p["coalesce_max_interval_s"]))
                if _sigs:
                    await asyncio.gather(*_sigs, return_exceptions=True)
            except Exception as _te:  # noqa: BLE001
                logger.debug("[protect] loud-throttle skipped: %s", _te)
            # Disconnect the loudest sources if configured.
            try:
                await self._protect_source_shed(p)
            except Exception as _se:  # noqa: BLE001
                logger.debug("[protect] source-shed skipped: %s", _se)
            # Done for this tick.
            return

        # Settings and live spokes.
        p = self._backpressure_params()
        live = list(getattr(self, "active_connections", {}) or {})
        # Signals are collected and fired CONCURRENTLY (gather) at the end — a
        # fleet-wide transition is hundreds of frames and must not stall the 1s
        # tick (that's the very core we're trying to relieve). CAPPED per tick.
        sigs = []
        # Disabled: release every throttled spoke and reset levels.
        if not p["enabled"]:
            for sid in [s for s, l in list(self._backoff_signaled.items()) if l]:
                sigs.append(self._signal_backoff(sid, 0, 0.0))
            self._spoke_backoff = set()
            self._fleet_backoff = False
            self._load_level = 0
            if sigs:
                await asyncio.gather(*sigs, return_exceptions=True)
            return

        # Rung 2 fleet decision (hysteresis). Three aggregate signals, ANY of
        # which trips it (the point is to catch a DISTRIBUTED load of individually
        # sub-offender spokes — none trip rung 1, but together they peg the core):
        #   • hub-process CPU  — the earliest, truest saturation signal;
        #   • loop-lag         — the single core can't keep up (tick returns late);
        #   • mps              — raw processed throughput near the ceiling.
        # Fleet hot/cool decision with hysteresis.
        cpu = getattr(self, "_proc_cpu", 0.0)
        fleet_hot = (cpu >= p["fleet_cpu_soft"]
                     or loop_lag >= p["fleet_lag_soft_s"]
                     or self.mps >= p["fleet_soft_mps"])
        fleet_cool = (cpu <= p["fleet_cpu_clear"]
                      and loop_lag <= p["fleet_lag_clear_s"]
                      and self.mps < p["fleet_soft_mps"] * 0.6)
        # Set or clear fleet backoff.
        # Stay in fleet backoff for at least 60s so CPU hovering at the ceiling
        # doesn't flap ACTIVE/CLEARED every few seconds.
        if fleet_hot:
            if not self._fleet_backoff:
                self._fleet_backoff_since = time.monotonic()
            self._fleet_backoff = True
        elif fleet_cool and time.monotonic() - getattr(self, "_fleet_backoff_since", 0.0) >= 60:
            self._fleet_backoff = False

        # Per-spoke desired level = 2 (fleet) else 1 (offender) else 0.
        #
        # DAMPING (release dwell): a THROTTLED spoke's measured mps is the
        # SUPPRESSED rate (it's coalescing to coalesce_min_interval_s), so it
        # naturally sits below the clear mark — evaluating release on it would
        # flap the spoke every window. So: once throttled, HOLD it for
        # release_dwell_s before we even consider releasing, and only release
        # then if it has genuinely gone quiet. New offenders still engage
        # instantly (ramp down fast); we only slow the RELEASE (ramp up slow).
        # ADAPTIVE slow-down interval: the hotter the CPU (soft→hard), the LARGER
        # the interval we ask FLEET-throttled spokes to conflate to — push the
        # fleet down HARDER as it heats up so CPU stays out of protect. Linear
        # from coalesce_min (at fleet_cpu_soft) to coalesce_max (at fleet_cpu_hard).
        # Fleet coalesce interval scales with CPU between soft and hard marks.
        imin, imax = p["coalesce_min_interval_s"], p["coalesce_max_interval_s"]
        _soft, _hard = p["fleet_cpu_soft"], p["fleet_cpu_hard"]
        if cpu <= _soft or _hard <= _soft:
            fleet_interval = imin
        else:
            frac = min(1.0, (cpu - _soft) / (_hard - _soft))
            fleet_interval = imin + frac * (imax - imin)
        self._fleet_interval = round(fleet_interval, 1)

        # Timing and thresholds for per-spoke decisions.
        now = time.monotonic()
        dwell = p["release_dwell_s"]
        fmin = p["fleet_min_mps"]
        new_backoff = set()
        # LOUDEST-FIRST: process spokes by measured rate descending so the per-
        # tick signal cap throttles the LOUD talkers first (not front-of-dict /
        # connection order — that was throttling quiet early spokes while loud
        # late-connecting ones kept blasting).
        # Decide each spoke's level, loudest first.
        for sid in sorted(live, key=lambda s: self.spoke_mps.get(s, 0.0), reverse=True):
            # Its rate and current level.
            mps = self.spoke_mps.get(sid, 0.0)
            was = self._backoff_signaled.get(sid, 0)
            if was:  # currently throttled → release dwell (measured rate is suppressed)
                held = now - self._backoff_since.get(sid, now)
                if held < dwell or mps >= p["per_spoke_clear_mps"] or sid in breached:
                    desired = was          # hold (damp the flap)
                elif self._fleet_backoff and mps >= fmin:
                    desired = 2            # still contributing under fleet → keep throttled
                else:
                    desired = 0            # quiet past the dwell → release
            else:
                # Offender (rung 1) if over the mps soft mark or a bucket breach;
                # else FLEET (rung 2) only if it's actually LOUD (>= fleet_min) —
                # quiet spokes are spared even when the fleet is backing off.
                if mps >= p["per_spoke_soft_mps"] or sid in breached:
                    desired = 1
                elif self._fleet_backoff and mps >= fmin:
                    desired = 2
                else:
                    desired = 0
            # Track spokes that remain throttled.
            if desired:
                new_backoff.add(sid)
            # Fleet spokes get the adaptive interval; offenders get the min.
            # Interval for the desired level.
            want_interval = (fleet_interval if desired == 2
                             else imin if desired == 1 else 0.0)
            # Previous interval.
            was_interval = self._backoff_interval.get(sid, 0.0)
            # Re-signal on a level change OR a MATERIAL interval change (so the
            # fleet actually slows further as CPU climbs — not just a one-shot).
            # Signal on level change or a material interval change.
            interval_changed = bool(desired) and abs(want_interval - was_interval) >= max(1.0, 0.25 * max(was_interval, imin))
            if desired != was or interval_changed:
                if desired and not was:
                    self._backoff_since[sid] = now   # stamp when throttling began
                sigs.append(self._signal_backoff(sid, desired, want_interval))
        # Save the throttled set.
        self._spoke_backoff = new_backoff
        # Forget signal state for spokes that have disconnected.
        for sid in [s for s in list(self._backoff_signaled) if s not in live]:
            self._backoff_signaled.pop(sid, None)
            self._backoff_since.pop(sid, None)
            self._backoff_interval.pop(sid, None)
        # Overall load level.
        self._load_level = 2 if self._fleet_backoff else (1 if self._spoke_backoff else 0)
        if sigs:
            # Cap sends per tick so a fleet-wide transition (hundreds of spokes)
            # spreads over several ticks instead of signing every frame in one
            # tick. Un-fired spokes just re-qualify next tick (was != desired
            # still holds because _backoff_signaled wasn't updated for them).
            # Fire up to the cap and drop the rest.
            cap = max(1, p["max_signals_per_tick"])
            fire, defer = sigs[:cap], sigs[cap:]
            for c in defer:
                c.close()  # don't leave un-awaited coroutines (ResourceWarning)
            await asyncio.gather(*fire, return_exceptions=True)

        # ── WebUI-visible summary log (WARNING → HubLogHandler → Logs view) ──
        # One line on any CHANGE of the throttled set or fleet state, naming the
        # offending spokes — this is what the operator sees in the Logs view and
        # drives the "throttled" badges. No change → silent (no flood).
        # Log a summary when the throttled set or fleet state changes.
        prev = getattr(self, "_bp_last_summary", (frozenset(), False))
        cur = (frozenset(new_backoff), self._fleet_backoff)
        if cur != prev:
            self._bp_last_summary = cur
            if self._fleet_backoff:
                logger.warning(
                    "[backpressure] FLEET slow-down ACTIVE — %d spoke(s) throttled "
                    "(aggregate over ceiling: cpu %.0f%%, loop-lag %.2fs, %.0f msg/s). "
                    "Spokes are coalescing locally.",
                    len(new_backoff), getattr(self, "_proc_cpu", 0.0), loop_lag, self.mps)
            elif new_backoff:
                logger.warning(
                    "[backpressure] throttling %d offending spoke(s): %s — over the "
                    "%.0f msg/s mark or their burst bucket; told to slow + coalesce "
                    "locally (vs silently dropping).",
                    len(new_backoff), ", ".join(sorted(new_backoff)[:10]),
                    p["per_spoke_soft_mps"])
            else:
                logger.warning("[backpressure] CLEARED — all spokes back to normal cadence.")

        # ── DDoS enforcement: disconnect + quarantine a persistent flooder ──
        # A spoke we've ALREADY told to slow down (level>0) that KEEPS hard-
        # dropping frames is not honoring backpressure — broken or hostile. Once
        # it has flooded for ddos_grace_s it's disconnected and quarantined, so
        # the hub stops spending parse+verify on it (dropping AFTER parse doesn't
        # stop a DDoS — only closing the socket does). DEFAULT OFF (a legacy
        # spoke that can't honor the signal would keep hard-dropping too).
        # Disconnect and quarantine persistent flooders.
        if p["ddos_disconnect"]:
            # Settings and offenders list.
            min_hd = max(1, p["ddos_min_harddrops"])
            grace = p["ddos_grace_s"]
            offenders = []
            # Track how long each spoke has been non-compliant.
            for sid, hd in harddrops.items():
                # Count spokes that are BOTH flooding (hard-drops this tick) AND
                # under throttle this tick (new_backoff) — i.e. we've told them to
                # slow and they're still over the hard limit. The grace clock
                # below requires this to persist, so a compliant spoke's brief
                # burst self-corrects and never disconnects. (Uses new_backoff, not
                # _backoff_signaled, so a spoke released THIS tick can't slip past.)
                if hd >= min_hd and sid in new_backoff:
                    self._noncompliant_since.setdefault(sid, now)
                    if (now - self._noncompliant_since[sid]) >= grace:
                        offenders.append((sid, hd))
                else:
                    self._noncompliant_since.pop(sid, None)
            # drop non-compliance clocks for anyone who stopped flooding
            # Forget clocks for spokes that stopped hard-dropping.
            for sid in [s for s in list(self._noncompliant_since) if s not in harddrops]:
                self._noncompliant_since.pop(sid, None)
            # Quarantine the offenders.
            for sid, hd in offenders:
                await self._disconnect_and_quarantine(sid, hd, p["quarantine_s"])

    async def _disconnect_and_quarantine(self, spoke_id: str, hard_drops: int,
                                         quarantine_s: float) -> None:
        """Close a persistent flooder's socket and refuse its reconnect for
        ``quarantine_s`` (checked in handle_connection). This is the DDoS
        backstop — dropping frames after parse still costs the hub; closing the
        socket stops the cost. Logged at ERROR (WebUI Logs view)."""
        # Set the quarantine deadline and clear signal state.
        self._quarantine[spoke_id] = time.monotonic() + max(0.0, quarantine_s)
        self._noncompliant_since.pop(spoke_id, None)
        self._backoff_signaled.pop(spoke_id, None)
        # Record the event and log it.
        self.record_spoke_event(spoke_id, "ddos_quarantine",
                                f"ignored slow-down; {hard_drops} hard-drops/s → "
                                f"disconnected + quarantined {quarantine_s:.0f}s")
        logger.error("[backpressure] DDoS DEFENSE — spoke %s ignored the slow-down "
                     "and kept flooding (%d hard-drops/s); DISCONNECTED + quarantined "
                     "for %.0fs.", spoke_id, hard_drops, quarantine_s)
        # Close the spoke's socket.
        ws = self.active_connections.get(self._primary_key(spoke_id))
        if ws is not None:
            try:
                await ws.close(1013, "Flooding after slow-down — quarantined")
            except Exception as e:  # noqa: BLE001
                logger.debug("quarantine close of %s failed: %s", spoke_id, e)

    def _is_quarantined(self, spoke_id: str) -> bool:
        """True while ``spoke_id`` is inside its DDoS quarantine cooldown.
        Expired entries are pruned on read so the dict stays bounded."""
        # Look up the quarantine deadline.
        sid = self._primary_key(spoke_id)
        until = self._quarantine.get(sid)
        # None means not quarantined.
        if until is None:
            return False
        # Expired: clear it.
        if time.monotonic() >= until:
            self._quarantine.pop(sid, None)
            return False
        # Still quarantined.
        return True

    async def _protect_source_shed(self, p: dict) -> None:
        """Under protect, DISCONNECT the loudest talkers so the loop stops
        spending 100% CPU just reading their flood. This is the aggressive lever
        that pre-parse shedding lacks: dropping-after-read still costs the READ;
        closing the socket stops the cost, freeing loop time for real spokes'
        heartbeats (modules stay ONLINE) and /status (WebUI stays usable).

        Cheap + bounded: top-K by TRUE offered rate (``_spoke_offered``, counted
        before the shed) above a floor, so low-rate real modules are never
        touched. Shed spokes get a SHORT quarantine and reconnect after it — a
        sustained flood self-limits into a sawtooth the hub survives."""
        # Skip when source shedding is off.
        if not p["protect_shed_source"]:
            return
        # Candidates above the rate floor.
        floor = p["protect_shed_min_mps"]
        cands = [(sid, n) for sid, n in (self._spoke_offered or {}).items()
                 if n >= floor and self._primary_key(sid) in self.active_connections
                 and not self._is_quarantined(sid)]
        # Nothing to shed.
        if not cands:
            return
        # Pick the top-K loudest, plus the quarantine length and current time.
        cands.sort(key=lambda x: x[1], reverse=True)
        topk = cands[:max(1, p["protect_shed_top_k"])]
        q = max(0.0, p["protect_quarantine_s"])
        now = time.monotonic()
        # Quarantine, record and disconnect each one.
        for sid, n in topk:
            self._quarantine[sid] = now + q
            self.record_spoke_event(sid, "protect_shed",
                                    f"protect: loudest talker (~{n}/s) disconnected to "
                                    f"relieve the loop; quarantined {q:.0f}s")
            ws = self.active_connections.get(self._primary_key(sid))
            if ws is not None:
                try:
                    await ws.close(1013, "Hub overloaded — shedding loudest talkers")
                except Exception as e:  # noqa: BLE001
                    logger.debug("[protect] source-shed close of %s failed: %s", sid, e)
        # Log the shed.
        logger.error("[protect] SOURCE-SHED — disconnected %d loudest talker(s) "
                     "(%s) + quarantined %.0fs to free the loop for real spokes.",
                     len(topk), ", ".join(f"{s}:{n}/s" for s, n in topk[:5]), q)

    async def _signal_backoff(self, spoke_id: str, level: int, min_interval: float) -> None:
        """Send one LM_BACKPRESSURE notification to a spoke (fire-and-forget).
        level 0 = resume, 1 = offender slow-down, 2 = fleet slow-down. The CALLER
        decides when to (re-)signal — on a level change OR a material change in
        the adaptive interval — so no level dedup here (that would swallow an
        interval escalation). Records both so the caller can diff next tick."""
        # Remember what was signaled.
        self._backoff_signaled[spoke_id] = level
        self._backoff_interval[spoke_id] = min_interval
        # Send the notification.
        await self.send_to_spoke_command(spoke_id, "LM_BACKPRESSURE", {
            "level": level,
            "coalesce": level > 0,
            "min_interval_s": min_interval,
            "reason": {0: "clear", 1: "offender", 2: "fleet"}.get(level, "slow"),
        })
        # Per-spoke detail at DEBUG — the ladder emits a human-readable SUMMARY
        # line at WARNING (flows to the WebUI Logs view via HubLogHandler) so a
        # fleet-wide transition doesn't flood Logs with one line per spoke.
        logger.debug("[backpressure] %s spoke=%s level=%d min_interval=%.1fs",
                     "SLOW" if level else "RESUME", spoke_id, level, min_interval)

    async def run_coalesce_drain_loop(self):
        """Rung-3 safety net (last resort). Process at most ONE latest telemetry
        snapshot per spoke each cycle; frames that arrived and were superseded
        before their turn were already merged away (latest-wins) in the message
        loop. Work is bounded by spoke-count, not inbound rate — so must-process
        frames on the main loop keep getting serviced while a burst drains.

        The REAL merge work belongs on the spoke (it coalesces before sending);
        this only catches the in-flight burst before the slow-down signal lands."""
        # Log start and loop forever.
        logger.info("Coalesce drain loop started (rung-3 backpressure safety net).")
        while True:
            try:
                # Wait for the drain interval.
                p = self._backpressure_params()
                await asyncio.sleep(max(0.2, p["hub_drain_interval_s"]))
                # If protect is active the loop is parse-bound; running hundreds
                # of ingests here just compounds it. Drop the buffer (snapshots
                # are superseded anyway) and let protect shed. This is the fix for
                # the drain becoming a CPU sink at ~800 spokes.
                # Skip under protect or when nothing is pending, counting dropped frames.
                if self._protect_mode or not self._coalesce_pending:
                    if self._coalesce_pending:
                        self._telemetry_coalesced += len(self._coalesce_pending)
                        self._coalesce_pending = {}
                    continue
                # Take the pending batch.
                pending = self._coalesce_pending
                self._coalesce_pending = {}
                # BUDGET + TIME-BOX: process at most drain_budget spokes and never
                # spend more than drain_max_s on the loop. The remainder are
                # counted as coalesced (superseded) — bounded work regardless of
                # how many spokes are throttled.
                # Budget and deadline for this drain.
                budget = max(1, p["hub_drain_budget"])
                deadline = time.monotonic() + max(0.01, p["hub_drain_max_s"])
                done = 0
                # Process frames until the budget or deadline runs out; the rest are dropped.
                for sid, (data, _ts) in pending.items():
                    if done >= budget or time.monotonic() >= deadline:
                        self._telemetry_coalesced += 1  # dropped/superseded
                        continue
                    try:
                        # Handle the latest frame for the spoke.
                        await self._handle_cs_telemetry(sid, data)
                        self._telemetry_processed += 1
                        done += 1
                    except Exception as e:  # noqa: BLE001
                        logger.debug("[coalesce] drain %s failed: %s", sid, e)
            except Exception as e:  # noqa: BLE001 — never let the drain die
                # Log loop errors and continue.
                logger.debug("[coalesce] drain loop iteration skipped: %s", e)

    async def run_tenant_sync_loop(self):
        """Periodically pull tenants + tenant groups from the NetBox spoke and
        upsert into hub state.

        A NetBox tenant GROUP is stored as its own selectable hub tenant keyed
        ``group:<group-slug>`` and flagged ``is_tenant_group``. Selecting it
        shows the UNION of its member tenants (``member_tenant_slugs``), so a
        user can be assigned either to one tenant or to a whole group. The
        ``group:`` prefix keeps a group from ever colliding with a real tenant
        slug. Groups that vanish from NetBox are pruned here; real tenants are
        deliberately NOT pruned (that is what the tenant-migration flow is for)."""
        # Wait for spokes to connect, then loop forever.
        await asyncio.sleep(30)  # let spokes connect first
        while True:
            try:
                # Find the NetBox spoke.
                spoke_id = self.get_spoke_by_type("ipam")
                if spoke_id:
                    # Fetch tenants.
                    result = await self.request_response(spoke_id, "NETBOX_GET_TENANTS", {}, timeout=60.0)
                    data = result.get("payload", {}).get("data", result) if isinstance(result, dict) else {}
                    if isinstance(data, dict) and data.get("status") == "SUCCESS":
                        # Upsert each tenant, keeping any local-only fields,
                        # with one tenant-cache refresh for the whole loop.
                        import api_tokens
                        async with api_tokens.principal_change(self):
                            with self.state.batch_tenant_writes():
                                for t in data.get("tenants", []):
                                    slug = t["slug"]
                                    cfg = self.state.get_tenant(slug) or {}
                                    try:
                                        self.state.update_tenant(slug, {
                                            "name": t["name"],
                                            "netbox_tenant_slug": slug,
                                            "netbox_id": t["id"],
                                            "description": t.get("description", ""),
                                            "tenant_group_slug": t.get("group_slug", "") or "",
                                            "tenant_group_name": t.get("group_name", "") or "",
                                            **{k: v for k, v in cfg.items() if k not in (
                                                "name", "netbox_tenant_slug", "netbox_id", "description",
                                                "tenant_group_slug", "tenant_group_name")},
                                        })
                                    except ValueError as e:
                                        logger.warning("Tenant sync: skipped %s: %s", slug, e)
                        # Persist and log.
                        self.state._mark_dirty()
                        logger.debug(f"Tenant sync: {len(data.get('tenants', []))} tenant(s) from NetBox")
                    # Sync tenant groups too.
                    await self._sync_tenant_groups(spoke_id)
            except Exception as e:
                # Skip errors quietly.
                logger.debug(f"Tenant sync skipped: {e}")
            # Wait five minutes.
            await asyncio.sleep(300)  # every 5 minutes

    async def _sync_tenant_groups(self, spoke_id: str) -> None:
        """Upsert NetBox tenant groups as ``group:<slug>`` hub tenants, pruning
        groups that no longer exist in NetBox.

        Tolerates an older NetBox spoke that doesn't implement
        NETBOX_GET_TENANT_GROUPS: a non-SUCCESS reply leaves existing group
        records untouched (rather than pruning them all) so a spoke mid-upgrade
        can't strip a user's assigned group out from under them."""
        # Fetch tenant groups.
        result = await self.request_response(spoke_id, "NETBOX_GET_TENANT_GROUPS", {}, timeout=60.0)
        data = result.get("payload", {}).get("data", result) if isinstance(result, dict) else {}
        # Give up on a failed reply.
        if not isinstance(data, dict) or data.get("status") != "SUCCESS":
            logger.debug("Tenant-group sync skipped: spoke reply %s",
                         (data or {}).get("status") if isinstance(data, dict) else "malformed")
            return

        # Upsert each group as a hub tenant, with one tenant-cache refresh for
        # the whole loop.
        import access as _access
        import api_tokens
        import console_dpa_guard
        import console_probe_fence
        import console_return
        groups = data.get("groups", []) or []
        seen = {(_access.TENANT_GROUP_PREFIX + str(g.get("slug") or "").strip()).casefold()
                for g in groups if str(g.get("slug") or "").strip()}

        def targets():
            """Find users and keys affected by groups pruned in this sync."""
            tenants = self.state.tenant_state.get("tenants", {}) or {}
            pruned_ids = sorted(prunable)
            remaining = set(map(str, tenants)) | {"default"}
            users = self.state.system_state.get("users", {}) or {}
            affected = [uid for uid, user in users.items()
                        if any(_access.goes_with_deleted_tenant(grant, tid, remaining - {tid})
                               for tid in pruned_ids for grant in (user.get("tenants") or []))]
            return affected, pruned_ids

        guard = console_dpa_guard.guard_for(self)
        async with guard.lock:
            prepared = set()
            pruned = False
            for tid, cfg in list(self.state.tenant_state.get("tenants", {}).items()):
                if cfg.get("is_tenant_group") and str(tid).strip().casefold() not in seen:
                    if guard.deleting(str(tid)):
                        if str(tid) in guard.ready_deletions():
                            prepared.add(str(tid))
                        continue
                    try:
                        if await console_return.prepare_deletion(self, str(tid), guard):
                            prepared.add(str(tid))
                    except console_dpa_guard.ConsoleDpaGuardError as exc:
                        logger.warning("Tenant sync: keeping %s while console return is unavailable: %s", tid, exc)
                        continue
            guard._check()
            prunable = set()
            fence = None
            for tid in prepared:
                if tid not in guard.ready_deletions():
                    continue
                try:
                    console_return.assert_console_set_unchanged(self, guard, tid)
                    fence = await asyncio.to_thread(console_probe_fence.fence_for, self)
                    fence.require_drained()
                except (console_dpa_guard.ConsoleDpaGuardError, console_probe_fence.ConsoleProbeFenceError) as exc:
                    logger.warning("Tenant sync: keeping %s while console inventory changed: %s", tid, exc)
                    continue
                prunable.add(tid)

            def recheck_prunable():
                """Recheck the exact revocation set under the identity lock."""
                for tid in prunable:
                    console_return.assert_console_set_unchanged(self, guard, tid)
                    fence.require_drained()

            recheck_prunable()
            async with api_tokens.principal_change(self, authorize=recheck_prunable, targets=targets):
                with self.state.batch_tenant_writes():
                    for g in groups:
                        gslug = str(g.get("slug") or "").strip()
                        if not gslug:
                            continue
                        tid = _access.TENANT_GROUP_PREFIX + gslug
                        if guard.deleting(tid):
                            logger.warning("Tenant sync: group %s reappeared during console return", tid)
                            continue
                        cfg = self.state.get_tenant(tid) or {}
                        try:
                            self.state.update_tenant(tid, {
                                "name": g.get("name") or gslug,
                                "is_tenant_group": True,
                                "netbox_tenant_group_slug": gslug,
                                "netbox_tenant_slug": "",
                                "member_tenant_slugs": g.get("tenant_slugs", []) or [],
                                "parent_group_slug": g.get("parent_slug", "") or "",
                                "netbox_id": g.get("id"),
                                "description": g.get("description", ""),
                                **{k: v for k, v in cfg.items() if k not in (
                                    "name", "is_tenant_group", "netbox_tenant_group_slug",
                                    "netbox_tenant_slug", "member_tenant_slugs",
                                    "parent_group_slug", "netbox_id", "description")},
                            })
                        except ValueError as e:
                            logger.warning("Tenant sync: skipped tenant group %s: %s", tid, e)

                for tid in sorted(prunable):
                    for user_id in self.state.delete_tenant(tid) or []:
                        if api_tokens._durable_enabled:
                            _invalidate_user_sessions(self, user_id, _skip_api_tokens=True)
                        else:
                            _invalidate_user_sessions(self, user_id)
                    await self.state.save_state_now()
                    await asyncio.to_thread(guard.commit_deletion, tid)
                    pruned = True
                    logger.info("Tenant sync: pruned tenant group %s (gone from NetBox)", tid)

        # Persist, refresh shared-tenant access and log.
        self.state._mark_dirty()
        _access.refresh_shared_tenant(self)
        # A pruned group may have been the shared tenant, so drop the cached
        # NAC lists, as deleting a tenant in Setup does.
        if pruned:
            from routes.cppm import drop_nac_caches  # lazy: routes import the hub's api
            drop_nac_caches(self)
        logger.debug("Tenant sync: %d tenant group(s) from NetBox", len(groups))

    # ── IPAM → CPPM endpoint sync → core/src/endpoint_sync.py (EndpointSyncMixin) ──
    # IPAM_SOURCES, _endpoint_sync_cfg/_source/_tenants/_next_delay, _ipam_scope_for_tenant,
    # tenant_id_for_ipam_scope, sync_tenant_endpoints, trigger_endpoint_sync, run_endpoint_sync_loop
    # moved to EndpointSyncMixin (added to LabManagerHub bases); all hub.* call sites unchanged.

    async def run_pxmx_drive_health_loop(self):
        """Background feed for Proxmox drive health / SSD wear.

        The data changes slowly, so it is polled every 6h per tenant scope
        (``pxmx_drive_health_feed_once`` skips scopes whose cached copy is
        younger than 6h; the cache is persisted across restarts) and the
        Diagnostics tab serves from it instead of querying the spoke live."""
        async def _body():
            """Run one drive-health feed pass if the feed exists."""
            # Look up the feed function.
            feed = getattr(self, "pxmx_drive_health_feed_once", None)
            if feed:
                await feed()

        # Run it in the standard background loop.
        await run_sync_loop(
            stagger=90, body=_body, delay=lambda: 900.0,
            on_error=lambda e: logger.warning("pxmx drive-health feed error: %s", e),
            error_delay=300.0)

    async def run_pxmx_diag_loop(self):
        """Emit spoke-health diagnostics into the hub log (the logging telemetry).

        The hub log flows to BOTH the WebUI (/setup/logs/all) and the AppBuilder
        agent (HUB_REQUEST GET_LOGS -> collect_all_logs) via HubLogHandler, so
        anything logged here is visible to a human in the Logs view and to
        ab over the same channel — no separate file, no CLI curl. This
        replaces hitting the auth-protected /api/pxmx/* endpoints from the
        command line (a bare curl just gets {"detail":"Authentication required"}
        and tells you nothing) and gives ab the same view it needs to fix
        things.

        Snapshot each cycle (~30s) and emit a [spoke-diag] line on meaningful
        state change (spoke connect/disconnect, hypervisor VM source/count/agent
        change, an expected spoke going missing, or the split-brain signature of
        pxmx connected but not registered as the hypervisor module) plus a
        ~10-minute heartbeat so a recent snapshot is always present. Event-driven
        to avoid flooding the 500-line hub log buffer.
        """
        # "expected" spokes are computed per-cycle from the APPROVED set (was a
        # static dedicated-id list — permanent false "missing" alerts in the
        # agent+role model, where ids are dynamic: {base} + {base}-{role}).
        # Wait for spokes to connect, then set up state.
        await asyncio.sleep(20)  # let spokes connect first
        last: Dict[str, Any] = {}
        last_usb: List[str] = []
        cycle = 0
        # Loop forever.
        while True:
            cycle += 1
            try:
                # Snapshot connections, types and the hypervisor spoke.
                conns = list(self.active_connections.keys())
                mtypes = dict(self.spoke_module_types)
                hyp_sid = self.get_spoke_by_type("hypervisor")
                pxmx_sid = next((s for s in conns if "pxmx" in s), None)
                expected = sorted(s for s, ok in self.approved_modules.items() if ok)
                snap: Dict[str, Any] = {
                    "conns": conns,
                    "hyp": hyp_sid,
                    "pxmx_type": mtypes.get(pxmx_sid) if pxmx_sid else None,
                    "missing": [s for s in expected if s not in conns],
                    "src": None,
                    "agents": None,
                    "stale": None,
                    "vms": 0,
                }
                # Ask the hypervisor spoke for its VM list summary.
                if hyp_sid:
                    try:
                        res = await self.request_response(hyp_sid, "PXMX_LIST_VMS", {}, timeout=8.0)
                        data = res.get("payload", {}).get("data", res) if isinstance(res, dict) else {}
                        snap["src"] = data.get("source")
                        snap["agents"] = data.get("agent_count")
                        snap["stale"] = data.get("stale")
                        snap["vms"] = len(data.get("vms", []))
                    except Exception as e:
                        snap["vms_err"] = str(e)
                    # Flag a pxmx spoke that is connected but not acting as the hypervisor.
                    if pxmx_sid and mtypes.get(pxmx_sid) != "hypervisor":
                        snap["split_brain"] = True
                elif pxmx_sid:
                    # pxmx websocket is up but get_spoke_by_type("hypervisor")
                    # returned None — the module_type mapping is missing, i.e.
                    # the split-brain / unregistered-module signature.
                    snap["split_brain"] = True

                # Emit on change, or a ~10min heartbeat (cycle % 20 == 0).
                # Log on change, or as a periodic heartbeat.
                changed = snap != last
                if changed or cycle % 20 == 0:
                    parts = [
                        f"conns={','.join(conns) or '-'}",
                        f"hyp={hyp_sid or 'none'}",
                        f"src={snap.get('src')}",
                        f"vms={snap.get('vms')}",
                        f"agents={snap.get('agents')}",
                    ]
                    # Add optional parts.
                    if snap.get("stale"):
                        parts.append("stale=true")
                    if snap.get("vms_err"):
                        parts.append(f"vms_err={snap['vms_err']}")
                    if snap["missing"]:
                        parts.append(f"missing={','.join(snap['missing'])}")
                    if snap.get("split_brain"):
                        parts.append("SPLIT_BRAIN=pxmx_connected_but_not_hypervisor")
                    # Info on change, debug on heartbeat.
                    if changed:
                        logger.info("[spoke-diag] " + " ".join(parts))
                    else:
                        logger.debug("[spoke-diag] (heartbeat) " + " ".join(parts))
                    last = snap

                # USB-availability telemetry: where each cached cs spoke put USB
                # data this cycle, so a missing USB count in the tenant VM Server
                # Overview/USB tab is diagnosable from System → Logs → hub (and
                # ab GET_LOGS) instead of CLI curl. Emits a [usb-telemetry]
                # line on change + a ~10min heartbeat. One compact entry per cs
                # spoke host; lengths only (a CS payload may carry Proxmox tokens
                # in other frames, so never values).
                # Build per-spoke USB availability lines.
                usb_parts: List[str] = []
                for sid, data in (getattr(self, "simulations_cache", {}) or {}).items():
                    # Look up the tenant.
                    try:
                        tid = self.state.get_spoke_tenant(sid)
                    except Exception:
                        tid = None
                    # Normalize data.
                    data = data or {}

                    def _len(v):
                        """Length of a list, else 0."""
                        return len(v) if isinstance(v, list) else 0

                    # Multi-host payloads: one line per host.
                    hosts = data.get("proxmox_hosts")
                    if isinstance(hosts, list) and hosts:
                        for hh in hosts:
                            hh = hh or {}
                            hpx = hh.get("proxmox") or {}
                            vms = _len(hh.get("proxmox_vms"))
                            pres = _len(hpx.get("present_usb"))
                            unk = _len(hpx.get("unknown_usb"))
                            devs = _len(hh.get("usb_devices"))
                            usb_parts.append(
                                f"cs={sid} tenant={tid} host={hh.get('hostname') or '?'} "
                                f"vms={vms} present={pres} unknown={unk} usb_devices={devs}"
                                + ("" if (pres or unk or devs) else " NO_USB_DATA"))
                    else:
                        # Single-host payloads.
                        px = data.get("proxmox") or {}
                        vms = _len(data.get("proxmox_vms"))
                        pres = _len(px.get("present_usb"))
                        unk = _len(px.get("unknown_usb"))
                        devs = _len(data.get("usb_devices"))
                        usb_parts.append(
                            f"cs={sid} tenant={tid} host=legacy "
                            f"vms={vms} present={pres} unknown={unk} usb_devices={devs}"
                            + ("" if (pres or unk or devs) else " NO_USB_DATA"))
                # Placeholder when there is nothing cached.
                if not usb_parts:
                    usb_parts = ["none (no cached cs spoke)"]
                # Log on change, else heartbeat.
                if usb_parts != last_usb:
                    logger.info("[usb-telemetry] " + " | ".join(usb_parts)
                                + (" | NO_USB_DATA means the cs spoke reports VMs but no USB — "
                                   "it is not aggregating USB into its CS_TELEMETRY payload"
                                   if any("NO_USB_DATA" in p for p in usb_parts) else ""))
                    last_usb = usb_parts
                elif cycle % 20 == 0:
                    logger.debug("[usb-telemetry] (heartbeat) " + " | ".join(usb_parts))
            except Exception as e:
                # Log loop errors.
                logger.warning(f"[spoke-diag] loop error: {e}")
            # Wait before the next pass.
            await asyncio.sleep(30)

    # spoke_id prefix -> systemd unit, mirroring the spoke-side
    # get_service_name() (control_plane.py: returns lm-<module>). Used by the
    # recovery watchdog to map an approved-but-disconnected spoke to the unit
    # the root helper restarts. In-repo spokes lm-dns/lm-dhcp are covered here
    # too (the hub already restarts them on its own update at main.py:1058; the
    # watchdog also recovers them if they strand independently).
    _SPOKE_UNIT_PREFIX = {
        "cs": "lm-cs", "pxmx": "lm-pxmx", "opn": "lm-opnsense",
        "cppm": "lm-cppm", "netbox": "lm-netbox", "ldap": "lm-ldap",
        "dns": "lm-dns", "dhcp": "lm-dhcp", "henet": "lm-henet",
    }

    def _spoke_unit(self, spoke_id: str) -> str:
        """spoke_id -> systemd unit, or '' if it has no own unit.

        Agent-spoke model: a generic agent (module_type 'agent') runs a single
        ``lm-agent`` unit that hosts all its role sub-spokes IN-PROCESS, so the
        agent maps to lm-agent and a role sub-spoke ``{base}-{role}`` has NO own
        unit — it doesn't match a dedicated prefix, returns '', and the parent
        agent's lm-agent recovery covers it. Legacy dedicated spokes still map
        by id prefix to lm-<module> (e.g. 'cs-spoke-1' -> 'lm-cs'). module_type
        is read live, then from persisted metadata so an offline agent still
        resolves to lm-agent.
        """
        # Module type from the live map or persisted state.
        mt = self.spoke_module_types.get(spoke_id) or \
            (self.state.system_state.get("module_metadata", {}).get(spoke_id, {}) or {}).get("module_type")
        # Agents use the agent unit.
        if mt == "agent":
            return "lm-agent"
        # Match by spoke id prefix.
        for prefix, unit in self._SPOKE_UNIT_PREFIX.items():
            if spoke_id.startswith(prefix):
                return unit
        # No unit.
        return ""

    async def _recovery_inspect(self, unit: str) -> dict:
        """Read-only unit state via the root helper. Returns {} on error.

        Async so the sudo call (up to ~10s) doesn't block the event loop — the
        watchdog runs alongside live spoke WebSocket traffic, and a blocking
        subprocess.run would stall heartbeats/relays for every stranded spoke
        it inspects in a pass.
        """
        # Run the read-only inspect helper via sudo.
        try:
            proc = await asyncio.create_subprocess_exec(
                "sudo", "-n", "/usr/local/bin/lm-spoke-recover", "--inspect", unit,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            # Wait up to 10 seconds, killing it on timeout.
            try:
                stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except Exception:
                    pass
                logger.warning(f"[recovery] inspect timed out for {unit}")
                return {}
            # Parse its JSON output; non-zero exit or empty output gives {}.
            stdout = (stdout_b or b"").decode(errors="replace")
            if proc.returncode != 0 or not stdout.strip():
                return {}
            return json.loads(stdout.strip())
        except Exception as e:
            # Log failures and return {}.
            logger.warning(f"[recovery] inspect failed for {unit}: {e}")
            return {}

    # Short module name -> advertised spoke module_type, for the log sentinel +
    # module log gathering (mirrors setup_admin.get_module_logs' map).
    _SENTINEL_MODULE_TYPES = {
        "opn": "firewall", "pxmx": "hypervisor", "cppm": "nac", "cs": "simulation",
        "ldap": "directory", "netbox": "ipam", "dns": "dns", "dhcp": "dhcp",
        "henet": "henet",
        "nw": "nw", "le": "certificates", "truenas": "storage",
    }

    async def analyze_logs_via_ab(self, module, log_text, title):
        """Delegate Log Analysis to the ab spoke (which owns the LLM) and cache
        the result under `module`. The LM hub has no LLM of its own. Never raises —
        returns {ok, module, title, analysis, verdict, duration_s, error, at} and stores
        it in self._log_analysis_cache. Long timeout: the LLM can be slow."""
        # Imports, cache, timestamp and cache key.
        from datetime import datetime as _dt
        import time as _t
        cache = getattr(self, "_log_analysis_cache", None)
        if cache is None:
            cache = self._log_analysis_cache = {}
        now = _dt.now().strftime("%Y-%m-%d %H:%M:%S")
        key = module or "hub"

        def _store(res):
            """Cache and return a result."""
            cache[key] = res
            return res

        # Fail when there is no ab spoke.
        sid = self.get_spoke_by_type("ab")
        if not sid:
            return _store({"ok": False, "running": False, "module": key, "title": title,
                           "analysis": "", "verdict": "unknown", "duration_s": None, "at": now,
                           "error": "AppBuilder spoke is not connected — Log Analysis needs AppBuilder online + approved."})
        # Nothing to analyze.
        if not (log_text or "").strip():
            return _store({"ok": True, "running": False, "module": key, "title": title,
                           "analysis": "No log lines available to analyze.", "verdict": "none",
                           "duration_s": 0, "at": now, "error": None})
        # Ask ab to analyze, timing the call.
        t0 = _t.monotonic()
        try:
            # Generous deadline: on a CPU model the analysis is slow, and it QUEUES
            # behind any in-flight fix on AppBuilder's single LLM slot — 180s was too
            # short and dropped completed replies. 10 min covers a fix + analysis.
            resp = await self.request_response(sid, "ANALYZE_LOGS",
                                               {"logs": log_text, "title": title}, timeout=600.0)
        except Exception as e:  # noqa: BLE001
            # Request failed.
            return _store({"ok": False, "running": False, "module": key, "title": title,
                           "analysis": "", "verdict": "unknown", "duration_s": round(_t.monotonic() - t0, 1),
                           "at": now, "error": f"request to ab failed: {e}"})
        # Cache and return the result.
        dur = round(_t.monotonic() - t0, 1)
        inner = resp.get("payload", {}).get("data", resp) if isinstance(resp, dict) else {}
        ok = inner.get("status") == "ok"
        return _store({"ok": ok, "running": False, "module": key,
                       "title": inner.get("title") or title,
                       "analysis": inner.get("analysis", "") if ok else "",
                       "verdict": (inner.get("verdict") or ("none" if ok else "unknown")),
                       "duration_s": dur,
                       "error": None if ok else (inner.get("error") or inner.get("message") or "analysis failed"),
                       "at": now})

    def _read_hub_log_tail(self, n=400):
        """Last n lines (list) of the hub's own log. Seeks from the end
        (_tail_lines), so the cost is O(n), not O(size of hub.log)."""
        # Prefer the on-disk hub log.
        try:
            p = "/var/log/lm/hub.log"
            if os.path.exists(p):
                return _tail_lines(p, n)
        except Exception:  # noqa: BLE001
            pass
        # Fall back to the in-memory log buffer.
        try:
            return [str(l) for l in list(self.logs)[-n:]] if hasattr(self, "logs") else []
        except Exception:  # noqa: BLE001
            return []

    @staticmethod
    def _window_log_lines(lines, minutes):
        """Keep only lines whose leading 'YYYY-MM-DD HH:MM:SS' is within the last
        `minutes` — so the LLM sees ONLY recent activity (e.g. the 5 lines from the last
        15 min, not all 100). Lines without a parseable timestamp (multi-line tracebacks)
        inherit the current keep state so they stay attached to their header line."""
        # Cutoff time.
        from datetime import datetime as _dt, timedelta as _td
        cutoff = _dt.now() - _td(minutes=minutes)
        out, keeping = [], False
        # Keep timestamped lines within the window and their continuation lines.
        for ln in lines:
            try:
                keeping = _dt.strptime((ln or "")[:19], "%Y-%m-%d %H:%M:%S") >= cutoff
            except Exception:
                pass  # continuation line — inherit previous keep state
            if keeping:
                out.append(ln)
        # Return the kept lines.
        return out

    def _gather_module_log_lines(self, module, n=400):
        """Recent log lines for a module: hub.log for 'hub', else the relayed
        agent_logs of the spoke(s) advertising that module's type (or name-prefixed)."""
        # The hub reads its own log.
        if module in ("hub", "recovery", "all", ""):
            return self._read_hub_log_tail(n)
        # Spokes of the module's type plus matching relayed log buffers.
        mtype = self._SENTINEL_MODULE_TYPES.get(module)
        sids = set()
        if mtype:
            sids.update(sid for sid, mt in self.spoke_module_types.items() if mt == mtype)
        sids.update(sid for sid in getattr(self, "agent_logs", {})
                    if sid == module or sid.startswith(module + "-"))
        # Collect their recent lines.
        out = []
        for sid in sids:
            for line in list(self.agent_logs.get(sid, []))[-n:]:
                out.append(str(line))
        return out[-n:]

    def _sentinel_modules(self):
        """Modules the log sentinel watches: 'hub' + every short-name module that has a
        connected spoke (or buffered relayed logs)."""
        # Always include the hub.
        mods = ["hub"]
        # Add modules that are live or have buffered logs.
        for name, mtype in self._SENTINEL_MODULE_TYPES.items():
            live = any(mt == mtype for mt in self.spoke_module_types.values())
            buffered = any(sid == name or sid.startswith(name + "-")
                           for sid in getattr(self, "agent_logs", {}))
            if live or buffered:
                mods.append(name)
        # Return the list.
        return mods

    def _sentinel_module_sids(self, module):
        """Spoke id(s) that back a sentinel module (same matching rule as
        _gather_module_log_lines): every spoke advertising the module's type,
        plus any spoke id matching `module` or `module-*` (multi-role agents)."""
        # Spokes of the module's type plus matching log buffers.
        mtype = self._SENTINEL_MODULE_TYPES.get(module)
        sids = set()
        if mtype:
            sids.update(sid for sid, mt in self.spoke_module_types.items() if mt == mtype)
        sids.update(sid for sid in getattr(self, "agent_logs", {})
                    if sid == module or sid.startswith(module + "-"))
        # Return the ids.
        return sids

    @staticmethod
    def _error_lines(lines):
        """Error-level lines only — the cheap pre-gate before spending an LLM call."""
        # Keep lines containing error keywords.
        kws = ("ERROR", "CRITICAL", "Traceback", "Exception", "FATAL")
        return [l for l in lines if any(k in l for k in kws)]

    def _sentinel_ledger_path(self):
        """Path of the persisted escalation ledger."""
        return os.path.join(self.state.data_dir, "log_sentinel_escalated.json")

    def _load_sentinel_ledger(self):
        """Escalation ledger ("module|fingerprint" -> epoch seconds) from disk, so
        a hub restart doesn't re-escalate everything it already sent to ab."""
        # Read and parse the ledger.
        try:
            with open(self._sentinel_ledger_path()) as f:
                data = json.load(f)
            return {str(k): float(v) for k, v in data.items()}
        except (OSError, ValueError, AttributeError, TypeError):
            # Missing or bad file: empty.
            return {}

    def _save_sentinel_ledger(self):
        """Atomically write the escalation ledger to disk (best-effort)."""
        try:
            # Write a temp file then rename over the ledger.
            path = self._sentinel_ledger_path()
            with open(path + ".tmp", "w") as f:
                json.dump(self._log_sentinel_escalated, f)
            os.replace(path + ".tmp", path)
        except (OSError, AttributeError) as e:
            # Log failures only.
            logger.debug(f"[log-sentinel] could not save escalation ledger: {e}")

    async def _escalate_to_ab(self, module, log_slice, analysis, verdict):
        """Ship a Tier-1 'escalate' verdict to the ab spoke for deep triage
        (ESCALATE_LOG_ISSUE → file_escalated_issue). Best-effort; logs the outcome."""
        # No ab spoke: nothing to do.
        sid = self.get_spoke_by_type("ab")
        if not sid:
            return
        # Send the escalation and log the reply.
        try:
            resp = await self.request_response(
                sid, "ESCALATE_LOG_ISSUE",
                {"module": module, "logs": log_slice, "analysis": analysis, "verdict": verdict},
                timeout=300.0)
            inner = resp.get("payload", {}).get("data", resp) if isinstance(resp, dict) else {}
            logger.info(f"[log-sentinel] escalated {module} → ab: "
                        f"{inner.get('status')} {inner.get('detail', '')}")
        except Exception as e:  # noqa: BLE001
            # Log failures.
            logger.warning(f"[log-sentinel] escalation of {module} failed: {e}")

    async def run_log_health_loop(self):
        """Tier-1 log sentinel. Per module (hub + each connected spoke), cheaply gate on
        NEW error-level lines; only then spend a (ab-delegated) LLM analysis, cache
        it for the WebUI panel, and — if the verdict is 'escalate' — ship it to ab
        for deep triage. Configurable via global_config: log_analysis_auto (default True)
        + log_analysis_interval_min (default 15). Self-throttled so it never overlaps and
        never fires faster than a sweep takes (effective gap = max(interval, last sweep
        duration)). Records generation-time metrics. Never raises out of the loop."""
        # Imports and per-module signature state.
        import asyncio as _aio
        import time as _t
        if not hasattr(self, "_log_sentinel_sig"):
            self._log_sentinel_sig = {}
        # fingerprint -> monotonic time of the last escalation for that condition.
        # The sig gate above only remembers the IMMEDIATELY preceding sweep, so an
        # intermittent fault that alternates present/absent slips through it every
        # other sweep. This ledger is what actually stops duplicate issues.
        # Load the escalation ledger once.
        if not hasattr(self, "_log_sentinel_escalated"):
            self._log_sentinel_escalated = self._load_sentinel_ledger()
        # Metrics and sweep timing.
        self._log_sentinel_metric = getattr(self, "_log_sentinel_metric", {})
        last_sweep = 0.0
        last_dur = 0.0
        # Wait for startup, then loop forever.
        await _aio.sleep(120)  # let startup settle + ab connect
        while True:
            try:
                # Read the sentinel settings.
                gc = self.state.get_global_config() if hasattr(self.state, "get_global_config") else {}
                auto = gc.get("log_analysis_auto", True)
                interval_min = int(gc.get("log_analysis_interval_min", 30) or 30)
                interval = max(60, interval_min * 60)
                effective = max(interval, last_dur)  # self-throttle: never fire faster than a sweep takes
                # Wait while disabled, without ab, or before the interval is up.
                if not auto or not self.get_spoke_by_type("ab"):
                    # Unobserved time: a fault may clear and recur unseen, so
                    # don't let a remembered fingerprint suppress it later.
                    self._log_sentinel_sig.clear()
                    await _aio.sleep(30)
                    continue
                if (_t.time() - last_sweep) < effective:
                    await _aio.sleep(30)
                    continue

                # Sweep each module, timing it.
                sweep_t0 = _t.monotonic()
                durations = []
                for module in self._sentinel_modules():
                    try:
                        # Only the last interval-minutes of logs — send the LLM recent
                        # activity, not the whole tail. Security lines never go to AB:
                        # the threat monitor handles them, and AB files public issues.
                        # 5xx API responses and repeated warnings (both on by
                        # default; the owner set the warning threshold to 10) need a
                        # wider tail: 400 hub lines can cover only a few minutes of a
                        # 30-minute window. Read once, at the wider size when needed,
                        # with hub.log read off the event loop.
                        want_5xx = gc.get("log_5xx_triage", True)
                        want_volume = gc.get("log_volume_triage", True)
                        n = 5000 if (want_5xx or want_volume) else 400
                        if module == "hub":
                            tail = await _aio.to_thread(self._read_hub_log_tail, n)
                        else:
                            tail = self._gather_module_log_lines(module, n)
                        raw = tail[-400:]
                        lines = drop_security_lines(self._window_log_lines(raw, interval_min))
                        errs = self._error_lines(lines)
                        if want_5xx or want_volume:
                            wide = drop_security_lines(self._window_log_lines(tail, interval_min))
                            if want_5xx:
                                errs += _sentinel_5xx_lines(wide, self._SENTINEL_MODULE_TYPES,
                                                            source=module)
                            if want_volume:
                                errs += _sentinel_volume_lines(
                                    wide, int(gc.get("log_volume_threshold", 10) or 10),
                                    interval_min)
                        # Fingerprint the NORMALIZED errors, not the raw tail: every
                        # log line carries its own timestamp, so hashing raw text made
                        # a persistent condition look new on every single sweep.
                        # Cheap gate: skip unless this module has NEW error-level lines.
                        # A read that returned any history (even all older than the
                        # window) is an observed quiet spell; an empty read is a
                        # read failure or relay gap and proves nothing.
                        sig = _sentinel_gate(self._log_sentinel_sig, module, errs,
                                             observed=bool(raw))
                        if not sig:
                            continue
                        # Title the hub with its version and commit.
                        if module == "hub":
                            running_ver = getattr(self, "_startup_version", "") or "unknown"
                            sha = (await self.get_local_commit())[:8] or "unknown"
                            title = f"Lab Manager (hub) logs — v{running_ver} @ {sha}"
                        else:
                            # Actively ask the module's spoke for version +
                            # commit — nothing else in the hub calls
                            # GET_VERSION today, so the opportunistic
                            # spoke_versions/spoke_commits capture would
                            # otherwise sit empty forever. Best-effort: a spoke
                            # that doesn't implement GET_VERSION yet, or is
                            # slow/offline, just degrades to a bare title.
                            # For spokes, fetch version and commit, falling back to cached values.
                            ver = sha = ""
                            sids = self._sentinel_module_sids(module)
                            if sids:
                                sid0 = next(iter(sids))
                                spk = self._primary_key(sid0)
                                try:
                                    vresp = await self.request_response(sid0, "GET_VERSION", {}, timeout=10.0)
                                    vinner = (vresp.get("payload", {}).get("data", vresp)
                                              if isinstance(vresp, dict) else {}) or {}
                                    ver = vinner.get("version") or ""
                                    sha = vinner.get("commit_sha") or ""
                                    if ver:
                                        self.spoke_versions[spk] = ver
                                    if sha:
                                        self.spoke_commits[spk] = sha
                                except Exception as ve:  # noqa: BLE001
                                    logger.debug(f"[log-sentinel] GET_VERSION for {module} failed: {ve}")
                                ver = ver or self.spoke_versions.get(spk, "")
                                sha = sha or self.spoke_commits.get(spk, "")
                            # Title with whatever is known.
                            tag = (f" — v{ver}" if ver else "") + (f" @ {sha[:8]}" if sha else "")
                            title = f"{module} logs{tag}"
                        # Analyze the logs.
                        res = await self.analyze_logs_via_ab(
                            module, _sentinel_analysis_text(lines, errs), title)
                        if res.get("duration_s"):
                            durations.append(res["duration_s"])
                        # A failed analysis (AB busy, timed out, errored) judged
                        # nothing: forget the fingerprint so the next sweep retries
                        # instead of muting this condition until a quiet window.
                        if not res.get("ok"):
                            self._log_sentinel_sig.pop(module, None)
                        # Escalate to ab unless still within the cooldown.
                        if res.get("ok") and res.get("verdict") == "escalate":
                            # Cooldown per (module, condition). Without this a standing
                            # fault re-escalates on every sweep for as long as it lasts:
                            # a single unregistered device filed 50 identical issues over
                            # 8 days. Keyed on the normalized fingerprint, so a genuinely
                            # different fault (different device, different command) is
                            # never suppressed by an unrelated one.
                            # Cooldown settings and key.
                            cd_h = float(gc.get("log_escalation_cooldown_h", 24) or 24)
                            now_w = _t.time()
                            ekey = f"{module}|{sig}"
                            last_esc = self._log_sentinel_escalated.get(ekey)
                            if last_esc is not None and (now_w - last_esc) < cd_h * 3600:
                                logger.info(
                                    f"[log-sentinel] {module}: escalation suppressed, same "
                                    f"condition already escalated "
                                    f"{round((now_w - last_esc) / 60)}m ago "
                                    f"(cooldown {cd_h}h, fp {sig[:8]})")
                            else:
                                self._log_sentinel_escalated[ekey] = now_w
                                # Bound the ledger: drop anything already past cooldown.
                                cutoff = now_w - cd_h * 3600
                                for k in [k for k, v in self._log_sentinel_escalated.items()
                                          if v < cutoff]:
                                    self._log_sentinel_escalated.pop(k, None)
                                # Persist the ledger and escalate.
                                self._save_sentinel_ledger()
                                await self._escalate_to_ab(
                                    module, "\n".join(errs[-60:]), res.get("analysis", ""),
                                    "escalate")
                    except Exception as me:  # noqa: BLE001
                        # Module errors are only logged.
                        logger.debug(f"[log-sentinel] module {module} error: {me}")
                # Record sweep timing and metrics.
                last_dur = round(_t.monotonic() - sweep_t0, 1)
                last_sweep = _t.time()
                from datetime import datetime as _dt
                self._log_sentinel_metric = {
                    "last_sweep_s": last_dur,
                    "modules_analyzed": len(durations),
                    "avg_module_s": round(sum(durations) / len(durations), 1) if durations else None,
                    "at": _dt.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
            except Exception as e:  # noqa: BLE001
                # Log cycle errors.
                logger.debug(f"[log-sentinel] cycle error: {e}")
            # Check again in 30 seconds.
            await _aio.sleep(30)

    # Re-arm a given-up spoke recovery after this many seconds so the hub keeps
    # retrying instead of abandoning a stranded box until a manual reboot.
    # 0 disables re-arm (permanent give-up). Overridable via env for tests/ops.
    _RECOVERY_GIVEUP_REARM_S = 1800

    def _recovery_giveup_rearm_s(self) -> int:
        """Seconds before a given-up recovery is retried (env override, 0 disables)."""
        try:
            # Read the env override.
            return max(0, int(os.environ.get("LM_RECOVERY_GIVEUP_REARM_S",
                                             self._RECOVERY_GIVEUP_REARM_S)))
        except (TypeError, ValueError):
            # Fall back to the default.
            return self._RECOVERY_GIVEUP_REARM_S

    def _recovery_giveup_action(self, st: dict, now: float) -> str:
        """Decide what to do with a spoke whose recovery previously gave up.

        Returns one of:
          - "skip":  still within the give-up cooldown (or re-arm disabled) —
                     leave it abandoned this cycle.
          - "rearm": cooldown elapsed — the caller should reset the recovery
                     state and retry reset-failed + restart.

        Pure/side-effect-free so the strand-recovery decision is unit-testable
        without driving the async loop. `manual_pause` is handled by the caller
        (operator intent is terminal and never re-arms)."""
        # Skip until the re-arm time has passed, or when re-arming is disabled.
        rearm = self._recovery_giveup_rearm_s()
        if rearm <= 0 or (now - st.get("gave_up_ts", 0)) < rearm:
            return "skip"
        # Otherwise re-arm.
        return "rearm"

    async def run_spoke_recovery_loop(self):
        """Watchdog: recover approved-but-stranded spokes and surface it.

        Restart=always self-heals a clean exit, but it CANNOT revive a unit that
        crash-looped into systemd `failed` (e.g. cs status=203/EXEC when the
        venv/interpreter was missing) — `restart` won't start a `failed` unit
        without `reset-failed`. This loop detects an approved spoke that is
        disconnected AND heartbeat-stale (RED, >= ~300s — long enough that a
        spoke mid-SPOKE_UPDATE self-restart, which takes ~1-2s, is never
        mistaken for a strand) and recovers its unit via the
        /usr/local/bin/lm-spoke-recover root helper (inspect -> reset-failed if
        SubState==failed -> restart). Backoff 60/120/180s.

        Give up (and hand off to ab to file an issue) on any of:
          - 3 failed restarts (still disconnected across the backoff schedule),
          - the SAME crash signature repeating (a restart structurally can't
            fix it — e.g. a missing venv — so don't burn all 3 retries),
          - StartLimitBurst (unit failed with high NRestarts and re-failing),
          - a manual_pause flag (set from the WebUI Diagnostics "Pause" button).

        A give-up is NOT permanent (except manual_pause): it re-arms after
        `_RECOVERY_GIVEUP_REARM_S` so the hub keeps periodically retrying
        reset-failed + restart. A one-time give-up would otherwise strand the
        box (its only other clear path, recovery_cleared, needs a reconnect the
        stranded box can't make) until a human reboots it.

        Every action is recorded as a spoke_event (WebUI timeline) AND a
        greppable [recovery] log line (hub log -> WebUI Logs + ab GET_LOGS)
        so the whole recovery is visible without CLI. Per-spoke recovery state is
        exposed via GET_SPOKE_STATUS + /setup/diagnostics so ab can suppress
        filing while the hub is recovering and escalate only on give_up.
        """
        await asyncio.sleep(30)  # let spokes connect + first heartbeats arrive
        # Retry delays per attempt.
        backoff = (60, 120, 180)
        # Loop forever.
        while True:
            try:
                # Current time, approved spokes and live connections.
                now = time.time()
                approved = {s for s, a in self.approved_modules.items() if a}
                conns = set(self.active_connections.keys())

                # Clear recovery state for spokes that came back online.
                for sid in list(self.spoke_recovery.keys()):
                    st0 = self.spoke_recovery[sid]
                    if sid in conns and (st0.get("attempts") or st0.get("gave_up")):
                        self.spoke_recovery[sid] = {"attempts": 0}
                        self.record_spoke_event(sid, "recovery_cleared", "spoke reconnected")
                        logger.info(f"[recovery] spoke_id={sid} action=cleared reason=reconnected")

                # Consider approved spokes that are not connected.
                for sid in sorted(approved - conns):
                    # Only act on a TRUE strand: disconnected AND heartbeat RED
                    # (>=300s stale or never seen). A spoke mid-self-restart is
                    # only down ~1-2s, so its heartbeat is still fresh -> skipped.
                    if str(self.heartbeat.get_status(sid)) != "RED":
                        continue
                    # Skip spokes without their own unit.
                    unit = self._spoke_unit(sid)
                    if not unit:
                        continue
                    # Recovery state; skip if paused manually.
                    st = self.spoke_recovery.setdefault(sid, {"attempts": 0})
                    if st.get("manual_pause"):
                        continue
                    # `gave_up` must NOT be terminal. The only other clear path
                    # (recovery_cleared) fires on reconnect — but a stranded box
                    # can't reconnect, so a one-time give-up would abandon it
                    # until a human reboots (the "systemd did not revive;
                    # rebooting fixes it" outage). Re-arm after a cooldown so the
                    # hub keeps periodically retrying reset-failed + restart,
                    # which is exactly what clears a StartLimitBurst-failed unit.
                    if st.get("gave_up"):
                        if self._recovery_giveup_action(st, now) == "skip":
                            continue
                        rearm = self._recovery_giveup_rearm_s()
                        st.update({"gave_up": False, "attempts": 0,
                                   "last_crash_sig": "", "next_retry_ts": 0})
                        self.record_spoke_event(
                            sid, "recovery_rearmed",
                            f"retrying after give-up cooldown ({rearm}s)")
                        logger.info(
                            f"[recovery] spoke_id={sid} action=rearmed "
                            f"reason=giveup_cooldown_elapsed rearm_s={rearm}")
                    # Wait for the next retry time.
                    if now < st.get("next_retry_ts", 0):
                        continue

                    # Inspect the unit's state.
                    info = await self._recovery_inspect(unit)
                    sub = info.get("SubState", "")
                    result = info.get("Result", "")
                    ems = info.get("ExecMainStatus", "")
                    nrest = info.get("NRestarts", "0")
                    # Parse the restart count.
                    try:
                        nrest_i = int(nrest) if str(nrest).lstrip("-").isdigit() else 0
                    except Exception:
                        nrest_i = 0
                    # Unit not installed/loaded -> not a recoverable strand; skip
                    # without burning attempts (e.g. an approved-but-undeployed spoke).
                    if not info.get("ActiveState"):
                        continue
                    # Crash signature and attempt count.
                    crash_sig = f"{sub}/{result}/{ems}"
                    attempts = int(st.get("attempts", 0))

                    # --- Give-up classification (checked BEFORE recovering) ---
                    # Decide whether to give up.
                    give_up, reason = False, ""
                    if attempts >= 1 and st.get("last_crash_sig") == crash_sig and crash_sig != "//":
                        give_up, reason = True, f"same crash signature {crash_sig}"
                    elif sub == "failed" and nrest_i >= 5 and attempts >= 1:
                        give_up, reason = True, f"StartLimitBurst (NRestarts={nrest_i})"
                    elif attempts >= 3:
                        give_up, reason = True, "3 failed restarts"

                    # Give up: record it and stop retrying.
                    if give_up:
                        st.update({"gave_up": True, "gave_up_ts": now,
                                   "in_progress": False,
                                   "last_action": "gave_up", "last_error": reason,
                                   "last_crash_sig": crash_sig})
                        self.record_spoke_event(sid, "recovery_gave_up", reason)
                        logger.warning(
                            f"[recovery] spoke_id={sid} unit={unit} GAVE_UP "
                            f'reason="{reason}" last_crash_sig={crash_sig}')
                        continue

                    # --- Recover: reset-failed (if failed) + restart ---
                    # Async subprocess so the sudo call (up to ~15s) doesn't
                    # block the event loop while the restart runs.
                    # Run the recover helper (reset-failed plus restart).
                    try:
                        proc = await asyncio.create_subprocess_exec(
                            "sudo", "-n", "/usr/local/bin/lm-spoke-recover", unit,
                            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                        )
                        # Wait up to 15 seconds, killing it on timeout.
                        try:
                            stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
                        except asyncio.TimeoutError:
                            try:
                                proc.kill()
                            except Exception:
                                pass
                            stdout_b = b""
                        # Parse the helper output.
                        stdout = (stdout_b or b"").decode(errors="replace")
                        rec = json.loads(stdout.strip()) if stdout.strip() else {}
                        reset = bool(rec.get("reset", False))
                    except Exception as e:
                        # Helper failed.
                        reset = False
                        rec = {"error": str(e)}
                    # Record the attempt and schedule the next retry.
                    attempts += 1
                    st.update({
                        "attempts": attempts,
                        "last_attempt_ts": now,
                        "next_retry_ts": now + backoff[min(attempts - 1, len(backoff) - 1)],
                        "last_crash_sig": crash_sig,
                        "last_action": "restart",
                        "last_error": "",
                        "gave_up": False,
                        "in_progress": True,
                    })
                    # Record and log the restart.
                    detail = f"attempt={attempts}/3 reset={reset} pre={crash_sig}"
                    self.record_spoke_event(sid, "recovery_restart", detail)
                    logger.info(
                        f"[recovery] spoke_id={sid} unit={unit} action=restart "
                        f"reason=stranded attempt={attempts}/3 pre={crash_sig} reset={reset}")
            except Exception as e:
                # Log loop errors.
                logger.warning(f"[recovery] loop error: {e}")
            # Check again in 30 seconds.
            await asyncio.sleep(30)

    def record_spoke_event(self, spoke_id: str, event: str, detail: str = "") -> None:
        """
        Append a structured connection-lifecycle event for a spoke.

        Called at every handshake/loop/disconnect point in handle_connection
        so the WebUI can render a per-spoke timeline instead of guessing from
        a single OFFLINE flag. Also mirrored to the hub log for journalctl.
        """
        # Ignore an empty id.
        if not spoke_id:
            return
        # Append to the spoke's bounded event buffer.
        sid = self._primary_key(spoke_id)
        buf = self.spoke_events.setdefault(sid, deque(maxlen=self.spoke_event_limit))
        buf.append({
            "ts": time.time(),
            "event": event,
            "detail": detail,
        })
        # Log it.
        logger.info(f"[spoke-event] {spoke_id} {event}" + (f": {detail}" if detail else ""))

    def _record_hub_identity_rejection(self, spoke_id: str, pk: str,
                                        close_code: Optional[int],
                                        close_reason: str) -> bool:
        """Record telemetry for a spoke that closed the mutual-auth socket
        because it refused THIS Hub's identity proof — see the
        ``websockets.ConnectionClosed`` handler in the mutual-auth block of
        ``handle_connection``, and control_plane.py's "Hub identity
        unverified (TLS verify off)" refuse branch that produces this close.

        Before this existed, the Hub recorded NOTHING when a spoke refused
        it: the operator only ever saw the spoke as generically "offline"
        (or flapping, once enough drops accumulated) with no indication that
        the CAUSE was a stale hub root secret rather than a network issue, a
        crashed spoke process, or a wrong secret. The Hub is the side that
        watches the close frame go by, so it is the only side that CAN
        record this — surfacing it here is the fix.

        Returns True (and records ``hub_identity_rejected`` +
        ``spoke_telemetry``) only when ``close_code``/``close_reason`` match
        the specific identity-rejection close; returns False (no telemetry)
        for any other close so callers can fall back to their prior generic
        handling. Never raises — a telemetry failure must not disrupt the
        handshake path (mirrors the other best-effort blocks in
        handle_connection), so any exception here is swallowed and logged at
        debug level.
        """
        # Only identity rejections count.
        if not (close_code == 1008 and "identity" in (close_reason or "").lower()):
            return False
        # Record the event and telemetry.
        try:
            self.record_spoke_event(
                spoke_id, "hub_identity_rejected",
                f"spoke refused hub proof: {close_reason}")
            self.spoke_telemetry[pk] = {
                "last_attempt": time.time(),
                "status": "HUB_IDENTITY_REJECTED",
                "error": close_reason,
            }
            return True
        except Exception:  # noqa: BLE001 — telemetry must never break the handshake path
            # Telemetry errors are only logged.
            logger.debug("Failed to record hub_identity_rejected telemetry", exc_info=True)
            return False

    def _handle_edge_probe_report(self, spoke_id, reporter_ip: Optional[str],
                                  data: dict) -> None:
        """Ingest an ``HTTP_PROBE_REPORT`` from an edge component (reverse proxy,
        AppBuilder, a role-hosted spoke UI) that detected an HTTPS-port scanner
        on ITS own listener and relayed it up the authenticated tunnel.

        The response is routed by the reporter's LOCATION, because the two
        deployments have different threat models and different assets at risk:

        * **Perimeter / infra reporter** (shared-tenant or unassigned — the
          Azure LM-RG internet-facing edge): the Azure resources ARE the thing
          under attack, so the source is auto-blocked centrally at the NSG (one
          deny protects every edge). This runs only after the frame's signature
          verified, but a *compromised* perimeter edge could still forge reports,
          so the block is defended and BOUNDED:
            - **Server-side re-classification** — the reported ``path`` must
              itself match a scanner signature; a forged benign path is ignored.
            - **Global-source-only** — private/CGNAT/link-local/loopback sources
              are refused, so our own internal/infra ranges are never NSG-denied.
            - **Per-reporter rate cap** — one owned edge cannot flood-block.
            - **Bounded block** — ``max_ttl_s``/``allow_permanent=False`` cap the
              blast radius of a forged report to a short, self-expiring nuisance.
            - **Exemption reuse** — trusted/allow-listed/recently-authed IPs are
              spared inside ``record_failure``.

        * **Tenant reporter** (a spoke/agent behind a tenant firewall): the Azure
          NSG is NEVER touched — those resources are not under attack, the tenant
          node is. Under zero-trust the tenant node cannot be trusted, so the
          response is **self-scoped hard-revoke** of the REPORTING node itself
          (A3 + Hard Revoke): kill its session, drop approval (admin re-approval
          required), wipe its crypto so the old secret can't reconnect. This is
          correct whether the report is genuine (a real scan is hitting a node
          with sensitive fleet access → cut it off) or forged (an owned node is
          lying → it only revokes ITSELF, giving an attacker zero cross-victim
          leverage). On a coordinated sweep (≥ ``_TENANT_PROBE_ESCALATE_NODES``
          distinct nodes tripping on the same tenant within the window) the whole
          tenant's fleet is hard-revoked. These high-confidence signatures never
          fire on normal SPA/API/agent traffic, so a trip is a real recon attempt.

        Telemetry-only failure mode: a monitoring hiccup must never break the
        dispatch loop.
        """
        # Threat monitor.
        tm = getattr(self, "threat_monitor", None)
        try:
            # Pull the fields from the report.
            src = str((data or {}).get("source_ip") or "").strip()
            path = str((data or {}).get("path") or "")
            method = str((data or {}).get("method") or "?").upper()[:8]
            node = str((data or {}).get("node") or spoke_id or "?")[:64]
            # Server-side re-validation FIRST: the hub never trusts the edge's
            # classification — the reported path must itself look like a probe.
            # A benign path is ignored regardless of reporter location, so a
            # misconfigured edge can neither poison the NSG nor self-revoke.
            if not _edge_looks_like_probe(path):
                logger.debug("HTTP_PROBE_REPORT from %s: path %r not a probe signature",
                             spoke_id, path)
                return
            # Per-reporter rate cap (poisoning / revoke-loop defense).
            # Keep this reporter's reports in a 10-minute window and drop over the cap.
            now = time.time()
            window = 600.0
            times = self._edge_probe_reports.setdefault(spoke_id or node, [])
            times[:] = [t for t in times if t > now - window]
            if len(times) >= self._EDGE_PROBE_MAX:
                if len(times) == self._EDGE_PROBE_MAX:
                    logger.warning("HTTP_PROBE_REPORT rate cap hit for reporter %s "
                                   "(%d/%ds) — dropping", spoke_id, self._EDGE_PROBE_MAX, int(window))
                else:
                    logger.debug("HTTP_PROBE_REPORT rate cap exceeded for reporter %s — dropping", spoke_id)
                return
            # Record this report.
            times.append(now)

            # Route by reporter location. Unassigned (no tenant binding) and the
            # shared tenant are admin-managed perimeter/infra; a real tenant_id
            # is a tenant-network node.
            # Decide whether the reporter is a perimeter (shared or unassigned) node.
            try:
                import access as _access
                reporter_tenant = self.state.get_spoke_tenant(self._primary_key(spoke_id)) or ""
                is_perimeter = (not reporter_tenant) or _access.tenant_is_shared(reporter_tenant)
            except Exception:  # noqa: BLE001 — fail SAFE: treat unknown as tenant-side
                # Default to tenant-side on error.
                reporter_tenant, is_perimeter = "", False

            # Perimeter reporters feed the central threat monitor.
            if is_perimeter:
                # ── Perimeter: bounded central NSG block of the external source ──
                # Need a monitor and a source IP.
                if not tm:
                    return
                if not src:
                    return
                # Never let an edge attribute a probe to a bogus / non-routable
                # source, or to one of our own INTERNAL ranges (RFC1918, CGNAT
                # 100.64/10, link-local) — NSG-denying those would sever internal
                # control-plane paths. A forged report naming such an IP is a
                # self-inflicted-outage vector; internal infra is never blocked.
                try:
                    ipobj = ipaddress.ip_address(src)
                    if (ipobj.is_loopback or ipobj.is_unspecified or ipobj.is_link_local
                            or any(ipobj in net for net in _INTERNAL_NETS)):
                        logger.debug("HTTP_PROBE_REPORT from %s: refusing internal/"
                                     "non-routable source_ip %r (never auto-blocked)",
                                     spoke_id, src)
                        return
                except ValueError:
                    logger.debug("HTTP_PROBE_REPORT from %s: bad source_ip %r", spoke_id, src)
                    return
                # Record the probe as a failure for possible blocking.
                tm.record_failure(src, "http_probe",
                                  detail=f"edge {node} ({method} {path[:120]})",
                                  max_ttl_s=self._EDGE_BLOCK_TTL_S,
                                  allow_permanent=False)
                return

            # ── Tenant-side: self-scoped hard-revoke (NEVER the NSG) ──
            # Tenant-side: log and revoke within that tenant only.
            reason = (f"tenant-side recon detected on its own listener: "
                      f"{method} {path[:120]}"
                      + (f" from {src}" if src else ""))
            logger.warning("HTTP_PROBE_REPORT: tenant node %s (tenant=%s) reported "
                           "a scanner on its listener — hard-revoking the node. %s",
                           spoke_id, reporter_tenant or "?", reason)
            asyncio.create_task(
                self._tenant_probe_hard_revoke(spoke_id, reporter_tenant, reason))
        except Exception:  # noqa: BLE001 — monitoring must never break dispatch
            # Ingest errors are only logged.
            logger.debug("HTTP_PROBE_REPORT ingest failed", exc_info=True)

    def _handle_app_login_failure(self, spoke_id, reporter_ip: Optional[str],
                                  data: dict) -> None:
        """Ingest an ``APP_LOGIN_FAILURE`` from an app spoke (today just
        AppBuilder) reporting a REJECTED credential against ITS OWN WebUI
        login form, relayed up the authenticated tunnel so a source guessing
        passwords at an app's edge counts toward the SAME brute-force
        threshold as a failed login against the hub's own ``/login``.

        Unlike HTTP_PROBE_REPORT/NODE_CANARY_HIT this is NOT an unambiguous
        attack signature by itself — an operator mistyping a password looks
        identical on the wire — so it is fed through the ordinary ``"login"``-
        style counting (the hub's generous >threshold/window already absorbs
        that noise) under its own ``"app_login"`` kind tag (clean audit trail,
        same shared per-IP counter/threshold as every other signal).

        Routed by reporter location, same convention as HTTP_PROBE_REPORT, but
        the RESPONSE differs because the signal itself is weaker evidence:

        * **Perimeter / infra reporter** (shared-tenant or unassigned — today's
          only real case; AppBuilder is a fleet-ops tool, not tenant-hosted):
          recorded against the shared threat monitor with the edge-report
          bounds (``max_ttl_s``/``allow_permanent=False``) — a compromised
          app spoke can only ever place a short, self-expiring block, never a
          permanent one, exactly like a forged HTTP_PROBE_REPORT.
        * **Tenant reporter**: a mistyped password is not a reliable attack
          signature, so — unlike probe/canary — this is LOG-ONLY; the tenant
          node is never hard-revoked over an ordinary login failure.

        Telemetry-only failure mode: a monitoring hiccup must never break the
        dispatch loop.
        """
        # Threat monitor.
        tm = getattr(self, "threat_monitor", None)
        try:
            # Pull the fields from the report.
            src = str((data or {}).get("source_ip") or "").strip()
            username = str((data or {}).get("username") or "")[:128]
            node = str((data or {}).get("node") or spoke_id or "?")[:64]

            # Per-reporter rate cap (poisoning defense) — shares the edge-probe
            # cap; a compromised app spoke can flood forged failures just as
            # easily as forged probe hits.
            # Keep this reporter's reports in a 10-minute window and drop over the cap.
            now = time.time()
            window = 600.0
            times = self._app_login_failure_reports.setdefault(spoke_id or node, [])
            times[:] = [t for t in times if t > now - window]
            if len(times) >= self._EDGE_PROBE_MAX:
                logger.warning("APP_LOGIN_FAILURE rate cap hit for reporter %s "
                               "(%d/%ds) — dropping", spoke_id, self._EDGE_PROBE_MAX,
                               int(window))
                return
            # Record this report.
            times.append(now)

            # Need a monitor and a source IP.
            if not tm or not src:
                return
            # Never let an app spoke attribute a failure to a bogus / non-
            # routable source, or to one of our own INTERNAL ranges — NSG-
            # denying those would sever internal control-plane paths.
            # Refuse internal or non-routable sources.
            try:
                ipobj = ipaddress.ip_address(src)
                if (ipobj.is_loopback or ipobj.is_unspecified or ipobj.is_link_local
                        or any(ipobj in net for net in _INTERNAL_NETS)):
                    logger.debug("APP_LOGIN_FAILURE from %s: refusing internal/"
                                 "non-routable source_ip %r (never auto-blocked)",
                                 spoke_id, src)
                    return
            except ValueError:
                # Invalid IP.
                logger.debug("APP_LOGIN_FAILURE from %s: bad source_ip %r", spoke_id, src)
                return

            # Decide whether the reporter is a perimeter node.
            try:
                import access as _access
                reporter_tenant = self.state.get_spoke_tenant(self._primary_key(spoke_id)) or ""
                is_perimeter = (not reporter_tenant) or _access.tenant_is_shared(reporter_tenant)
            except Exception:  # noqa: BLE001 — fail SAFE: treat unknown as tenant-side
                # Default to tenant-side on error.
                reporter_tenant, is_perimeter = "", False

            # Tenant-side reporters are only logged.
            if not is_perimeter:
                logger.info("APP_LOGIN_FAILURE: tenant node %s (tenant=%s) reported "
                           "a login failure for %r from %s — log-only, no auto-action",
                           spoke_id, reporter_tenant or "?", username, src)
                return

            # Record the failure with the threat monitor.
            tm.record_failure(src, "app_login", username=username,
                              detail=f"app edge {node}",
                              max_ttl_s=self._EDGE_BLOCK_TTL_S,
                              allow_permanent=False)
        except Exception:  # noqa: BLE001 — monitoring must never break dispatch
            # Ingest errors are only logged.
            logger.debug("APP_LOGIN_FAILURE ingest failed", exc_info=True)

    async def _tenant_probe_hard_revoke(self, spoke_id, tenant_id: str,
                                        reason: str) -> None:
        """Self-scoped hard-revoke of a TENANT node that reported a scanner on
        its own listener, with tenant-wide escalation on a coordinated sweep.

        Self-scoped by construction: the node revoked is the reporter itself, so
        a forged report from an owned tenant node can only revoke that same node
        — an attacker gains no leverage over any other victim. On
        ``_TENANT_PROBE_ESCALATE_NODES`` DISTINCT nodes tripping on the same
        tenant within ``_TENANT_PROBE_WINDOW_S``, the entire tenant fleet is
        revoked (a coordinated sweep is treated as a tenant-level compromise).
        Never raises — a monitoring path must not crash the loop."""
        try:
            # Primary key.
            pk = self._primary_key(spoke_id)
            # 1) Revoke the reporting node itself.
            await self.revoke_spoke(spoke_id, reason=reason, source="threat_auto")

            # 2) Track distinct-node trips per tenant for escalation. A blank
            # tenant can't be escalated tenant-wide (nothing to enumerate), so
            # the self-revoke above is the whole response in that case.
            # No tenant: nothing to escalate.
            if not tenant_id:
                return
            # Record this node's trip.
            now = time.time()
            trips = self._tenant_probe_trips.setdefault(tenant_id, {})
            trips[pk] = now
            # Age out old trips outside the window.
            cutoff = now - self._TENANT_PROBE_WINDOW_S
            for k in [k for k, ts in trips.items() if ts < cutoff]:
                trips.pop(k, None)

            # Not enough distinct nodes yet.
            if len(trips) < self._TENANT_PROBE_ESCALATE_NODES:
                return

            # 3) Escalate: hard-revoke every spoke/agent bound to this tenant.
            # Consume the trips and log the escalation.
            distinct = len(trips)
            trips.clear()  # consume so we don't re-escalate on each subsequent hit
            esc_reason = (f"tenant-wide auto-revoke: {distinct} distinct nodes on "
                          f"tenant {tenant_id} reported recon within "
                          f"{int(self._TENANT_PROBE_WINDOW_S)}s (coordinated sweep)")
            logger.warning("HTTP_PROBE_REPORT ESCALATION — %s", esc_reason)
            # Known modules.
            try:
                known = list(self.state.system_state.get("known_modules", []) or [])
            except Exception:  # noqa: BLE001
                known = []
            # Revoke each one bound to this tenant.
            for sid in known:
                try:
                    if (self.state.get_spoke_tenant(self._primary_key(sid)) or "") != tenant_id:
                        continue
                    await self.revoke_spoke(sid, reason=esc_reason, source="threat_auto")
                except Exception:  # noqa: BLE001 — one bad spoke must not stop the sweep
                    logger.debug("tenant-wide revoke: failed on %s", sid, exc_info=True)
        except Exception:  # noqa: BLE001 — never let the response crash the loop
            # Failures are only logged.
            logger.debug("_tenant_probe_hard_revoke failed", exc_info=True)

    def _handle_node_canary_hit(self, spoke_id, reporter_ip: Optional[str],
                                data: dict) -> None:
        """Ingest a ``NODE_CANARY_HIT`` — a node reporting that one of its
        hub-assigned canary endpoints was touched.

        A canary endpoint has no legitimate use, so any interaction is a
        definitive intrusion attempt; the response is routed by the reporter's
        LOCATION exactly like ``_handle_edge_probe_report``:

        * **Perimeter / infra reporter** (shared/unassigned Azure edge): bounded
          central NSG block of the external source (self-expiring, never
          permanent, internal/non-routable sources refused, exemptions honored,
          per-reporter rate-capped).
        * **Tenant reporter**: the NSG is NEVER touched — self-scoped hard-revoke
          of the reporting node (correct whether genuine or forged: a forged hit
          from an owned node only revokes itself), with the SAME tenant-wide
          escalation ladder as the probe path (shared ``_tenant_probe_trips``, so
          a mix of probe + canary trips on one tenant escalates together).

        Unlike the probe path, the hub does NOT re-classify the reported path:
        the canary set is provisioned by the hub and kept out of this repo, so
        there is no public signature to re-check against — and it is unnecessary,
        because the node only serves the exact paths the hub assigned it, so any
        reported hit is high-signal by construction. The compromised-edge blast
        radius is bounded identically to the probe path (rate cap + bounded TTL +
        internal-source refusal + exemptions). Telemetry-only failure mode.
        """
        # Threat monitor.
        tm = getattr(self, "threat_monitor", None)
        try:
            # Pull the fields from the report.
            src = str((data or {}).get("source_ip") or "").strip()
            path = str((data or {}).get("path") or "")
            method = str((data or {}).get("method") or "?").upper()[:8]
            node = str((data or {}).get("node") or spoke_id or "?")[:64]

            # Per-reporter rate cap (a compromised edge can't flood forged hits).
            # Keep this reporter's reports in a 10-minute window and drop over the cap.
            now = time.time()
            window = 600.0
            times = self._canary_hit_reports.setdefault(spoke_id or node, [])
            times[:] = [t for t in times if t > now - window]
            if len(times) >= self._EDGE_PROBE_MAX:
                logger.warning("NODE_CANARY_HIT rate cap hit for reporter %s "
                               "(%d/%ds) — dropping", spoke_id, self._EDGE_PROBE_MAX,
                               int(window))
                return
            # Record this report.
            times.append(now)

            # Route by reporter location (unassigned/shared = perimeter/infra;
            # a real tenant_id = a tenant-network node). Fail SAFE to tenant-side.
            # Decide whether the reporter is a perimeter node.
            try:
                import access as _access
                reporter_tenant = self.state.get_spoke_tenant(self._primary_key(spoke_id)) or ""
                is_perimeter = (not reporter_tenant) or _access.tenant_is_shared(reporter_tenant)
            except Exception:  # noqa: BLE001
                # Default to tenant-side on error.
                reporter_tenant, is_perimeter = "", False

            if is_perimeter:
                # ── Perimeter: bounded central NSG block of the external source ──
                # Need a monitor and a source IP.
                if not tm or not src:
                    return
                # Refuse internal or non-routable sources.
                try:
                    ipobj = ipaddress.ip_address(src)
                    if (ipobj.is_loopback or ipobj.is_unspecified or ipobj.is_link_local
                            or any(ipobj in net for net in _INTERNAL_NETS)):
                        logger.debug("NODE_CANARY_HIT from %s: refusing internal/"
                                     "non-routable source_ip %r", spoke_id, src)
                        return
                except ValueError:
                    logger.debug("NODE_CANARY_HIT from %s: bad source_ip %r", spoke_id, src)
                    return
                # Record the hit as a failure for possible blocking.
                tm.record_failure(src, "canary",
                                  detail=f"edge {node} ({method} {path[:120]})",
                                  max_ttl_s=self._EDGE_BLOCK_TTL_S,
                                  allow_permanent=False)
                return

            # ── Tenant-side: self-scoped hard-revoke (NEVER the NSG) ──
            # Tenant-side: log and revoke within that tenant only.
            reason = (f"tenant-side intrusion detected (canary endpoint touched): "
                      f"{method} {path[:120]}"
                      + (f" from {src}" if src else ""))
            logger.warning("NODE_CANARY_HIT: tenant node %s (tenant=%s) reported a "
                           "canary interaction — hard-revoking the node. %s",
                           spoke_id, reporter_tenant or "?", reason)
            asyncio.create_task(
                self._tenant_probe_hard_revoke(spoke_id, reporter_tenant, reason))
        except Exception:  # noqa: BLE001 — monitoring must never break dispatch
            # Ingest errors are only logged.
            logger.debug("NODE_CANARY_HIT ingest failed", exc_info=True)

    def _is_approved_install_reconnect(self, spoke_id, install_uuid) -> bool:
        """True when an ``invalid_secret`` connect is really an ALREADY-APPROVED
        install proving its identity with a matching ``install_uuid`` — i.e. a
        reboot/rotation glitch, NOT a credential-guessing attacker.

        This is the "agent hardening" shield: a generic agent fans out several
        role sub-spokes (``{base}-{role}``) from ONE IP, and a cold reconnect
        (VM reboot, hub restart, or a key rotation that outlived the 3600s
        success-grace) makes each present a stale-but-legit secret. Counting
        those as brute-force would NSG-block the whole agent by IP. The
        ``install_uuid`` is a 128-bit value the hub minted and indexed at
        approval time; an attacker cannot forge one that maps to an approved
        identity, so keying the exemption on a uuid->approved-identity match
        keeps real guessing sources (no such proof) fully detected. Fail-closed
        on any error (-> record the failure as before)."""
        try:
            # Need an install uuid with a known owner.
            uuid = (install_uuid or "").strip()
            if not uuid:
                return False
            owner = self.install_uuid_index.get(uuid)
            if not owner:
                return False
            # The uuid must map to THIS connecting identity (rename-safe: compare
            # primary keys), and that identity must already be approved.
            if self._primary_key(owner) != self._primary_key(spoke_id):
                return False
            # And the spoke must be approved.
            return bool(self.approved_modules.get(self._primary_key(spoke_id)))
        except Exception:  # noqa: BLE001 — never let the shield break a connect
            # Never raise.
            return False

    # Window and cap for reconnect exemptions per IP.
    _RECONNECT_EXEMPTION_WINDOW_S = 3600.0
    _RECONNECT_EXEMPTION_CAP = 120

    def _within_reconnect_exemption_budget(self, peer_ip) -> bool:
        """Rate-cap the approved-install reconnect exemption per source IP.

        A genuine reboot burst is BOUNDED — at most ~one stale-secret glitch per
        hosted role (a multi-role agent tops out around 15) plus a couple of
        reconnect retries, after which the agent re-negotiates a fresh secret and
        goes quiet. A *sustained* stream from one IP is the opposite: it means
        someone who somehow learned a valid ``install_uuid`` is replaying it to
        guess secrets unthrottled. The cap (120 / hour) sits comfortably above
        the worst-case reboot yet finite, so past it the attempts spill back into
        the normal ``invalid_secret`` counter and the threat monitor / NSG can
        act — restoring both visibility and the auto-block. Fail-OPEN on any
        error: the caller already proved an approved identity, so a bookkeeping
        hiccup must never block a legitimate reconnect."""
        try:
            # No IP: allow.
            if not peer_ip:
                return True
            # Drop events outside the window and record this one.
            now = time.time()
            buf = self._known_install_glitches.setdefault(peer_ip, deque())
            horizon = now - self._RECONNECT_EXEMPTION_WINDOW_S
            while buf and buf[0] < horizon:
                buf.popleft()
            buf.append(now)
            # Over the cap: refuse the exemption.
            if len(buf) > self._RECONNECT_EXEMPTION_CAP:
                logger.warning(
                    "IP %s exceeded the known-install reconnect exemption budget "
                    "(%d in %ds) — treating further stale-secret attempts as "
                    "invalid_secret so the threat monitor can act.",
                    peer_ip, self._RECONNECT_EXEMPTION_CAP,
                    int(self._RECONNECT_EXEMPTION_WINDOW_S))
                return False
            # Within budget.
            return True
        except Exception:  # noqa: BLE001 — bookkeeping must never block a reconnect
            # Allow on bookkeeping errors.
            return True

    def _record_spoke_auth_failure(self, peer_ip: Optional[str], spoke_id,
                                   detail: str) -> None:
        """Feed a ``/ws/spoke`` onboarding failure to the threat monitor.

        The hub serves ``/ws/spoke`` directly (no reverse proxy), so ``peer_ip``
        is the real client IP and safe to auto-block on. Only UNAMBIGUOUS attack
        signals are recorded here — a wrong onboarding PSK, an invalid session
        secret, or a malformed/incomplete auth frame — NEVER a clean zero-touch
        connect (no secret + no PSK), so a legitimate first-time spoke is never
        counted. A source that crosses ``threshold`` such failures inside the
        window is auto-blocked with an NSG deny, exactly like an HTTP login
        brute-force. Established-good spoke IPs are shielded by
        ``record_success`` (called on a verified secret) → success-grace exempt.
        Telemetry only: never let a monitoring hiccup break a connect.
        """
        # Need a monitor and an IP.
        tm = getattr(self, "threat_monitor", None)
        if not tm or not peer_ip:
            return
        # Record the failure.
        try:
            tm.record_failure(peer_ip, "spoke_auth", detail=f"{spoke_id or '?'}:{detail}")
        except Exception:  # noqa: BLE001 — monitoring must never break a connect
            pass

    @staticmethod
    def _peer_ip(websocket) -> Optional[str]:
        """Best-effort remote IP of a spoke WebSocket. The hub serves /ws/spoke
        directly (no reverse proxy), so this is the real client IP. None on
        failure (used only for telemetry / clone detection, never as a gate)."""
        try:
            # First element of the remote address.
            ra = getattr(websocket, "remote_address", None)
            return ra[0] if ra else None
        except Exception:  # noqa: BLE001
            return None

    def _known_ip(self, pk: str) -> Optional[str]:
        """The spoke's persisted HISTORICAL (known-good) source IP, or None.

        Recorded by ``_note_known_ip`` when an approved spoke authenticates
        using its current key. This is a prior observation, not proof of
        physical location; an egress address can change or be shared."""
        try:
            # Read known_ip from module metadata.
            md = self.state.system_state.get("module_metadata", {}) or {}
            return (md.get(pk, {}) or {}).get("known_ip") or None
        except Exception:  # noqa: BLE001
            return None

    def _note_known_ip(self, pk: str, ip: Optional[str]) -> None:
        """Persist ``ip`` as the spoke's known-good source IP if it changed.

        Only called for a CURRENT-key + approved authentication, so a harvested
        BACKUP key can never poison it. Deferred disk write (marks state dirty,
        flushed by the periodic save) — and only on an actual change, so a normal
        reconnect storm does not churn state."""
        # Ignore a missing IP.
        if not ip:
            return
        # Persist only when it changed.
        try:
            if self._known_ip(pk) != ip:
                self.state.update_module_metadata(pk, {"known_ip": ip})
        except Exception:  # noqa: BLE001
            pass

    def get_spoke_events(self, spoke_id: str, limit: int = 50) -> list:
        """Most-recent-first lifecycle events for a spoke (for the WebUI)."""
        # Look up the spoke's events.
        buf = self.spoke_events.get(self._primary_key(spoke_id))
        if not buf:
            return []
        # Newest first, up to the limit.
        out = list(buf)[-limit:]
        out.reverse()
        return out

    def get_spoke_log_events(self, spoke_id: str, limit: int = 30) -> list:
        """Most-recent WARNING/ERROR/CRITICAL RELAYED LOG lines for a spoke — the
        operational errors/warnings surfaced in the per-spoke events panel so an
        operator sees actual failures, not just connection-lifecycle events. Parses
        the relayed log format ``<asctime> - <name> - <levelname> - <msg>`` from
        ``agent_logs[spoke_id]``; lines that don't parse or are below WARNING are
        skipped. Newest first, capped at ``limit``."""
        # Look up the spoke's relayed log buffer.
        buf = self.agent_logs.get(self._primary_key(spoke_id))
        if not buf:
            return []
        # Keep warning-and-above lines, parsed into fields.
        levels = {"WARNING", "ERROR", "CRITICAL"}
        out = []
        for entry in list(buf):
            line = entry if isinstance(entry, str) else str(entry)
            parts = line.split(" - ", 3)
            if len(parts) < 4:
                continue
            level = parts[2].strip()
            if level not in levels:
                continue
            out.append({"ts_str": parts[0].strip(), "level": level,
                        "name": parts[1].strip(), "msg": parts[3].strip()})
        # Newest first, up to the limit.
        out.reverse()
        return out[:limit]

    def _rate_limit_params(self) -> tuple:
        """(capacity, fill_rate) for the per-spoke TokenBucket, read fresh from
        ``global_config["rate_limit"]`` so the knob can be tuned for scale /
        system resources without a code change.

        Defaults 400 / 200 (burst 400, 200 msg/s). This is a FLOOD guard, NOT a
        normal-operation shaper: it must sit well ABOVE any legitimate spoke's
        peak (a relay spoke fanning many hosted agents + a reconnect re-flush can
        legitimately burst to tens of msg/s) so normal traffic is NEVER dropped
        and NEVER mistaken for an offender. The old 10/5 default was far below a
        real relay spoke's rate. Aggregate overload (many spokes each UNDER this
        limit) is the FLEET layer's job (rung 2) + surgical protect shed, NOT
        this per-spoke bucket. Clamped to sane minimums so a bad config can't
        wedge delivery."""
        try:
            # Read the rate limit config.
            cfg = (self.state.get_global_config() or {}).get("rate_limit", {}) or {}
            cap = float(cfg.get("capacity", 400))
            rate = float(cfg.get("fill_rate", 200))
        except Exception:
            # Defaults on error.
            cap, rate = 400.0, 200.0
        # Clamp to sane minimums.
        return (max(1.0, cap), max(0.1, rate))

    async def get_system_metrics(self) -> Dict[str, Any]:
        """
        Collects CPU, Memory, and Disk metrics.
        """
        try:
            # cpu_percent(interval=None) is non-blocking (delta since the last
            # call) so it stays live. virtual_memory() + disk_usage('/') are
            # statvfs/sysctl syscalls on the event loop; /status is polled every
            # ~10s by every open tab, so cache their result for ~5s. Host RAM/disk
            # don't move meaningfully within a 5s window, and this keeps the
            # blocking syscalls off the hot path when many tabs poll at once.
            cpu = psutil.cpu_percent(interval=None)
            # Reuse memory and disk readings for up to 5 seconds.
            _mnow = time.time()
            _hm = getattr(self, "_host_metrics_cache", None)
            if _hm is not None and (_mnow - _hm[0]) < 5.0:
                mem, disk = _hm[1], _hm[2]
            else:
                mem = psutil.virtual_memory()
                disk = psutil.disk_usage('/')
                self._host_metrics_cache = (_mnow, mem, disk)
            # The footer version is what THIS process is RUNNING, not what's on
            # disk: get_local_version() re-reads the VERSION file every /status
            # call, so right after a `git pull` bumps VERSION it would show the
            # new version while the hub is still serving the OLD code — a
            # misleading "I'm on .573" while the running process is .572. The
            # in-memory _startup_version (captured once at boot from the same
            # file) is the running version; it only moves when the process
            # actually restarts. Fall back to the disk read only before start()
            # sets _startup_version (a pre-ready /status poll).
            version = getattr(self, "_startup_version", None) or await self.get_local_version()

            # get_all_pending() is O(backlog); queue_size and backlog are the same
            # count, so scan ONCE and reuse len() for both (was scanning twice).
            # backlog_stats() below is its own pass — it produces the by-type/
            # by-spoke/oldest breakdown that can't be derived from the flat list —
            # and is skipped entirely in protect mode.
            _pending_count = len(self.mailbox.get_all_pending())

            # Return the metrics snapshot.
            return {
                "cpu_util": cpu,
                "mem_util": mem.percent,
                "disk_util": disk.percent,
                "disk_free": disk.free // (1024 * 1024), # MB
                "disk_total": disk.total // (1024 * 1024), # MB
                "queue_size": _pending_count,
                "backlog": _pending_count,
                # Backlog breakdown (by type / by spoke / oldest age) so a
                # stuck backlog is diagnosable in System → Hub Status. Skipped in
                # protect mode — it iterates the mailbox (O(backlog)) and /status
                # must stay CHEAP so it's readable while the loop is saturated.
                "backlog_stats": ({} if self._protect_mode else self.mailbox.backlog_stats()),
                # Overload self-protection state (shed heavy reads + telemetry).
                "protect": bool(self._protect_mode),
                "protect_reason": self._protect_reason,
                # Per-spoke inbound msg/s (for the Spokes/Agents tiles).
                "spoke_mps": {sid: round(v, 1) for sid, v in self.spoke_mps.items()},
                # Rate-limit drop counters (per spoke) + the live knob values.
                "rate_limit_drops": dict(self.rate_limit_drops),
                "rate_limit_drops_total": sum(self.rate_limit_drops.values()),
                "rate_limit": {"capacity": self._rate_limit_params()[0],
                               "fill_rate": self._rate_limit_params()[1]},
                # Escalation-ladder state (cheap dicts — safe to include even in
                # protect mode). load_level: 0 normal / 1 offenders-throttled /
                # 2 fleet-throttled. telemetry_* prove coalescing (not dropping);
                # probe_* prove must-process frames survive with zero gaps.
                "load_level": self._load_level,
                "backpressure": {
                    "level": self._load_level,
                    "fleet": bool(self._fleet_backoff),
                    # Current adaptive slow-down interval (s) the fleet is asked to
                    # conflate to — climbs with CPU. Visible so you can see the
                    # hub pushing the fleet down HARDER as it heats up.
                    "fleet_interval_s": round(self._fleet_interval, 1),
                    "spokes_throttled": sorted(self._spoke_backoff),
                    # Per-spoke level (1 = offending, 2 = fleet-throttled) so the
                    # WebUI can badge each spoke/agent tile distinctly.
                    "spoke_levels": {sid: lvl for sid, lvl in self._backoff_signaled.items() if lvl},
                    # DDoS: spokes currently disconnected + in reconnect cooldown.
                    "quarantined": [s for s in list(self._quarantine) if self._is_quarantined(s)],
                    "coalesce_pending": len(self._coalesce_pending),
                    "telemetry_received": self._telemetry_received,
                    "telemetry_processed": self._telemetry_processed,
                    "telemetry_coalesced": self._telemetry_coalesced,
                },
                "probe_counts": {sid: st["count"] for sid, st in self._probe_state.items()},
                "probe_gaps": {sid: st["gaps"] for sid, st in self._probe_state.items() if st["gaps"]},
                "mps": self.mps,
                "throughput": self.throughput_mbps,
                "version": version,
                # Auto-heal watchdog status (armed / last heartbeat) so the WebUI
                # can show it's alive — populated by run_watchdog_bridge_loop.
                # The version-drift keys (behind / target_version / running_version /
                # update_available) are recomputed LIVE here and merged OVER the
                # cached dict so the footer dot is correct on EVERY /status, not
                # just after the 20s bridge loop has run. The cached copy alone was
                # insufficient: it is empty {} for the first ~20-40s after a restart
                # (dot green while disk may already be ahead), only refreshes every
                # 20s, and shares a try-block with an 8s `systemctl` subprocess — so
                # a systemctl hang/failure aborts the whole status update and the
                # drift keys never get written → dot stuck green. _compute_version_drift
                # is a cheap sync file-read; safe to call inline on /status.
                "watchdog": self._live_watchdog_status(),
            }
        except Exception as e:
            # On error, log it and return zeroed metrics.
            logger.error(f"Error collecting system metrics: {e}")
            return {
                "cpu_util": 0,
                "mem_util": 0,
                "disk_util": 0,
                "disk_free": 0,
                "disk_total": 0,
                "queue_size": len(self.mailbox.get_all_pending()) if hasattr(self, 'mailbox') else 0,
                "backlog": len(self.mailbox.get_all_pending()) if hasattr(self, 'mailbox') else 0,
                "mps": getattr(self, 'mps', 0.0),
                "throughput": getattr(self, 'throughput_mbps', 0.0),
                "version": "unknown"
            }

    async def poll_opnsense_rules(self, firewall_id: str = None):
        """
        Polls OPNsense for all firewall rules and caches them locally and in-memory.
        """
        # Log the poll.
        logger.info(f"Polling OPNsense firewall rules (ID: {firewall_id or 'Default'})...")

        # Find the spoke for this firewall, or any OPNsense spoke.
        if firewall_id:
            spoke_id = self.get_spoke_for_firewall(firewall_id)
            if not spoke_id:
                logger.error(f"OPNsense polling failed: No spoke found for firewall {firewall_id}")
                return False
        else:
            opn_spoke = next((sid for sid in self.active_connections if "opn" in sid), None)
            if not opn_spoke:
                logger.error("OPNsense polling failed: No OPNsense spoke connected")
                return False
            spoke_id = opn_spoke

        # CRITICAL FIX: Only attempt polling if the spoke is actually connected
        if self._primary_key(spoke_id) not in self.active_connections:
            logger.warning(f"Skipping OPNsense polling: Spoke {spoke_id} is not currently connected")
            return False

        # Fetch all rules.
        try:
            # 30s, not the 5.0s default: the spoke answers via a curl subprocess
            # with --max-time 15, so the 5s default guaranteed a timeout on any
            # cold/WAN spoke and left the forensic cache empty.
            # firewall_id: the spoke may manage several firewalls.
            result = await self.request_response(
                spoke_id, "OPNSENSE_GET_ALL_RULES",
                {"firewall_id": firewall_id} if firewall_id else {}, timeout=30.0)

            # Unwrap the reply data.
            data = {}
            if isinstance(result, dict):
                if "data" in result:
                    data = result["data"]
                elif "payload" in result and isinstance(result["payload"], dict):
                    data = result["payload"].get("data", {})
                else:
                    data = result
            else:
                data = result

            # Nothing returned.
            if not data:
                logger.warning(f"OPNsense polling returned empty data for {spoke_id}")
                return False

            # Cache key.
            cache_key = firewall_id or spoke_id

            # Forensic on-disk snapshot only — the firewall routes always fetch
            # live from the spoke (OPNSENSE_GET_RULES_BY_IP), so nothing in the
            # app reads this back. Kept so an operator can `cat` the last-known
            # ruleset for a firewall after a spoke goes down. The previous
            # in-memory `firewall_caches`/`opnsense_cache` dicts were write-only
            # dead state and have been removed.
            try:
                # Cache file path.
                cache_filename = f"rules_{cache_key}.json"
                cache_path = os.path.join(self.cache_dir, cache_filename)

                def _write_cache():
                    """Write the rules to the cache file, creating the directory if needed."""
                    # Ensure the directory exists.
                    if not os.path.exists(self.cache_dir):
                        os.makedirs(self.cache_dir, exist_ok=True)
                    # Write the JSON.
                    with open(cache_path, "w") as f:
                        json.dump(data, f)

                # Offload the synchronous makedirs + json.dump off the hub loop
                # (a large ruleset can take long enough to stall heartbeats /
                # request_response — same class as the cs-svr-02 I/O starvation).
                await asyncio.to_thread(_write_cache)
                # Log success.
                logger.info(f"OPNsense rules cached to {cache_path}")
            except Exception as e:
                # Disk errors are only logged.
                logger.error(f"Failed to persist OPNsense cache to disk for {cache_key}: {e}")

            # Done.
            return True
        except Exception as e:
            # Log and fail on errors.
            logger.error(f"Error during OPNsense rule polling for {spoke_id}: {e}")
            return False

    async def run_key_rotation_loop(self):
        """
        Background loop that monitors and executes the periodic rotation of
        cryptographic secrets for both spokes and the Hub.
        """
        # Log start and loop forever.
        logger.info("Key rotation monitoring loop started.")
        while True:
            try:
                # Spokes whose keys are due.
                due_spokes = self.key_manager.get_keys_due_for_rotation(days=30)
                # Rotate keys (local crypto — fast, sequential) then push the new
                # secrets to all due spokes concurrently. Sequential sends at
                # hundreds of spokes made a rotation pass take N round-trips.
                rotated = []
                # Rotate each connected one and build the key push message.
                for sid in due_spokes:
                    if sid in self.active_connections:
                        logger.info(f"Rotating session key for spoke {sid} (due for rotation)")
                        # Capture the secret the spoke currently holds BEFORE
                        # rotate_key flips current to the new one, so we can
                        # sign the delivery push with it (the spoke can't verify
                        # a frame signed with the new secret it hasn't installed).
                        prev_secret = self.key_manager.current_session_secret(sid)
                        new_key = self.key_manager.rotate_key(sid)
                        msg = Message(
                            header=MessageHeader(
                                message_id=str(uuid.uuid4()),
                                timestamp=time.time(),
                                sender_id="hub",
                                destination_id=sid
                            ),
                            payload=MessagePayload(type="SPOKE_UPDATE_SESSION_KEY", data={"secret": new_key.secret})
                        )
                        rotated.append((sid, msg, prev_secret))

                async def _push_session_key(sid, msg, prev_secret):
                    """Push a new session key, signed with the spoke's previous secret."""
                    # Send it and log the result.
                    try:
                        await self.send_to_spoke(msg, signing_secret=prev_secret)
                        logger.info(f"New session key pushed to {sid}")
                    except Exception as e:
                        logger.error(f"Failed to push session key to {sid}: {e}")

                # Push all keys concurrently.
                if rotated:
                    await asyncio.gather(*(_push_session_key(sid, msg, prev) for sid, msg, prev in rotated))

                # When the hub root secret was last rotated.
                global_config = self.state.get_global_config()
                last_root_rot = global_config.get("last_hub_root_rotation", 0)

                # Rotate it every 30 days.
                if (time.time() - last_root_rot) > (30 * 24 * 3600):
                    logger.info("Rotating Hub root secret (30-day interval)...")
                    new_root_secret = self.key_manager.rotate_hub_secret()

                    # Record the rotation and save state.
                    global_config["last_hub_root_rotation"] = time.time()
                    self.state.system_state["global_config"] = global_config
                    await self.state.save_state_now()

                    # Build a message for each approved spoke.
                    root_msgs = [
                        (sid, Message(
                            header=MessageHeader(
                                message_id=str(uuid.uuid4()),
                                timestamp=time.time(),
                                sender_id="hub",
                                destination_id=sid
                            ),
                            payload=MessagePayload(type="SPOKE_SET_HUB_SECRET", data={"hub_secret": new_root_secret})
                        ))
                        for sid, approved in self.approved_modules.items() if approved
                    ]

                    async def _push_root_secret(sid, msg):
                        """Push the new hub secret to a spoke."""
                        # Send it, logging failures.
                        try:
                            await self.send_to_spoke(msg)
                        except Exception as e:
                            logger.error(f"Failed to push new hub secret to {sid}: {e}")

                    # Push concurrently and log.
                    if root_msgs:
                        await asyncio.gather(*(_push_root_secret(sid, msg) for sid, msg in root_msgs))

                    logger.info("Hub root secret rotated and pushed to all approved spokes.")

            except Exception as e:
                # Log loop errors.
                logger.error(f"Error in key rotation loop: {e}", exc_info=True)

            # Check every hour.
            await asyncio.sleep(3600) # Check every hour
    async def run_opnsense_polling_loop(self):
        """
        Background loop that polls OPNsense rules at the configured interval for all configured firewalls.
        """
        # Log start and loop forever.
        logger.info("OPNsense polling loop started.")
        while True:
            try:
                # Read config.
                config = self.state.get_global_config()
                # Clamp >= 1h: a 0 (or negative) config value would make the
                # loop sleep(0) and busy-loop poll_opnsense_rules across every
                # firewall as fast as the event loop allows. Every sync mixin
                # clamps >= 60s; this loop is the lone one that didn't.
                try:
                    interval_hours = max(1, int(config.get("opnsense_poll_interval", 1)))
                except (TypeError, ValueError):
                    interval_hours = 1

                # Configured OPNsense firewalls.
                firewalls = config.get("firewalls", [])
                opn_firewalls = [fw for fw in firewalls if fw.get("model") == "opnsense"]

                # Poll each, or log that there are none.
                if not opn_firewalls:
                    logger.info("No OPNsense firewalls configured to poll.")
                else:
                    for fw in opn_firewalls:
                        await self.poll_opnsense_rules(firewall_id=fw["id"])

                # Wait for the interval.
                await asyncio.sleep(interval_hours * 3600)
            except Exception as e:
                # On error, log and retry in 5 minutes.
                logger.error(f"Error in OPNsense polling loop: {e}")
                await asyncio.sleep(300) # Retry after 5 mins on error

    # ── mDNS hub broadcast ──────────────────────────────────────────────────
    # Advertise _lm-hub._tcp.local. on the spoke-WS port so spokes/agents on the
    # same LAN auto-locate the hub with zero config (see messaging.hub_discovery).
    # zeroconf is an optional dep: a missing import or any registration failure
    # is logged once and skipped — it must never break the hub.
    # Shared mDNS state.
    _mdns_zconf = None
    _mdns_info = None
    _mdns_warned = False

    def _local_ipv4s(self) -> List[str]:
        """Non-loopback IPv4s of this host, primary LAN IP first.

        Uses the UDP-connect trick to find the primary outbound interface, then
        adds any other non-loopback IPv4s psutil sees (multi-homed hubs advertise
        all reachable addresses)."""
        ips: List[str] = []
        # Find the primary LAN IP via a UDP connect.
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(("223.255.255.1", 1))  # RFC 5737 — never routed
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127.") and ip not in ips:
                    ips.append(ip)
            finally:
                s.close()
        except Exception:
            pass
        # Add other interface IPv4s.
        try:
            for _name, addrs in psutil.net_if_addrs().items():
                for a in addrs:
                    fam = getattr(a, "family", None)
                    addr = getattr(a, "address", "")
                    if fam == socket.AF_INET and addr and not addr.startswith("127.") and addr not in ips:
                        ips.append(addr)
        except Exception:
            pass
        # Fall back to loopback.
        return ips or ["127.0.0.1"]

    def _hub_version_str(self) -> str:
        """The hub's VERSION file contents, or "unknown"."""
        try:
            # Locate the VERSION file.
            version_path = os.path.join(os.path.dirname(__file__), "../../VERSION")
            if not os.path.exists(version_path):
                version_path = os.path.join(os.path.dirname(__file__), "../VERSION")
            # Read it.
            with open(version_path, "r") as f:
                return f.read().strip() or "unknown"
        except Exception:
            # Unknown on error.
            return "unknown"

    def _build_hub_service_info(self):
        """Construct the zeroconf ServiceInfo for the hub (or None if zeroconf
        is unavailable). Caller handles registration on a daemon thread."""
        # Need zeroconf; warn once if missing.
        try:
            from zeroconf import ServiceInfo, Zeroconf  # noqa: F401
        except ImportError:
            if not LabManagerHub._mdns_warned:
                LabManagerHub._mdns_warned = True
                logger.warning("zeroconf not installed — hub will not broadcast "
                               "mDNS; spokes must use the lm-hub DNS name or --hub.")
            return None
        # Local addresses.
        import socket as _sock
        ips = self._local_ipv4s()
        addresses = [_sock.inet_aton(ip) for ip in ips]
        # TXT records:
        #   agent_port — the EXTERNAL dial port a pxmx agent uses to reach the
        #     agent-WS leg. Under the unified-443 merge that is the hub's single
        #     :443 surface (/ws/agent → byte-proxy to the co-located pxmx spoke's
        #     loopback LM_PXMX_AGENT_PORT, which is NOT advertised). Lets a pxmx
        #     agent discover its target port instead of hardcoding it.
        #   tls_port   — present when callers reach the hub over TLS (the hub
        #     serves wss itself, OR LM_HUB_ADVERTISE_TLS=1 for a proxy-TLS
        #     deployment); a remote caller's discovery switches to
        #     wss://<ip>:<tls_port>. Absent → plaintext.
        properties = _mdns_hub_properties(
            self._hub_version_str(),
            int(getattr(self, "external_agent_port", self.tls_port)),
            self.tls_port,
            getattr(self, "advertise_tls", self.tls_enabled))
        # Under the unified-443 merge the hub serves the spoke-WS on the SAME
        # 0.0.0.0:443 uvicorn as the WebUI/REST (/ws/spoke route), so the SRV
        # port a spoke-leg caller dials is tls_port (443 w/ TLS, 443 plain) —
        # NOT the retired 8765 bare-listener port. The agent leg dials the SAME
        # :443 surface (/ws/agent), which the hub byte-proxies to the co-located
        # pxmx spoke's loopback LM_PXMX_AGENT_PORT (8443, NOT advertised).
        # Advertise the TLS port.
        srv_port = int(self.tls_port)
        # Build the service info.
        return ServiceInfo(
            type_="_lm-hub._tcp.local.",
            name="lm-hub._lm-hub._tcp.local.",
            port=srv_port,
            addresses=addresses,
            server="lm-hub.local.",
            properties=properties,
        )

    def _start_mdns_broadcast(self) -> None:
        """Register the hub's mDNS service on a daemon thread (best-effort)."""
        # Need zeroconf.
        try:
            from zeroconf import Zeroconf
        except ImportError:
            self._build_hub_service_info()  # emits the one-time warning
            return
        # Build and register the service.
        try:
            info = self._build_hub_service_info()
            if info is None:
                return
            zconf = Zeroconf()
            zconf.register_service(info)
            self._mdns_zconf = zconf
            self._mdns_info = info
            # Log success.
            logger.info(f"mDNS: broadcasting _lm-hub._tcp.local. on port {self.port} "
                        f"(addresses={self._local_ipv4s()})")
        except Exception as e:
            # Log the failure.
            logger.warning(f"mDNS broadcast failed (hub still runs, spokes must use "
                           f"--hub or the lm-hub DNS name): {e}")
            # Clean up any half-initialized registrar.
            self._stop_mdns_broadcast()

    def _stop_mdns_broadcast(self) -> None:
        """Unregister + close the mDNS broadcaster (best-effort, idempotent)."""
        # Detach the current registrar.
        zconf = self._mdns_zconf
        info = self._mdns_info
        self._mdns_zconf = None
        self._mdns_info = None
        # Nothing registered.
        if zconf is None:
            return
        # Unregister, then close, ignoring errors.
        try:
            if info is not None:
                zconf.unregister_service(info)
        except Exception:
            pass
        try:
            zconf.close()
        except Exception:
            pass

    def _asyncio_exception_relay(self, loop, context) -> None:
        """asyncio loop exception handler — logs unhandled task exceptions via
        the Hub logger (→ self.logs → Error Log + AppBuilder) then defers to the
        default handler. See logging-observability-contract.md req 4."""
        # Pull the exception and message from the context.
        from messaging.log_relay import format_asyncio_context
        exc = context.get("exception")
        msg = context.get("message") or "unhandled asyncio exception"
        detail = format_asyncio_context(context)
        # Log with a traceback when there is an exception.
        if exc is not None:
            logger.error("Uncaught asyncio exception: %s%s", msg, detail, exc_info=exc)
        else:
            logger.error("asyncio error: %s%s", msg, detail)
        # Also run the default handler.
        loop.default_exception_handler(context)

    async def start(self):
        """
        Starts the WebSocket server and background tasks.
        """
        # Route unhandled asyncio-task exceptions through the Hub logger → its
        # error log (sync excepthook installed in __init__). See req 4.
        # Install the exception relay.
        try:
            _loop = asyncio.get_running_loop()
            _loop.set_exception_handler(self._asyncio_exception_relay)
            # Opt-in deep diagnosis: asyncio debug mode captures a source_traceback
            # for every task, so a "Task was destroyed but it is pending!" names the
            # CREATION site (the relay handler surfaces it). OFF by default — it
            # wraps every callback + emits slow-callback warnings, real overhead on
            # a busy hub — so gate it behind LM_ASYNCIO_DEBUG for a targeted hunt.
            if str(os.getenv("LM_ASYNCIO_DEBUG", "")).strip().lower() in ("1", "true", "yes", "on"):
                _loop.set_debug(True)
                logger.warning("asyncio debug mode ON (LM_ASYNCIO_DEBUG) — task "
                               "creation tracebacks captured; expect slow-callback overhead")
        except Exception:  # noqa: BLE001
            pass
        # Read the VERSION file.
        version = "unknown"
        try:
            version_path = os.path.join(os.path.dirname(__file__), "../../VERSION")
            if not os.path.exists(version_path):
                version_path = os.path.join(os.path.dirname(__file__), "../VERSION")

            with open(version_path, "r") as f:
                version = f.read().strip()
        except Exception as e:
            # Log failures.
            logger.debug(f"Could not load version file: {e}")

        # Unified :443 surface: ONE uvicorn server (HTTP/WebUI + /ws/spoke +
        # /ws/console + /ws/agent) on 0.0.0.0:<tls_port> (443), wss when a cert
        # is configured, plaintext on the same port otherwise. Server.serve() is
        # awaitable, so it runs as a task in THIS event loop — the /ws/spoke
        # route (handle_connection via StarletteWSAdapter), HTTP routes, and all
        # the hub background loops below share one loop (no cross-loop hazard
        # that the old daemon-thread uvicorn + main-loop websockets.serve split
        # had). Mirrors the cs spoke's in-loop uvicorn pattern.
        if self.tls_enabled:
            # Fail fast + loud on a broken cert so systemd surfaces a crash-loop
            # instead of silently serving plaintext on 0.0.0.0:443.
            # Validate the cert and key.
            _ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            try:
                _ctx.load_cert_chain(self.tls_cert_path, self.tls_key_path)
            except Exception as e:
                logger.error("TLS cert load failed: %s (cert=%s key=%s) — "
                             "hub will start without TLS; fix the cert or unset "
                             "LM_TLS_CERT/LM_TLS_KEY to fall back to plaintext.",
                             e, self.tls_cert_path, self.tls_key_path)
                # Fallback to plaintext if TLS setup fails
                self.tls_enabled = False
                raise
            # Discard the test context.
            del _ctx
        # Listen port.
        listen_port = self.tls_port  # single unified port (443 w/ TLS, 443 plain)
        # Provision any operator site-extension modules BEFORE the app is built
        # (create_app → site_ext.load imports them). Best-effort; optional.
        # Provision site extensions.
        try:
            import site_ext
            await site_ext.provision(self)
        except Exception:
            logger.debug("site extension provisioning skipped", exc_info=True)
        # Build and start the API server.
        self._api_server = build_server(
            self, host=self.host, port=listen_port,
            tls_cert=self.tls_cert_path, tls_key=self.tls_key_path)
        self._api_task = asyncio.create_task(self._api_server.serve())
        # Log the listening address.
        _scheme = "wss" if self.tls_enabled else "ws"
        logger.info(f"Hub {version} unified surface on {_scheme}://{self.host}:{listen_port} "
                    f"(/ws/spoke, /ws/agent, /ws/console + WebUI/REST)")
        # Capture the VERSION this process booted with so the update-health check
        # can detect process-vs-disk drift (code updated on disk but not restarted).
        self._startup_version = version
        # Also capture the boot-time git HEAD. Every VERSION file was reset to the
        # constant 1.00, so the version-equality stale check can NEVER fire; the
        # commit SHA is the only reliable "am I running the on-disk code?" signal
        # for a git install (see check_update_health / _detect_stale_process).
        # "unknown" on a tarball install → the commit check is skipped and the
        # behaviour falls back to the (inert) VERSION compare.
        try:
            # Record the boot commit.
            self._startup_commit = await self.get_local_commit()
        except Exception:  # noqa: BLE001
            self._startup_commit = "unknown"
        # Publish the RUNNING version to a file the watchdog reads for its
        # stale-detection — robust vs log-parsing the startup line, which can
        # rotate out of hub.log (the failure that left a stale hub undetected).
        try:
            # Write the running version file for the watchdog.
            _rvp = os.environ.get("LM_RUNNING_VERSION_FILE",
                                  "/var/lib/lm/state/running-version")
            os.makedirs(os.path.dirname(_rvp), exist_ok=True)
            with open(_rvp, "w") as _f:
                _f.write(str(version))
        except Exception:  # noqa: BLE001
            pass
        # Fresh process is current → satisfy + clear any pending watchdog restart
        # sentinel so a successful restart doesn't get restarted again.
        try:
            # Clear any pending watchdog restart flag.
            self._clear_watchdog_restart_sentinel()
        except Exception:  # noqa: BLE001
            pass

        # Start the core background loops.
        retry_task = asyncio.create_task(self.run_retry_loop())
        account_compliance_task = asyncio.create_task(self.account_compliance.run_loop())
        credential_compliance_task = asyncio.create_task(self.credential_compliance.run_loop())
        persistence_task = asyncio.create_task(self.state.persistence_loop())
        repo_sync_task = asyncio.create_task(self.run_repo_sync_loop())
        llm_provision_task = asyncio.create_task(self.run_llm_provision_loop())
        watchdog_bridge_task = asyncio.create_task(self.run_watchdog_bridge_loop())
        statuspage_push_task = asyncio.create_task(self.run_statuspage_push_loop())
        mps_task = asyncio.create_task(self.run_mps_loop())
        coalesce_drain_task = asyncio.create_task(self.run_coalesce_drain_loop())
        opnsense_poll_task = asyncio.create_task(self.run_opnsense_polling_loop())
        rotation_task = asyncio.create_task(self.run_key_rotation_loop())
        mtls_renewal_task = asyncio.create_task(self.run_mtls_renewal_loop())
        threat_sweep_task = asyncio.create_task(self.run_threat_sweep_loop())
        log_health_task = asyncio.create_task(self.run_log_health_loop())
        alert_engine_task = asyncio.create_task(run_alert_loop(self))
        tenant_sync_task = asyncio.create_task(self.run_tenant_sync_loop())
        # NetBox → CPPM endpoint sync: pulls each tenant's endpoints from the
        # NetBox spoke and pushes them to the CPPM (ClearPass) spoke so
        # ClearPass Device Inventory is populated with tenant-tagged endpoints.
        # Also fired on-demand from the WebUI ("Sync now") and after any NetBox
        # edit via the LM module (trigger_endpoint_sync). See run_endpoint_sync_loop.
        endpoint_sync_task = asyncio.create_task(self.run_endpoint_sync_loop())
        # Hypervisor → NetBox VM sync: pulls each tenant's VMs from the pxmx
        # (Proxmox) spoke and pushes them to the NetBox spoke so NetBox's
        # virtualization records mirror live VMs (vCPUs/disk/cluster/primary_ip4,
        # tenant-tagged, replace-with-delete). Also fired on-demand from the
        # WebUI ("Sync now") and after a pxmx VM lifecycle edit
        # (trigger_vm_sync). See run_vm_sync_loop.
        vm_sync_task = asyncio.create_task(self.run_vm_sync_loop())
        # Firewall → NetBox device-discovery sync: pulls DHCP leases + the ARP
        # table from an OPNsense spoke, attributes each discovered device to a
        # tenant by prefix containment, and pushes per-tenant to the NetBox spoke
        # via NETBOX_SYNC_DEVICES (DCIM devices + IP records carrying
        # custom_fields.mac_address — which feeds the IPAM→CPPM endpoint sync for
        # static-IP devices DHCP can't see). Also fired on-demand from the WebUI
        # ("Sync now"). See run_fw_discovery_sync_loop (FwDiscoverySyncMixin).
        fw_discovery_sync_task = asyncio.create_task(self.run_fw_discovery_sync_loop())
        # Network Devices → NetBox device-discovery sync: per schedule (or
        # on-demand "Sync now") pull NW_GET_ARP from every device on every
        # connected nw spoke, attribute IP↔MAC records to tenants by prefix
        # containment, and push per-tenant to the netbox spoke via
        # NETBOX_SYNC_DEVICES (source="Network Devices" so the sink tags records
        # nw-owned). See run_nw_discovery_sync_loop (NwDiscoverySyncMixin).
        nw_discovery_sync_task = asyncio.create_task(self.run_nw_discovery_sync_loop())
        # NetBox → NW fleet import (reverse; NetBox = source of truth): imports
        # NetBox devices whose role matches the configured category into the nw
        # fleet, and prunes NetBox-sourced nw devices that no longer match. Manual
        # nw adds are written back to NetBox (add_nw_device). Config-gated;
        # on-demand "Sync now" via /setup/nw-netbox-import/run. See
        # run_nw_netbox_import_loop (NwDiscoverySyncMixin).
        nw_netbox_import_task = asyncio.create_task(self.run_nw_netbox_import_loop())
        # Per-tenant recurring network scans: for each tenant that enabled a scan
        # schedule (Network → Scan tab), run its scan on its nw spoke once per
        # configured interval (≥1h). Shares the interactive scan pipeline via
        # hub.run_nw_scheduled_scan (wired in routes/nw.py). See
        # run_nw_scan_schedule_loop (NwDiscoverySyncMixin).
        nw_scan_schedule_task = asyncio.create_task(self.run_nw_scan_schedule_loop())
        # Tier-2 background supernet sweep (opt-in per tenant, report-only).
        nw_sweep_task = asyncio.create_task(self.run_nw_sweep_loop())
        # TrueNAS → NetBox inventory-discovery sync: per schedule (or on-demand
        # "Sync now") pull the TrueNAS appliance fleet from every connected
        # storage spoke, map each appliance to a NetBox dcim.device record
        # (tenant-tagged by the appliance's own tenant_id), and push per-tenant
        # to the netbox spoke via NETBOX_SYNC_DEVICES (source="TrueNAS" so the
        # sink tags records truenas-owned). Minimal counterpart to the nw
        # ARP-topology sync — appliances, not neighbors. See
        # run_truenas_discovery_sync_loop (TruenasDiscoverySyncMixin).
        truenas_discovery_sync_task = asyncio.create_task(self.run_truenas_discovery_sync_loop())
        # Realtime NAC → IPAM reverse sync: every ~1 min pull ClearPass Access
        # Tracker sessions (last 2 min) from the CPPM spoke, attribute by prefix,
        # and add to NetBox the MACs not already present (only-add-missing —
        # NetBox stays source of truth). The bidirectional counterpart to the
        # forward endpoint-sync loop above. See run_realtime_nac_sync_loop
        # (RealtimeIpamNacSyncMixin). Also fired on-demand from the WebUI.
        realtime_nac_sync_task = asyncio.create_task(self.run_realtime_nac_sync_loop())
        # NetBox → Unbound/Kea auto-sync: every ~5 min (global_config.dns_dhcp_sync
        # .interval) reconcile the DNS (Unbound) and DHCP (Kea) spokes to NetBox —
        # NetBox is the IPAM source of truth, so a reservation/DNS name added there
        # lands in Kea/Unbound without a manual "Sync now". Only-add-missing +
        # skips quietly when NetBox/DNS/DHCP spokes are offline. Shares its
        # extraction helpers with POST /api/dns/sync and /api/dhcp/sync so the
        # loop and the button can't diverge. See run_dns_dhcp_sync_loop
        # (DnsDhcpSyncMixin).
        dns_dhcp_sync_task = asyncio.create_task(self.run_dns_dhcp_sync_loop())
        # Keeps the DNS/DHCP page caches fresh in the background (not only on tab open).
        dns_dhcp_feed_task = asyncio.create_task(self.run_dns_dhcp_feed_loop())
        # Hub data cache refresher: keeps every registered page dataset warm
        # (see warm_cache.run_cache_refresher_loop). Pages never fetch live.
        cache_refresher_task = asyncio.create_task(self.run_cache_refresher_loop())
        # Proxmox drive health/SSD wear: polled every 6h, served from cache.
        pxmx_drive_health_task = asyncio.create_task(self.run_pxmx_drive_health_loop())
        # HE.NET (External DNS) scheduled re-sync: on a schedule (interval or a
        # daily HH:MM, global_config.henet_sync) re-apply every managed A/AAAA
        # record to Hurricane Electric via the account-login web panel — the
        # scheduled twin of the manual "Sync all" button. Opt-in (disabled by
        # default); skips quietly when the henet spoke is offline. See
        # run_henet_sync_loop (HenetSyncMixin).
        henet_sync_task = asyncio.create_task(self.run_henet_sync_loop())
        # Global-search index warm-up: keeps every observed (leg, scope) result
        # set fresh in memory so interactive search serves from RAM with a live
        # fan-out fallback. See run_search_index_refresh_loop (SearchIndexMixin).
        search_index_task = asyncio.create_task(self.run_search_index_refresh_loop())
        # NetBox staleness sweep (cluster-wide): ages out sync-owned devices/VMs
        # not seen for stale_days → offline, and offline + decommissioned_at older
        # than delete_days → deleted (IPs free automatically). The lifecycle
        # counterpart to the last_seen custom field every sync stamps on each
        # detection. See run_staleness_sweep_loop (StalenessSweepMixin). Also
        # fired on-demand from the WebUI ("Sweep now").
        # Seed enabled=True defaults once so the registry's cleanup job actually
        # runs on a never-configured hub (the loop otherwise defaults disabled).
        self.seed_staleness_sweep_defaults()
        staleness_sweep_task = asyncio.create_task(self.run_staleness_sweep_loop())
        # Fleet OS-updates auto-check (HubOsUpdatesMixin): every interval_hours
        # (default 6, WebUI-configurable in the OS Updates view) re-probes every
        # spoke/agent/hub for pending apt updates — the scheduled twin of the
        # "Check for updates" button, so the panel's status stays fresh without
        # an operator remembering to click it. Never applies anything itself.
        # Seed enabled=True defaults once so a never-configured hub still gets
        # the auto-check out of the box. See run_os_updates_check_loop.
        self.seed_os_updates_check_defaults()
        os_updates_check_task = asyncio.create_task(self.run_os_updates_check_loop())
        # Auto-patch only inside its maintenance window (default 01:00-05:00),
        # once per window. See run_os_updates_autopatch_loop.
        os_updates_autopatch_task = asyncio.create_task(self.run_os_updates_autopatch_loop())
        # VM snapshot schedules (vm_snapshots.py; Hypervisors → Settings):
        # snapshot chosen VMs / tags / pools every N hours, keeping the last K.
        vm_snapshot_task = asyncio.create_task(vm_snapshots.run_loop(self))
        # Hub self-backup (SelfBackupMixin): on a schedule (backup_interval_hours)
        # takes a rotated, optionally Fernet-encrypted tarball of hub state +
        # the key/secret stores under <state_dir>/self-backup/, and optionally
        # pushes it to a remote host over scp using an admin-placed key file.
        # All config in global_config["self_backup"] (WebUI Setup → Self-Backup);
        # disabled by default — opt-in. See run_self_backup_loop.
        self.seed_self_backup_defaults()
        self_backup_task = asyncio.create_task(self.run_self_backup_loop())
        # Azure Key Vault DR (KeyVaultSchedulerMixin): rotate the local admin
        # password every rotate_days (break-glass → vault-only) and push a daily
        # min bootstrap backup, keeping `retain` days. Off until configured in
        # Setup → Azure → Key Vault. See run_key_vault_loop.
        key_vault_task = asyncio.create_task(self.run_key_vault_loop())
        # Spoke diagnostics loop.
        pxmx_diag_task = asyncio.create_task(self.run_pxmx_diag_loop())
        # JIT 802.1X accounts: hourly rotation (rotate_days) + cleanup of
        # accounts unused for unused_days, every cleanup_interval_days.
        dot1x_jit_task = asyncio.create_task(dot1x_jit.run_sweep_loop(self))
        # Console-ports warm-cache refresh (HubVncConsoleMixin): keeps the
        # last-known CONSOLE_LIST_PORTS list fresh for every connected console
        # spoke with a generous timeout, so /api/console/ports serves instantly
        # from RAM instead of live-polling each spoke per request (a wedged
        # console host used to block the whole page). See routes/console.py.
        console_ports_refresh_task = asyncio.create_task(self.run_console_ports_refresh_loop())
        # Syslog overview cache (SyslogCacheMixin): every 60 s asks each
        # tenant's collectors for SYSLOG_STATUS + SYSLOG_SOURCES so
        # /api/syslog/overview renders from RAM. See docs/syslog.md.
        syslog_cache_task = asyncio.create_task(self.run_syslog_cache_loop())
        # Per-module health heartbeat for the Hub itself. Emits a greppable
        # [heartbeat] line into self.logs (module="hub" in collect_all_logs)
        # every ~60s so AppBuilder can confirm the Hub is alive and triage when
        # it is not — mirrors the spoke-side _health_heartbeat_task so every
        # module in the stack, including the Hub, emits the same signal.
        hub_hb_task = asyncio.create_task(self.run_hub_heartbeat_loop())
        # Spoke-recovery watchdog: detects approved-but-stranded spokes and
        # restarts their unit (reset-failed + restart via the root helper), with
        # backoff + give-up/escalation to ab. See run_spoke_recovery_loop.
        recovery_task = asyncio.create_task(self.run_spoke_recovery_loop())
        # Spoke out-of-contact alerting: forgiving 5 min → warning / 30 min → error
        # tiers, decoupled from the recovery watchdog above (which still acts at
        # 300s RED). Emits on transition only; ERROR tier surfaces in GET_ERROR_LOGS.
        # See run_spoke_alert_loop (SpokeAlertMixin).
        spoke_alert_task = asyncio.create_task(self.run_spoke_alert_loop())
        # Fleet-availability alerting: a tenant whose client-sim fleet health stays
        # degraded (working/eligible below the ok band) past the debounce fires a
        # dashboard alert on the same /status channel. See run_fleet_health_alert_loop.
        fleet_alert_task = asyncio.create_task(self.run_fleet_health_alert_loop())
        # Coordinator-role instance pool failover: relocates a NAC/IPAM/LDAP
        # instance to another connected pool candidate when its currently
        # active spoke goes out of contact (cold switch, no auto-failback —
        # a returned node is just an ordinary candidate again). No-ops for any
        # instance with no spoke_pool configured. See run_instance_relocate_loop
        # (InstanceRelocateMixin) and routes/role_pool.py (PR1: auto-load-on-bind).
        instance_relocate_task = asyncio.create_task(self.run_instance_relocate_loop())
        # CS bridge: polls the cs (Client-Simulation) spoke's command inbox for
        # every CS-enabled connected pxmx agent and relays commands to the agent
        # as CS_COMMAND (one-socket invariant — the agent never talks to the cs
        # spoke directly), acks terminal results, and syncs USB config down via
        # SET_AGENT_CONFIG. See gateway/cs_bridge.py (Phase D2).
        cs_bridge_task = asyncio.create_task(self.run_cs_bridge_loop())
        # Warm-load persistence: periodically flush simulations_cache to disk so
        # the Clients + VM Server views seed from last-known data on a hub
        # restart instead of blanking until every spoke reconnects. Parity with
        # nw_cache. See run_sim_cache_flush_loop.
        sim_cache_task = asyncio.create_task(self.run_sim_cache_flush_loop())
        # Evict a Proxmox host from the cs spoke that no longer owns it (an agent
        # that re-dialed a different spoke leaves the old one re-publishing a
        # frozen copy). See run_dual_home_reconcile_loop.
        dual_home_task = asyncio.create_task(self.run_dual_home_reconcile_loop())
        # Hub-side Aruba Central poll loop for CENTRALIZED processing mode: the
        # hub holds the creds and the cs spoke has no Aruba client, so this loop
        # produces the central_status the Checks/Hardware/Client-Count/Central
        # tabs render (distributed mode gets it from the spoke's CentralPoller
        # via CS_TELEMETRY instead). See simulations/central_hub_poller.py.
        central_hub_poll_task = asyncio.create_task(self.central_hub_poller.run_loop())
        # Hub-side Juniper Mist poll loop for CENTRALIZED processing mode — MIRROR
        # of the Central loop above (separate product). The hub holds the Mist
        # token/org and the cs spoke has no Mist client, so this loop produces the
        # mist_status the Checks/Hardware/Client-Count/Mist tabs render
        # (distributed mode gets it from the spoke's MistPoller via CS_TELEMETRY).
        # See simulations/mist_hub_poller.py.
        mist_hub_poll_task = asyncio.create_task(self.mist_hub_poller.run_loop())
        # Hub-side Central On-Prem poll loop for CENTRALIZED processing mode — a
        # SECOND, independent Aruba Central instance (on-prem appliance). Same
        # CentralHubPoller class, parameterized with instance="central_on_prem"
        # so it reads the on-prem config slot and writes central_on_prem_hub_status
        # (separate from cloud Central's status). Produces the Central On-Prem tab
        # data; distributed mode gets it from the spoke's on-prem poller via
        # CS_TELEMETRY (Phase 5). See simulations/central_hub_poller.py.
        central_on_prem_poll_task = asyncio.create_task(self.central_on_prem_hub_poller.run_loop())
        # Move any inline Central API secrets into the vault (no-op without one).
        # Move inline Central secrets into the vault.
        from simulations import central_secrets as _central_secrets
        asyncio.create_task(_central_secrets.migrate_to_vault(self, self.simulations_store))
        # Scheduled email health report: fires each tenant's Checks + Client Count
        # report on its configured cadence via the tenant's SMTP (Setup →
        # Notifications → Email Reports). Off unless enabled per tenant.
        try:
            # Start the scheduled email report loop.
            from simulations import email_report as _email_report
            asyncio.create_task(_email_report.run_loop(self))
        except Exception as _er_exc:  # noqa: BLE001 — never let the report loop block startup
            # Log if it cannot start.
            logger.warning("email report loop not started: %s", _er_exc)
        # Adaptive sim-quota controller: modulates each adaptive quota's count
        # between min/max to keep its alert firing (ramp/decay/learn — design §9).
        # Registered on the Hub by register_simulations_routes.
        # Start the adaptive quota controller if present.
        _adaptive_loop = getattr(self, "_adaptive_controller_loop", None)
        if _adaptive_loop is not None:
            asyncio.create_task(_adaptive_loop())
        # Config-value learner: for each Learning (lab) quota with declared knobs,
        # ratchets the sim's [simulation] intensity knobs (e.g. dns_fail_rate/
        # duration) down to the floor that still fires the alert. Registered by
        # register_simulations_routes.
        # Start the config-value learner if present.
        _knob_loop = getattr(self, "_knob_learner_loop", None)
        if _knob_loop is not None:
            asyncio.create_task(_knob_loop())
        # Sim-quota reconcile-push backstop: every 15m, re-push a tenant's
        # effective sim quotas when its cs spoke's effective set has drifted
        # from the hub's (missing or count-mismatched). The 45s adaptive
        # controller also runs a reconcile pass each tick; this loop is the
        # decoupled safety net for a stable-but-stale spoke that missed a push
        # while continuously online. Registered by register_simulations_routes.
        # Start the reconcile-push backstop if present.
        _reconcile_loop = getattr(self, "_reconcile_push_loop", None)
        if _reconcile_loop is not None:
            asyncio.create_task(_reconcile_loop())
        # Client-fleet scrub: every 15m, remove any registered client whose
        # hostname matches no VM anywhere in the tenant's fleet. VM teardown
        # (delete, fleet reclone, quarantine-destroy, ...) never notifies the
        # client registry, so nothing else catches this on a useful
        # timescale short of the 48h age-based prune_stale sweep. Registered
        # by register_simulations_routes.
        _scrub_loop = getattr(self, "_clients_scrub_loop", None)
        if _scrub_loop is not None:
            asyncio.create_task(_scrub_loop())
        # cs config sync: every 5m re-push the full config to any hash-capable cs
        # spoke whose reported cs_config_hash drifted from the hub's; every 1h
        # push it unconditionally (backstop). Registered by
        # register_simulations_routes.
        _cs_sync_loop = getattr(self, "_cs_config_sync_loop", None)
        if _cs_sync_loop is not None:
            asyncio.create_task(_cs_sync_loop())
        # Hub-as-sole-GitHub-client: ONE central puller that syncs each
        # github-managed tenant's simulation.conf / user-overrides.conf from its
        # repo and pushes changes down to that tenant's spokes (replaces the
        # per-spoke repo_sync — spokes attached to a hub never touch GitHub).
        # Registered by register_simulations_routes. See github_config_client.
        _gh_sync_loop = getattr(self, "_github_config_sync_loop", None)
        if _gh_sync_loop is not None:
            asyncio.create_task(_gh_sync_loop())
        # Certificate distribution: the hub is the transport for cert material
        # from the le (Let's Encrypt) spoke to each cert's target spokes. For
        # every managed cert with stale targets it pulls fullchain+key from le
        # (LE_GET_CERT) and pushes INSTALL_CERT to the target spoke (resolved by
        # module_type); each target applies the cert to its own device via its
        # SSH/REST/console access, then LE_MARK_DISTRIBUTED records the push on
        # the le ledger. Also fired inline on /api/le/issue + /api/le/renew.
        # See run_cert_distribution_loop / _distribute_one_cert.
        # Virtual hub-self spoke (agent-rework #5 / Phase 4): a loopback
        # ``/ws/agent`` listener + an in-process dumb agent INSIDE the hub
        # process, so ``_install_cert_on_hub`` routes the server-cert write +
        # ``lm-self-restart`` through the SAME WRITE_FILE + RUN_COMMAND
        # primitives spoke-side cert deploys use. NOT a separate unit, NOT a
        # spoke in the hub registry (invisible to WebUI Spokes). The hub's own
        # cert-install path falls back to direct inline writes if the hub-self
        # agent is down. ``LM_HUB_SELF_AGENT=0`` disables the feature entirely.
        # See ``core/src/hub_self.py`` + ``docs/hub-direct-ops.md``.
        # Start the in-process hub-self agent host unless disabled.
        self._hub_self = None
        self._hub_self_task = None
        if os.environ.get("LM_HUB_SELF_AGENT", "1").strip() not in ("0", "false", "False"):
            try:
                # Create it and run it as a task.
                from hub_self import HubSelfControlPlane
                self._hub_self = HubSelfControlPlane("hub-self")
                # Store the task so the shutdown finally below can cancel it —
                # run() blocks on asyncio.Event().wait() (serve forever), and
                # an uncancelled pending task logs "Task was destroyed but it
                # is pending!" when the loop closes on hub restart.
                self._hub_self_task = asyncio.create_task(self._hub_self.run())
                logger.info("hub-self loopback agent-host started")
            except Exception as e:  # noqa: BLE001 — never fatal to the hub
                logger.warning("hub-self agent-host disabled (non-fatal): %s", e)
                # Run without it.
                self._hub_self = None

        # Start the certificate distribution loop.
        cert_dist_task = asyncio.create_task(self.run_cert_distribution_loop())

        # compression=None disables permessage-deflate. The hub's core venv and
        # each spoke's venv pin `websockets` to nothing, so a spoke self-update's
        # `pip install` can drift its websockets version out of sync with the
        # hub's, and a version skew across the two ends breaks deflate
        # interoperability — the spoke then crash-loops its hub link with
        # "decompression failed; no close frame received" / "Extra data" JSON
        # errors every ~60s, dropping spoke_connected to False between
        # reconnects. With deflate off, neither side compresses, so there is
        # nothing to decompress and the link is stable across any version skew.
        # max_size: default is 1 MiB. collect_all_logs() (GET_LOGS) routinely
        # exceeds that once a few spokes + their per-module heartbeat lines are
        # relaying, which closed the ab agent with code 1009 "message too
        # big". 16 MiB ceiling pairs with the total-char cap in collect_all_logs
        # so the serialized payload stays safely under the frame limit.
        # Start mDNS and mark the hub ready.
        self._start_mdns_broadcast()
        self.is_ready = True
        try:
            # Block forever, but surface an immediate unified-server failure
            # (e.g. :443 already in use) instead of hanging silently with a
            # dead hub — the old websockets.serve raised on bind; a task just
            # stores the exception, so check it on first completion.
            # Wait forever, or until the API server exits.
            _blocker = asyncio.Future()
            await asyncio.wait(
                {asyncio.ensure_future(_blocker), self._api_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            # Surface an unexpected API server exit.
            if self._api_task.done() and not self._api_task.cancelled():
                exc = self._api_task.exception()
                if exc is not None:
                    logger.error("Hub unified :443 server exited unexpectedly: %s", exc)
                    raise exc
        finally:
            # Stop the API server and wait for it.
            self._api_server.should_exit = True
            try:
                await self._api_task
            except Exception as exc:  # noqa: BLE001
                logger.debug("Hub API server shutdown: %s", exc)
            # Stop mDNS.
            self._stop_mdns_broadcast()
            # Cancel the background tasks created in start() so the loop
            # doesn't close with them pending (the "Task was destroyed but it
            # is pending!" warning on hub restart — hub_self.run() blocks on
            # an asyncio.Event forever, cert_dist is a long poll loop).
            for _t in (self._hub_self_task, cert_dist_task, account_compliance_task, credential_compliance_task):
                if _t is None or _t.done():
                    continue
                _t.cancel()
            # Wait for the cancelled tasks to finish.
            for _t in (self._hub_self_task, cert_dist_task, account_compliance_task, credential_compliance_task):
                if _t is None or _t.done():
                    continue
                try:
                    await _t
                except (asyncio.CancelledError, Exception):  # noqa: BLE001
                    pass
            await self.account_compliance.close()
            await self.credential_compliance.close()


    async def run_llm_provision_loop(self):
        """Every 60 s, start pulling missing catalog models on approved LLM workers.

        run_sync_loop runs cycles one after another, so a pass never starts while
        the previous one is running, and it logs rather than raises, so the loop
        never dies. The pulls themselves run as per-worker tasks in LlmPool.
        """
        async def _body():
            """Run one reconciler pass."""
            await self.llm_pool.provision_once()

        await run_sync_loop(stagger=45, body=_body, delay=lambda: 60,
                            error_label="llm provision failed")

    async def run_hub_heartbeat_loop(self):
        """Emit a greppable [heartbeat] line into self.logs every ~60s so
        AppBuilder (which reads Hub logs via GET_LOGS) can confirm the Hub is
        alive and triage a missing/stale entry. The HubLogHandler feeds
        logger output into self.logs, which collect_all_logs returns as
        module="hub" — so this is the Hub's counterpart to the spoke-side
        BaseControlPlane._health_heartbeat_task."""
        # Heartbeat interval with env override.
        interval = 60
        try:
            interval = max(10, int(os.environ.get("LM_HEARTBEAT_INTERVAL_S", "60")))
        except Exception:
            pass
        # Record the start time and loop forever.
        start = time.time()
        while True:
            try:
                # Uptime so far.
                uptime = int(time.time() - start)
                # INFO, not DEBUG: at the default INFO level a DEBUG line is
                # filtered before it reaches HubLogHandler → never buffered into
                # self.logs → never returned by GET_LOGS → AppBuilder never observes
                # the hub's own heartbeat and its triage warm-up gate stays stuck
                # "waiting for hub's own heartbeat" forever. Matches the spoke-side
                # BaseControlPlane._health_heartbeat_task, which logs at INFO.
                logger.info(
                    "[heartbeat] ok module=hub spoke_id=hub hub=ok uptime_s=%s spokes=%d",
                    uptime, len(self.active_connections),
                )
                # Wait for the next beat.
                await asyncio.sleep(interval)
            except asyncio.CancelledError:
                # Propagate cancellation.
                raise
            except Exception as e:
                # Log errors and keep going.
                logger.warning("Hub heartbeat loop error: %s", e)
                await asyncio.sleep(interval)

    async def run_cs_bridge_loop(self):
        """Bridge the cs spoke's command queue to unified pxmx agents (D2).

        Delegates to ``CSBridgePoller`` (gateway/cs_bridge.py): every
        ``CS_POLL_INTERVAL_S`` (5s) it polls each CS-enabled connected pxmx
        agent's inbox on the tenant's cs spoke, relays pending commands to the
        agent as ``CS_COMMAND`` through the pxmx spoke's ``SPOKE_RELAY``, acks
        terminal results, and every ``CS_USB_CONFIG_INTERVAL_S`` (60s) pushes
        USB-config changes down via ``SET_AGENT_CONFIG``. Best-effort; never
        raises out of the loop.
        """
        # Import the poller.
        from gateway.cs_bridge import CSBridgePoller
        # Store the instance on the hub so a REST handler (the WebUI "CS Bridge
        # Status" panel) can read hub.cs_bridge.status_snapshot() without SSH —
        # the poller takes hub in its constructor, so the back-ref is symmetric.
        # Guarded so a loop restart doesn't clobber a live instance mid-cycle.
        # Create the poller once and run it.
        if not getattr(self, "cs_bridge", None):
            self.cs_bridge = CSBridgePoller(self)
        await self.cs_bridge.run()

    async def run_threat_sweep_loop(self):
        """Every 60s: expire TTL blocks in the threat monitor and reconcile the
        Azure NSG deny rule with the current blocked-IP set (a no-op when nothing
        changed / auto-block is off). Boot re-pushes once so Azure matches state."""
        # Loop forever.
        while True:
            try:
                # Expire blocks and reconcile the NSG.
                self.threat_monitor.sweep()
                await self.threat_monitor.reconcile_nsg()
            except Exception as e:  # noqa: BLE001
                # Log errors.
                logger.debug("threat sweep loop: %s", e)
            # Wait a minute.
            await asyncio.sleep(60)

    async def run_retry_loop(self):
        """Run the mailbox retry loop with a connection map backed by live spoke sockets."""
        # Adapter the mailbox uses to find a sender for each spoke.
        class ConnectionMap(dict):
            """Map that returns a send function for connected spokes."""
            def get(self, spoke_id):
                """Return a sender for the spoke, or None if it is not connected."""
                # NOTE: ConnectionMap intentionally ignores any dict contents.
                # Mailbox.retry_loop's contract is `{spoke_id: send_func}`; we
                # satisfy it by delegation: re-look up the active connection via
                # hub.active_connections and route through hub.send_to_spoke
                # (which resolves the live websocket itself), so retries always
                # hit the current connection rather than a stale send_func.
                # Not connected: no sender.
                hub = self.hub_instance
                if hub._primary_key(spoke_id) not in hub.active_connections:
                    return None
                # Sender that routes through the hub.
                async def _send(msg):
                    """Send a message to the spoke via the hub."""
                    await hub.send_to_spoke(msg)
                # Return the sender.
                return _send

        # Build the map and run the retry loop.
        conn_map = ConnectionMap()
        conn_map.hub_instance = self
        await self.mailbox.retry_loop(conn_map)

def _preflight() -> int:
    """Prove this code can boot WITHOUT serving — the update safety gate.

    Constructs the hub and builds the uvicorn Server (which runs ``create_app``,
    the exact synchronous path that has crash-looped the hub on bad deploys:
    a removed FastAPI method, a missing dependency, a duplicated launch block).
    ``build_server`` does NOT bind the port — binding happens in ``.serve()``,
    which we never call — so this is side-effect-light and never touches :443.

    Exit 0 = the new code boots; the watchdog may adopt/restart into it.
    Exit 1 = it would crash-loop; the watchdog must NOT restart into it.
    """
    # Construct the hub and server without serving.
    try:
        hub = LabManagerHub()
        srv = build_server(
            hub, host="127.0.0.1", port=hub.tls_port,
            tls_cert=hub.tls_cert_path, tls_key=hub.tls_key_path,
        )
        # Discard and report success.
        del srv
        print("PREFLIGHT OK")
        return 0
    except BaseException:  # noqa: BLE001 — report ANY startup failure to the gate
        # Print the traceback and report failure.
        import traceback
        traceback.print_exc()
        print("PREFLIGHT FAILED")
        return 1


def _enable_wedge_stack_dumps() -> None:
    """Make a wedged hub self-diagnosing.

    ``lm-watchdog`` sends SIGUSR1 before it SIGKILLs an unresponsive hub;
    ``faulthandler`` then dumps EVERY thread's Python stack to
    ``/var/log/lm/wedge-stacks.log``. The handler is installed at the C level,
    so it still fires when the asyncio loop is deadlocked and the GIL is held
    by a blocked thread — the one case where nothing in-process can report.

    Without this, the evidence dies with the SIGKILL: a hub that wedges and is
    force-restarted every few minutes leaves no trace of WHERE it wedged, which
    is exactly what made a production event-loop deadlock take hours to pin
    down (it needed py-spy attached by hand between restarts).

    Best-effort and never fatal: a hub that cannot open the dump file must
    still start.
    """
    try:
        # Imports.
        import faulthandler
        import signal as _signal

        # Open the stack-dump log and enable faulthandler on it.
        os.makedirs("/var/log/lm", exist_ok=True)
        # Kept open for the process lifetime on purpose — faulthandler writes to
        # the raw fd from a signal handler, so it must outlive this function.
        f = open("/var/log/lm/wedge-stacks.log", "a", buffering=1)
        globals()["_WEDGE_STACK_FILE"] = f
        faulthandler.enable(file=f, all_threads=True)
        # Dump stacks on SIGUSR1.
        if hasattr(_signal, "SIGUSR1"):
            faulthandler.register(_signal.SIGUSR1, file=f,
                                  all_threads=True, chain=False)
    except Exception:  # noqa: BLE001 — diagnostics must never block startup
        # Diagnostics are best-effort.
        pass


if __name__ == "__main__":
    # Preflight mode only checks boot.
    if "--preflight" in sys.argv:
        sys.exit(_preflight())
    # Enable stack dumps, build the hub and run it.
    _enable_wedge_stack_dumps()
    hub = LabManagerHub()
    try:
        asyncio.run(hub.start())
    except KeyboardInterrupt:
        # Exit quietly on Ctrl-C.
        pass